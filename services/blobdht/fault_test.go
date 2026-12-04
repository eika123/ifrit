package blobdht

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/eika123/ifrit"
	"github.com/eika123/ifrit/crypto/cauth"
	"github.com/eika123/ifrit/digestmaps"
	"github.com/eika123/ifrit/services"
	blobdhtpb "github.com/eika123/ifrit/services/blobdht/proto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func startInternalTestCA(t *testing.T) string {
	t.Helper()
	ca, err := cauth.NewCa(t.TempDir())
	require.NoError(t, err)
	require.NoError(t, ca.NewGroup(3, 5))
	require.NoError(t, ca.SavePrivateKey())
	require.NoError(t, ca.SaveCertificate())

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := lis.Addr().(*net.TCPAddr).Port
	require.NoError(t, lis.Close())

	go ca.Start("127.0.0.1", strconv.Itoa(port))
	t.Cleanup(ca.Shutdown)
	caAddr := fmt.Sprintf("127.0.0.1:%d", port)
	require.Eventually(t, func() bool {
		conn, dialErr := net.DialTimeout("tcp", caAddr, 50*time.Millisecond)
		if dialErr != nil {
			return false
		}
		_ = conn.Close()
		return true
	}, 3*time.Second, 25*time.Millisecond)
	return caAddr
}

func newInternalClient(t *testing.T, caAddr string) *ifrit.Client {
	t.Helper()
	c, err := ifrit.NewClient(&ifrit.Config{
		New:                true,
		Hostname:           "127.0.0.1",
		CertPath:           t.TempDir(),
		CAAddr:             caAddr,
		GossipInterval:     120 * time.Millisecond,
		MonitorInterval:    150 * time.Millisecond,
		ViewUpdateInterval: 150 * time.Millisecond,
		PingTimeout:        100 * time.Millisecond,
		PingLimit:          2,
		RemovalTimeout:     600 * time.Millisecond,
	})
	require.NoError(t, err)
	t.Cleanup(c.Stop)
	return c
}

func TestVerifyUploadReceipt_DetectsGatewayChunkAndDigestTampering(t *testing.T) {
	payload := make([]byte, 80*1024)
	for i := range payload {
		payload[i] = byte((i*31 + 7) % 251)
	}
	chunkSize := uint32(32 * 1024)

	d0 := sha256.Sum256(payload[:32*1024])
	d1 := sha256.Sum256(payload[32*1024 : 64*1024])
	d2 := sha256.Sum256(payload[64*1024:])

	m := &blobdhtpb.Manifest{
		Bucket:       "user1-bucket",
		Key:          "movies/clip.mp4",
		Version:      1,
		TotalSize:    uint64(len(payload)),
		ChunkSize:    chunkSize,
		ContentType:  "video/mp4",
		ChunkDigests: [][]byte{d0[:], d1[:], d2[:]},
	}
	md, err := ManifestDigest(m)
	require.NoError(t, err)
	validReceipt := BuildUploadReceipt(m, md, "deadbeef", 4)

	// Honest receipt verifies cleanly.
	require.NoError(t, VerifyUploadReceipt(bytes.NewReader(payload), validReceipt, 4))

	// 1. Altered chunk digest in receipt -> rejected!
	badChunkRec := *validReceipt
	badChunkRec.Chunks = append([]ChunkSpan(nil), validReceipt.Chunks...)
	badChunkRec.Chunks[1].SHA256Hex = hex.EncodeToString(d0[:])
	assert.ErrorIs(t, VerifyUploadReceipt(bytes.NewReader(payload), &badChunkRec, 4), ErrReceiptMismatch)

	// 2. Altered byte_end range -> rejected!
	badRangeRec := *validReceipt
	badRangeRec.Chunks = append([]ChunkSpan(nil), validReceipt.Chunks...)
	badRangeRec.Chunks[0].ByteEnd -= 10
	assert.ErrorIs(t, VerifyUploadReceipt(bytes.NewReader(payload), &badRangeRec, 4), ErrReceiptMismatch)

	// 3. Altered manifest_digest -> rejected!
	badDigestRec := *validReceipt
	badDigestRec.ManifestDigest = hex.EncodeToString(d0[:])
	assert.ErrorIs(t, VerifyUploadReceipt(bytes.NewReader(payload), &badDigestRec, 4), ErrReceiptMismatch)

	// 4. Altered source bytes (gateway silently substituted chunk bytes) -> rejected!
	tamperedPayload := append([]byte(nil), payload...)
	tamperedPayload[40000] ^= 0x01
	assert.ErrorIs(t, VerifyUploadReceipt(bytes.NewReader(tamperedPayload), validReceipt, 4), ErrReceiptMismatch)

	// 5. Wrong partition claim -> rejected!
	badPartRec := *validReceipt
	badPartRec.Chunks = append([]ChunkSpan(nil), validReceipt.Chunks...)
	badPartRec.Chunks[0].Partition = (badPartRec.Chunks[0].Partition + 1) % 4
	assert.ErrorIs(t, VerifyUploadReceipt(bytes.NewReader(payload), &badPartRec, 4), ErrReceiptMismatch)
}

func TestFault_ByzantineGatewayBlackholeEquivocationAndChunkWithholding(t *testing.T) {
	caAddr := startInternalTestCA(t)

	// 4-node cluster with P=1 and BFT policy f=0.20, eps=0.12 (K=3, minN=3).
	// Excluding the ingest gateway (node 0) still leaves 3 non-ingest peers (nodes 1,2,3) >= K=3!
	const numNodes = 4
	clients := make([]*ifrit.Client, numNodes)
	svcs := make([]*Service, numNodes)
	for i := range numNodes {
		c := newInternalClient(t, caAddr)
		s, err := Open(c, "gw-fault",
			WithPartitions(1),
			WithChunkSize(16*1024),
			WithFaultTolerance(FaultToleranceBFT),
			WithBFTPolicy(BFTPolicy{ByzantineProb: 0.20, MaxSampleFailureProb: 0.12}),
			WithDataPlane(services.DataPlaneConfig{GRPCServers: 1, ConnsPerServer: 1}),
		)
		require.NoError(t, err)
		t.Cleanup(func() { _ = s.Close() })
		clients[i] = c
		svcs[i] = s
		go c.Start()
	}

	readyCtx, readyCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer readyCancel()
	for _, s := range svcs {
		require.NoError(t, s.WaitReady(readyCtx))
	}
	require.Eventually(t, func() bool {
		return svcs[0].Readiness().LiveMembers == numNodes
	}, 8*time.Second, 100*time.Millisecond)

	ingestPeerHex := hex.EncodeToString([]byte(clients[0].Self().ID))

	// Case 1: Byzantine gateway blackholes manifest (returns honest receipt, never gossips).
	honestBytes := []byte("honest-upload-body")
	hd := sha256.Sum256(honestBytes)
	blackholeM := &blobdhtpb.Manifest{
		Bucket: "b", Key: "blackhole.bin", Version: 1,
		TotalSize: uint64(len(honestBytes)), ChunkSize: 16 * 1024,
		ChunkDigests: [][]byte{hd[:]}, PublisherId: []byte(clients[0].Self().ID),
	}
	bhDigest, err := ManifestDigest(blackholeM)
	require.NoError(t, err)
	bhReceipt := BuildUploadReceipt(blackholeM, bhDigest, ingestPeerHex, 1)
	require.NoError(t, VerifyUploadReceipt(bytes.NewReader(honestBytes), bhReceipt, 1))

	shortCtx, shortCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer shortCancel()
	err = svcs[0].VerifyClusterCommit(shortCtx, bhReceipt, VerifyCommitOptions{SampleK: 3, PollInterval: 50 * time.Millisecond})
	assert.ErrorIs(t, err, ErrManifestNotPropagated, "blackholed manifest must fail post-write K-sampling")

	// Case 2: Byzantine gateway equivocates (hands client honestReceipt, gossips evilManifest to cluster!).
	evilBytes := []byte("EVIL-SUBSTITUTED!!")
	honestEquivM := &blobdhtpb.Manifest{
		Bucket: "b", Key: "equiv.bin", Version: 1,
		TotalSize: uint64(len(honestBytes)), ChunkSize: 16 * 1024,
		ChunkDigests: [][]byte{hd[:]}, PublisherId: []byte(clients[0].Self().ID),
	}
	honestEquivDigest, err := ManifestDigest(honestEquivM)
	require.NoError(t, err)
	honestEquivReceipt := BuildUploadReceipt(honestEquivM, honestEquivDigest, ingestPeerHex, 1)
	require.NoError(t, VerifyUploadReceipt(bytes.NewReader(honestBytes), honestEquivReceipt, 1))

	// Gateway actually publishes evilManifest into the cluster!
	_, _, err = svcs[0].Put(readyCtx, "b", "equiv.bin", "application/octet-stream", bytes.NewReader(evilBytes))
	require.NoError(t, err)

	// Wait until non-ingest nodes converge on evilManifest, then client's VerifyClusterCommit MUST catch equivocation!
	require.Eventually(t, func() bool {
		_, _, ok1, err1 := svcs[1].manifests.Get("b", "equiv.bin")
		_, _, ok2, err2 := svcs[2].manifests.Get("b", "equiv.bin")
		_, _, ok3, err3 := svcs[3].manifests.Get("b", "equiv.bin")
		return err1 == nil && err2 == nil && err3 == nil && ok1 && ok2 && ok3
	}, 8*time.Second, 100*time.Millisecond)

	equivCtx, equivCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer equivCancel()
	err = svcs[0].VerifyClusterCommit(equivCtx, honestEquivReceipt, VerifyCommitOptions{SampleK: 3, PollInterval: 50 * time.Millisecond})
	assert.ErrorIs(t, err, ErrManifestEquivocation, "gateway manifest equivocation must be caught immediately by K non-ingest peers")

	// Case 3: Byzantine gateway gossips honest Manifest WITHOUT pushing raw chunks (chunk withholding).
	withheldBytes := []byte("chunks-never-pushed-to-partition")
	wd := sha256.Sum256(withheldBytes)
	withheldM := &blobdhtpb.Manifest{
		Bucket: "b", Key: "withheld.bin", Version: 1,
		TotalSize: uint64(len(withheldBytes)), ChunkSize: 16 * 1024,
		ChunkDigests: [][]byte{wd[:]}, PublisherId: []byte(clients[0].Self().ID),
	}
	wDigest, err := ManifestDigest(withheldM)
	require.NoError(t, err)
	wReceipt := BuildUploadReceipt(withheldM, wDigest, ingestPeerHex, 1)
	_, _, err = svcs[0].manifestsStore.Insert(withheldM)
	require.NoError(t, err)

	whCtx, whCancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer whCancel()
	err = svcs[0].VerifyClusterCommit(whCtx, wReceipt, VerifyCommitOptions{
		SampleK:             3,
		VerifyChunksPresent: true,
		PollInterval:        50 * time.Millisecond,
	})
	assert.ErrorIs(t, err, ErrChunksWithheld, "chunk withholding must be caught by HasChunks verification")
}

func TestFault_ByzantineChunkCorruptionAndBFTManifestPhase2LiarFailover(t *testing.T) {
	caAddr := startInternalTestCA(t)

	// 3-node cluster with P=1, BFT K=3 (f=0.20, eps=0.12).
	const numNodes = 3
	clients := make([]*ifrit.Client, numNodes)
	svcs := make([]*Service, numNodes)
	for i := range numNodes {
		c := newInternalClient(t, caAddr)
		s, err := Open(c, "read-fault",
			WithPartitions(1),
			WithChunkSize(16*1024),
			WithFaultTolerance(FaultToleranceBFT),
			WithBFTPolicy(BFTPolicy{ByzantineProb: 0.20, MaxSampleFailureProb: 0.12}),
			WithDataPlane(services.DataPlaneConfig{GRPCServers: 1, ConnsPerServer: 1}),
		)
		require.NoError(t, err)
		t.Cleanup(func() { _ = s.Close() })
		clients[i] = c
		svcs[i] = s
		go c.Start()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	for _, s := range svcs {
		require.NoError(t, s.WaitReady(ctx))
	}

	// Upload a 40 KiB blob (3 chunks) and wait until all 3 nodes hold all manifests & chunks.
	payload := bytes.Repeat([]byte("byzantine-resilient-stream!"), 1500)
	receipt, _, err := svcs[0].Put(ctx, "movies", "resilient.bin", "application/octet-stream", bytes.NewReader(payload))
	require.NoError(t, err)

	require.Eventually(t, func() bool {
		for _, s := range svcs {
			if s.LocalCommittedChunkCount() < len(receipt.Chunks) {
				return false
			}
			if _, _, ok, err := s.manifests.Get("movies", "resilient.bin"); err != nil || !ok {
				return false
			}
		}
		return true
	}, 8*time.Second, 100*time.Millisecond)

	// 1. Byzantine chunk corruption: flip bits inside node 1's committed chunks AND clear node 2's
	// local chunk copy so node 2 MUST fetch remotely across node 0 (honest) & node 1 (corrupted)!
	mutable1, ok := svcs[1].chunksStore.(digestmaps.MutableReverseIndexStore[*blobdhtpb.Chunk, digestmaps.DigestSymbol])
	require.True(t, ok)
	chunks1, err := digestmaps.Collect(svcs[1].chunksStore)
	require.NoError(t, err)
	for _, c := range chunks1 {
		corrupt := append([]byte(nil), c.GetData()...)
		corrupt[0] ^= 0xFF
		_, err = mutable1.Remove(c)
		require.NoError(t, err)
		_, _, err = svcs[1].chunksStore.Insert(&blobdhtpb.Chunk{
			Digest: append([]byte(nil), c.GetDigest()...),
			Data:   corrupt,
		})
		require.NoError(t, err)
	}

	mutable2, ok := svcs[2].chunksStore.(digestmaps.MutableReverseIndexStore[*blobdhtpb.Chunk, digestmaps.DigestSymbol])
	require.True(t, ok)
	chunks2, err := digestmaps.Collect(svcs[2].chunksStore)
	require.NoError(t, err)
	for _, c := range chunks2 {
		_, err = mutable2.Remove(c)
		require.NoError(t, err)
	}

	// Node 2 streams the entire blob: any chunk served by corrupted node 1 fails SHA-256 and
	// transparently fails over to honest node 0!
	rc, _, err := svcs[2].Get(ctx, "movies", "resilient.bin")
	require.NoError(t, err)
	got, err := io.ReadAll(rc)
	require.NoError(t, err)
	require.NoError(t, rc.Close())
	assert.Equal(t, payload, got, "SHA-256 verification must reject corrupted replica and fail over to honest sibling")

	// 2. BFT Digests-First K-Sampling with minority forged digest AND Phase 2 preimage liar:
	// Clear node 2's local manifest (forcing Phase 2 remote voter walk!) and poison node 1's
	// manifest index with a forged manifest. Honest nodes 0 & 2 don't agree unless 2/3 agree,
	// so keep node 0 & node 2 honest? Better: put honest digest on node 0 & node 1, make node 1
	// serve a TAMPERED manifest in Phase 2 while still voting honest D* in Phase 1!
	honestM, honestD, ok, err := svcs[0].manifests.Get("movies", "resilient.bin")
	require.NoError(t, err)
	require.True(t, ok)

	// Inject a Phase 2 liar on node 1: same key holds honestD as its digest, but a TAMPERED manifest struct!
	tamperedM, ok := proto.Clone(honestM).(*blobdhtpb.Manifest)
	require.True(t, ok)
	tamperedM.ContentType = "evil/tampered"
	mem1, ok := svcs[1].manifests.(*memManifestStore)
	require.True(t, ok)
	mem1.mu.Lock()
	mem1.byKey[ObjectPath("movies", "resilient.bin")] = manifestEntry{
		manifest: tamperedM,
		digest:   honestD, // lies in Phase 1 by voting for honestD!
	}
	mem1.mu.Unlock()

	// Clear node 2's local manifest so node 2 MUST fetch preimage remotely from V(honestD) = {node 0, node 1}!
	mem2, ok := svcs[2].manifests.(*memManifestStore)
	require.True(t, ok)
	mem2.mu.Lock()
	delete(mem2.byKey, ObjectPath("movies", "resilient.bin"))
	mem2.mu.Unlock()

	// Run multiple resolutions so random voter shuffle hits liar node 1 first ~50% of the time:
	// Phase 2 must reject node 1's tampered manifest (ManifestDigest != honestD) and recover from node 0!
	for range 8 {
		resolvedM, resolvedD, rErr := svcs[2].ResolveManifest(ctx, "movies", "resilient.bin")
		require.NoError(t, rErr)
		assert.Equal(t, honestD, resolvedD)
		assert.Equal(t, "application/octet-stream", resolvedM.GetContentType(),
			"Phase 2 must reject tampered preimage from liar voter and return authentic manifest")
	}

	// 3. Majority NotFound returns ErrObjectNotFound cleanly.
	_, _, err = svcs[2].ResolveManifest(ctx, "movies", "does-not-exist.mp4")
	assert.ErrorIs(t, err, ErrObjectNotFound)
}
