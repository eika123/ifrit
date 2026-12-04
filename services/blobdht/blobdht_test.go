package blobdht_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"github.com/eika123/ifrit/digestmaps"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eika123/ifrit"
	"github.com/eika123/ifrit/comm"
	"github.com/eika123/ifrit/reconcile"
	"github.com/eika123/ifrit/services"
	"github.com/eika123/ifrit/services/blobdht"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
)

// launchPartitionedCluster spawns Ifrit + BlobDHT nodes until every partition in [0, P)
// has at least minPerPartition members, guaranteeing deterministic multi-partition tests
// despite CSPRNG CA SubjectKeyIds.
func launchPartitionedCluster(
	t *testing.T,
	caAddr string,
	serviceID string,
	partitions uint64,
	minPerPartition int,
	ctrlUnaryHits *atomic.Int32,
	ctrlSvcReconcileHits *atomic.Int32,
	extraOpts ...blobdht.Option,
) ([]*ifrit.Client, []*blobdht.Service) {
	t.Helper()

	var commOpts []comm.Option
	if ctrlUnaryHits != nil {
		commOpts = append(commOpts, comm.WithUnaryServerInterceptor(
			func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
				if strings.HasPrefix(info.FullMethod, "/blobdhtpb.BlobDHT/") {
					ctrlUnaryHits.Add(1)
				}
				return handler(ctx, req)
			},
		))
	}
	if ctrlSvcReconcileHits != nil {
		commOpts = append(commOpts, comm.WithStreamServerInterceptor(
			func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
				if strings.HasPrefix(info.FullMethod, "/blobdhtpb.BlobDHT/") {
					ctrlSvcReconcileHits.Add(1)
				}
				if md, ok := metadata.FromIncomingContext(ss.Context()); ok {
					vals := md.Get(reconcile.StoreIDMetadataKey)
					if len(vals) > 0 && strings.HasPrefix(vals[0], "service/") {
						ctrlSvcReconcileHits.Add(1)
					}
				}
				return handler(srv, ss)
			},
		))
	}

	partCounts := make(map[uint64]int)
	allSatisfied := func() bool {
		for p := uint64(0); p < partitions; p++ {
			if partCounts[p] < minPerPartition {
				return false
			}
		}
		return true
	}

	var clients []*ifrit.Client
	var svcs []*blobdht.Service

	for !allSatisfied() && len(clients) < 20 {
		c := newFastClient(t, caAddr, commOpts...)
		opts := append([]blobdht.Option{
			blobdht.WithPartitions(partitions),
			blobdht.WithChunkSize(64 * 1024),
			blobdht.WithDataPlane(services.DataPlaneConfig{
				GRPCServers:    2,
				ConnsPerServer: 2,
			}),
		}, extraOpts...)
		s, err := blobdht.Open(c, serviceID, opts...)
		require.NoError(t, err)
		t.Cleanup(func() { _ = s.Close() })

		clients = append(clients, c)
		svcs = append(svcs, s)
		partCounts[s.Partition()]++
	}
	require.True(t, allSatisfied(), "failed to populate %d partitions with >=%d members each", partitions, minPerPartition)

	for _, c := range clients {
		go c.Start()
	}

	// Wait until all nodes see every other node in the global service view.
	require.Eventually(t, func() bool {
		for _, s := range svcs {
			if s.Readiness().LiveMembers < len(svcs) {
				return false
			}
		}
		return true
	}, 10*time.Second, 100*time.Millisecond, "all cluster nodes must converge in ServiceDirectory")

	return clients, svcs
}

func TestBlobDHT_MultiPartitionIsolationDataPlaneOffloadAndStreaming(t *testing.T) {
	caAddr := startTestCA(t)

	var ctrlUnaryHits, ctrlStreamHits atomic.Int32
	_, svcs := launchPartitionedCluster(t, caAddr, "media", 2, 2, &ctrlUnaryHits, &ctrlStreamHits)

	// Generate a 600 KiB deterministic blob (10 chunks of 64 KiB across 2 partitions).
	payload := make([]byte, 600*1024)
	for i := range payload {
		payload[i] = byte((i*131 + 7) % 253)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	// Upload via node 0.
	receipt, created, err := svcs[0].Put(ctx, "user1-bucket", "movies/james-bond.mp4", "video/mp4", bytes.NewReader(payload))
	require.NoError(t, err)
	assert.True(t, created)
	assert.Len(t, receipt.Chunks, 10)
	assert.Equal(t, uint64(len(payload)), receipt.TotalSize)

	// Locally verify the UploadReceipt against the original bytes.
	require.NoError(t, blobdht.VerifyUploadReceipt(bytes.NewReader(payload), receipt, 2))

	// Write-once semantics: identical re-upload is idempotent; different content -> ErrObjectExists.
	receiptDup, createdDup, err := svcs[0].Put(ctx, "user1-bucket", "movies/james-bond.mp4", "video/mp4", bytes.NewReader(payload))
	require.NoError(t, err)
	assert.False(t, createdDup)
	assert.Equal(t, receipt.ManifestDigest, receiptDup.ManifestDigest)

	_, _, err = svcs[0].Put(ctx, "user1-bucket", "movies/james-bond.mp4", "video/mp4", bytes.NewReader([]byte("different-bytes")))
	assert.ErrorIs(t, err, blobdht.ErrObjectExists)

	// Verify cluster commit across non-ingest peers + chunk presence!
	verifyK := min(3, len(svcs)-1)
	require.NoError(t, svcs[len(svcs)-1].VerifyClusterCommit(ctx, receipt, blobdht.VerifyCommitOptions{
		SampleK:             verifyK,
		VerifyChunksPresent: true,
	}))

	// Wait for intra-partition ratelessIBLT convergence across ALL replicas in each partition.
	expectedByPart := map[uint64][]digestmaps.Digest{0: nil, 1: nil}
	for _, span := range receipt.Chunks {
		b, decErr := hex.DecodeString(span.SHA256Hex)
		require.NoError(t, decErr)
		var d digestmaps.Digest
		require.Len(t, b, digestmaps.DigestSize)
		copy(d[:], b)
		expectedByPart[span.Partition] = append(expectedByPart[span.Partition], d)
	}
	require.NotEmpty(t, expectedByPart[0], "blob chunks must hit partition 0")
	require.NotEmpty(t, expectedByPart[1], "blob chunks must hit partition 1")

	require.Eventually(t, func() bool {
		for _, s := range svcs {
			for _, d := range expectedByPart[s.Partition()] {
				if !s.HasLocalCommittedChunk(d) {
					return false
				}
			}
		}
		return true
	}, 10*time.Second, 100*time.Millisecond, "intra-partition ratelessIBLT must replicate chunks to every sibling in the partition")

	// Assert STRICT intra-partition chunk isolation: NO node holds chunks belonging to the other partition!
	for _, s := range svcs {
		otherPart := 1 - s.Partition()
		for _, d := range expectedByPart[otherPart] {
			assert.False(t, s.HasLocalCommittedChunk(d),
				"node in partition %d must NOT hold chunks belonging to partition %d", s.Partition(), otherPart)
		}
		assert.Equal(t, len(expectedByPart[s.Partition()]), s.LocalCommittedChunkCount(),
			"node in partition %d must hold exact count of its own partition's chunks", s.Partition())
	}

	// Stream entire file back from the last node and assert byte-for-byte equality.
	rc, manifest, err := svcs[len(svcs)-1].Get(ctx, "user1-bucket", "movies/james-bond.mp4")
	require.NoError(t, err)
	got, err := io.ReadAll(rc)
	require.NoError(t, err)
	require.NoError(t, rc.Close())
	assert.Equal(t, payload, got)
	assert.Equal(t, "video/mp4", manifest.GetContentType())

	// Also verify sub-range streaming across chunk boundaries.
	rrc, err := svcs[len(svcs)-1].OpenRangeReader(ctx, manifest, 65500, 262150)
	require.NoError(t, err)
	gotRange, err := io.ReadAll(rrc)
	require.NoError(t, err)
	require.NoError(t, rrc.Close())
	assert.Equal(t, payload[65500:262151], gotRange)

	// Verify 0-byte empty object round-trip.
	emptyRec, emptyCreated, err := svcs[0].Put(ctx, "user1-bucket", "empty.bin", "", bytes.NewReader(nil))
	require.NoError(t, err)
	assert.True(t, emptyCreated)
	assert.Equal(t, uint64(0), emptyRec.TotalSize)
	require.NoError(t, blobdht.VerifyUploadReceipt(bytes.NewReader(nil), emptyRec, 2))
	emptyRC, _, err := svcs[0].Get(ctx, "user1-bucket", "empty.bin")
	require.NoError(t, err)
	emptyBytes, err := io.ReadAll(emptyRC)
	require.NoError(t, err)
	require.NoError(t, emptyRC.Close())
	assert.Empty(t, emptyBytes)

	// Verify ZERO BlobDHT RPCs and ZERO service/* Reconcile streams hit any node's Fireflies control server!
	assert.Equal(t, int32(0), ctrlUnaryHits.Load(), "Fireflies control server must receive ZERO BlobDHT unary RPCs")
	assert.Equal(t, int32(0), ctrlStreamHits.Load(), "Fireflies control server must receive ZERO BlobDHT/service-store streams")
}

type failingReader struct {
	data    []byte
	sent    int
	failErr error
}

func (f *failingReader) Read(p []byte) (int, error) {
	if f.sent >= len(f.data) {
		return 0, f.failErr
	}
	n := copy(p, f.data[f.sent:])
	f.sent += n
	return n, nil
}

func TestBlobDHT_AbortedUploadLeavesZeroCommittedOrphansAfterTTL(t *testing.T) {
	caAddr := startTestCA(t)

	c := newFastClient(t, caAddr)
	s, err := blobdht.Open(c, "orphan-check",
		blobdht.WithPartitions(1),
		blobdht.WithChunkSize(16*1024),
		blobdht.WithStaging(1024*1024, 150*time.Millisecond),
	)
	require.NoError(t, err)
	defer func() { _ = s.Close() }()
	go c.Start()

	partial := bytes.Repeat([]byte("A"), 40*1024) // > 2 chunks before reader aborts
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, _, err = s.Put(ctx, "b", "aborted.bin", "", &failingReader{data: partial, failErr: io.ErrUnexpectedEOF})
	require.Error(t, err)

	// Zero chunks must have entered committed ratelessIBLT store!
	assert.Equal(t, 0, s.LocalCommittedChunkCount())
	_, _, err = s.ResolveManifest(ctx, "b", "aborted.bin")
	assert.ErrorIs(t, err, blobdht.ErrObjectNotFound)

	// Staged chunks must auto-expire after short TTL, leaving 0 staged orphans too!
	require.Eventually(t, func() bool {
		return s.LocalStagedChunkCount() == 0
	}, 2*time.Second, 50*time.Millisecond, "uncommitted staged chunks must expire via TTL")

	// Sanity-check chunk digest is genuinely absent.
	d0 := digestmaps.Digest(sha256.Sum256(partial[:16*1024]))
	assert.False(t, s.HasLocalCommittedChunk(d0))
}

func TestBlobDHT_PutChunksStreamReuseAndFailover(t *testing.T) {
	caAddr := startTestCA(t)

	const numNodes = 3
	clients := make([]*ifrit.Client, numNodes)
	svcs := make([]*blobdht.Service, numNodes)

	for i := range numNodes {
		clients[i] = newFastClient(t, caAddr)
		stagingBytes := int64(2 * 1024 * 1024)
		if i == 1 {
			// Node 1 has a tiny RAM-only staging cache (fits only 1 x 16 KiB chunk),
			// forcing ResourceExhausted PutChunkAck responses and failover to Node 2.
			stagingBytes = 20 * 1024
		}
		svc, err := blobdht.Open(clients[i], "stream-reuse",
			blobdht.WithPartitions(1),
			blobdht.WithChunkSize(16*1024),
			blobdht.WithIngestReplicaFanout(2),
			blobdht.WithStreamConcurrency(2),
			blobdht.WithStaging(stagingBytes, time.Minute),
			blobdht.WithDataPlane(services.DataPlaneConfig{GRPCServers: 1, ConnsPerServer: 1}),
		)
		require.NoError(t, err)
		svcs[i] = svc
		defer func(s *blobdht.Service) { _ = s.Close() }(svc)
		go clients[i].Start()
	}

	require.Eventually(t, func() bool {
		return svcs[0].Readiness().LiveMembers >= numNodes
	}, 10*time.Second, 100*time.Millisecond, "all 3 nodes must discover each other")

	// Upload 12 chunks (192 KiB) via Node 0 with concurrency=2:
	// reuses pooled bidi PutChunks streams and fails over from full Node 1 to Node 2.
	payload := make([]byte, 12*16*1024)
	for i := range payload {
		payload[i] = byte((i*31 + i/257) & 0xFF)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	receipt, created, err := svcs[0].Put(ctx, "media", "reused-stream.bin", "application/octet-stream", bytes.NewReader(payload))
	require.NoError(t, err)
	require.True(t, created)
	require.Len(t, receipt.Chunks, 12)
	require.NoError(t, blobdht.VerifyUploadReceipt(bytes.NewReader(payload), receipt, 1))

	// Verify Node 2 can serve the full object byte-identically.
	require.Eventually(t, func() bool {
		_, _, err := svcs[2].ResolveManifest(ctx, "media", "reused-stream.bin")
		return err == nil
	}, 10*time.Second, 100*time.Millisecond)

	rc, _, err := svcs[2].Get(ctx, "media", "reused-stream.bin")
	require.NoError(t, err)
	got, err := io.ReadAll(rc)
	require.NoError(t, err)
	require.NoError(t, rc.Close())
	assert.Equal(t, payload, got)
}
