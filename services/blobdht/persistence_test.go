package blobdht

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/eika123/ifrit"
	"github.com/eika123/ifrit/digestmaps"
	"github.com/eika123/ifrit/digestmaps/pebblekv"
	"github.com/eika123/ifrit/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func allocPortPair(t *testing.T) (int, int) {
	t.Helper()
	for range 32 {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		tcpAddr := l.Addr().String()
		_, tcpStr, err := net.SplitHostPort(tcpAddr)
		require.NoError(t, err)
		tcpPort, err := strconv.Atoi(tcpStr)
		require.NoError(t, err)

		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		require.NoError(t, err)
		udpAddr := pc.LocalAddr().String()
		_, udpStr, err := net.SplitHostPort(udpAddr)
		require.NoError(t, err)
		udpPort, err := strconv.Atoi(udpStr)
		require.NoError(t, err)

		require.NoError(t, l.Close())
		require.NoError(t, pc.Close())

		if tcpAddr < udpAddr {
			return tcpPort, udpPort
		}
	}
	t.Fatal("failed to allocate ordered (tcpAddr < udpAddr) port pair")
	return 0, 0
}

func TestPersistence_MultiNodePebbleV2_DiskSpillStaging_AndRestart(t *testing.T) {
	caAddr := startInternalTestCA(t)

	const numNodes = 3
	certDirs := make([]string, numNodes)
	dataDirs := make([]string, numNodes)
	tcpPorts := make([]int, numNodes)
	udpPorts := make([]int, numNodes)
	clients := make([]*ifrit.Client, numNodes)
	svcs := make([]*Service, numNodes)

	openNode := func(idx int, isNew bool, entryAddrs []string) (*ifrit.Client, *Service) {
		c, err := ifrit.NewClient(&ifrit.Config{
			New:                isNew,
			TCPPort:            tcpPorts[idx],
			UDPPort:            udpPorts[idx],
			Hostname:           "127.0.0.1",
			CertPath:           certDirs[idx],
			CAAddr:             caAddr,
			EntryAddrs:         entryAddrs,
			GossipInterval:     120 * time.Millisecond,
			MonitorInterval:    250 * time.Millisecond,
			ViewUpdateInterval: 150 * time.Millisecond,
			PingTimeout:        2 * time.Second,
			PingLimit:          5,
			PingsPerInterval:   3,
			RemovalTimeout:     30 * time.Second,
		})
		require.NoError(t, err)
		if isNew {
			require.NoError(t, c.SavePrivateKey())
			require.NoError(t, c.SaveCertificate())
		}

		// Tiny RAM staging budget (32 KiB) forces disk spills during multi-chunk upload!
		s, err := Open(c, "persist-media",
			WithPartitions(1),
			WithChunkSize(16*1024),
			WithIngestReplicaFanout(2),
			WithDataDir(dataDirs[idx]),
			WithChunkSyncMode(digestmaps.SyncNever),
			WithManifestSyncMode(digestmaps.SyncAlways),
			WithStaging(32*1024, 2*time.Minute),
			WithStagingMaxDiskBytes(16*1024*1024),
			WithDataPlane(services.DataPlaneConfig{GRPCServers: 1, ConnsPerServer: 1}),
		)
		require.NoError(t, err)
		go c.Start()
		return c, s
	}

	nodeAddrs := make([]string, numNodes)
	for i := range numNodes {
		certDirs[i] = t.TempDir()
		dataDirs[i] = t.TempDir()
		tcpPorts[i], udpPorts[i] = allocPortPair(t)
		clients[i], svcs[i] = openNode(i, true, nil)
		nodeAddrs[i] = clients[i].Self().Addr
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Wait for all 3 nodes to discover each other.
	require.Eventually(t, func() bool {
		for _, s := range svcs {
			if s.Readiness().LiveMembers < numNodes {
				return false
			}
		}
		return true
	}, 10*time.Second, 100*time.Millisecond)

	// Upload a 160 KiB random payload (10 x 16 KiB chunks, > 32 KiB RAM staging cap -> forces disk spills!).
	payload := make([]byte, 160*1024)
	_, err := rand.Read(payload)
	require.NoError(t, err)

	receipt, created, err := svcs[0].Put(ctx, "videos", "clips/demo.bin", "application/octet-stream", bytes.NewReader(payload))
	require.NoError(t, err)
	require.True(t, created)
	require.Len(t, receipt.Chunks, 10)

	// Wait until all nodes hold the manifest and every partition's replicas have converged on chunks.
	require.Eventually(t, func() bool {
		for _, s := range svcs {
			if _, _, ok, err := s.manifests.GetDigest("videos", "clips/demo.bin"); err != nil || !ok {
				return false
			}
		}
		return true
	}, 10*time.Second, 100*time.Millisecond)

	// Record each node's committed chunk count & manifest fingerprint before shutdown.
	chunkCountsBefore := make([]int, numNodes)
	chunkFPsBefore := make([]digestmaps.DigestSymbol, numNodes)
	manifestFPsBefore := make([]digestmaps.DigestSymbol, numNodes)

	// Give partition anti-entropy a moment so every node has its partition's chunks committed.
	time.Sleep(500 * time.Millisecond)
	for i, s := range svcs {
		chunkCountsBefore[i] = s.LocalCommittedChunkCount()
		chunkFPsBefore[i] = s.chunksStore.Fingerprint()
		manifestFPsBefore[i] = s.manifestsStore.Fingerprint()
	}

	// Shut down ALL 3 nodes cleanly!
	for i := range numNodes {
		require.NoError(t, svcs[i].Close())
		clients[i].Stop()
	}

	// Verify zero leaked .stage files and zero leaked on-disk staging/ leases remain after Close().
	for i := range numNodes {
		err := filepath.Walk(dataDirs[i], func(path string, info os.FileInfo, walkErr error) error {
			if walkErr != nil {
				if os.IsNotExist(walkErr) {
					return nil
				}
				return walkErr
			}
			if !info.IsDir() && filepath.Ext(path) == ".stage" {
				t.Errorf("node %d leaked staging file %s after Close()", i, path)
			}
			return nil
		})
		require.NoError(t, err)

		eng, err := pebblekv.Open(pebblekv.Config{Dir: filepath.Join(dataDirs[i], "persist-media", "chunks-p0")})
		require.NoError(t, err)
		var stagingKeys int
		require.NoError(t, eng.ScanKeys([]byte("chunks/staging/"), func(_ []byte) error {
			stagingKeys++
			return nil
		}))
		assert.Equal(t, 0, stagingKeys, "node %d leaked on-disk staging/ keys after Close()", i)
		require.NoError(t, eng.Close())
	}

	// Restart ALL 3 nodes with the exact same certificates and Pebble v2 DataDirs!
	restartedClients := make([]*ifrit.Client, numNodes)
	restartedSvcs := make([]*Service, numNodes)
	for i := range numNodes {
		var entries []string
		if i > 0 {
			entries = []string{nodeAddrs[0]}
		}
		restartedClients[i], restartedSvcs[i] = openNode(i, false, entries)
		idx := i
		t.Cleanup(func() {
			_ = restartedSvcs[idx].Close()
			restartedClients[idx].Stop()
		})
	}

	// Immediately after restart (before any gossip), every node must have recovered its exact
	// local chunk count, chunk fingerprint, manifest fingerprint, buckets, and prefix summaries!
	for i, s := range restartedSvcs {
		assert.Equal(t, chunkCountsBefore[i], s.LocalCommittedChunkCount(), "node %d chunk count after restart", i)
		assert.Equal(t, chunkFPsBefore[i], s.chunksStore.Fingerprint(), "node %d chunk fingerprint after restart", i)
		assert.Equal(t, manifestFPsBefore[i], s.manifestsStore.Fingerprint(), "node %d manifest fingerprint after restart", i)

		buckets, err := s.ListBuckets()
		require.NoError(t, err)
		assert.Equal(t, []string{"videos"}, buckets)

		summaries, err := s.ListPrefix("videos", "clips/")
		require.NoError(t, err)
		require.Len(t, summaries, 1)
		assert.Equal(t, "clips/demo.bin", summaries[0].Key)
		assert.Equal(t, uint64(len(payload)), summaries[0].TotalSize)
		assert.Equal(t, receipt.ManifestDigest, summaries[0].ManifestDigest)
	}

	// Wait for restarted nodes to re-discover each other, then stream full object & range read from node 2!
	require.Eventually(t, func() bool {
		return restartedSvcs[2].Readiness().LiveMembers >= numNodes
	}, 10*time.Second, 100*time.Millisecond)

	rc, m, err := restartedSvcs[2].Get(ctx, "videos", "clips/demo.bin")
	require.NoError(t, err)
	got, err := io.ReadAll(rc)
	require.NoError(t, err)
	require.NoError(t, rc.Close())
	assert.Equal(t, payload, got, "full object read after cluster restart must match byte-for-byte")

	// Also verify mid-object range read across chunk boundary after restart.
	rangeRC, err := restartedSvcs[1].OpenRangeReader(ctx, m, 15000, 35000)
	require.NoError(t, err)
	gotRange, err := io.ReadAll(rangeRC)
	require.NoError(t, err)
	require.NoError(t, rangeRC.Close())
	assert.Equal(t, payload[15000:35001], gotRange)
}
