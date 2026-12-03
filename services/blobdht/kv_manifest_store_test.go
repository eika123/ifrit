package blobdht

import (
	"bytes"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/eika123/ifrit/digestmaps"
	"github.com/eika123/ifrit/digestmaps/pebblekv"
	blobdhtpb "github.com/eika123/ifrit/services/blobdht/proto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func makeTestManifest(bucket, key, contentType string, numChunks int, seed byte) *blobdhtpb.Manifest {
	digests := make([][]byte, numChunks)
	for i := range numChunks {
		h := sha256.Sum256([]byte{seed, byte(i >> 8), byte(i), byte(len(key))})
		digests[i] = h[:]
	}
	return &blobdhtpb.Manifest{
		Bucket:          bucket,
		Key:             key,
		Version:         1,
		TotalSize:       uint64(numChunks) * 1024,
		ChunkSize:       1024,
		ContentType:     contentType,
		CreatedUnixNano: 1700000000000 + int64(seed),
		ChunkDigests:    digests,
		PublisherId:     []byte("pub-1"),
	}
}

func TestKVManifestStore_CRUD_TieBreaker_Queries_AndReopen(t *testing.T) {
	dir := t.TempDir()
	eng, err := pebblekv.Open(pebblekv.Config{Dir: dir})
	require.NoError(t, err)

	st, err := NewKVManifestStore(KVManifestStoreConfig{
		Engine:             eng,
		SyncMode:           digestmaps.SyncAlways,
		CloseEngineOnClose: true,
	})
	require.NoError(t, err)

	m1 := makeTestManifest("movies", "action/bond.mp4", "video/mp4", 4, 1)
	m2 := makeTestManifest("movies", "action/bourne.mp4", "video/mp4", 2, 2)
	m3 := makeTestManifest("movies", "drama/fargo.mp4", "video/mp4", 3, 3)
	m4 := makeTestManifest("docs", "readme.md", "text/markdown", 1, 4)
	// Large manifest (> 4 KiB -> separated into Pebble v2 .blob file)
	mLarge := makeTestManifest("archive", "big/dataset.tar", "application/x-tar", 500, 5)

	for _, m := range []*blobdhtpb.Manifest{m1, m2, m3, m4, mLarge} {
		sym, added, err := st.Insert(m)
		require.NoError(t, err)
		assert.True(t, added)
		assert.True(t, st.ContainsDigest(sym))
		_, found, err := st.Contains(m)
		require.NoError(t, err)
		assert.True(t, found)
	}
	assert.Equal(t, 5, st.Size())

	// Duplicate insert is a no-op
	_, added, err := st.Insert(m1)
	require.NoError(t, err)
	assert.False(t, added)
	assert.Equal(t, 5, st.Size())

	// Concurrent conflicting manifest for same (bucket, key): deterministic lowest-digest tie-breaker!
	conflictA := makeTestManifest("race", "obj.bin", "application/octet-stream", 1, 10)
	conflictB := makeTestManifest("race", "obj.bin", "application/octet-stream", 1, 20)
	dA, err := ManifestDigest(conflictA)
	require.NoError(t, err)
	dB, err := ManifestDigest(conflictB)
	require.NoError(t, err)

	winner, winnerD := conflictA, dA
	loser := conflictB
	if bytes.Compare(dB[:], dA[:]) < 0 {
		winner, winnerD = conflictB, dB
		loser = conflictA
	}
	// Insert loser first, then winner: winner must take over m/ while BOTH live in p/ digest set!
	_, added, err = st.Insert(loser)
	require.NoError(t, err)
	assert.True(t, added)
	_, added, err = st.Insert(winner)
	require.NoError(t, err)
	assert.True(t, added)

	gotDigest, gotVer, ok, err := st.GetDigest("race", "obj.bin")
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, winnerD, gotDigest)
	assert.Equal(t, uint64(1), gotVer)

	gotM, gotMD, ok, err := st.Get("race", "obj.bin")
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, winnerD, gotMD)
	assert.Equal(t, winner.GetCreatedUnixNano(), gotM.GetCreatedUnixNano())

	// Re-inserting loser must NOT overwrite winner in m/
	_, _, err = st.Insert(loser)
	require.NoError(t, err)
	gotDigest2, _, ok, err := st.GetDigest("race", "obj.bin")
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, winnerD, gotDigest2)

	// ListBuckets is lexicographically sorted
	buckets, err := st.ListBuckets()
	require.NoError(t, err)
	assert.Equal(t, []string{"archive", "docs", "movies", "race"}, buckets)

	// ListPrefix returns sorted summaries without reading full payloads
	actionList, err := st.ListPrefix("movies", "action/")
	require.NoError(t, err)
	require.Len(t, actionList, 2)
	assert.Equal(t, "action/bond.mp4", actionList[0].Key)
	assert.Equal(t, 4, actionList[0].ChunkCount)
	assert.Equal(t, "action/bourne.mp4", actionList[1].Key)
	assert.Equal(t, 2, actionList[1].ChunkCount)

	fpBefore := st.Fingerprint()
	sizeBefore := st.Size()
	require.NoError(t, st.Close())

	// Reopen DB and verify startup key-only scan recovers exact size, fingerprint, and queries
	eng2, err := pebblekv.Open(pebblekv.Config{Dir: dir})
	require.NoError(t, err)
	st2, err := NewKVManifestStore(KVManifestStoreConfig{
		Engine:             eng2,
		SyncMode:           digestmaps.SyncAlways,
		CloseEngineOnClose: true,
	})
	require.NoError(t, err)
	defer func() { assert.NoError(t, st2.Close()) }()

	assert.Equal(t, sizeBefore, st2.Size())
	assert.Equal(t, fpBefore, st2.Fingerprint())

	largeGot, _, ok, err := st2.Get("archive", "big/dataset.tar")
	require.NoError(t, err)
	require.True(t, ok)
	assert.Len(t, largeGot.GetChunkDigests(), 500)

	allManifests, err := digestmaps.Collect[*blobdhtpb.Manifest, digestmaps.DigestSymbol](st2)
	require.NoError(t, err)
	assert.Len(t, allManifests, sizeBefore)
}

func TestLoadConfigFromFile_YAML(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "blobdht.yaml")
	content := `
partitions: 8
chunk_size: 262144
max_chunk_bytes: 1048576
ingest_replica_fanout: 3
fault_tolerance: bft
bft:
  byzantine_prob: 0.15
  max_sample_failure_prob: 0.01
data_dir: /var/lib/ifrit/blobdht
chunk_sync_mode: never
manifest_sync_mode: always
staging_max_mem_bytes: 67108864
staging_max_disk_bytes: 1073741824
staging_ttl: 3m
rpc_timeout: 5s
`
	require.NoError(t, os.WriteFile(cfgPath, []byte(content), 0o644))

	cfg, err := LoadConfigFromFile(cfgPath)
	require.NoError(t, err)
	assert.Equal(t, uint64(8), cfg.Partitions)
	assert.Equal(t, uint32(262144), cfg.ChunkSize)
	assert.Equal(t, uint32(1048576), cfg.MaxChunkBytes)
	assert.Equal(t, 3, cfg.IngestReplicaFanout)
	assert.Equal(t, FaultToleranceBFT, cfg.FaultTolerance)
	assert.InDelta(t, 0.15, cfg.BFT.ByzantineProb, 1e-9)
	assert.InDelta(t, 0.01, cfg.BFT.MaxSampleFailureProb, 1e-9)
	assert.Equal(t, "/var/lib/ifrit/blobdht", cfg.DataDir)
	assert.Equal(t, digestmaps.SyncNever, cfg.ChunkSyncMode)
	assert.Equal(t, digestmaps.SyncAlways, cfg.ManifestSyncMode)
	assert.Equal(t, int64(67108864), cfg.StagingMaxBytes)
	assert.Equal(t, int64(1073741824), cfg.StagingMaxDiskBytes)
	assert.Equal(t, 3*time.Minute, cfg.StagingTTL)
	assert.Equal(t, 5*time.Second, cfg.RPCTimeout)
}
