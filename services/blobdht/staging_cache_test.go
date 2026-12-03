package blobdht

import (
	"bytes"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/eika123/ifrit/digestmaps"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStagingCache_ValidationQuotaTakeAndTTLExpiry(t *testing.T) {
	var mu sync.Mutex
	fakeNow := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	sc := newStagingCache(100, 10*time.Second)
	sc.nowFn = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return fakeNow
	}

	c1 := []byte("012345678901234567890123456789012345678901234567890123456789") // 60 bytes
	d1 := digestmaps.SumDigest(c1)

	// Corrupted digest rejected.
	badDigest := d1
	badDigest[0] ^= 0xFF
	assert.ErrorIs(t, sc.Put(badDigest, c1), ErrDigestMismatch)
	assert.Equal(t, int64(0), sc.UsedBytes())

	// Valid put succeeds and clones caller buffer.
	c1Copy := append([]byte(nil), c1...)
	require.NoError(t, sc.Put(d1, c1Copy))
	c1Copy[0] = 'X' // mutate caller slice
	got, ok := sc.Get(d1)
	require.True(t, ok)
	assert.Equal(t, c1, got, "stagingCache must defensively clone data")
	assert.Equal(t, int64(60), sc.UsedBytes())

	// Duplicate put refreshes TTL without consuming extra quota.
	require.NoError(t, sc.Put(d1, c1))
	assert.Equal(t, int64(60), sc.UsedBytes())

	// Second 60-byte chunk exceeds 100-byte budget -> ErrStagingFull.
	c2 := []byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") // 60 bytes
	d2 := digestmaps.SumDigest(c2)
	assert.ErrorIs(t, sc.Put(d2, c2), ErrStagingFull)

	// Atomic Take removes entry and frees quota so c2 now fits.
	taken, ok := sc.Take(d1)
	require.True(t, ok)
	assert.Equal(t, c1, taken)
	assert.Equal(t, int64(0), sc.UsedBytes())
	assert.False(t, sc.Has(d1))

	require.NoError(t, sc.Put(d2, c2))
	assert.Equal(t, 1, sc.Len())

	// Simulated uploader crash: advance clock past TTL -> orphan expires cleanly!
	mu.Lock()
	fakeNow = fakeNow.Add(11 * time.Second)
	mu.Unlock()

	assert.False(t, sc.Has(d2))
	_, ok = sc.Get(d2)
	assert.False(t, ok)
	evicted := sc.SweepExpired()
	assert.Equal(t, 1, evicted)
	assert.Equal(t, int64(0), sc.UsedBytes())
	assert.Equal(t, 0, sc.Len())
}

func TestStagingCache_DiskSpill_Take_Expiry_AndStaleCleanup(t *testing.T) {
	spillDir := t.TempDir()

	// Seed a stale leftover .stage file from a prior crashed run.
	staleDir := filepath.Join(spillDir, "ab")
	require.NoError(t, os.MkdirAll(staleDir, 0o755))
	staleFile := filepath.Join(staleDir, "abcdef.stage")
	require.NoError(t, os.WriteFile(staleFile, []byte("orphan"), 0o644))

	var mu sync.Mutex
	fakeNow := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	sc, err := newStagingCacheWithConfig(StagingConfig{
		MaxMemBytes:  100,
		MaxDiskBytes: 200,
		Dir:          spillDir,
		TTL:          10 * time.Second,
	})
	require.NoError(t, err)
	sc.nowFn = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return fakeNow
	}

	// Startup must have wiped the stale .stage file.
	_, statErr := os.Stat(staleFile)
	assert.ErrorIs(t, statErr, os.ErrNotExist)

	c1 := bytes.Repeat([]byte("1"), 60)
	c2 := bytes.Repeat([]byte("2"), 60)
	c3 := bytes.Repeat([]byte("3"), 60)
	cBig := bytes.Repeat([]byte("B"), 120) // larger than MaxMemBytes (100), fits in MaxDiskBytes (200)
	d1, d2, d3, dBig := digestmaps.SumDigest(c1), digestmaps.SumDigest(c2), digestmaps.SumDigest(c3), digestmaps.SumDigest(cBig)

	// c1 fits in RAM.
	require.NoError(t, sc.Put(d1, c1))
	assert.Equal(t, int64(60), sc.UsedMemBytes())
	assert.Equal(t, int64(0), sc.UsedDiskBytes())

	// c2 exceeds 100B RAM -> spills oldest RAM entry (c1) to disk, stores c2 in RAM.
	require.NoError(t, sc.Put(d2, c2))
	assert.Equal(t, int64(60), sc.UsedMemBytes())
	assert.Equal(t, int64(60), sc.UsedDiskBytes())
	assert.Equal(t, int64(120), sc.UsedBytes())

	// Spilled c1 is readable via Get and exists on disk.
	got1, ok := sc.Get(d1)
	require.True(t, ok)
	assert.Equal(t, c1, got1)
	c1Path := sc.spillPath(d1)
	_, statErr = os.Stat(c1Path)
	require.NoError(t, statErr, "spilled chunk file must exist on disk")

	// c3 spills c2 to disk (disk now 120B, RAM 60B).
	require.NoError(t, sc.Put(d3, c3))
	assert.Equal(t, int64(60), sc.UsedMemBytes())
	assert.Equal(t, int64(120), sc.UsedDiskBytes())

	// cBig (120B) exceeds both RAM (100B) and remaining disk (200 - 120 = 80B) -> ErrStagingFull.
	assert.ErrorIs(t, sc.Put(dBig, cBig), ErrStagingFull)

	// Take spilled c1 -> returns data, frees disk quota, deletes .stage file immediately.
	taken1, ok := sc.Take(d1)
	require.True(t, ok)
	assert.Equal(t, c1, taken1)
	assert.Equal(t, int64(60), sc.UsedDiskBytes())
	_, statErr = os.Stat(c1Path)
	assert.ErrorIs(t, statErr, os.ErrNotExist, "Take must immediately delete spilled .stage file")

	// Now cBig (120B) fits on disk (60 + 120 = 180 <= 200) and writes directly to disk.
	require.NoError(t, sc.Put(dBig, cBig))
	assert.Equal(t, int64(60), sc.UsedMemBytes())
	assert.Equal(t, int64(180), sc.UsedDiskBytes())
	gotBig, ok := sc.Get(dBig)
	require.True(t, ok)
	assert.Equal(t, cBig, gotBig)

	// Corrupt c2 on disk -> Get fails closed on digest verification.
	c2Path := sc.spillPath(d2)
	require.NoError(t, os.WriteFile(c2Path, bytes.Repeat([]byte("X"), 60), 0o644))
	_, ok = sc.Get(d2)
	assert.False(t, ok, "corrupted spilled chunk must fail digest check")

	// Advance clock past TTL -> SweepExpired removes all entries and deletes spill files.
	mu.Lock()
	fakeNow = fakeNow.Add(15 * time.Second)
	mu.Unlock()

	evicted := sc.SweepExpired()
	assert.Equal(t, 3, evicted)
	assert.Equal(t, int64(0), sc.UsedBytes())
	assert.Equal(t, int64(0), sc.UsedMemBytes())
	assert.Equal(t, int64(0), sc.UsedDiskBytes())
	_, statErr = os.Stat(c2Path)
	assert.ErrorIs(t, statErr, os.ErrNotExist)
	_, statErr = os.Stat(sc.spillPath(dBig))
	assert.ErrorIs(t, statErr, os.ErrNotExist)

	require.NoError(t, sc.Close())
}
