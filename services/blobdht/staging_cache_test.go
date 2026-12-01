package blobdht

import (
	"github.com/eika123/ifrit/digestmaps"
	"sync"
	"testing"
	"time"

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
