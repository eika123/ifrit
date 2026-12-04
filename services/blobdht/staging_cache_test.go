package blobdht

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/eika123/ifrit/digestmaps"
	"github.com/eika123/ifrit/digestmaps/pebblekv"
	"github.com/eika123/ifrit/reconcile"
	blobdhtpb "github.com/eika123/ifrit/services/blobdht/proto"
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

type blockingMockSpillBackend struct {
	writeStarted chan struct{}
	releaseWrite chan struct{}
	writeOnce    sync.Once

	mu      sync.Mutex
	stored  map[digestmaps.Digest][]byte
	deleted []digestmaps.Digest
}

func newBlockingMockSpillBackend() *blockingMockSpillBackend {
	return &blockingMockSpillBackend{
		writeStarted: make(chan struct{}),
		releaseWrite: make(chan struct{}),
		stored:       make(map[digestmaps.Digest][]byte),
	}
}

func (b *blockingMockSpillBackend) WriteBatch(chunks []spillChunk) error {
	b.writeOnce.Do(func() {
		close(b.writeStarted)
		<-b.releaseWrite
	})
	b.mu.Lock()
	for _, c := range chunks {
		b.stored[c.digest] = append([]byte(nil), c.data...)
	}
	b.mu.Unlock()
	return nil
}

func (b *blockingMockSpillBackend) Read(digest digestmaps.Digest) ([]byte, bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	v, ok := b.stored[digest]
	if !ok {
		return nil, false, nil
	}
	return append([]byte(nil), v...), true, nil
}

func (b *blockingMockSpillBackend) DeleteBatch(digests []digestmaps.Digest) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, d := range digests {
		delete(b.stored, d)
		b.deleted = append(b.deleted, d)
	}
	return nil
}

func (b *blockingMockSpillBackend) ZeroCopyPromote() bool { return false }

func (b *blockingMockSpillBackend) Close() error { return nil }

func TestStagingCache_ConcurrentPutGetTake_LockFreeSpill(t *testing.T) {
	backend := newBlockingMockSpillBackend()
	sc, err := newStagingCacheWithConfig(StagingConfig{
		MaxMemBytes:  100,
		MaxDiskBytes: 1000,
		TTL:          30 * time.Second,
		SpillBackend: backend,
	})
	require.NoError(t, err)
	defer func() { assert.NoError(t, sc.Close()) }()

	c1 := bytes.Repeat([]byte("A"), 60)
	c2 := bytes.Repeat([]byte("B"), 60)
	cSmall := bytes.Repeat([]byte("S"), 30)
	d1 := digestmaps.SumDigest(c1)
	d2 := digestmaps.SumDigest(c2)
	dSmall := digestmaps.SumDigest(cSmall)

	// Stage c1 in RAM (60/100 B).
	require.NoError(t, sc.Put(d1, c1))

	// Put c2 in background: must spill c1 via backend.WriteBatch and block on releaseWrite.
	putDone := make(chan error, 1)
	go func() {
		putDone <- sc.Put(d2, c2)
	}()

	<-backend.writeStarted

	// While WriteBatch is blocked outside sc.mu.Lock(), Get(d1), Has(d1), and Put(dSmall)
	// must complete immediately without stalling behind disk I/O!
	assert.True(t, sc.Has(d1))
	got1, ok := sc.Get(d1)
	require.True(t, ok)
	assert.Equal(t, c1, got1)

	require.NoError(t, sc.Put(dSmall, cSmall))

	// Pop cSmall concurrently while c1 spill is still in flight.
	takenSmall, ok := sc.Take(dSmall)
	require.True(t, ok)
	assert.Equal(t, cSmall, takenSmall)

	// Pop c1 WHILE it is mid-spill: Take must return c1 immediately from RAM,
	// and releasing WriteBatch must clean up the orphaned c1 spill copy!
	taken1, ok := sc.Take(d1)
	require.True(t, ok)
	assert.Equal(t, c1, taken1)

	close(backend.releaseWrite)
	require.NoError(t, <-putDone)

	// c2 should now reside in RAM; orphaned spilled c1 must have been deleted from backend.
	got2, ok := sc.Get(d2)
	require.True(t, ok)
	assert.Equal(t, c2, got2)

	backend.mu.Lock()
	_, d1LeftOnDisk := backend.stored[d1]
	deletedCopy := append([]digestmaps.Digest(nil), backend.deleted...)
	backend.mu.Unlock()
	assert.False(t, d1LeftOnDisk, "spilled copy of Taken entry must be cleaned up")
	assert.Contains(t, deletedCopy, d1)

	// Stress concurrent Put/Get/Take/Sweep under -race with a real file spill backend.
	scRace, err := newStagingCacheWithConfig(StagingConfig{
		MaxMemBytes:  128,
		MaxDiskBytes: 8192,
		Dir:          t.TempDir(),
		TTL:          time.Minute,
	})
	require.NoError(t, err)
	defer func() { assert.NoError(t, scRace.Close()) }()

	var wg sync.WaitGroup
	for w := range 6 {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := range 20 {
				payload := bytes.Repeat([]byte(fmt.Sprintf("%d-%d:", worker, i)), 12)
				d := digestmaps.SumDigest(payload)
				assert.NoError(t, scRace.Put(d, payload))
				scRace.Has(d)
				_, _ = scRace.Get(d)
				if i%3 == 0 {
					got, took := scRace.Take(d)
					if took {
						assert.Equal(t, payload, got)
					}
				}
			}
		}(w)
	}
	wg.Wait()
}

func TestStagingCache_ZeroCopySpill_PromoteAndExpiry(t *testing.T) {
	// Memory-backed chunk stores wrapped in any reconcile protocol must signal false.
	memWrapped, err := wrapReconcileStore[*blobdhtpb.Chunk](newMemChunkStore(), "")
	require.NoError(t, err)
	assert.False(t, reconcile.SupportsStagedPromotion[digestmaps.Digest](memWrapped))

	// Unsupported strategy fails fast cleanly.
	_, err = wrapReconcileStore[*blobdhtpb.Chunk](newMemChunkStore(), "unknown-strategy")
	require.Error(t, err)

	for _, strategy := range []string{"riblt/1", "naive/1"} {
		t.Run(strategy, func(t *testing.T) {
			eng, err := pebblekv.Open(pebblekv.Config{Dir: t.TempDir()})
			require.NoError(t, err)
			defer func() { assert.NoError(t, eng.Close()) }()

			chunkStore, err := NewPersistentChunkStore(PersistentChunkStoreConfig{
				Engine:             eng,
				Namespace:          "chunks",
				SyncMode:           digestmaps.SyncNever,
				CloseEngineOnClose: false,
			})
			require.NoError(t, err)
			defer func() { assert.NoError(t, chunkStore.Close()) }()

			chunksStore, err := wrapReconcileStore[*blobdhtpb.Chunk](chunkStore, strategy)
			require.NoError(t, err)
			assert.True(t, reconcile.SupportsStagedPromotion[digestmaps.Digest](chunksStore))

			var mu sync.Mutex
			fakeNow := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
			sc, err := newStagingCacheWithConfig(StagingConfig{
				MaxMemBytes:  256,
				MaxDiskBytes: 64 * 1024,
				TTL:          10 * time.Second,
				SpillBackend: newZeroCopySpillBackend(chunkStore),
			})
			require.NoError(t, err)
			defer func() { assert.NoError(t, sc.Close()) }()
			sc.nowFn = func() time.Time {
				mu.Lock()
				defer mu.Unlock()
				return fakeNow
			}

			// 1. Direct-spill an oversized chunk (300B > MaxMemBytes=256), then expire & sweep it.
			cExp := bytes.Repeat([]byte{0xEE}, 300)
			dExp := digestmaps.SumDigest(cExp)
			require.NoError(t, sc.Put(dExp, cExp))
			assert.Equal(t, int64(300), sc.UsedDiskBytes())
			assert.Equal(t, 0, chunksStore.Size())

			mu.Lock()
			fakeNow = fakeNow.Add(11 * time.Second)
			mu.Unlock()

			assert.Equal(t, 1, sc.SweepExpired())
			assert.Equal(t, int64(0), sc.UsedBytes())

			scanCount := func(prefix string) int {
				var n int
				require.NoError(t, eng.ScanKeys([]byte(prefix), func(_ []byte) error {
					n++
					return nil
				}))
				return n
			}
			assert.Equal(t, 0, scanCount("chunks/staging/"))
			assert.Equal(t, 0, scanCount("chunks/symbols/"))

			// 2. Stage 3x200B chunks: first two spill to disk, third remains resident in RAM.
			c0 := bytes.Repeat([]byte{0x10}, 200)
			c1 := bytes.Repeat([]byte{0x20}, 200)
			c2 := bytes.Repeat([]byte{0x30}, 200)
			d0, d1, d2 := digestmaps.SumDigest(c0), digestmaps.SumDigest(c1), digestmaps.SumDigest(c2)

			require.NoError(t, sc.Put(d0, c0))
			require.NoError(t, sc.Put(d1, c1))
			require.NoError(t, sc.Put(d2, c2))
			assert.Equal(t, int64(400), sc.UsedDiskBytes())
			assert.Equal(t, int64(200), sc.UsedMemBytes())
			assert.Equal(t, 2, scanCount("chunks/staging/"))
			assert.Equal(t, 0, chunksStore.Size())
			assert.False(t, chunkStore.HasChunk(d0))
			assert.False(t, chunkStore.HasChunk(d1))
			assert.False(t, chunkStore.HasChunk(d2))

			// 3. Zero-copy promote disk-spilled chunks and batch-insert RAM chunks through reconcile.Store.
			ramChunks, zeroCopyPromoted, err := sc.TakeForPromotion([]digestmaps.Digest{d0, d1, d2}, func(spilledDigests []digestmaps.Digest) error {
				_, applyErr := reconcile.PromoteStaged(chunksStore, spilledDigests)
				return applyErr
			})
			require.NoError(t, err)
			assert.Equal(t, 2, zeroCopyPromoted)
			require.Len(t, ramChunks, 1)
			assert.Equal(t, int64(0), sc.UsedBytes())
			assert.Equal(t, 0, sc.Len())

			addedRAM, err := chunksStore.InsertBatch(ramChunks...)
			require.NoError(t, err)
			assert.Equal(t, 1, addedRAM)

			assert.Equal(t, 3, chunksStore.Size())
			assert.Equal(t, 0, scanCount("chunks/staging/"))

			for digest, want := range map[digestmaps.Digest][]byte{d0: c0, d1: c1, d2: c2} {
				assert.True(t, chunkStore.HasChunk(digest))
				got, found, err := chunkStore.GetChunk(digest)
				require.NoError(t, err)
				require.True(t, found)
				assert.Equal(t, want, got)
			}

			// Verify protocol fingerprint matches an independent reference store.
			refStore, err := wrapReconcileStore[*blobdhtpb.Chunk](newMemChunkStore(), strategy)
			require.NoError(t, err)
			_, err = refStore.InsertBatch(
				&blobdhtpb.Chunk{Digest: d0[:], Data: c0},
				&blobdhtpb.Chunk{Digest: d1[:], Data: c1},
				&blobdhtpb.Chunk{Digest: d2[:], Data: c2},
			)
			require.NoError(t, err)
			assert.Equal(t, refStore.Fingerprint(), chunksStore.Fingerprint())
		})
	}
}
