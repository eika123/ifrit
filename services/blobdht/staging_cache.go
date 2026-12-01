package blobdht

import (
	"context"
	"errors"

	"slices"
	"sync"
	"time"

	"github.com/eika123/ifrit/digestmaps"
)

var (
	ErrStagingFull    = errors.New("blobdht: local staging cache capacity exceeded")
	ErrDigestMismatch = errors.New("blobdht: chunk data does not match content digest")
	ErrChunkTooLarge  = errors.New("blobdht: chunk exceeds maximum allowed chunk size")
	ErrWrongPartition = errors.New("blobdht: chunk does not belong to this node's partition")
)

type stagedEntry struct {
	data      []byte
	expiresAt time.Time
}

// stagingCache is a bounded, local-only TTL buffer for uncommitted uploaded chunks.
// Uncommitted chunks never enter the partition's ratelessIBLT store until a Manifest
// promotes them via Take(), so crashed uploads expire locally with zero orphans.
type stagingCache struct {
	mu           sync.RWMutex
	entries      map[digestmaps.Digest]stagedEntry
	usedBytes    int64
	maxSizeBytes int64
	ttl          time.Duration
	nowFn        func() time.Time
}

func newStagingCache(maxSizeBytes int64, ttl time.Duration) *stagingCache {
	if maxSizeBytes <= 0 {
		maxSizeBytes = DefaultStagingMaxBytes
	}
	if ttl <= 0 {
		ttl = DefaultStagingTTL
	}
	return &stagingCache{
		entries:      make(map[digestmaps.Digest]stagedEntry),
		maxSizeBytes: maxSizeBytes,
		ttl:          ttl,
		nowFn:        time.Now,
	}
}

// Put validates digestmaps.SumDigest(data) == digest and stores an isolated copy of data
// in staging with a TTL (so caller mutations to data cannot corrupt the cached chunk).
// If digest is already staged, its TTL is refreshed without consuming extra quota.
func (sc *stagingCache) Put(digest digestmaps.Digest, data []byte) error {
	if digestmaps.SumDigest(data) != digest {
		return ErrDigestMismatch
	}

	sc.mu.Lock()
	defer sc.mu.Unlock()

	now := sc.nowFn()
	sc.sweepExpiredLocked(now)

	if existing, ok := sc.entries[digest]; ok {
		existing.expiresAt = now.Add(sc.ttl)
		sc.entries[digest] = existing
		return nil
	}

	dataSize := int64(len(data))
	if sc.usedBytes+dataSize > sc.maxSizeBytes {
		return ErrStagingFull
	}

	sc.entries[digest] = stagedEntry{
		data:      slices.Clone(data),
		expiresAt: now.Add(sc.ttl),
	}
	sc.usedBytes += dataSize
	return nil
}

// Get returns an isolated copy of a non-expired staged chunk, if present,
// so caller mutations to the returned slice cannot alter cached bytes.
func (sc *stagingCache) Get(digest digestmaps.Digest) ([]byte, bool) {
	sc.mu.RLock()
	entry, ok := sc.entries[digest]
	now := sc.nowFn()
	sc.mu.RUnlock()
	if !ok || now.After(entry.expiresAt) {
		return nil, false
	}
	return slices.Clone(entry.data), true
}

// Has reports whether digest is currently staged and unexpired.
func (sc *stagingCache) Has(digest digestmaps.Digest) bool {
	sc.mu.RLock()
	entry, ok := sc.entries[digest]
	now := sc.nowFn()
	sc.mu.RUnlock()
	return ok && !now.After(entry.expiresAt)
}

// Take atomically pops and returns a non-expired staged chunk for promotion into the
// committed ratelessIBLT store, freeing its staging byte quota.
func (sc *stagingCache) Take(digest digestmaps.Digest) ([]byte, bool) {
	sc.mu.Lock()
	defer sc.mu.Unlock()

	entry, ok := sc.entries[digest]
	if !ok {
		return nil, false
	}
	delete(sc.entries, digest)
	sc.usedBytes -= int64(len(entry.data))
	if sc.nowFn().After(entry.expiresAt) {
		return nil, false
	}
	return entry.data, true
}

// SweepExpired evicts all expired entries and returns the count evicted.
func (sc *stagingCache) SweepExpired() int {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	return sc.sweepExpiredLocked(sc.nowFn())
}

func (sc *stagingCache) sweepExpiredLocked(now time.Time) int {
	evicted := 0
	for k, e := range sc.entries {
		if now.After(e.expiresAt) {
			delete(sc.entries, k)
			sc.usedBytes -= int64(len(e.data))
			evicted++
		}
	}
	return evicted
}

func (sc *stagingCache) UsedBytes() int64 {
	sc.mu.RLock()
	defer sc.mu.RUnlock()
	return sc.usedBytes
}

func (sc *stagingCache) Len() int {
	sc.mu.RLock()
	defer sc.mu.RUnlock()
	return len(sc.entries)
}

// StartSweeper launches a background goroutine that periodically evicts expired
// uncommitted entries until ctx is cancelled.
func (sc *stagingCache) StartSweeper(ctx context.Context) {
	interval := max(sc.ttl/2, 50*time.Millisecond)
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				sc.SweepExpired()
			}
		}
	}()
}
