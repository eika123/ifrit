package blobdht

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/eika123/ifrit/digestmaps"
)

const (
	// DefaultStagingMaxDiskBytes caps disk-spilled staging chunks when StagingConfig.Dir is set.
	DefaultStagingMaxDiskBytes int64 = 2 * 1024 * 1024 * 1024 // 2 GiB
)

var (
	ErrStagingFull    = errors.New("blobdht: local staging cache capacity exceeded")
	ErrDigestMismatch = errors.New("blobdht: chunk data does not match content digest")
	ErrChunkTooLarge  = errors.New("blobdht: chunk exceeds maximum allowed chunk size")
	ErrWrongPartition = errors.New("blobdht: chunk does not belong to this node's partition")
)

// StagingConfig configures the local uncommitted chunk staging buffer.
// When Dir is empty, staging is strictly RAM-only capped at MaxMemBytes.
// When Dir is non-empty, chunks live in RAM up to MaxMemBytes and oldest entries
// (or chunks larger than MaxMemBytes) spill to <Dir>/<hex[:2]>/<hex>.stage up to MaxDiskBytes.
type StagingConfig struct {
	MaxMemBytes  int64
	MaxDiskBytes int64
	Dir          string
	TTL          time.Duration
}

type stagedEntry struct {
	data      []byte // non-nil when resident in RAM; nil when spilled to disk
	size      int64
	onDisk    bool
	diskPath  string
	expiresAt time.Time
	seq       uint64
}

// stagingCache is a bounded, local-only TTL buffer for uncommitted uploaded chunks.
// Uncommitted chunks never enter the partition's ratelessIBLT store until a Manifest
// promotes them via Take(), so crashed uploads expire locally with zero orphans.
type stagingCache struct {
	mu           sync.RWMutex
	entries      map[digestmaps.Digest]stagedEntry
	usedMemBytes int64
	usedDisk     int64
	maxMemBytes  int64
	maxDiskBytes int64
	spillDir     string
	ttl          time.Duration
	nextSeq      uint64
	nowFn        func() time.Time
}

func newStagingCache(maxSizeBytes int64, ttl time.Duration) *stagingCache {
	sc, err := newStagingCacheWithConfig(StagingConfig{
		MaxMemBytes: maxSizeBytes,
		TTL:         ttl,
	})
	if err != nil {
		// RAM-only mode (Dir == "") performs no filesystem I/O and cannot fail.
		panic(fmt.Sprintf("blobdht: unexpected error creating RAM-only staging cache: %v", err))
	}
	return sc
}

func newStagingCacheWithConfig(cfg StagingConfig) (*stagingCache, error) {
	maxMem := cfg.MaxMemBytes
	if maxMem <= 0 {
		maxMem = DefaultStagingMaxBytes
	}
	maxDisk := cfg.MaxDiskBytes
	if maxDisk <= 0 {
		maxDisk = DefaultStagingMaxDiskBytes
	}
	ttl := cfg.TTL
	if ttl <= 0 {
		ttl = DefaultStagingTTL
	}

	if cfg.Dir != "" {
		if err := os.MkdirAll(cfg.Dir, 0o755); err != nil {
			return nil, fmt.Errorf("blobdht: create staging spill dir %q: %w", cfg.Dir, err)
		}
		if err := cleanupStaleStageFiles(cfg.Dir); err != nil {
			return nil, fmt.Errorf("blobdht: cleanup stale staging files in %q: %w", cfg.Dir, err)
		}
	}

	return &stagingCache{
		entries:      make(map[digestmaps.Digest]stagedEntry),
		maxMemBytes:  maxMem,
		maxDiskBytes: maxDisk,
		spillDir:     cfg.Dir,
		ttl:          ttl,
		nowFn:        time.Now,
	}, nil
}

func cleanupStaleStageFiles(root string) error {
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if d.IsDir() {
			return nil
		}
		name := d.Name()
		if strings.HasSuffix(name, ".stage") || strings.Contains(name, ".stage.tmp") {
			if rmErr := os.Remove(path); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
				return rmErr
			}
		}
		return nil
	})
}

func (sc *stagingCache) spillPath(digest digestmaps.Digest) string {
	h := hex.EncodeToString(digest[:])
	return filepath.Join(sc.spillDir, h[:2], h+".stage")
}

func writeAtomicStageFile(dest string, data []byte) error {
	dir := filepath.Dir(dest)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("blobdht: mkdir staging shard %q: %w", dir, err)
	}
	tmpFile, err := os.CreateTemp(dir, ".stage.tmp-*")
	if err != nil {
		return fmt.Errorf("blobdht: create temp staging file: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			removeStageFileBestEffort(tmpPath)
		}
	}()

	if _, err := tmpFile.Write(data); err != nil {
		if closeErr := tmpFile.Close(); closeErr != nil {
			return fmt.Errorf("blobdht: write staging file: %w (close: %v)", err, closeErr)
		}
		return fmt.Errorf("blobdht: write staging file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("blobdht: close temp staging file: %w", err)
	}
	if err := os.Rename(tmpPath, dest); err != nil {
		return fmt.Errorf("blobdht: rename staging file: %w", err)
	}
	cleanupTmp = false
	return nil
}

func removeStageFileBestEffort(path string) {
	if path == "" {
		return
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		// Uncommitted staging file cleanup is best-effort; stale files are also wiped on restart.
		return
	}
}

// Put validates digestmaps.SumDigest(data) == digest and stores an isolated copy of data
// in staging with a TTL (so caller mutations to data cannot corrupt the cached chunk).
// If digest is already staged, its TTL is refreshed without consuming extra quota.
// When spillDir is configured and RAM exceeds maxMemBytes, oldest RAM entries (or an
// oversized incoming chunk) spill to disk up to maxDiskBytes.
func (sc *stagingCache) Put(digest digestmaps.Digest, data []byte) error {
	if digestmaps.SumDigest(data) != digest {
		return ErrDigestMismatch
	}

	sc.mu.Lock()
	defer sc.mu.Unlock()

	now := sc.nowFn()
	sc.sweepExpiredLocked(now)

	if existing, ok := sc.entries[digest]; ok {
		sc.nextSeq++
		existing.expiresAt = now.Add(sc.ttl)
		existing.seq = sc.nextSeq
		sc.entries[digest] = existing
		return nil
	}

	dataSize := int64(len(data))
	// Fast path: fits directly in RAM tier.
	if sc.usedMemBytes+dataSize <= sc.maxMemBytes {
		sc.nextSeq++
		sc.entries[digest] = stagedEntry{
			data:      slices.Clone(data),
			size:      dataSize,
			expiresAt: now.Add(sc.ttl),
			seq:       sc.nextSeq,
		}
		sc.usedMemBytes += dataSize
		return nil
	}

	// RAM-only mode: reject once RAM ceiling is hit.
	if sc.spillDir == "" {
		return ErrStagingFull
	}

	// Oversized chunk relative to RAM ceiling: spill incoming chunk directly to disk if disk quota permits.
	if dataSize > sc.maxMemBytes {
		if sc.usedDisk+dataSize > sc.maxDiskBytes {
			return ErrStagingFull
		}
		dest := sc.spillPath(digest)
		if err := writeAtomicStageFile(dest, data); err != nil {
			return err
		}
		sc.nextSeq++
		sc.entries[digest] = stagedEntry{
			size:      dataSize,
			onDisk:    true,
			diskPath:  dest,
			expiresAt: now.Add(sc.ttl),
			seq:       sc.nextSeq,
		}
		sc.usedDisk += dataSize
		return nil
	}

	// Compute how many bytes we need to spill from RAM to make room for dataSize in RAM.
	neededMem := (sc.usedMemBytes + dataSize) - sc.maxMemBytes
	type ramCandidate struct {
		digest digestmaps.Digest
		seq    uint64
		size   int64
	}
	var candidates []ramCandidate
	for d, e := range sc.entries {
		if !e.onDisk {
			candidates = append(candidates, ramCandidate{digest: d, seq: e.seq, size: e.size})
		}
	}
	slices.SortFunc(candidates, func(a, b ramCandidate) int {
		if a.seq < b.seq {
			return -1
		}
		if a.seq > b.seq {
			return 1
		}
		return 0
	})

	// Check whether spilling the oldest RAM entries will fit within maxDiskBytes BEFORE mutating disk.
	var toSpill []ramCandidate
	var spillBytes int64
	for _, c := range candidates {
		if spillBytes >= neededMem {
			break
		}
		toSpill = append(toSpill, c)
		spillBytes += c.size
	}
	if spillBytes < neededMem || sc.usedDisk+spillBytes > sc.maxDiskBytes {
		// Fallback: try spilling just the incoming chunk directly to disk if it fits on disk.
		if sc.usedDisk+dataSize <= sc.maxDiskBytes {
			dest := sc.spillPath(digest)
			if err := writeAtomicStageFile(dest, data); err != nil {
				return err
			}
			sc.nextSeq++
			sc.entries[digest] = stagedEntry{
				size:      dataSize,
				onDisk:    true,
				diskPath:  dest,
				expiresAt: now.Add(sc.ttl),
				seq:       sc.nextSeq,
			}
			sc.usedDisk += dataSize
			return nil
		}
		return ErrStagingFull
	}

	// Spill chosen oldest RAM entries to disk.
	for _, c := range toSpill {
		e := sc.entries[c.digest]
		dest := sc.spillPath(c.digest)
		if err := writeAtomicStageFile(dest, e.data); err != nil {
			return err
		}
		e.data = nil
		e.onDisk = true
		e.diskPath = dest
		sc.entries[c.digest] = e
		sc.usedMemBytes -= e.size
		sc.usedDisk += e.size
	}

	sc.nextSeq++
	sc.entries[digest] = stagedEntry{
		data:      slices.Clone(data),
		size:      dataSize,
		expiresAt: now.Add(sc.ttl),
		seq:       sc.nextSeq,
	}
	sc.usedMemBytes += dataSize
	return nil
}

// Get returns an isolated copy of a non-expired staged chunk, if present,
// so caller mutations to the returned slice cannot alter cached bytes.
func (sc *stagingCache) Get(digest digestmaps.Digest) ([]byte, bool) {
	sc.mu.RLock()
	entry, ok := sc.entries[digest]
	now := sc.nowFn()
	if !ok || now.After(entry.expiresAt) {
		sc.mu.RUnlock()
		return nil, false
	}
	if !entry.onDisk {
		out := slices.Clone(entry.data)
		sc.mu.RUnlock()
		return out, true
	}
	path := entry.diskPath
	sc.mu.RUnlock()

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	if digestmaps.SumDigest(data) != digest {
		return nil, false
	}
	return data, true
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
// committed ratelessIBLT store, freeing its staging byte quota (and deleting any spill file).
func (sc *stagingCache) Take(digest digestmaps.Digest) ([]byte, bool) {
	sc.mu.Lock()
	defer sc.mu.Unlock()

	entry, ok := sc.entries[digest]
	if !ok {
		return nil, false
	}
	delete(sc.entries, digest)

	expired := sc.nowFn().After(entry.expiresAt)
	if !entry.onDisk {
		sc.usedMemBytes -= entry.size
		if expired {
			return nil, false
		}
		return entry.data, true
	}

	sc.usedDisk -= entry.size
	defer removeStageFileBestEffort(entry.diskPath)
	if expired {
		return nil, false
	}

	data, err := os.ReadFile(entry.diskPath)
	if err != nil {
		return nil, false
	}
	if digestmaps.SumDigest(data) != digest {
		return nil, false
	}
	return data, true
}

// SweepExpired evicts all expired entries (deleting any spilled .stage files) and returns the count evicted.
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
			if e.onDisk {
				sc.usedDisk -= e.size
				removeStageFileBestEffort(e.diskPath)
			} else {
				sc.usedMemBytes -= e.size
			}
			evicted++
		}
	}
	return evicted
}

// Close removes all staged entries and deletes any spilled .stage files from disk.
func (sc *stagingCache) Close() error {
	sc.mu.Lock()
	defer sc.mu.Unlock()

	var firstErr error
	for k, e := range sc.entries {
		if e.onDisk && e.diskPath != "" {
			if err := os.Remove(e.diskPath); err != nil && !errors.Is(err, os.ErrNotExist) && firstErr == nil {
				firstErr = err
			}
		}
		delete(sc.entries, k)
	}
	sc.usedMemBytes = 0
	sc.usedDisk = 0
	return firstErr
}

// UsedBytes returns total staged bytes across both RAM and disk spill tiers.
func (sc *stagingCache) UsedBytes() int64 {
	sc.mu.RLock()
	defer sc.mu.RUnlock()
	return sc.usedMemBytes + sc.usedDisk
}

// UsedMemBytes returns bytes currently staged in RAM.
func (sc *stagingCache) UsedMemBytes() int64 {
	sc.mu.RLock()
	defer sc.mu.RUnlock()
	return sc.usedMemBytes
}

// UsedDiskBytes returns bytes currently spilled to disk.
func (sc *stagingCache) UsedDiskBytes() int64 {
	sc.mu.RLock()
	defer sc.mu.RUnlock()
	return sc.usedDisk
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
