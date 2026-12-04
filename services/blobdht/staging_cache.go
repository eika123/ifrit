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
	blobdhtpb "github.com/eika123/ifrit/services/blobdht/proto"
)

const (
	// DefaultStagingMaxDiskBytes caps disk-spilled staging chunks when disk spill is enabled.
	DefaultStagingMaxDiskBytes int64 = 2 * 1024 * 1024 * 1024 // 2 GiB
)

var (
	ErrStagingFull    = errors.New("blobdht: local staging cache capacity exceeded")
	ErrDigestMismatch = errors.New("blobdht: chunk data does not match content digest")
	ErrChunkTooLarge  = errors.New("blobdht: chunk exceeds maximum allowed chunk size")
	ErrWrongPartition = errors.New("blobdht: chunk does not belong to this node's partition")
)

type spillChunk struct {
	digest digestmaps.Digest
	data   []byte
	size   int64
}

// stagingSpillBackend persists uncommitted overflow chunks outside RAM and frees
// them on Take or expiry.
type stagingSpillBackend interface {
	WriteBatch(chunks []spillChunk) error
	Read(digest digestmaps.Digest) ([]byte, bool, error)
	DeleteBatch(digests []digestmaps.Digest) error
	ZeroCopyPromote() bool
	Close() error
}

// fileSpillBackend stores spilled chunks as content-addressed .stage files under dir.
type fileSpillBackend struct {
	dir string
}

func newFileSpillBackend(dir string) (*fileSpillBackend, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("blobdht: create staging spill dir %q: %w", dir, err)
	}
	if err := cleanupStaleStageFiles(dir); err != nil {
		return nil, fmt.Errorf("blobdht: cleanup stale staging files in %q: %w", dir, err)
	}
	return &fileSpillBackend{dir: dir}, nil
}

func (b *fileSpillBackend) spillPath(digest digestmaps.Digest) string {
	h := hex.EncodeToString(digest[:])
	return filepath.Join(b.dir, h[:2], h+".stage")
}

func (b *fileSpillBackend) WriteBatch(chunks []spillChunk) error {
	for _, c := range chunks {
		if err := writeAtomicStageFile(b.spillPath(c.digest), c.data); err != nil {
			return err
		}
	}
	return nil
}

func (b *fileSpillBackend) Read(digest digestmaps.Digest) ([]byte, bool, error) {
	data, err := os.ReadFile(b.spillPath(digest))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	if digestmaps.SumDigest(data) != digest {
		return nil, false, nil
	}
	return data, true, nil
}

func (b *fileSpillBackend) DeleteBatch(digests []digestmaps.Digest) error {
	var firstErr error
	for _, d := range digests {
		if err := os.Remove(b.spillPath(d)); err != nil && !errors.Is(err, os.ErrNotExist) && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (b *fileSpillBackend) ZeroCopyPromote() bool { return false }

func (b *fileSpillBackend) Close() error { return nil }

// zeroCopySpillBackend stores spilled staging chunks directly inside PersistentChunkStore's
// on-disk staging namespace, enabling single-write persistence and zero-copy promotion.
type zeroCopySpillBackend struct {
	store zeroCopyChunkStore
}

func newZeroCopySpillBackend(store zeroCopyChunkStore) *zeroCopySpillBackend {
	return &zeroCopySpillBackend{store: store}
}

func (b *zeroCopySpillBackend) WriteBatch(chunks []spillChunk) error {
	pbChunks := make([]*blobdhtpb.Chunk, 0, len(chunks))
	for _, c := range chunks {
		d := c.digest
		pbChunks = append(pbChunks, &blobdhtpb.Chunk{
			Digest: d[:],
			Data:   c.data,
		})
	}
	return b.store.StageChunks(pbChunks...)
}

func (b *zeroCopySpillBackend) Read(digest digestmaps.Digest) ([]byte, bool, error) {
	return b.store.GetStagedChunk(digest)
}

func (b *zeroCopySpillBackend) DeleteBatch(digests []digestmaps.Digest) error {
	return b.store.DeleteStagedChunks(digests)
}

func (b *zeroCopySpillBackend) ZeroCopyPromote() bool { return true }

func (b *zeroCopySpillBackend) Close() error { return nil }

// StagingConfig configures the local uncommitted chunk staging buffer.
// When SpillBackend and Dir are empty, staging is strictly RAM-only capped at MaxMemBytes.
// When SpillBackend or Dir is set, chunks live in RAM up to MaxMemBytes and oldest entries
// (or chunks larger than MaxMemBytes) spill to disk up to MaxDiskBytes.
type StagingConfig struct {
	MaxMemBytes  int64
	MaxDiskBytes int64
	Dir          string
	TTL          time.Duration
	SpillBackend stagingSpillBackend
}

type stagedEntry struct {
	data      []byte // non-nil when resident in RAM (including while spilling == true); nil once onDisk
	size      int64
	onDisk    bool
	spilling  bool
	expiresAt time.Time
	seq       uint64
}

// stagingCache is a bounded, local-only TTL buffer for uncommitted uploaded chunks.
// Uncommitted chunks never enter the partition's ratelessIBLT store until a Manifest
// promotes them via Take(), so crashed uploads expire locally with zero orphans.
type stagingCache struct {
	mu           sync.RWMutex
	entries      map[digestmaps.Digest]stagedEntry
	activeSpill  map[digestmaps.Digest]chan struct{}
	usedMemBytes int64
	usedDisk     int64
	reservedDisk int64
	maxMemBytes  int64
	maxDiskBytes int64
	spillDir     string
	spill        stagingSpillBackend
	spillWG      sync.WaitGroup
	closed       bool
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
		// RAM-only mode (no spill backend) performs no filesystem I/O and cannot fail.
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

	spill := cfg.SpillBackend
	if spill == nil && cfg.Dir != "" {
		fsSpill, err := newFileSpillBackend(cfg.Dir)
		if err != nil {
			return nil, err
		}
		spill = fsSpill
	}

	return &stagingCache{
		entries:      make(map[digestmaps.Digest]stagedEntry),
		activeSpill:  make(map[digestmaps.Digest]chan struct{}),
		maxMemBytes:  maxMem,
		maxDiskBytes: maxDisk,
		spillDir:     cfg.Dir,
		spill:        spill,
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

type putPlan struct {
	done         bool
	err          error
	waitCh       <-chan struct{}
	expiredDisk  []digestmaps.Digest
	direct       bool
	toSpill      []spillChunk
	spillBytes   int64
	batchCh      chan struct{}
	spillBackend stagingSpillBackend
}

// Put validates digestmaps.SumDigest(data) == digest and stores an isolated copy of data
// in staging with a TTL (so caller mutations to data cannot corrupt the cached chunk).
// If digest is already staged, its TTL is refreshed without consuming extra quota.
// When a spill backend is configured and RAM exceeds maxMemBytes, oldest RAM entries (or an
// oversized incoming chunk) spill to disk outside sc.mu.Lock() up to maxDiskBytes.
func (sc *stagingCache) Put(digest digestmaps.Digest, data []byte) error {
	if digestmaps.SumDigest(data) != digest {
		return ErrDigestMismatch
	}
	dataSize := int64(len(data))

	for {
		plan := sc.planPut(digest, data, dataSize)
		if plan.done {
			return plan.err
		}
		if plan.waitCh != nil {
			<-plan.waitCh
			continue
		}
		if len(plan.expiredDisk) > 0 {
			sc.deleteSpilled(plan.expiredDisk)
			continue
		}
		if plan.direct {
			return sc.finishDirectSpill(digest, data, dataSize, plan.batchCh, plan.spillBackend)
		}
		inserted, err := sc.finishEvictSpill(digest, data, dataSize, plan.toSpill, plan.spillBytes, plan.batchCh, plan.spillBackend)
		if err != nil {
			return err
		}
		if inserted {
			return nil
		}
	}
}

func (sc *stagingCache) planPut(digest digestmaps.Digest, data []byte, dataSize int64) putPlan {
	sc.mu.Lock()
	defer sc.mu.Unlock()

	if sc.closed {
		return putPlan{done: true, err: errors.New("blobdht: staging cache closed")}
	}
	if waitCh, busy := sc.activeSpill[digest]; busy {
		return putPlan{waitCh: waitCh}
	}

	now := sc.nowFn()
	if _, expiredDisk := sc.sweepExpiredLocked(now); len(expiredDisk) > 0 {
		return putPlan{expiredDisk: expiredDisk}
	}

	if existing, ok := sc.entries[digest]; ok {
		sc.nextSeq++
		existing.expiresAt = now.Add(sc.ttl)
		existing.seq = sc.nextSeq
		sc.entries[digest] = existing
		return putPlan{done: true}
	}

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
		return putPlan{done: true}
	}

	if sc.spill == nil {
		return putPlan{done: true, err: ErrStagingFull}
	}

	// Oversized chunks or un-evictable RAM trigger direct disk spill.
	var toSpill []spillChunk
	var spillBytes int64
	if dataSize <= sc.maxMemBytes {
		toSpill, spillBytes = sc.selectSpillCandidatesLocked(dataSize)
	}
	if toSpill == nil {
		batchCh, spillBackend, err := sc.beginDirectSpillLocked(digest, dataSize)
		if err != nil {
			return putPlan{done: true, err: err}
		}
		return putPlan{
			direct:       true,
			spillBytes:   dataSize,
			batchCh:      batchCh,
			spillBackend: spillBackend,
		}
	}

	// Mark chosen RAM entries as spilling (data remains readable in RAM) and reserve disk quota.
	digests := make([]digestmaps.Digest, len(toSpill))
	for i, c := range toSpill {
		e := sc.entries[c.digest]
		e.spilling = true
		sc.entries[c.digest] = e
		digests[i] = c.digest
	}
	sc.reservedDisk += spillBytes
	batchCh := sc.reserveActiveSpillLocked(digests...)
	return putPlan{
		toSpill:      toSpill,
		spillBytes:   spillBytes,
		batchCh:      batchCh,
		spillBackend: sc.spill,
	}
}

// selectSpillCandidatesLocked selects oldest spillable RAM entries freeing enough room
// for dataSize within maxDiskBytes, or returns (nil, 0) if RAM eviction cannot satisfy it.
func (sc *stagingCache) selectSpillCandidatesLocked(dataSize int64) ([]spillChunk, int64) {
	neededMem := (sc.usedMemBytes + dataSize) - sc.maxMemBytes
	type ramCandidate struct {
		digest digestmaps.Digest
		seq    uint64
		size   int64
		data   []byte
	}
	var candidates []ramCandidate
	for d, e := range sc.entries {
		if !e.onDisk && !e.spilling {
			if _, busy := sc.activeSpill[d]; !busy {
				candidates = append(candidates, ramCandidate{digest: d, seq: e.seq, size: e.size, data: e.data})
			}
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

	var toSpill []spillChunk
	var spillBytes int64
	for _, c := range candidates {
		if spillBytes >= neededMem {
			break
		}
		toSpill = append(toSpill, spillChunk{digest: c.digest, data: c.data, size: c.size})
		spillBytes += c.size
	}
	if spillBytes < neededMem || sc.usedDisk+sc.reservedDisk+spillBytes > sc.maxDiskBytes {
		return nil, 0
	}
	return toSpill, spillBytes
}

func (sc *stagingCache) finishEvictSpill(
	digest digestmaps.Digest,
	data []byte,
	dataSize int64,
	toSpill []spillChunk,
	spillBytes int64,
	batchCh chan struct{},
	spillBackend stagingSpillBackend,
) (bool, error) {
	writeErr := spillBackend.WriteBatch(toSpill)
	cleanupDigests, inserted, closedErr := sc.commitEvictSpill(digest, data, dataSize, toSpill, spillBytes, writeErr)

	// Clean up any entries popped by Take/SweepExpired/Close while spilling;
	// activeSpill remains held for cleanupDigests until DeleteBatch finishes.
	if len(cleanupDigests) > 0 {
		_ = spillBackend.DeleteBatch(cleanupDigests)
		sc.clearActiveSpill(cleanupDigests...)
	}

	close(batchCh)
	sc.spillWG.Done()

	if writeErr != nil {
		return false, writeErr
	}
	if closedErr != nil {
		return false, closedErr
	}
	return inserted, nil
}

func (sc *stagingCache) commitEvictSpill(
	digest digestmaps.Digest,
	data []byte,
	dataSize int64,
	toSpill []spillChunk,
	spillBytes int64,
	writeErr error,
) ([]digestmaps.Digest, bool, error) {
	sc.mu.Lock()
	defer sc.mu.Unlock()

	sc.reservedDisk -= spillBytes

	var cleanupDigests []digestmaps.Digest
	for _, c := range toSpill {
		cur, stillExists := sc.entries[c.digest]
		if writeErr == nil && !sc.closed && stillExists && cur.spilling {
			cur.data = nil
			cur.onDisk = true
			cur.spilling = false
			sc.entries[c.digest] = cur
			sc.usedMemBytes -= cur.size
			sc.usedDisk += cur.size
			delete(sc.activeSpill, c.digest)
			continue
		}
		if writeErr != nil && stillExists && cur.spilling {
			cur.spilling = false
			sc.entries[c.digest] = cur
		}
		if writeErr == nil {
			cleanupDigests = append(cleanupDigests, c.digest)
		} else {
			delete(sc.activeSpill, c.digest)
		}
	}

	if writeErr != nil {
		return nil, false, nil
	}
	if sc.closed {
		return cleanupDigests, false, errors.New("blobdht: staging cache closed")
	}
	if sc.usedMemBytes+dataSize <= sc.maxMemBytes {
		sc.nextSeq++
		sc.entries[digest] = stagedEntry{
			data:      slices.Clone(data),
			size:      dataSize,
			expiresAt: sc.nowFn().Add(sc.ttl),
			seq:       sc.nextSeq,
		}
		sc.usedMemBytes += dataSize
		return cleanupDigests, true, nil
	}
	return cleanupDigests, false, nil
}

// reserveActiveSpillLocked registers digests in activeSpill and increments spillWG under sc.mu.Lock().
func (sc *stagingCache) reserveActiveSpillLocked(digests ...digestmaps.Digest) chan struct{} {
	ch := make(chan struct{})
	for _, d := range digests {
		sc.activeSpill[d] = ch
	}
	sc.spillWG.Add(1)
	return ch
}

func (sc *stagingCache) clearActiveSpill(digests ...digestmaps.Digest) {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	for _, d := range digests {
		delete(sc.activeSpill, d)
	}
}

// finishActiveSpill clears digests from activeSpill, closes ch, and decrements spillWG.
func (sc *stagingCache) finishActiveSpill(ch chan struct{}, digests ...digestmaps.Digest) {
	sc.clearActiveSpill(digests...)
	close(ch)
	sc.spillWG.Done()
}

// beginDirectSpillLocked checks disk quota and reserves an activeSpill slot under sc.mu.Lock().
func (sc *stagingCache) beginDirectSpillLocked(digest digestmaps.Digest, dataSize int64) (chan struct{}, stagingSpillBackend, error) {
	if sc.usedDisk+sc.reservedDisk+dataSize > sc.maxDiskBytes {
		return nil, nil, ErrStagingFull
	}
	batchCh := sc.reserveActiveSpillLocked(digest)
	sc.reservedDisk += dataSize
	return batchCh, sc.spill, nil
}

// finishDirectSpill writes a reserved incoming chunk to spillBackend outside sc.mu.Lock()
// and commits its metadata entry (or cleans up if closed).
func (sc *stagingCache) finishDirectSpill(
	digest digestmaps.Digest,
	data []byte,
	dataSize int64,
	batchCh chan struct{},
	spillBackend stagingSpillBackend,
) error {
	writeErr := spillBackend.WriteBatch([]spillChunk{{digest: digest, data: data, size: dataSize}})
	closedNow := sc.commitDirectSpill(digest, dataSize, writeErr)

	if writeErr == nil && closedNow {
		_ = spillBackend.DeleteBatch([]digestmaps.Digest{digest})
		sc.finishActiveSpill(batchCh, digest)
		return errors.New("blobdht: staging cache closed")
	}
	if writeErr != nil {
		sc.finishActiveSpill(batchCh, digest)
		return writeErr
	}
	close(batchCh)
	sc.spillWG.Done()
	return nil
}

func (sc *stagingCache) commitDirectSpill(digest digestmaps.Digest, dataSize int64, writeErr error) bool {
	sc.mu.Lock()
	defer sc.mu.Unlock()

	sc.reservedDisk -= dataSize
	if writeErr != nil || sc.closed {
		return sc.closed
	}
	sc.nextSeq++
	sc.entries[digest] = stagedEntry{
		size:      dataSize,
		onDisk:    true,
		expiresAt: sc.nowFn().Add(sc.ttl),
		seq:       sc.nextSeq,
	}
	sc.usedDisk += dataSize
	delete(sc.activeSpill, digest)
	return false
}

// deleteSpilled deletes already-unlinked expired on-disk entries from sc.spill outside sc.mu.Lock().
func (sc *stagingCache) deleteSpilled(digests []digestmaps.Digest) {
	if len(digests) == 0 {
		return
	}
	ch, active, spillBackend := sc.reserveSpillDelete(digests)
	if ch == nil {
		return
	}
	_ = spillBackend.DeleteBatch(active)
	sc.finishActiveSpill(ch, active...)
}

func (sc *stagingCache) reserveSpillDelete(digests []digestmaps.Digest) (chan struct{}, []digestmaps.Digest, stagingSpillBackend) {
	sc.mu.Lock()
	defer sc.mu.Unlock()

	if sc.closed || sc.spill == nil {
		return nil, nil, nil
	}
	active := make([]digestmaps.Digest, 0, len(digests))
	for _, d := range digests {
		if _, busy := sc.activeSpill[d]; !busy {
			active = append(active, d)
		}
	}
	if len(active) == 0 {
		return nil, nil, nil
	}
	return sc.reserveActiveSpillLocked(active...), active, sc.spill
}

// Get returns an isolated copy of a non-expired staged chunk, if present,
// so caller mutations to the returned slice cannot alter cached bytes.
func (sc *stagingCache) Get(digest digestmaps.Digest) ([]byte, bool) {
	ramData, spillBackend, ok := sc.lookupForGet(digest)
	if !ok {
		return nil, false
	}
	if spillBackend == nil {
		return ramData, true
	}
	defer sc.spillWG.Done()

	data, found, err := spillBackend.Read(digest)
	if err != nil || !found || digestmaps.SumDigest(data) != digest {
		return nil, false
	}
	return data, true
}

func (sc *stagingCache) lookupForGet(digest digestmaps.Digest) ([]byte, stagingSpillBackend, bool) {
	sc.mu.RLock()
	defer sc.mu.RUnlock()

	entry, ok := sc.entries[digest]
	if !ok || sc.nowFn().After(entry.expiresAt) {
		return nil, nil, false
	}
	if !entry.onDisk {
		return slices.Clone(entry.data), nil, true
	}
	if sc.closed || sc.spill == nil {
		return nil, nil, false
	}
	sc.spillWG.Add(1)
	return nil, sc.spill, true
}

// Has reports whether digest is currently staged and unexpired.
func (sc *stagingCache) Has(digest digestmaps.Digest) bool {
	sc.mu.RLock()
	defer sc.mu.RUnlock()
	entry, ok := sc.entries[digest]
	return ok && !sc.nowFn().After(entry.expiresAt)
}

// Take atomically pops and returns a non-expired staged chunk for promotion into the
// committed ratelessIBLT store, freeing its staging byte quota (and deleting any spilled copy).
func (sc *stagingCache) Take(digest digestmaps.Digest) ([]byte, bool) {
	ramData, onDisk, expired, spillBackend, ch := sc.popForTake(digest)
	if !onDisk {
		if expired {
			return nil, false
		}
		return ramData, true
	}
	if spillBackend == nil {
		return nil, false
	}
	defer sc.finishActiveSpill(ch, digest)

	var (
		data  []byte
		found bool
	)
	if !expired {
		var readErr error
		data, found, readErr = spillBackend.Read(digest)
		if readErr != nil || !found || digestmaps.SumDigest(data) != digest {
			found = false
			data = nil
		}
	}
	_ = spillBackend.DeleteBatch([]digestmaps.Digest{digest})

	if expired || !found {
		return nil, false
	}
	return data, true
}

func (sc *stagingCache) popEntryLocked(digest digestmaps.Digest, now time.Time) (stagedEntry, bool, bool) {
	entry, ok := sc.entries[digest]
	if !ok {
		return stagedEntry{}, false, false
	}
	delete(sc.entries, digest)
	if entry.onDisk {
		sc.usedDisk -= entry.size
	} else {
		sc.usedMemBytes -= entry.size
	}
	return entry, now.After(entry.expiresAt), true
}

func (sc *stagingCache) popForTake(digest digestmaps.Digest) (ramData []byte, onDisk bool, expired bool, spillBackend stagingSpillBackend, ch chan struct{}) {
	sc.mu.Lock()
	defer sc.mu.Unlock()

	entry, expired, ok := sc.popEntryLocked(digest, sc.nowFn())
	if !ok {
		return nil, false, true, nil, nil
	}

	// Resident in RAM (including while spilling == true): return immediately with zero disk I/O;
	// any in-flight spill sees !stillExists when it finishes and cleans up its orphan spill copy.
	if !entry.onDisk {
		return entry.data, false, expired, nil, nil
	}
	if sc.closed || sc.spill == nil {
		return nil, true, true, nil, nil
	}
	return nil, true, expired, sc.spill, sc.reserveActiveSpillLocked(digest)
}

type promotionPopResult struct {
	ramChunks    []*blobdhtpb.Chunk
	diskDigests  []digestmaps.Digest
	expiredDisk  []digestmaps.Digest
	spillBackend stagingSpillBackend
	zeroCopy     bool
	diskCh       chan struct{}
}

// TakeForPromotion atomically pops all non-expired staged entries matching digests.
// Resident RAM chunks (and file-spilled chunks) are returned in ramChunks for batch commit.
// When the spill backend supports ZeroCopyPromote, spilled chunks are promoted in place via
// zeroCopyPromoteFn under activeSpill protection without re-reading or rewriting payload bytes.
func (sc *stagingCache) TakeForPromotion(digests []digestmaps.Digest, zeroCopyPromoteFn func([]digestmaps.Digest) error) ([]*blobdhtpb.Chunk, int, error) {
	pop := sc.popForPromotion(digests)
	if len(pop.expiredDisk) > 0 {
		sc.deleteSpilled(pop.expiredDisk)
	}
	if len(pop.diskDigests) == 0 || pop.spillBackend == nil {
		return pop.ramChunks, 0, nil
	}
	defer sc.finishActiveSpill(pop.diskCh, pop.diskDigests...)

	if pop.zeroCopy {
		if zeroCopyPromoteFn == nil {
			delErr := pop.spillBackend.DeleteBatch(pop.diskDigests)
			return pop.ramChunks, 0, errors.Join(errors.New("blobdht: zero-copy promote callback is required"), delErr)
		}
		if err := zeroCopyPromoteFn(pop.diskDigests); err != nil {
			delErr := pop.spillBackend.DeleteBatch(pop.diskDigests)
			return pop.ramChunks, 0, errors.Join(err, delErr)
		}
		return pop.ramChunks, len(pop.diskDigests), nil
	}

	ramChunks := pop.ramChunks
	for _, d := range pop.diskDigests {
		data, found, readErr := pop.spillBackend.Read(d)
		if readErr == nil && found && digestmaps.SumDigest(data) == d {
			digestCopy := d
			ramChunks = append(ramChunks, &blobdhtpb.Chunk{
				Digest: digestCopy[:],
				Data:   data,
			})
		}
	}
	delErr := pop.spillBackend.DeleteBatch(pop.diskDigests)
	return ramChunks, 0, delErr
}

func (sc *stagingCache) popForPromotion(digests []digestmaps.Digest) promotionPopResult {
	sc.mu.Lock()
	defer sc.mu.Unlock()

	now := sc.nowFn()
	var res promotionPopResult
	for _, d := range digests {
		entry, expired, ok := sc.popEntryLocked(d, now)
		if !ok {
			continue
		}
		if !entry.onDisk {
			if !expired {
				digestCopy := d
				res.ramChunks = append(res.ramChunks, &blobdhtpb.Chunk{
					Digest: digestCopy[:],
					Data:   entry.data,
				})
			}
			continue
		}
		if expired {
			res.expiredDisk = append(res.expiredDisk, d)
			continue
		}
		res.diskDigests = append(res.diskDigests, d)
	}

	if len(res.diskDigests) > 0 {
		if sc.closed || sc.spill == nil {
			res.diskDigests = nil
		} else {
			res.spillBackend = sc.spill
			res.zeroCopy = sc.spill.ZeroCopyPromote()
			res.diskCh = sc.reserveActiveSpillLocked(res.diskDigests...)
		}
	}
	return res
}

// SweepExpired evicts all expired entries (deleting any spilled copies outside sc.mu.Lock())
// and returns the count evicted.
func (sc *stagingCache) SweepExpired() int {
	evicted, expiredOnDisk := sc.popAllExpired()
	sc.deleteSpilled(expiredOnDisk)
	return evicted
}

func (sc *stagingCache) popAllExpired() (int, []digestmaps.Digest) {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	if sc.closed {
		return 0, nil
	}
	return sc.sweepExpiredLocked(sc.nowFn())
}

// sweepExpiredLocked evicts expired entries under sc.mu.Lock() and returns the count
// evicted along with any on-disk digests that the caller should unlink via deleteSpilled.
func (sc *stagingCache) sweepExpiredLocked(now time.Time) (int, []digestmaps.Digest) {
	evicted := 0
	var expiredOnDisk []digestmaps.Digest
	for k, e := range sc.entries {
		if now.After(e.expiresAt) {
			delete(sc.entries, k)
			if e.onDisk {
				sc.usedDisk -= e.size
				expiredOnDisk = append(expiredOnDisk, k)
			} else {
				sc.usedMemBytes -= e.size
			}
			evicted++
		}
	}
	return evicted, expiredOnDisk
}

// Close waits for in-flight spill operations to finish, removes all staged entries,
// deletes any spilled copies from disk, and closes the spill backend.
func (sc *stagingCache) Close() error {
	sc.mu.Lock()
	if sc.closed {
		sc.mu.Unlock()
		return nil
	}
	sc.closed = true
	sc.mu.Unlock()

	sc.spillWG.Wait()

	sc.mu.Lock()
	var onDisk []digestmaps.Digest
	for k, e := range sc.entries {
		if e.onDisk {
			onDisk = append(onDisk, k)
		}
		delete(sc.entries, k)
	}
	sc.usedMemBytes = 0
	sc.usedDisk = 0
	sc.reservedDisk = 0
	spill := sc.spill
	sc.mu.Unlock()

	var firstErr error
	if spill != nil {
		if len(onDisk) > 0 {
			if err := spill.DeleteBatch(onDisk); err != nil {
				firstErr = err
			}
		}
		if err := spill.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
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
