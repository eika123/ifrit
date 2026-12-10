package pebblekv

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"sync"
	"time"

	"github.com/cockroachdb/pebble/v2"
	"github.com/eika123/ifrit/digestmaps"
)

const (
	// DefaultCacheSizeBytes keeps Pebble's in-process block cache modest (16 MiB)
	// so the Linux OS page cache handles file caching without double-caching.
	DefaultCacheSizeBytes int64 = 16 << 20

	// DefaultMemTableSize is Pebble's steady-state memtable size (16 MiB).
	DefaultMemTableSize uint64 = 16 << 20

	// DefaultValueSeparationMinSize separates values >= 4 KiB into Pebble v2
	// external blob files (.blob) while keeping small control records and
	// manifest metadata inline in the LSM.
	DefaultValueSeparationMinSize = 4096

	// DefaultMaxBlobReferenceDepth caps overlapping blob references per SSTable.
	DefaultMaxBlobReferenceDepth = 10

	// DefaultTargetGarbageRatio triggers blob file rewrites once 20% of a blob
	// file's values are obsolete.
	DefaultTargetGarbageRatio = 0.20

	// DefaultRewriteMinimumAge avoids churning newly written blob files.
	DefaultRewriteMinimumAge = 5 * time.Minute
)

// Config configures a Pebble v2-backed digestmaps.PersistenceEngine.
type Config struct {
	// Dir is the filesystem directory for the Pebble database. Required.
	Dir string

	// CacheSizeBytes is Pebble's internal block cache size in bytes.
	// Defaults to DefaultCacheSizeBytes (16 MiB).
	CacheSizeBytes int64

	// MemTableSize is Pebble's steady-state memtable size in bytes.
	// Defaults to DefaultMemTableSize (16 MiB).
	MemTableSize uint64

	// ValueSeparationMinSize is the minimum value size in bytes eligible for
	// separation into Pebble v2 blob files (.blob).
	// If 0, defaults to DefaultValueSeparationMinSize (4096).
	// If < 0, value separation is disabled.
	ValueSeparationMinSize int

	// TargetGarbageRatio is the unreferenced-byte ratio in [0, 1.0] at which
	// Pebble rewrites blob files during compaction. Defaults to DefaultTargetGarbageRatio (0.20).
	TargetGarbageRatio float64

	// RewriteMinimumAge is the minimum age of a blob file before space-reclaiming
	// rewrites occur. Defaults to DefaultRewriteMinimumAge (5m).
	RewriteMinimumAge time.Duration

	// Logger overrides Pebble's logger. If nil, a quiet logger that suppresses
	// verbose Infof compaction messages while preserving errors is used.
	Logger pebble.Logger
}

// Engine implements digestmaps.PersistenceEngine backed by CockroachDB Pebble v2.
type Engine struct {
	mu     sync.RWMutex
	db     *pebble.DB
	closed bool
}

// Engine implements PersistenceEngine
var _ digestmaps.PersistenceEngine = (*Engine)(nil)

// Open opens or creates a Pebble v2 database at cfg.Dir.
func Open(cfg Config) (*Engine, error) {
	if cfg.Dir == "" {
		return nil, errors.New("pebblekv: directory must not be empty")
	}
	if err := os.MkdirAll(cfg.Dir, 0o755); err != nil {
		return nil, fmt.Errorf("pebblekv: create dir %q: %w", cfg.Dir, err)
	}

	cacheSize := cfg.CacheSizeBytes
	if cacheSize <= 0 {
		cacheSize = DefaultCacheSizeBytes
	}
	memTableSize := cfg.MemTableSize
	if memTableSize == 0 {
		memTableSize = DefaultMemTableSize
	}
	valSepMin := cfg.ValueSeparationMinSize
	if valSepMin == 0 {
		valSepMin = DefaultValueSeparationMinSize
	}
	garbageRatio := cfg.TargetGarbageRatio
	if garbageRatio <= 0 || garbageRatio > 1.0 {
		garbageRatio = DefaultTargetGarbageRatio
	}
	rewriteAge := cfg.RewriteMinimumAge
	if rewriteAge <= 0 {
		rewriteAge = DefaultRewriteMinimumAge
	}
	logger := cfg.Logger
	if logger == nil {
		logger = quietLogger{}
	}

	opts := &pebble.Options{
		CacheSize:          cacheSize,
		MemTableSize:       memTableSize,
		FormatMajorVersion: pebble.FormatValueSeparation,
		Logger:             logger,
	}
	opts.Experimental.EnableColumnarBlocks = func() bool { return true }
	if valSepMin > 0 {
		policy := pebble.ValueSeparationPolicy{
			Enabled:               true,
			MinimumSize:           valSepMin,
			MaxBlobReferenceDepth: DefaultMaxBlobReferenceDepth,
			RewriteMinimumAge:     rewriteAge,
			TargetGarbageRatio:    garbageRatio,
		}
		opts.Experimental.ValueSeparationPolicy = func() pebble.ValueSeparationPolicy {
			return policy
		}
	}

	db, err := pebble.Open(cfg.Dir, opts)
	if err != nil {
		return nil, fmt.Errorf("pebblekv: open %q: %w", cfg.Dir, err)
	}
	return &Engine{db: db}, nil
}

// OpenDir is a convenience helper that opens a Pebble v2 engine at dir with
// default settings and an optional value separation threshold (0 uses DefaultValueSeparationMinSize).
func OpenDir(dir string, valueSepMinSize int) (digestmaps.PersistenceEngine, error) {
	return Open(Config{
		Dir:                    dir,
		ValueSeparationMinSize: valueSepMinSize,
	})
}

func writeOpts(syncWrite bool) *pebble.WriteOptions {
	if syncWrite {
		return pebble.Sync
	}
	return pebble.NoSync
}

// Get retrieves the value associated with key, returning (nil, false, nil) if absent.
func (e *Engine) Get(key []byte) ([]byte, bool, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.closed {
		return nil, false, digestmaps.ErrStoreClosed
	}

	val, closer, err := e.db.Get(key)
	if err != nil {
		if errors.Is(err, pebble.ErrNotFound) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("pebblekv: get: %w", err)
	}
	out := make([]byte, len(val))
	copy(out, val)
	if err := closer.Close(); err != nil {
		return nil, false, fmt.Errorf("pebblekv: close get value: %w", err)
	}
	return out, true, nil
}

// Set stores key -> val. When syncWrite is true, the write is fsynced to disk.
func (e *Engine) Set(key, val []byte, syncWrite bool) error {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.closed {
		return digestmaps.ErrStoreClosed
	}
	if err := e.db.Set(key, val, writeOpts(syncWrite)); err != nil {
		return fmt.Errorf("pebblekv: set: %w", err)
	}
	return nil
}

// Delete removes key if present. When syncWrite is true, the deletion is fsynced.
func (e *Engine) Delete(key []byte, syncWrite bool) error {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.closed {
		return digestmaps.ErrStoreClosed
	}
	if err := e.db.Delete(key, writeOpts(syncWrite)); err != nil {
		return fmt.Errorf("pebblekv: delete: %w", err)
	}
	return nil
}

// ApplyBatch commits ops atomically.
func (e *Engine) ApplyBatch(ops []digestmaps.BatchOp, syncWrite bool) (retErr error) {
	if len(ops) == 0 {
		return nil
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.closed {
		return digestmaps.ErrStoreClosed
	}

	batch := e.db.NewBatch()
	defer func() {
		if closeErr := batch.Close(); closeErr != nil && retErr == nil {
			retErr = fmt.Errorf("pebblekv: close batch: %w", closeErr)
		}
	}()

	for _, op := range ops {
		switch op.Kind {
		case digestmaps.BatchSet:
			if err := batch.Set(op.Key, op.Value, nil); err != nil {
				return fmt.Errorf("pebblekv: batch set: %w", err)
			}
		case digestmaps.BatchDelete:
			if err := batch.Delete(op.Key, nil); err != nil {
				return fmt.Errorf("pebblekv: batch delete: %w", err)
			}
		default:
			return fmt.Errorf("pebblekv: unknown batch op kind %d", op.Kind)
		}
	}

	if err := batch.Commit(writeOpts(syncWrite)); err != nil {
		return fmt.Errorf("pebblekv: commit batch: %w", err)
	}
	return nil
}

// ScanKeys iterates keys matching prefix in lexicographical order without
// resolving values from out-of-line blob files.
func (e *Engine) ScanKeys(prefix []byte, fn func(key []byte) error) error {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.closed {
		return digestmaps.ErrStoreClosed
	}

	iterOpts := &pebble.IterOptions{
		LowerBound: prefix,
		UpperBound: digestmaps.PrefixUpperBound(prefix),
	}
	iter, err := e.db.NewIter(iterOpts)
	if err != nil {
		return fmt.Errorf("pebblekv: new key iter: %w", err)
	}

	var cbErr error
	for iter.First(); iter.Valid(); iter.Next() {
		// Intentionally do not call iter.ValueAndErr() so Pebble never fetches
		// separated values from external .blob files during key-only scans.
		k := iter.Key()
		kCopy := make([]byte, len(k))
		copy(kCopy, k)
		if err := fn(kCopy); err != nil {
			if errors.Is(err, digestmaps.ErrStopIteration) {
				break
			}
			cbErr = err
			break
		}
	}

	iterErr := iter.Error()
	closeErr := iter.Close()
	if cbErr != nil {
		return cbErr
	}
	if iterErr != nil {
		return fmt.Errorf("pebblekv: scan keys: %w", iterErr)
	}
	if closeErr != nil {
		return fmt.Errorf("pebblekv: close key iter: %w", closeErr)
	}
	return nil
}

// ScanPrefix iterates (key, val) pairs matching prefix in lexicographical order.
func (e *Engine) ScanPrefix(prefix []byte, fn func(key, val []byte) error) error {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.closed {
		return digestmaps.ErrStoreClosed
	}

	iterOpts := &pebble.IterOptions{
		LowerBound: prefix,
		UpperBound: digestmaps.PrefixUpperBound(prefix),
	}
	iter, err := e.db.NewIter(iterOpts)
	if err != nil {
		return fmt.Errorf("pebblekv: new prefix iter: %w", err)
	}

	var cbErr error
	for iter.First(); iter.Valid(); iter.Next() {
		v, err := iter.ValueAndErr()
		if err != nil {
			cbErr = fmt.Errorf("pebblekv: read iter value: %w", err)
			break
		}
		k := iter.Key()
		kCopy := make([]byte, len(k))
		copy(kCopy, k)
		vCopy := make([]byte, len(v))
		copy(vCopy, v)
		if err := fn(kCopy, vCopy); err != nil {
			if errors.Is(err, digestmaps.ErrStopIteration) {
				break
			}
			cbErr = err
			break
		}
	}

	iterErr := iter.Error()
	closeErr := iter.Close()
	if cbErr != nil {
		return cbErr
	}
	if iterErr != nil {
		return fmt.Errorf("pebblekv: scan prefix: %w", iterErr)
	}
	if closeErr != nil {
		return fmt.Errorf("pebblekv: close prefix iter: %w", closeErr)
	}
	return nil
}

// DeleteRange deletes all keys in [start, end).
func (e *Engine) DeleteRange(start, end []byte, syncWrite bool) error {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.closed {
		return digestmaps.ErrStoreClosed
	}
	if err := e.db.DeleteRange(start, end, writeOpts(syncWrite)); err != nil {
		return fmt.Errorf("pebblekv: delete range: %w", err)
	}
	return nil
}

// Compact flushes pending memtables and triggers a full-range compaction to
// reclaim obsolete SSTable and blob file space.
func (e *Engine) Compact() error {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.closed {
		return digestmaps.ErrStoreClosed
	}

	if err := e.db.Flush(); err != nil {
		return fmt.Errorf("pebblekv: flush before compact: %w", err)
	}

	iter, err := e.db.NewIter(nil)
	if err != nil {
		return fmt.Errorf("pebblekv: iter for compact bounds: %w", err)
	}
	var startKey, endKey []byte
	if iter.First() {
		startKey = append([]byte(nil), iter.Key()...)
		if iter.Last() {
			endKey = append([]byte(nil), iter.Key()...)
		}
	}
	iterErr := iter.Error()
	closeErr := iter.Close()
	if iterErr != nil {
		return fmt.Errorf("pebblekv: scan compact bounds: %w", iterErr)
	}
	if closeErr != nil {
		return fmt.Errorf("pebblekv: close compact iter: %w", closeErr)
	}
	if len(startKey) == 0 || len(endKey) == 0 {
		return nil
	}

	if err := e.db.Compact(context.Background(), startKey, endKey, true); err != nil {
		return fmt.Errorf("pebblekv: compact: %w", err)
	}
	return nil
}

// Close flushes and closes the underlying Pebble database.
func (e *Engine) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil
	}
	e.closed = true
	if err := e.db.Close(); err != nil {
		return fmt.Errorf("pebblekv: close: %w", err)
	}
	return nil
}

type quietLogger struct{}

func (quietLogger) Infof(string, ...interface{}) {}

func (quietLogger) Errorf(format string, args ...interface{}) {
	log.Printf("pebblekv error: "+format, args...)
}

func (quietLogger) Fatalf(format string, args ...interface{}) {
	log.Fatalf("pebblekv fatal: "+format, args...)
}
