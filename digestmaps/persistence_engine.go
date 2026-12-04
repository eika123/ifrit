package digestmaps

import (
	"errors"
	"fmt"
	"io"
	"strings"
)

var (
	// ErrNilEngine is returned when constructing a persistent store with a nil PersistenceEngine.
	ErrNilEngine = errors.New("digestmaps: persistence engine cannot be nil")
	// ErrNilCodec is returned when constructing a persistent store with a nil PersistenceCodec.
	ErrNilCodec = errors.New("digestmaps: persistence codec cannot be nil")
	// ErrStoreClosed is returned when operating on a closed persistent store.
	ErrStoreClosed = errors.New("digestmaps: store is closed")
	// ErrInvalidSyncMode is returned when parsing an unrecognized SyncMode string.
	ErrInvalidSyncMode = errors.New("digestmaps: invalid sync mode")
)

// SyncMode controls whether writes flush through the OS page cache via fsync.
//
// SyncNever delegates writeback to the Linux kernel page cache: writes survive
// process crashes (kill -9, panic, OOM-kill, container exit) at maximum throughput,
// but may lose recent unflushed writes (~5-30s) on hard host power loss or kernel panic.
//
// SyncAlways fsyncs every write before returning, surviving hard power loss at the
// cost of higher write latency (well suited for low-volume control metadata).
type SyncMode int

const (
	SyncNever SyncMode = iota
	SyncAlways
)

// String returns the canonical lowercase name of m ("never" or "always").
func (m SyncMode) String() string {
	switch m {
	case SyncNever:
		return "never"
	case SyncAlways:
		return "always"
	default:
		return fmt.Sprintf("unknown(%d)", int(m))
	}
}

// ParseSyncMode parses "never" or "always" (case-insensitive).
// An empty string returns defaultMode without error.
func ParseSyncMode(s string, defaultMode SyncMode) (SyncMode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "":
		return defaultMode, nil
	case "never", "nosync", "os":
		return SyncNever, nil
	case "always", "sync", "fsync":
		return SyncAlways, nil
	default:
		return defaultMode, fmt.Errorf("%w: %q (want \"always\" or \"never\")", ErrInvalidSyncMode, s)
	}
}

// BatchOpKind identifies a mutation inside an atomic PersistenceEngine.ApplyBatch call.
type BatchOpKind uint8

const (
	BatchSet BatchOpKind = iota
	BatchDelete
)

// BatchOp represents a single Set or Delete operation inside an atomic batch.
type BatchOp struct {
	Kind  BatchOpKind
	Key   []byte
	Value []byte
}

// PersistenceCodec serializes and deserializes typed items for persistent stores.
// Its method signatures intentionally match reconcile.ItemCodec[T].
type PersistenceCodec[T any] interface {
	Encode(item T) ([]byte, error)
	Decode(data []byte) (T, error)
}

// BytesPersistenceCodec is a zero-overhead pass-through PersistenceCodec for raw []byte items.
type BytesPersistenceCodec struct{}

func (BytesPersistenceCodec) Encode(b []byte) ([]byte, error) { return b, nil }

func (BytesPersistenceCodec) Decode(data []byte) ([]byte, error) {
	out := make([]byte, len(data))
	copy(out, data)
	return out, nil
}

// PersistenceEngine is the strategy interface implemented by pluggable embedded
// ordered storage engines (such as digestmaps/pebblekv or alternative benchmark engines).
//
// Implementations must be safe for concurrent use by multiple goroutines, store keys
// in lexicographical byte order, and return owned byte slices from Get (or copy before
// returning) so callers may retain them safely.
type PersistenceEngine interface {
	io.Closer

	// Get retrieves the value associated with key, returning (nil, false, nil) if absent.
	Get(key []byte) (val []byte, found bool, err error)

	// Set stores key -> val. When sync is true, durability is flushed via fsync.
	Set(key, val []byte, sync bool) error

	// Delete removes key if present. When sync is true, the deletion is fsynced.
	Delete(key []byte, sync bool) error

	// ApplyBatch commits ops atomically. When sync is true, the batch is fsynced.
	ApplyBatch(ops []BatchOp, sync bool) error

	// ScanKeys invokes fn in lexicographical order for every key starting with prefix,
	// without fetching values from out-of-line value/blob files where supported.
	// Returning ErrStopIteration halts scanning cleanly and causes ScanKeys to return nil.
	ScanKeys(prefix []byte, fn func(key []byte) error) error

	// ScanPrefix invokes fn in lexicographical order for every (key, val) whose key starts
	// with prefix. Returning ErrStopIteration halts scanning cleanly and returns nil.
	ScanPrefix(prefix []byte, fn func(key, val []byte) error) error

	// DeleteRange deletes all keys in the half-open interval [start, end).
	DeleteRange(start, end []byte, sync bool) error

	// Compact triggers best-effort background/explicit storage compaction and garbage
	// collection of obsolete values/blob files.
	Compact() error
}

// PrefixUpperBound returns the smallest byte slice strictly greater than every key
// sharing prefix, or nil if prefix is empty or consists solely of 0xFF bytes.
// Useful for setting exclusive upper bounds on ordered storage iterators.
func PrefixUpperBound(prefix []byte) []byte {
	if len(prefix) == 0 {
		return nil
	}
	for i := len(prefix) - 1; i >= 0; i-- {
		if prefix[i] < 0xFF {
			out := make([]byte, i+1)
			copy(out, prefix[:i+1])
			out[i]++
			return out
		}
	}
	return nil
}
