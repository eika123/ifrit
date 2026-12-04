package digestmaps

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
)

const (
	// kvDigestsPrefix stores encoded item payloads keyed by their 8-byte DigestSymbol:
	// <namespace>/digests/<8B DigestSymbol> -> encoded item payload.
	kvDigestsPrefix = "digests/"
	// kvKeysPrefix stores the committed secondary index mapping each unique key K to its DigestSymbol:
	// <namespace>/keys/<encoded K> -> <8B DigestSymbol>.
	kvKeysPrefix = "keys/"
	// kvStagingPrefix stores uncommitted staging lease markers for zero-copy KV staging:
	// <namespace>/staging/<encoded K> -> <8B DigestSymbol>.
	kvStagingPrefix = "staging/"
)

// KVStoreConfig configures a KV-backed MutableReverseIndexStore.
type KVStoreConfig[T any] struct {
	// Engine is the backing KVEngine strategy (required).
	Engine KVEngine
	// Namespace optionally prefixes all keys written by this store so multiple logical
	// stores (e.g. Fireflies' five control stores) can share a single KVEngine instance.
	Namespace string
	// Hasher computes deterministic 64-bit DigestSymbols for elements (required).
	Hasher Hasher[T, DigestSymbol]
	// Codec encodes/decodes elements for persistence (required).
	Codec KVCodec[T]
	// SyncMode controls whether writes fsync to disk (default SyncNever).
	SyncMode SyncMode
	// CloseEngineOnClose determines whether Store.Close() also closes Engine.
	// Set to true when this store exclusively owns Engine; set to false when Engine
	// is shared across multiple namespaced stores and closed by the owner.
	CloseEngineOnClose bool
}

// KVStore implements MutableReverseIndexStore[T, DigestSymbol] backed by any pluggable KVEngine.
//
// Only compact 64-bit DigestSymbols (~16-24 B/entry) and the cumulative XOR fingerprint
// reside in Go heap memory; item payloads are stored on disk and cached by the OS page cache.
type KVStore[T any] struct {
	mu          sync.RWMutex
	engine      KVEngine
	dataPrefix  []byte
	hasher      Hasher[T, DigestSymbol]
	codec       KVCodec[T]
	syncWrites  bool
	closeEngine bool
	closed      bool

	digests     map[DigestSymbol]struct{}
	fingerprint DigestSymbol
}

// NewKVStore opens a KVStore over cfg.Engine, rebuilding the in-memory digest index and
// cumulative XOR fingerprint via a key-only scan (zero value/blob payload I/O).
func NewKVStore[T any](cfg KVStoreConfig[T]) (*KVStore[T], error) {
	if cfg.Engine == nil {
		return nil, ErrNilEngine
	}
	if cfg.Hasher == nil {
		return nil, ErrNilHasher
	}
	if cfg.Codec == nil {
		return nil, ErrNilCodec
	}

	prefix := makeNamespacePrefix(cfg.Namespace, kvDigestsPrefix)
	s := &KVStore[T]{
		engine:      cfg.Engine,
		dataPrefix:  prefix,
		hasher:      cfg.Hasher,
		codec:       cfg.Codec,
		syncWrites:  cfg.SyncMode == SyncAlways,
		closeEngine: cfg.CloseEngineOnClose,
		digests:     make(map[DigestSymbol]struct{}),
	}

	expectedKeyLen := len(prefix) + DigestSymbolSize
	if err := cfg.Engine.ScanKeys(prefix, func(key []byte) error {
		if len(key) != expectedKeyLen {
			return fmt.Errorf("digestmaps: corrupt kv digest key length %d (want %d)", len(key), expectedKeyLen)
		}
		d := DigestSymbol(binary.BigEndian.Uint64(key[len(prefix):]))
		if _, dup := s.digests[d]; !dup {
			s.digests[d] = struct{}{}
			s.fingerprint = s.fingerprint.XOR(d)
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("digestmaps: scan kv keys for namespace %q: %w", cfg.Namespace, err)
	}

	return s, nil
}

func makeNamespacePrefix(namespace, kind string) []byte {
	if namespace == "" {
		return []byte(kind)
	}
	out := make([]byte, 0, len(namespace)+1+len(kind))
	out = append(out, namespace...)
	out = append(out, '/')
	out = append(out, kind...)
	return out
}

func encodeDigestKey(prefix []byte, d DigestSymbol) []byte {
	key := make([]byte, len(prefix)+DigestSymbolSize)
	copy(key, prefix)
	binary.BigEndian.PutUint64(key[len(prefix):], uint64(d))
	return key
}

// Digest computes and returns the deterministic DigestSymbol for item.
func (s *KVStore[T]) Digest(item T) DigestSymbol {
	return s.hasher(item)
}

// Insert persists item into the backing KVEngine and updates the in-memory digest index
// and XOR fingerprint only if persistence succeeds.
func (s *KVStore[T]) Insert(item T) (DigestSymbol, bool, error) {
	d := s.hasher(item)

	// Fast path: duplicate check under read lock before encoding.
	s.mu.RLock()
	if s.closed {
		s.mu.RUnlock()
		return d, false, ErrStoreClosed
	}
	if _, exists := s.digests[d]; exists {
		s.mu.RUnlock()
		return d, false, nil
	}
	s.mu.RUnlock()

	raw, err := s.codec.Encode(item)
	if err != nil {
		return d, false, fmt.Errorf("digestmaps: encode item: %w", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return d, false, ErrStoreClosed
	}
	if _, exists := s.digests[d]; exists {
		return d, false, nil
	}

	if err := s.engine.Set(encodeDigestKey(s.dataPrefix, d), raw, s.syncWrites); err != nil {
		return d, false, fmt.Errorf("digestmaps: persist item %d: %w", d, err)
	}

	s.digests[d] = struct{}{}
	s.fingerprint = s.fingerprint.XOR(d)
	return d, true, nil
}

// InsertBatch persists multiple new elements atomically in a single KVEngine batch.
func (s *KVStore[T]) InsertBatch(elems ...T) (int, error) {
	if len(elems) == 0 {
		return 0, nil
	}

	type pendingItem struct {
		digest DigestSymbol
		raw    []byte
	}

	// Pre-hash and pre-encode outside the write lock, deduplicating within the batch.
	seenInBatch := make(map[DigestSymbol]struct{}, len(elems))
	candidates := make([]pendingItem, 0, len(elems))

	s.mu.RLock()
	if s.closed {
		s.mu.RUnlock()
		return 0, ErrStoreClosed
	}
	for _, elem := range elems {
		d := s.hasher(elem)
		if _, dup := seenInBatch[d]; dup {
			continue
		}
		if _, exists := s.digests[d]; exists {
			continue
		}
		seenInBatch[d] = struct{}{}
		raw, err := s.codec.Encode(elem)
		if err != nil {
			s.mu.RUnlock()
			return 0, fmt.Errorf("digestmaps: encode batch item: %w", err)
		}
		candidates = append(candidates, pendingItem{digest: d, raw: raw})
	}
	s.mu.RUnlock()

	if len(candidates) == 0 {
		return 0, nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return 0, ErrStoreClosed
	}

	ops := make([]BatchOp, 0, len(candidates))
	toAdd := make([]DigestSymbol, 0, len(candidates))
	for _, c := range candidates {
		if _, exists := s.digests[c.digest]; exists {
			continue
		}
		ops = append(ops, BatchOp{
			Kind:  BatchSet,
			Key:   encodeDigestKey(s.dataPrefix, c.digest),
			Value: c.raw,
		})
		toAdd = append(toAdd, c.digest)
	}
	if len(ops) == 0 {
		return 0, nil
	}

	if err := s.engine.ApplyBatch(ops, s.syncWrites); err != nil {
		return 0, fmt.Errorf("digestmaps: persist batch (%d items): %w", len(ops), err)
	}

	for _, d := range toAdd {
		s.digests[d] = struct{}{}
		s.fingerprint = s.fingerprint.XOR(d)
	}
	return len(toAdd), nil
}

// Contains retrieves the stored element matching item's digest.
func (s *KVStore[T]) Contains(item T) (T, bool, error) {
	return s.GetByDigest(s.hasher(item))
}

// ContainsDigest reports in O(1) without disk I/O whether digest is in the store.
func (s *KVStore[T]) ContainsDigest(digest DigestSymbol) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()

	_, exists := s.digests[digest]
	return exists
}

// GetByDigest retrieves and decodes the element matching digest from the backing KVEngine.
func (s *KVStore[T]) GetByDigest(digest DigestSymbol) (T, bool, error) {
	var zero T

	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.closed {
		return zero, false, ErrStoreClosed
	}
	if _, exists := s.digests[digest]; !exists {
		return zero, false, nil
	}

	raw, found, err := s.engine.Get(encodeDigestKey(s.dataPrefix, digest))
	if err != nil {
		return zero, false, fmt.Errorf("digestmaps: read item %d: %w", digest, err)
	}
	if !found {
		return zero, false, nil
	}
	elem, err := s.codec.Decode(raw)
	if err != nil {
		return zero, false, fmt.Errorf("digestmaps: decode item %d: %w", digest, err)
	}
	return elem, true, nil
}

// GetByDigests retrieves multiple elements by their digests.
func (s *KVStore[T]) GetByDigests(digests []DigestSymbol) ([]T, bool, error) {
	if len(digests) == 0 {
		return nil, true, nil
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.closed {
		return nil, false, ErrStoreClosed
	}

	elems := make([]T, 0, len(digests))
	allFound := true
	for _, d := range digests {
		if _, exists := s.digests[d]; !exists {
			allFound = false
			continue
		}
		raw, found, err := s.engine.Get(encodeDigestKey(s.dataPrefix, d))
		if err != nil {
			return nil, false, fmt.Errorf("digestmaps: read item %d: %w", d, err)
		}
		if !found {
			allFound = false
			continue
		}
		elem, err := s.codec.Decode(raw)
		if err != nil {
			return nil, false, fmt.Errorf("digestmaps: decode item %d: %w", d, err)
		}
		elems = append(elems, elem)
	}
	return elems, allFound, nil
}

// DigestsCopy returns a newly allocated slice of all digests in the store in O(N) RAM time.
func (s *KVStore[T]) DigestsCopy() ([]DigestSymbol, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.closed {
		return nil, ErrStoreClosed
	}

	out := make([]DigestSymbol, 0, len(s.digests))
	for d := range s.digests {
		out = append(out, d)
	}
	return out, nil
}

// Fingerprint returns the cumulative XOR sum of all stored digests in O(1).
func (s *KVStore[T]) Fingerprint() DigestSymbol {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return s.fingerprint
}

// Size returns the number of items in the store in O(1).
func (s *KVStore[T]) Size() int {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return len(s.digests)
}

// Empty reports whether the store contains no items in O(1).
func (s *KVStore[T]) Empty() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return len(s.digests) == 0
}

// ForEach streams every persisted element from the backing KVEngine and invokes fn.
// Returning ErrStopIteration halts iteration early and returns nil.
func (s *KVStore[T]) ForEach(fn func(elem T) error) error {
	if fn == nil {
		return nil
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.closed {
		return ErrStoreClosed
	}

	err := s.engine.ScanPrefix(s.dataPrefix, func(_, raw []byte) error {
		elem, decErr := s.codec.Decode(raw)
		if decErr != nil {
			return fmt.Errorf("digestmaps: decode during ForEach: %w", decErr)
		}
		return fn(elem)
	})
	if errors.Is(err, ErrStopIteration) {
		return nil
	}
	return err
}

// Remove deletes item from the backing KVEngine and updates the digest index and XOR fingerprint.
func (s *KVStore[T]) Remove(item T) (bool, error) {
	return s.RemoveByDigest(s.hasher(item))
}

// RemoveByDigest deletes the item matching digest from the backing KVEngine.
func (s *KVStore[T]) RemoveByDigest(digest DigestSymbol) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return false, ErrStoreClosed
	}
	if _, exists := s.digests[digest]; !exists {
		return false, nil
	}

	if err := s.engine.Delete(encodeDigestKey(s.dataPrefix, digest), s.syncWrites); err != nil {
		return false, fmt.Errorf("digestmaps: delete item %d: %w", digest, err)
	}

	delete(s.digests, digest)
	s.fingerprint = s.fingerprint.XOR(digest)
	return true, nil
}

// Compact triggers compaction / obsolete blob reclamation on the underlying KVEngine.
func (s *KVStore[T]) Compact() error {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.closed {
		return ErrStoreClosed
	}
	return s.engine.Compact()
}

// Close marks the store closed and closes the underlying KVEngine if CloseEngineOnClose is true.
func (s *KVStore[T]) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	shouldClose := s.closeEngine
	engine := s.engine
	s.mu.Unlock()

	if shouldClose && engine != nil {
		return engine.Close()
	}
	return nil
}
