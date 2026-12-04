package digestmaps

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
)

var (
	// ErrNilKeyExtractor is returned when constructing a UniqueKeyedKVStore without KeyExtractor.
	ErrNilKeyExtractor = errors.New("digestmaps: key extractor cannot be nil")
	// ErrNilKeyCodec is returned when constructing a UniqueKeyedKVStore without KeyEncode/KeyDecode.
	ErrNilKeyCodec = errors.New("digestmaps: key encode/decode functions cannot be nil")
)

// UniqueKeyedKVStoreConfig configures a KV-backed store with an atomic unique secondary key index
// (e.g., mapping 32-byte content digests to 64-bit DigestSymbols for blobdht chunks).
type UniqueKeyedKVStoreConfig[K comparable, T any] struct {
	Engine             KVEngine
	Namespace          string
	Hasher             Hasher[T, DigestSymbol]
	Codec              KVCodec[T]
	KeyExtractor       func(T) K
	KeyEncode          func(K) []byte
	KeyDecode          func([]byte) (K, error)
	SyncMode           SyncMode
	CloseEngineOnClose bool
}

// UniqueKeyedKVStore implements MutableReverseIndexStore[T, DigestSymbol] paired with
// an atomic secondary index mapping each unique key K to its DigestSymbol.
//
// Both the primary record (<ns>/digests/<8B DigestSymbol> -> encoded T) and secondary entry
// (<ns>/keys/<encoded K> -> <8B DigestSymbol>) are committed in a single KVEngine.ApplyBatch.
// Startup scans only key prefixes and tiny 8-byte secondary values—never reading large payloads.
type UniqueKeyedKVStore[K comparable, T any] struct {
	mu          sync.RWMutex
	engine      KVEngine
	dataPrefix  []byte
	keyPrefix   []byte
	hasher      Hasher[T, DigestSymbol]
	codec       KVCodec[T]
	extractKey  func(T) K
	encodeKey   func(K) []byte
	decodeKey   func([]byte) (K, error)
	syncWrites  bool
	closeEngine bool
	closed      bool

	digests     map[DigestSymbol]K
	byKey       map[K]DigestSymbol
	fingerprint DigestSymbol
}

// NewUniqueKeyedKVStore opens a UniqueKeyedKVStore over cfg.Engine and rebuilds its
// in-memory digest and secondary-key maps without reading item payloads.
func NewUniqueKeyedKVStore[K comparable, T any](cfg UniqueKeyedKVStoreConfig[K, T]) (*UniqueKeyedKVStore[K, T], error) {
	if cfg.Engine == nil {
		return nil, ErrNilEngine
	}
	if cfg.Hasher == nil {
		return nil, ErrNilHasher
	}
	if cfg.Codec == nil {
		return nil, ErrNilCodec
	}
	if cfg.KeyExtractor == nil {
		return nil, ErrNilKeyExtractor
	}
	if cfg.KeyEncode == nil || cfg.KeyDecode == nil {
		return nil, ErrNilKeyCodec
	}

	dataPrefix := makeNamespacePrefix(cfg.Namespace, kvDigestsPrefix)
	keyPrefix := makeNamespacePrefix(cfg.Namespace, kvKeysPrefix)

	s := &UniqueKeyedKVStore[K, T]{
		engine:      cfg.Engine,
		dataPrefix:  dataPrefix,
		keyPrefix:   keyPrefix,
		hasher:      cfg.Hasher,
		codec:       cfg.Codec,
		extractKey:  cfg.KeyExtractor,
		encodeKey:   cfg.KeyEncode,
		decodeKey:   cfg.KeyDecode,
		syncWrites:  cfg.SyncMode == SyncAlways,
		closeEngine: cfg.CloseEngineOnClose,
		digests:     make(map[DigestSymbol]K),
		byKey:       make(map[K]DigestSymbol),
	}

	// Rebuild secondary key -> DigestSymbol map (values are only 8 bytes, inline in LSM).
	if err := cfg.Engine.ScanPrefix(keyPrefix, func(rawKey, rawVal []byte) error {
		if len(rawVal) != DigestSymbolSize {
			return fmt.Errorf("digestmaps: corrupt secondary index value length %d (want %d)", len(rawVal), DigestSymbolSize)
		}
		k, err := cfg.KeyDecode(rawKey[len(keyPrefix):])
		if err != nil {
			return fmt.Errorf("digestmaps: decode secondary key: %w", err)
		}
		d := DigestSymbol(binary.BigEndian.Uint64(rawVal))
		s.byKey[k] = d
		if _, exists := s.digests[d]; !exists {
			s.digests[d] = k
			s.fingerprint = s.fingerprint.XOR(d)
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("digestmaps: scan secondary index for namespace %q: %w", cfg.Namespace, err)
	}

	// Also ensure any primary digest key without a secondary entry is still reflected in fingerprint.
	expectedDataKeyLen := len(dataPrefix) + DigestSymbolSize
	if err := cfg.Engine.ScanKeys(dataPrefix, func(rawKey []byte) error {
		if len(rawKey) != expectedDataKeyLen {
			return fmt.Errorf("digestmaps: corrupt primary key length %d (want %d)", len(rawKey), expectedDataKeyLen)
		}
		d := DigestSymbol(binary.BigEndian.Uint64(rawKey[len(dataPrefix):]))
		if _, exists := s.digests[d]; !exists {
			var zeroK K
			s.digests[d] = zeroK
			s.fingerprint = s.fingerprint.XOR(d)
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("digestmaps: scan primary keys for namespace %q: %w", cfg.Namespace, err)
	}

	return s, nil
}

func (s *UniqueKeyedKVStore[K, T]) secondaryKey(k K) []byte {
	enc := s.encodeKey(k)
	out := make([]byte, len(s.keyPrefix)+len(enc))
	copy(out, s.keyPrefix)
	copy(out[len(s.keyPrefix):], enc)
	return out
}

// Digest computes the deterministic 64-bit DigestSymbol for item.
func (s *UniqueKeyedKVStore[K, T]) Digest(item T) DigestSymbol {
	return s.hasher(item)
}

// Insert atomically persists item under both its DigestSymbol and secondary key K.
func (s *UniqueKeyedKVStore[K, T]) Insert(item T) (DigestSymbol, bool, error) {
	d := s.hasher(item)
	k := s.extractKey(item)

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
		return d, false, fmt.Errorf("digestmaps: encode keyed item: %w", err)
	}

	var symBuf [DigestSymbolSize]byte
	binary.BigEndian.PutUint64(symBuf[:], uint64(d))

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return d, false, ErrStoreClosed
	}
	if _, exists := s.digests[d]; exists {
		return d, false, nil
	}

	ops := []BatchOp{
		{Kind: BatchSet, Key: encodeDigestKey(s.dataPrefix, d), Value: raw},
		{Kind: BatchSet, Key: s.secondaryKey(k), Value: symBuf[:]},
	}
	if err := s.engine.ApplyBatch(ops, s.syncWrites); err != nil {
		return d, false, fmt.Errorf("digestmaps: persist keyed item %d: %w", d, err)
	}

	s.digests[d] = k
	s.byKey[k] = d
	s.fingerprint = s.fingerprint.XOR(d)
	return d, true, nil
}

// InsertBatch persists multiple keyed elements in a single atomic batch.
func (s *UniqueKeyedKVStore[K, T]) InsertBatch(elems ...T) (int, error) {
	if len(elems) == 0 {
		return 0, nil
	}

	type pending struct {
		digest DigestSymbol
		key    K
		raw    []byte
	}

	seen := make(map[DigestSymbol]struct{}, len(elems))
	candidates := make([]pending, 0, len(elems))

	s.mu.RLock()
	if s.closed {
		s.mu.RUnlock()
		return 0, ErrStoreClosed
	}
	for _, elem := range elems {
		d := s.hasher(elem)
		if _, dup := seen[d]; dup {
			continue
		}
		if _, exists := s.digests[d]; exists {
			continue
		}
		seen[d] = struct{}{}
		raw, err := s.codec.Encode(elem)
		if err != nil {
			s.mu.RUnlock()
			return 0, fmt.Errorf("digestmaps: encode keyed batch item: %w", err)
		}
		candidates = append(candidates, pending{digest: d, key: s.extractKey(elem), raw: raw})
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

	ops := make([]BatchOp, 0, len(candidates)*2)
	toAdd := make([]pending, 0, len(candidates))
	for _, c := range candidates {
		if _, exists := s.digests[c.digest]; exists {
			continue
		}
		symBuf := make([]byte, DigestSymbolSize)
		binary.BigEndian.PutUint64(symBuf, uint64(c.digest))
		ops = append(ops,
			BatchOp{Kind: BatchSet, Key: encodeDigestKey(s.dataPrefix, c.digest), Value: c.raw},
			BatchOp{Kind: BatchSet, Key: s.secondaryKey(c.key), Value: symBuf},
		)
		toAdd = append(toAdd, c)
	}
	if len(ops) == 0 {
		return 0, nil
	}

	if err := s.engine.ApplyBatch(ops, s.syncWrites); err != nil {
		return 0, fmt.Errorf("digestmaps: persist keyed batch (%d items): %w", len(toAdd), err)
	}

	for _, c := range toAdd {
		s.digests[c.digest] = c.key
		s.byKey[c.key] = c.digest
		s.fingerprint = s.fingerprint.XOR(c.digest)
	}
	return len(toAdd), nil
}

// ContainsKey reports in O(1) without disk I/O whether key exists in the store.
func (s *UniqueKeyedKVStore[K, T]) ContainsKey(key K) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()

	_, exists := s.byKey[key]
	return exists
}

// GetByKey retrieves the item associated with secondary key K.
func (s *UniqueKeyedKVStore[K, T]) GetByKey(key K) (T, bool, error) {
	var zero T

	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.closed {
		return zero, false, ErrStoreClosed
	}
	d, exists := s.byKey[key]
	if !exists {
		return zero, false, nil
	}
	return s.getByDigestLocked(d)
}

func (s *UniqueKeyedKVStore[K, T]) getByDigestLocked(digest DigestSymbol) (T, bool, error) {
	var zero T
	raw, found, err := s.engine.Get(encodeDigestKey(s.dataPrefix, digest))
	if err != nil {
		return zero, false, fmt.Errorf("digestmaps: read keyed item %d: %w", digest, err)
	}
	if !found {
		return zero, false, nil
	}
	elem, err := s.codec.Decode(raw)
	if err != nil {
		return zero, false, fmt.Errorf("digestmaps: decode keyed item %d: %w", digest, err)
	}
	return elem, true, nil
}

// Contains retrieves the stored element matching item's digest.
func (s *UniqueKeyedKVStore[K, T]) Contains(item T) (T, bool, error) {
	return s.GetByDigest(s.hasher(item))
}

// ContainsDigest reports in O(1) whether digest exists in the store.
func (s *UniqueKeyedKVStore[K, T]) ContainsDigest(digest DigestSymbol) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()

	_, exists := s.digests[digest]
	return exists
}

// GetByDigest retrieves and decodes the item matching digest.
func (s *UniqueKeyedKVStore[K, T]) GetByDigest(digest DigestSymbol) (T, bool, error) {
	var zero T

	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.closed {
		return zero, false, ErrStoreClosed
	}
	if _, exists := s.digests[digest]; !exists {
		return zero, false, nil
	}
	return s.getByDigestLocked(digest)
}

// GetByDigests retrieves multiple elements by their digests.
func (s *UniqueKeyedKVStore[K, T]) GetByDigests(digests []DigestSymbol) ([]T, bool, error) {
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
		elem, found, err := s.getByDigestLocked(d)
		if err != nil {
			return nil, false, err
		}
		if !found {
			allFound = false
			continue
		}
		elems = append(elems, elem)
	}
	return elems, allFound, nil
}

// DigestsCopy returns a snapshot slice of all digests currently in the store.
func (s *UniqueKeyedKVStore[K, T]) DigestsCopy() ([]DigestSymbol, error) {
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

// Fingerprint returns the cumulative XOR fingerprint in O(1).
func (s *UniqueKeyedKVStore[K, T]) Fingerprint() DigestSymbol {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return s.fingerprint
}

// Size returns the count of elements in O(1).
func (s *UniqueKeyedKVStore[K, T]) Size() int {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return len(s.digests)
}

// Empty reports whether the store contains no elements in O(1).
func (s *UniqueKeyedKVStore[K, T]) Empty() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return len(s.digests) == 0
}

// ForEach streams every persisted element from the backing KVEngine and invokes fn.
func (s *UniqueKeyedKVStore[K, T]) ForEach(fn func(elem T) error) error {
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

// Remove deletes item and its secondary index entry atomically.
func (s *UniqueKeyedKVStore[K, T]) Remove(item T) (bool, error) {
	return s.RemoveByDigest(s.hasher(item))
}

// RemoveByDigest deletes the element matching digest and its secondary index entry atomically.
func (s *UniqueKeyedKVStore[K, T]) RemoveByDigest(digest DigestSymbol) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return false, ErrStoreClosed
	}
	k, exists := s.digests[digest]
	if !exists {
		return false, nil
	}

	ops := []BatchOp{
		{Kind: BatchDelete, Key: encodeDigestKey(s.dataPrefix, digest)},
		{Kind: BatchDelete, Key: s.secondaryKey(k)},
	}
	if err := s.engine.ApplyBatch(ops, s.syncWrites); err != nil {
		return false, fmt.Errorf("digestmaps: delete keyed item %d: %w", digest, err)
	}

	delete(s.digests, digest)
	if curD, ok := s.byKey[k]; ok && curD == digest {
		delete(s.byKey, k)
	}
	s.fingerprint = s.fingerprint.XOR(digest)
	return true, nil
}

// Compact triggers compaction / obsolete blob reclamation on the underlying KVEngine.
func (s *UniqueKeyedKVStore[K, T]) Compact() error {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.closed {
		return ErrStoreClosed
	}
	return s.engine.Compact()
}

// Close marks the store closed and closes Engine when CloseEngineOnClose is true.
func (s *UniqueKeyedKVStore[K, T]) Close() error {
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
