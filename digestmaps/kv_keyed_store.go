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
// Committed items have both their payload (<ns>/digests/<8B DigestSymbol>) and secondary
// entry (<ns>/keys/<encoded K> -> <8B DigestSymbol>) persisted atomically.
// Uncommitted staged items write payloads under <ns>/digests/ paired with a temporary
// lease marker under <ns>/staging/<encoded K> -> <8B DigestSymbol>; promoting staged items
// writes only tiny metadata keys (<ns>/keys/) with zero payload reads or rewrites.
// Startup scans only key prefixes and tiny 8-byte secondary values—never reading large payloads.
type UniqueKeyedKVStore[K comparable, T any] struct {
	mu            sync.RWMutex
	engine        KVEngine
	dataPrefix    []byte
	keyPrefix     []byte
	stagingPrefix []byte
	hasher        Hasher[T, DigestSymbol]
	codec         KVCodec[T]
	extractKey    func(T) K
	encodeKey     func(K) []byte
	decodeKey     func([]byte) (K, error)
	syncWrites    bool
	closeEngine   bool
	closed        bool

	digests     map[DigestSymbol]K
	byKey       map[K]DigestSymbol
	fingerprint DigestSymbol
}

// NewUniqueKeyedKVStore opens a UniqueKeyedKVStore over cfg.Engine, rebuilds its
// committed digest and secondary-key maps without reading item payloads, and sweeps
// any uncommitted staging records left behind by a prior crash.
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
	stagingPrefix := makeNamespacePrefix(cfg.Namespace, kvStagingPrefix)

	s := &UniqueKeyedKVStore[K, T]{
		engine:        cfg.Engine,
		dataPrefix:    dataPrefix,
		keyPrefix:     keyPrefix,
		stagingPrefix: stagingPrefix,
		hasher:        cfg.Hasher,
		codec:         cfg.Codec,
		extractKey:    cfg.KeyExtractor,
		encodeKey:     cfg.KeyEncode,
		decodeKey:     cfg.KeyDecode,
		syncWrites:    cfg.SyncMode == SyncAlways,
		closeEngine:   cfg.CloseEngineOnClose,
		digests:       make(map[DigestSymbol]K),
		byKey:         make(map[K]DigestSymbol),
	}

	// Rebuild committed secondary key -> DigestSymbol map (values are 8 bytes, inline in LSM).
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

	// Sweep any uncommitted staging records left over from a prior crashed process
	// without promoting uncommitted payloads into committed s.digests or s.fingerprint.
	var staleOps []BatchOp
	if err := cfg.Engine.ScanPrefix(stagingPrefix, func(rawKey, rawVal []byte) error {
		keyCopy := append([]byte(nil), rawKey...)
		staleOps = append(staleOps, BatchOp{Kind: BatchDelete, Key: keyCopy})
		if len(rawVal) == DigestSymbolSize {
			sym := DigestSymbol(binary.BigEndian.Uint64(rawVal))
			if _, committed := s.digests[sym]; !committed {
				staleOps = append(staleOps, BatchOp{Kind: BatchDelete, Key: encodeDigestKey(dataPrefix, sym)})
			}
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("digestmaps: sweep stale staging index for namespace %q: %w", cfg.Namespace, err)
	}
	if len(staleOps) > 0 {
		if err := cfg.Engine.ApplyBatch(staleOps, false); err != nil {
			return nil, fmt.Errorf("digestmaps: cleanup stale staging entries for namespace %q: %w", cfg.Namespace, err)
		}
	}

	return s, nil
}

func joinKeyPrefix(prefix, suffix []byte) []byte {
	out := make([]byte, len(prefix)+len(suffix))
	copy(out, prefix)
	copy(out[len(prefix):], suffix)
	return out
}

func (s *UniqueKeyedKVStore[K, T]) secondaryKey(k K) []byte {
	return joinKeyPrefix(s.keyPrefix, s.encodeKey(k))
}

func (s *UniqueKeyedKVStore[K, T]) stagingKey(k K) []byte {
	return joinKeyPrefix(s.stagingPrefix, s.encodeKey(k))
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

type keyedBatchItem[K comparable] struct {
	digest DigestSymbol
	key    K
	raw    []byte
}

func (s *UniqueKeyedKVStore[K, T]) collectInsertCandidates(elems []T) ([]keyedBatchItem[K], error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.closed {
		return nil, ErrStoreClosed
	}

	seen := make(map[DigestSymbol]struct{}, len(elems))
	candidates := make([]keyedBatchItem[K], 0, len(elems))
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
			return nil, fmt.Errorf("digestmaps: encode keyed batch item: %w", err)
		}
		candidates = append(candidates, keyedBatchItem[K]{digest: d, key: s.extractKey(elem), raw: raw})
	}
	return candidates, nil
}

// InsertBatch persists multiple keyed elements in a single atomic batch.
func (s *UniqueKeyedKVStore[K, T]) InsertBatch(elems ...T) (int, error) {
	added, err := s.InsertBatchSymbols(elems...)
	return len(added), err
}

// InsertBatchSymbols persists multiple keyed elements in a single atomic batch and
// returns the newly inserted DigestSymbols.
func (s *UniqueKeyedKVStore[K, T]) InsertBatchSymbols(elems ...T) ([]DigestSymbol, error) {
	if len(elems) == 0 {
		return nil, nil
	}

	candidates, err := s.collectInsertCandidates(elems)
	if err != nil || len(candidates) == 0 {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return nil, ErrStoreClosed
	}

	ops := make([]BatchOp, 0, len(candidates)*2)
	toAdd := make([]keyedBatchItem[K], 0, len(candidates))
	for _, c := range candidates {
		if _, exists := s.digests[c.digest]; exists {
			continue
		}
		if _, exists := s.byKey[c.key]; exists {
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
		return nil, nil
	}

	if err := s.engine.ApplyBatch(ops, s.syncWrites); err != nil {
		return nil, fmt.Errorf("digestmaps: persist keyed batch (%d items): %w", len(toAdd), err)
	}

	addedSyms := make([]DigestSymbol, 0, len(toAdd))
	for _, c := range toAdd {
		s.digests[c.digest] = c.key
		s.byKey[c.key] = c.digest
		s.fingerprint = s.fingerprint.XOR(c.digest)
		addedSyms = append(addedSyms, c.digest)
	}
	return addedSyms, nil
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

// StageBatch persists uncommitted items under digests/ paired with staging/ lease keys
// so a later PromoteStagedBatch commits them with zero payload reads or rewrites.
// Encoding executes outside s.mu; persistence holds s.mu.RLock() so concurrent spill
// writers proceed in parallel while staying mutually exclusive with promotion and Close.
func (s *UniqueKeyedKVStore[K, T]) StageBatch(items ...T) error {
	if len(items) == 0 {
		return nil
	}

	type encodedStageItem struct {
		digest DigestSymbol
		key    K
		raw    []byte
	}
	encoded := make([]encodedStageItem, 0, len(items))
	for _, it := range items {
		raw, err := s.codec.Encode(it)
		if err != nil {
			return fmt.Errorf("digestmaps: encode staged item: %w", err)
		}
		encoded = append(encoded, encodedStageItem{
			digest: s.hasher(it),
			key:    s.extractKey(it),
			raw:    raw,
		})
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.closed {
		return ErrStoreClosed
	}

	ops := make([]BatchOp, 0, len(encoded)*2)
	for _, item := range encoded {
		if _, exists := s.byKey[item.key]; exists {
			continue
		}
		if _, exists := s.digests[item.digest]; exists {
			continue
		}
		symBuf := make([]byte, DigestSymbolSize)
		binary.BigEndian.PutUint64(symBuf, uint64(item.digest))
		ops = append(ops,
			BatchOp{Kind: BatchSet, Key: encodeDigestKey(s.dataPrefix, item.digest), Value: item.raw},
			BatchOp{Kind: BatchSet, Key: s.stagingKey(item.key), Value: symBuf},
		)
	}
	if len(ops) == 0 {
		return nil
	}
	if err := s.engine.ApplyBatch(ops, s.syncWrites); err != nil {
		return fmt.Errorf("digestmaps: stage keyed batch (%d items): %w", len(encoded), err)
	}
	return nil
}

// GetStaged retrieves an uncommitted staged item by key if its staging lease exists.
func (s *UniqueKeyedKVStore[K, T]) GetStaged(key K) (T, bool, error) {
	var zero T

	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.closed {
		return zero, false, ErrStoreClosed
	}
	rawSym, found, err := s.engine.Get(s.stagingKey(key))
	if err != nil {
		return zero, false, fmt.Errorf("digestmaps: lookup staged key: %w", err)
	}
	if !found || len(rawSym) != DigestSymbolSize {
		return zero, false, nil
	}
	sym := DigestSymbol(binary.BigEndian.Uint64(rawSym))
	elem, ok, err := s.getByDigestLocked(sym)
	if err != nil || !ok {
		return zero, false, err
	}
	if s.extractKey(elem) != key {
		return zero, false, nil
	}
	return elem, true, nil
}

// PromoteStagedBatch promotes previously staged keys into the committed index in a single
// metadata-only ApplyBatch (writing keys/ and deleting staging/) with zero payload reads
// or rewrites, returning the newly promoted DigestSymbols.
func (s *UniqueKeyedKVStore[K, T]) PromoteStagedBatch(keys []K) ([]DigestSymbol, error) {
	if len(keys) == 0 {
		return nil, nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return nil, ErrStoreClosed
	}

	type promotedItem struct {
		key K
		sym DigestSymbol
	}
	var ops []BatchOp
	var promoted []promotedItem
	seenSyms := make(map[DigestSymbol]struct{}, len(keys))
	seenKeys := make(map[K]struct{}, len(keys))

	for _, k := range keys {
		if _, dup := seenKeys[k]; dup {
			continue
		}
		seenKeys[k] = struct{}{}

		stKey := s.stagingKey(k)
		rawSym, found, err := s.engine.Get(stKey)
		if err != nil {
			return nil, fmt.Errorf("digestmaps: read staging entry for promote: %w", err)
		}
		if !found || len(rawSym) != DigestSymbolSize {
			continue
		}
		sym := DigestSymbol(binary.BigEndian.Uint64(rawSym))
		ops = append(ops, BatchOp{Kind: BatchDelete, Key: stKey})

		if _, exists := s.byKey[k]; exists {
			continue
		}
		if _, exists := s.digests[sym]; exists {
			continue
		}
		if _, dup := seenSyms[sym]; dup {
			continue
		}
		seenSyms[sym] = struct{}{}
		ops = append(ops, BatchOp{Kind: BatchSet, Key: s.secondaryKey(k), Value: rawSym})
		promoted = append(promoted, promotedItem{key: k, sym: sym})
	}

	if len(ops) == 0 {
		return nil, nil
	}
	if err := s.engine.ApplyBatch(ops, s.syncWrites); err != nil {
		return nil, fmt.Errorf("digestmaps: promote staged batch (%d ops): %w", len(ops), err)
	}

	addedSyms := make([]DigestSymbol, 0, len(promoted))
	for _, p := range promoted {
		s.digests[p.sym] = p.key
		s.byKey[p.key] = p.sym
		s.fingerprint = s.fingerprint.XOR(p.sym)
		addedSyms = append(addedSyms, p.sym)
	}
	return addedSyms, nil
}

// DeleteStagedBatch removes staging lease keys and unreferenced digests/ payloads for
// expired or aborted staged items while preserving any already-committed payloads.
func (s *UniqueKeyedKVStore[K, T]) DeleteStagedBatch(keys []K) error {
	if len(keys) == 0 {
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return nil
	}

	ops := make([]BatchOp, 0, len(keys)*2)
	for _, k := range keys {
		stKey := s.stagingKey(k)
		rawSym, found, err := s.engine.Get(stKey)
		if err != nil {
			return fmt.Errorf("digestmaps: lookup staged key for delete: %w", err)
		}
		ops = append(ops, BatchOp{Kind: BatchDelete, Key: stKey})
		if found && len(rawSym) == DigestSymbolSize {
			sym := DigestSymbol(binary.BigEndian.Uint64(rawSym))
			if _, committed := s.digests[sym]; !committed {
				ops = append(ops, BatchOp{Kind: BatchDelete, Key: encodeDigestKey(s.dataPrefix, sym)})
			}
		}
	}
	if len(ops) == 0 {
		return nil
	}
	if err := s.engine.ApplyBatch(ops, s.syncWrites); err != nil {
		return fmt.Errorf("digestmaps: delete staged batch (%d ops): %w", len(ops), err)
	}
	return nil
}

// ForEach streams every committed element from the backing KVEngine in key order,
// skipping uncommitted staged payloads.
func (s *UniqueKeyedKVStore[K, T]) ForEach(fn func(elem T) error) error {
	if fn == nil {
		return nil
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.closed {
		return ErrStoreClosed
	}

	expectedDataKeyLen := len(s.dataPrefix) + DigestSymbolSize
	committedSyms := make([]DigestSymbol, 0, len(s.digests))
	if err := s.engine.ScanKeys(s.dataPrefix, func(rawKey []byte) error {
		if len(rawKey) != expectedDataKeyLen {
			return fmt.Errorf("digestmaps: corrupt primary key length %d (want %d)", len(rawKey), expectedDataKeyLen)
		}
		d := DigestSymbol(binary.BigEndian.Uint64(rawKey[len(s.dataPrefix):]))
		if _, committed := s.digests[d]; committed {
			committedSyms = append(committedSyms, d)
		}
		return nil
	}); err != nil {
		return err
	}

	for _, d := range committedSyms {
		elem, found, err := s.getByDigestLocked(d)
		if err != nil {
			return err
		}
		if !found {
			continue
		}
		if callErr := fn(elem); callErr != nil {
			if errors.Is(callErr, ErrStopIteration) {
				return nil
			}
			return callErr
		}
	}
	return nil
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
