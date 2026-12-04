package digestmaps

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
)

var (
	// ErrNilFullDigestExtractor is returned when constructing a StagedPersistentStore without FullDigestExtractor.
	ErrNilFullDigestExtractor = errors.New("digestmaps: full digest extractor cannot be nil")
	// ErrNilFullDigestCodec is returned when constructing a StagedPersistentStore without EncodeFullDigest/DecodeFullDigest.
	ErrNilFullDigestCodec = errors.New("digestmaps: full digest encode/decode functions cannot be nil")
)

// StagedPersistentStoreConfig configures a PersistenceEngine-backed store indexed by both
// compact 64-bit DigestSymbols and unique collision-resistant FullDigest hashes, with
// support for two-phase on-disk staging and zero-copy promotion.
type StagedPersistentStoreConfig[FullDigest comparable, T any] struct {
	Engine              PersistenceEngine
	Namespace           string
	Hasher              Hasher[T, DigestSymbol]
	Codec               PersistenceCodec[T]
	FullDigestExtractor func(T) FullDigest
	EncodeFullDigest    func(FullDigest) []byte
	DecodeFullDigest    func([]byte) (FullDigest, error)
	SyncMode            SyncMode
	CloseEngineOnClose  bool
}

// StagedPersistentStore implements MutableReverseIndexStore[T, DigestSymbol] and
// ZeroCopyStagedStore[FullDigest] over a PersistenceEngine.
//
// Committed items have both their payload (<ns>/symbols/<8B DigestSymbol>) and full-digest
// index entry (<ns>/full_digests/<encoded FullDigest> -> <8B DigestSymbol>) persisted
// atomically. Uncommitted staged items write payloads under <ns>/symbols/ paired with a
// temporary lease under <ns>/staging/<encoded FullDigest> -> <8B DigestSymbol>;
// PromoteStaged writes only tiny metadata keys (<ns>/full_digests/) and deletes
// <ns>/staging/ with zero payload reads or rewrites.
// Startup scans only key prefixes and tiny 8-byte metadata values—never reading large payloads.
type StagedPersistentStore[FullDigest comparable, T any] struct {
	mu               sync.RWMutex
	engine           PersistenceEngine
	symbolPrefix     []byte
	fullDigestPrefix []byte
	stagingPrefix    []byte
	hasher           Hasher[T, DigestSymbol]
	codec            PersistenceCodec[T]
	extractFull      func(T) FullDigest
	encodeFull       func(FullDigest) []byte
	decodeFull       func([]byte) (FullDigest, error)
	syncWrites       bool
	closeEngine      bool
	closed           bool

	digests      map[DigestSymbol]FullDigest
	byFullDigest map[FullDigest]DigestSymbol
	fingerprint  DigestSymbol
}

var _ ZeroCopyStagedStore[Digest] = (*StagedPersistentStore[Digest, any])(nil)

// NewStagedPersistentStore opens a StagedPersistentStore over cfg.Engine, rebuilds its
// committed DigestSymbol and FullDigest maps without reading item payloads, and sweeps
// any uncommitted staging records left behind by a prior crashed process.
func NewStagedPersistentStore[FullDigest comparable, T any](
	cfg StagedPersistentStoreConfig[FullDigest, T],
) (*StagedPersistentStore[FullDigest, T], error) {
	if cfg.Engine == nil {
		return nil, ErrNilEngine
	}
	if cfg.Hasher == nil {
		return nil, ErrNilHasher
	}
	if cfg.Codec == nil {
		return nil, ErrNilCodec
	}
	if cfg.FullDigestExtractor == nil {
		return nil, ErrNilFullDigestExtractor
	}
	if cfg.EncodeFullDigest == nil || cfg.DecodeFullDigest == nil {
		return nil, ErrNilFullDigestCodec
	}

	symbolPrefix := makeNamespacePrefix(cfg.Namespace, persistSymbolsPrefix)
	fullDigestPrefix := makeNamespacePrefix(cfg.Namespace, persistFullDigestsPrefix)
	stagingPrefix := makeNamespacePrefix(cfg.Namespace, persistStagingPrefix)

	s := &StagedPersistentStore[FullDigest, T]{
		engine:           cfg.Engine,
		symbolPrefix:     symbolPrefix,
		fullDigestPrefix: fullDigestPrefix,
		stagingPrefix:    stagingPrefix,
		hasher:           cfg.Hasher,
		codec:            cfg.Codec,
		extractFull:      cfg.FullDigestExtractor,
		encodeFull:       cfg.EncodeFullDigest,
		decodeFull:       cfg.DecodeFullDigest,
		syncWrites:       cfg.SyncMode == SyncAlways,
		closeEngine:      cfg.CloseEngineOnClose,
		digests:          make(map[DigestSymbol]FullDigest),
		byFullDigest:     make(map[FullDigest]DigestSymbol),
	}

	// Rebuild committed FullDigest -> DigestSymbol map (values are 8 bytes, inline in LSM).
	if err := cfg.Engine.ScanPrefix(fullDigestPrefix, func(rawKey, rawVal []byte) error {
		if len(rawVal) != DigestSymbolSize {
			return fmt.Errorf("digestmaps: corrupt full-digest index value length %d (want %d)", len(rawVal), DigestSymbolSize)
		}
		fd, err := cfg.DecodeFullDigest(rawKey[len(fullDigestPrefix):])
		if err != nil {
			return fmt.Errorf("digestmaps: decode full digest key: %w", err)
		}
		d := DigestSymbol(binary.BigEndian.Uint64(rawVal))
		s.byFullDigest[fd] = d
		if _, exists := s.digests[d]; !exists {
			s.digests[d] = fd
			s.fingerprint = s.fingerprint.XOR(d)
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("digestmaps: scan full-digest index for namespace %q: %w", cfg.Namespace, err)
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
				staleOps = append(staleOps, BatchOp{Kind: BatchDelete, Key: encodeSymbolKey(symbolPrefix, sym)})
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

func (s *StagedPersistentStore[FullDigest, T]) fullDigestKey(fd FullDigest) []byte {
	return joinKeyPrefix(s.fullDigestPrefix, s.encodeFull(fd))
}

func (s *StagedPersistentStore[FullDigest, T]) stagingKey(fd FullDigest) []byte {
	return joinKeyPrefix(s.stagingPrefix, s.encodeFull(fd))
}

// Digest computes the deterministic 64-bit DigestSymbol for item.
func (s *StagedPersistentStore[FullDigest, T]) Digest(item T) DigestSymbol {
	return s.hasher(item)
}

// Insert atomically persists item under both its DigestSymbol and FullDigest.
func (s *StagedPersistentStore[FullDigest, T]) Insert(item T) (DigestSymbol, bool, error) {
	d := s.hasher(item)
	fd := s.extractFull(item)

	alreadyPresent, err := s.hasDigestForInsert(d)
	if err != nil {
		return d, false, err
	}
	if alreadyPresent {
		return d, false, nil
	}

	raw, err := s.codec.Encode(item)
	if err != nil {
		return d, false, fmt.Errorf("digestmaps: encode staged-store item: %w", err)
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
		{Kind: BatchSet, Key: encodeSymbolKey(s.symbolPrefix, d), Value: raw},
		{Kind: BatchSet, Key: s.fullDigestKey(fd), Value: symBuf[:]},
	}
	if err := s.engine.ApplyBatch(ops, s.syncWrites); err != nil {
		return d, false, fmt.Errorf("digestmaps: persist item %d: %w", d, err)
	}

	s.digests[d] = fd
	s.byFullDigest[fd] = d
	s.fingerprint = s.fingerprint.XOR(d)
	return d, true, nil
}

func (s *StagedPersistentStore[FullDigest, T]) hasDigestForInsert(d DigestSymbol) (bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.closed {
		return false, ErrStoreClosed
	}
	_, exists := s.digests[d]
	return exists, nil
}

type stagedBatchCandidate[FullDigest comparable] struct {
	digest     DigestSymbol
	fullDigest FullDigest
	raw        []byte
}

func (s *StagedPersistentStore[FullDigest, T]) collectInsertCandidates(elems []T) ([]stagedBatchCandidate[FullDigest], error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.closed {
		return nil, ErrStoreClosed
	}

	seen := make(map[DigestSymbol]struct{}, len(elems))
	candidates := make([]stagedBatchCandidate[FullDigest], 0, len(elems))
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
			return nil, fmt.Errorf("digestmaps: encode staged-store batch item: %w", err)
		}
		candidates = append(candidates, stagedBatchCandidate[FullDigest]{
			digest:     d,
			fullDigest: s.extractFull(elem),
			raw:        raw,
		})
	}
	return candidates, nil
}

// InsertBatch persists multiple elements in a single atomic batch.
func (s *StagedPersistentStore[FullDigest, T]) InsertBatch(elems ...T) (int, error) {
	added, err := s.InsertBatchSymbols(elems...)
	return len(added), err
}

// InsertBatchSymbols persists multiple elements in a single atomic batch and
// returns the newly inserted DigestSymbols.
func (s *StagedPersistentStore[FullDigest, T]) InsertBatchSymbols(elems ...T) ([]DigestSymbol, error) {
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
	toAdd := make([]stagedBatchCandidate[FullDigest], 0, len(candidates))
	for _, c := range candidates {
		if _, exists := s.digests[c.digest]; exists {
			continue
		}
		if _, exists := s.byFullDigest[c.fullDigest]; exists {
			continue
		}
		symBuf := make([]byte, DigestSymbolSize)
		binary.BigEndian.PutUint64(symBuf, uint64(c.digest))
		ops = append(ops,
			BatchOp{Kind: BatchSet, Key: encodeSymbolKey(s.symbolPrefix, c.digest), Value: c.raw},
			BatchOp{Kind: BatchSet, Key: s.fullDigestKey(c.fullDigest), Value: symBuf},
		)
		toAdd = append(toAdd, c)
	}
	if len(ops) == 0 {
		return nil, nil
	}

	if err := s.engine.ApplyBatch(ops, s.syncWrites); err != nil {
		return nil, fmt.Errorf("digestmaps: persist batch (%d items): %w", len(toAdd), err)
	}

	addedSyms := make([]DigestSymbol, 0, len(toAdd))
	for _, c := range toAdd {
		s.digests[c.digest] = c.fullDigest
		s.byFullDigest[c.fullDigest] = c.digest
		s.fingerprint = s.fingerprint.XOR(c.digest)
		addedSyms = append(addedSyms, c.digest)
	}
	return addedSyms, nil
}

// ContainsFullDigest reports in O(1) without disk I/O whether fullDigest exists as committed.
func (s *StagedPersistentStore[FullDigest, T]) ContainsFullDigest(fullDigest FullDigest) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()

	_, exists := s.byFullDigest[fullDigest]
	return exists
}

// GetByFullDigest retrieves the committed item associated with fullDigest.
func (s *StagedPersistentStore[FullDigest, T]) GetByFullDigest(fullDigest FullDigest) (T, bool, error) {
	var zero T

	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.closed {
		return zero, false, ErrStoreClosed
	}
	d, exists := s.byFullDigest[fullDigest]
	if !exists {
		return zero, false, nil
	}
	return s.getBySymbolLocked(d)
}

func (s *StagedPersistentStore[FullDigest, T]) getBySymbolLocked(symbol DigestSymbol) (T, bool, error) {
	var zero T
	raw, found, err := s.engine.Get(encodeSymbolKey(s.symbolPrefix, symbol))
	if err != nil {
		return zero, false, fmt.Errorf("digestmaps: read item %d: %w", symbol, err)
	}
	if !found {
		return zero, false, nil
	}
	elem, err := s.codec.Decode(raw)
	if err != nil {
		return zero, false, fmt.Errorf("digestmaps: decode item %d: %w", symbol, err)
	}
	return elem, true, nil
}

// Contains retrieves the stored element matching item's digest symbol.
func (s *StagedPersistentStore[FullDigest, T]) Contains(item T) (T, bool, error) {
	return s.GetByDigest(s.hasher(item))
}

// ContainsDigest reports in O(1) whether the 64-bit DigestSymbol exists in the store.
func (s *StagedPersistentStore[FullDigest, T]) ContainsDigest(digest DigestSymbol) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()

	_, exists := s.digests[digest]
	return exists
}

// GetByDigest retrieves and decodes the committed item matching DigestSymbol.
func (s *StagedPersistentStore[FullDigest, T]) GetByDigest(digest DigestSymbol) (T, bool, error) {
	var zero T

	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.closed {
		return zero, false, ErrStoreClosed
	}
	if _, exists := s.digests[digest]; !exists {
		return zero, false, nil
	}
	return s.getBySymbolLocked(digest)
}

// GetByDigests retrieves multiple committed elements by their DigestSymbols.
func (s *StagedPersistentStore[FullDigest, T]) GetByDigests(digests []DigestSymbol) ([]T, bool, error) {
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
		elem, found, err := s.getBySymbolLocked(d)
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

// DigestsCopy returns a snapshot slice of all DigestSymbols currently in the store.
func (s *StagedPersistentStore[FullDigest, T]) DigestsCopy() ([]DigestSymbol, error) {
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
func (s *StagedPersistentStore[FullDigest, T]) Fingerprint() DigestSymbol {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return s.fingerprint
}

// Size returns the number of committed elements in the store in O(1).
func (s *StagedPersistentStore[FullDigest, T]) Size() int {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return len(s.digests)
}

// Empty reports whether the store contains no committed elements in O(1).
func (s *StagedPersistentStore[FullDigest, T]) Empty() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return len(s.digests) == 0
}

// StageBatch persists uncommitted items under symbols/ paired with staging/ lease keys
// so a later PromoteStaged commits them with zero payload reads or rewrites.
// Encoding executes outside s.mu; persistence holds s.mu.RLock() so concurrent spill
// writers proceed in parallel while staying mutually exclusive with promotion and Close.
func (s *StagedPersistentStore[FullDigest, T]) StageBatch(items ...T) error {
	if len(items) == 0 {
		return nil
	}

	encoded := make([]stagedBatchCandidate[FullDigest], 0, len(items))
	for _, it := range items {
		raw, err := s.codec.Encode(it)
		if err != nil {
			return fmt.Errorf("digestmaps: encode staged item: %w", err)
		}
		encoded = append(encoded, stagedBatchCandidate[FullDigest]{
			digest:     s.hasher(it),
			fullDigest: s.extractFull(it),
			raw:        raw,
		})
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.closed {
		return ErrStoreClosed
	}

	ops := make([]BatchOp, 0, len(encoded)*2)
	for _, item := range encoded {
		if _, exists := s.byFullDigest[item.fullDigest]; exists {
			continue
		}
		if _, exists := s.digests[item.digest]; exists {
			continue
		}
		symBuf := make([]byte, DigestSymbolSize)
		binary.BigEndian.PutUint64(symBuf, uint64(item.digest))
		ops = append(ops,
			BatchOp{Kind: BatchSet, Key: encodeSymbolKey(s.symbolPrefix, item.digest), Value: item.raw},
			BatchOp{Kind: BatchSet, Key: s.stagingKey(item.fullDigest), Value: symBuf},
		)
	}
	if len(ops) == 0 {
		return nil
	}
	if err := s.engine.ApplyBatch(ops, s.syncWrites); err != nil {
		return fmt.Errorf("digestmaps: stage batch (%d items): %w", len(encoded), err)
	}
	return nil
}

// GetStaged retrieves an uncommitted staged item by FullDigest if its staging lease exists.
func (s *StagedPersistentStore[FullDigest, T]) GetStaged(fullDigest FullDigest) (T, bool, error) {
	var zero T

	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.closed {
		return zero, false, ErrStoreClosed
	}
	rawSym, found, err := s.engine.Get(s.stagingKey(fullDigest))
	if err != nil {
		return zero, false, fmt.Errorf("digestmaps: lookup staged full digest: %w", err)
	}
	if !found || len(rawSym) != DigestSymbolSize {
		return zero, false, nil
	}
	sym := DigestSymbol(binary.BigEndian.Uint64(rawSym))
	elem, ok, err := s.getBySymbolLocked(sym)
	if err != nil || !ok {
		return zero, false, err
	}
	if s.extractFull(elem) != fullDigest {
		return zero, false, nil
	}
	return elem, true, nil
}

// PromoteStaged promotes previously staged items into the committed index in a single
// metadata-only ApplyBatch (writing full_digests/ and deleting staging/) with zero payload
// reads or rewrites, returning the newly promoted DigestSymbols.
func (s *StagedPersistentStore[FullDigest, T]) PromoteStaged(fullDigests []FullDigest) ([]DigestSymbol, error) {
	if len(fullDigests) == 0 {
		return nil, nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return nil, ErrStoreClosed
	}

	type promotedItem struct {
		fullDigest FullDigest
		sym        DigestSymbol
	}
	var ops []BatchOp
	var promoted []promotedItem
	seenSyms := make(map[DigestSymbol]struct{}, len(fullDigests))
	seenFull := make(map[FullDigest]struct{}, len(fullDigests))

	for _, fd := range fullDigests {
		if _, dup := seenFull[fd]; dup {
			continue
		}
		seenFull[fd] = struct{}{}

		stKey := s.stagingKey(fd)
		rawSym, found, err := s.engine.Get(stKey)
		if err != nil {
			return nil, fmt.Errorf("digestmaps: read staging entry for promote: %w", err)
		}
		if !found || len(rawSym) != DigestSymbolSize {
			continue
		}
		sym := DigestSymbol(binary.BigEndian.Uint64(rawSym))
		ops = append(ops, BatchOp{Kind: BatchDelete, Key: stKey})

		if _, exists := s.byFullDigest[fd]; exists {
			continue
		}
		if _, exists := s.digests[sym]; exists {
			continue
		}
		if _, dup := seenSyms[sym]; dup {
			continue
		}
		seenSyms[sym] = struct{}{}
		ops = append(ops, BatchOp{Kind: BatchSet, Key: s.fullDigestKey(fd), Value: rawSym})
		promoted = append(promoted, promotedItem{fullDigest: fd, sym: sym})
	}

	if len(ops) == 0 {
		return nil, nil
	}
	if err := s.engine.ApplyBatch(ops, s.syncWrites); err != nil {
		return nil, fmt.Errorf("digestmaps: promote staged batch (%d ops): %w", len(ops), err)
	}

	addedSyms := make([]DigestSymbol, 0, len(promoted))
	for _, p := range promoted {
		s.digests[p.sym] = p.fullDigest
		s.byFullDigest[p.fullDigest] = p.sym
		s.fingerprint = s.fingerprint.XOR(p.sym)
		addedSyms = append(addedSyms, p.sym)
	}
	return addedSyms, nil
}

// DeleteStaged removes staging lease keys and unreferenced symbols/ payloads for expired
// or aborted staged items while preserving any already-committed payloads.
func (s *StagedPersistentStore[FullDigest, T]) DeleteStaged(fullDigests []FullDigest) error {
	if len(fullDigests) == 0 {
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return nil
	}

	ops := make([]BatchOp, 0, len(fullDigests)*2)
	for _, fd := range fullDigests {
		stKey := s.stagingKey(fd)
		rawSym, found, err := s.engine.Get(stKey)
		if err != nil {
			return fmt.Errorf("digestmaps: lookup staged entry for delete: %w", err)
		}
		ops = append(ops, BatchOp{Kind: BatchDelete, Key: stKey})
		if found && len(rawSym) == DigestSymbolSize {
			sym := DigestSymbol(binary.BigEndian.Uint64(rawSym))
			if _, committed := s.digests[sym]; !committed {
				ops = append(ops, BatchOp{Kind: BatchDelete, Key: encodeSymbolKey(s.symbolPrefix, sym)})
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

// ForEach streams every committed element from the backing PersistenceEngine in symbol order,
// skipping uncommitted staged payloads.
func (s *StagedPersistentStore[FullDigest, T]) ForEach(fn func(elem T) error) error {
	if fn == nil {
		return nil
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.closed {
		return ErrStoreClosed
	}

	expectedKeyLen := len(s.symbolPrefix) + DigestSymbolSize
	committedSyms := make([]DigestSymbol, 0, len(s.digests))
	if err := s.engine.ScanKeys(s.symbolPrefix, func(rawKey []byte) error {
		if len(rawKey) != expectedKeyLen {
			return fmt.Errorf("digestmaps: corrupt symbol key length %d (want %d)", len(rawKey), expectedKeyLen)
		}
		d := DigestSymbol(binary.BigEndian.Uint64(rawKey[len(s.symbolPrefix):]))
		if _, committed := s.digests[d]; committed {
			committedSyms = append(committedSyms, d)
		}
		return nil
	}); err != nil {
		return err
	}

	for _, d := range committedSyms {
		elem, found, err := s.getBySymbolLocked(d)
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

// Remove deletes item and its FullDigest index entry atomically.
func (s *StagedPersistentStore[FullDigest, T]) Remove(item T) (bool, error) {
	return s.RemoveByDigest(s.hasher(item))
}

// RemoveByDigest deletes the element matching DigestSymbol and its FullDigest index entry atomically.
func (s *StagedPersistentStore[FullDigest, T]) RemoveByDigest(digest DigestSymbol) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return false, ErrStoreClosed
	}
	fd, exists := s.digests[digest]
	if !exists {
		return false, nil
	}

	ops := []BatchOp{
		{Kind: BatchDelete, Key: encodeSymbolKey(s.symbolPrefix, digest)},
		{Kind: BatchDelete, Key: s.fullDigestKey(fd)},
	}
	if err := s.engine.ApplyBatch(ops, s.syncWrites); err != nil {
		return false, fmt.Errorf("digestmaps: delete item %d: %w", digest, err)
	}

	delete(s.digests, digest)
	if curD, ok := s.byFullDigest[fd]; ok && curD == digest {
		delete(s.byFullDigest, fd)
	}
	s.fingerprint = s.fingerprint.XOR(digest)
	return true, nil
}

// Compact triggers compaction / obsolete blob reclamation on the underlying PersistenceEngine.
func (s *StagedPersistentStore[FullDigest, T]) Compact() error {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.closed {
		return ErrStoreClosed
	}
	return s.engine.Compact()
}

// Close marks the store closed and closes Engine when CloseEngineOnClose is true.
func (s *StagedPersistentStore[FullDigest, T]) Close() error {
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
