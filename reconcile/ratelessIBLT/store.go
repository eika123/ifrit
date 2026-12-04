package ratelessIBLT

import (
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/eika123/ifrit/digestmaps"
	"github.com/eika123/ifrit/reconcile"
	"github.com/yangl1996/riblt"
)

const (
	DefaultSketchSize      = 4096
	DefaultSymbolBatchSize = 48 // ~1.15 KB binary payload; fits in one 1500-byte Ethernet MTU frame
)

type Symbol[S any] digestmaps.Symbol[S]

// Store wraps ReverseIndexStore and incrementally maintains a fixed-size
// riblt.Sketch for O(M) snapshot reconciliation with rateless fallback.
type Store[T any, S Symbol[S]] struct {
	digestmaps.ReverseIndexStore[T, S]
	mu     sync.RWMutex
	sketch riblt.Sketch[S]
}

func NewRatelessIBLTStore[T any, S Symbol[S]](base digestmaps.ReverseIndexStore[T, S], sketchSize int) (*Store[T, S], error) {
	var sketch riblt.Sketch[S]
	if sketchSize > 0 {
		sketch = make(riblt.Sketch[S], sketchSize)
		if base != nil {
			digests, err := base.DigestsCopy()
			if err != nil {
				return nil, fmt.Errorf("ratelessIBLT: initialize sketch from store: %w", err)
			}
			for _, d := range digests {
				sketch.AddSymbol(d)
			}
		}
	}
	return &Store[T, S]{
		ReverseIndexStore: base,
		sketch:            sketch,
	}, nil
}

func (s *Store[T, S]) Insert(elem T) (S, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	digest, added, err := s.ReverseIndexStore.Insert(elem)
	if err != nil {
		return digest, false, err
	}
	if added && len(s.sketch) > 0 {
		s.sketch.AddSymbol(digest)
	}
	return digest, added, nil
}

type batchSymbolInserter[T any, S digestmaps.Symbol[S]] interface {
	InsertBatchSymbols(elems ...T) ([]S, error)
}

func (s *Store[T, S]) addSymbolsLocked(syms []S) {
	if len(s.sketch) == 0 {
		return
	}
	for _, sym := range syms {
		s.sketch.AddSymbol(sym)
	}
}

func (s *Store[T, S]) InsertBatch(elems ...T) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if bi, ok := s.ReverseIndexStore.(batchSymbolInserter[T, S]); ok {
		added, err := bi.InsertBatchSymbols(elems...)
		if err != nil {
			return 0, err
		}
		s.addSymbolsLocked(added)
		return len(added), nil
	}

	addedCount := 0
	for _, elem := range elems {
		digest, added, err := s.ReverseIndexStore.Insert(elem)
		if err != nil {
			return addedCount, err
		}
		if added {
			if len(s.sketch) > 0 {
				s.sketch.AddSymbol(digest)
			}
			addedCount++
		}
	}
	return addedCount, nil
}

type stagedBatchPromoter[K comparable, S digestmaps.Symbol[S]] interface {
	PromoteStagedBatch(keys []K) ([]S, error)
}

// PromoteStaged atomically promotes previously staged keys in s's underlying store under
// s's write lock and adds the newly committed symbols into the incremental RIBLT sketch.
func PromoteStaged[K comparable, T any](s *ReconcilableStore[T], keys []K) ([]digestmaps.DigestSymbol, error) {
	if s == nil {
		return nil, errors.New("ratelessIBLT: nil store")
	}
	return PromoteStagedStore(s.Store, keys)
}

// PromoteStagedStore atomically promotes previously staged keys in the underlying store under
// s's write lock and adds the newly committed symbols into the incremental RIBLT sketch.
func PromoteStagedStore[K comparable, T any, S Symbol[S]](s *Store[T, S], keys []K) ([]S, error) {
	if s == nil {
		return nil, errors.New("ratelessIBLT: nil store")
	}
	promoter, ok := s.ReverseIndexStore.(stagedBatchPromoter[K, S])
	if !ok {
		return nil, errors.New("ratelessIBLT: underlying store does not support staged promotion")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	added, err := promoter.PromoteStagedBatch(keys)
	if err != nil {
		return nil, err
	}
	s.addSymbolsLocked(added)
	return added, nil
}

// Copy returns an independent deep clone preserving both the underlying set and the RIBLT sketch.
// Returns an error if the underlying store does not implement digestmaps.CloneableStore.
func (s *Store[T, S]) Copy() (digestmaps.ReverseIndexStore[T, S], error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	cloneable, ok := s.ReverseIndexStore.(digestmaps.CloneableStore[T, S])
	if !ok {
		return nil, errors.New("ratelessIBLT: underlying store is not cloneable")
	}
	baseCopy, err := cloneable.Copy()
	if err != nil {
		return nil, err
	}
	return &Store[T, S]{
		ReverseIndexStore: baseCopy,
		sketch:            slices.Clone(s.sketch),
	}, nil
}

func (s *Store[T, S]) SnapshotSketch() riblt.Sketch[S] {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if len(s.sketch) == 0 {
		return nil
	}
	return slices.Clone(s.sketch)
}

func (s *Store[T, S]) MakeEncoder() (riblt.Encoder[S], error) {
	digests, err := s.DigestsCopy()
	if err != nil {
		return riblt.Encoder[S]{}, fmt.Errorf("ratelessIBLT: make encoder: %w", err)
	}
	enc := riblt.Encoder[S]{}
	for _, d := range digests {
		enc.AddSymbol(d)
	}
	return enc, nil
}

func (s *Store[T, S]) MakeDecoder() (riblt.Decoder[S], error) {
	digests, err := s.DigestsCopy()
	if err != nil {
		return riblt.Decoder[S]{}, fmt.Errorf("ratelessIBLT: make decoder: %w", err)
	}
	dec := riblt.Decoder[S]{}
	for _, d := range digests {
		dec.AddSymbol(d)
	}
	return dec, nil
}

// ReconcilableStore implements reconcile.Store[T] over a ratelessIBLT-backed Store.
// Callers interact with standard Insert/Contains/Fingerprint methods while incremental
// sketch updates and snapshotting remain encapsulated inside ratelessIBLT.
type ReconcilableStore[T any] struct {
	*Store[T, digestmaps.DigestSymbol]
}

// NewReconcilableStore creates a new in-memory ratelessIBLT-backed reconcile.Store[T].
// sketchSize is optional and defaults to DefaultSketchSize when omitted or <= 0.
func NewReconcilableStore[T any](hasher digestmaps.Hasher[T, digestmaps.DigestSymbol], sketchSize ...int) (*ReconcilableStore[T], error) {
	base, err := digestmaps.NewDigestSet(hasher)
	if err != nil {
		return nil, err
	}
	return WrapStore(base, sketchSize...)
}

// WrapStore wraps an existing ReverseIndexStore in a ReconcilableStore.
// sketchSize is optional and defaults to DefaultSketchSize when omitted or <= 0.
func WrapStore[T any](base digestmaps.ReverseIndexStore[T, digestmaps.DigestSymbol], sketchSize ...int) (*ReconcilableStore[T], error) {
	size := DefaultSketchSize
	if len(sketchSize) > 0 && sketchSize[0] > 0 {
		size = sketchSize[0]
	}
	st, err := NewRatelessIBLTStore(base, size)
	if err != nil {
		return nil, err
	}
	return &ReconcilableStore[T]{
		Store: st,
	}, nil
}

// Negotiator returns the default RIBLT Phase 1 Negotiator.
func (s *ReconcilableStore[T]) Negotiator() reconcile.Negotiator {
	return NewNegotiator()
}

// Copy returns an independent deep clone wrapped in a ReconcilableStore.
func (s *ReconcilableStore[T]) Copy() (digestmaps.ReverseIndexStore[T, digestmaps.DigestSymbol], error) {
	s.Store.mu.RLock()
	defer s.Store.mu.RUnlock()

	cloneable, ok := s.Store.ReverseIndexStore.(digestmaps.CloneableStore[T, digestmaps.DigestSymbol])
	if !ok {
		return nil, errors.New("ratelessIBLT: underlying store is not cloneable")
	}
	baseCopy, err := cloneable.Copy()
	if err != nil {
		return nil, err
	}
	return &ReconcilableStore[T]{
		Store: &Store[T, digestmaps.DigestSymbol]{
			ReverseIndexStore: baseCopy,
			sketch:            slices.Clone(s.Store.sketch),
		},
	}, nil
}

// KeyedReconcilableStore implements both reconcile.Store[digestmaps.Item[K, T]] and
// digestmaps.KeyedReverseIndexStore[K, T, digestmaps.DigestSymbol] over a ratelessIBLT-backed
// KeyedReverseIndexStore.
type KeyedReconcilableStore[K comparable, T any] struct {
	*ReconcilableStore[digestmaps.Item[K, T]]
	keyed digestmaps.KeyedReverseIndexStore[K, T, digestmaps.DigestSymbol]
}

// NewKeyedReconcilableStore creates a new in-memory ratelessIBLT-backed keyed reconcile store.
// sketchSize is optional and defaults to DefaultSketchSize when omitted or <= 0.
func NewKeyedReconcilableStore[K comparable, T any](
	hasher digestmaps.Hasher[digestmaps.Item[K, T], digestmaps.DigestSymbol],
	sketchSize ...int,
) (*KeyedReconcilableStore[K, T], error) {
	base, err := digestmaps.NewKeyedDigestSet(hasher)
	if err != nil {
		return nil, err
	}
	return WrapKeyedStore(base, sketchSize...)
}

// WrapKeyedStore wraps an existing KeyedReverseIndexStore in a KeyedReconcilableStore.
// sketchSize is optional and defaults to DefaultSketchSize when omitted or <= 0.
func WrapKeyedStore[K comparable, T any](
	base digestmaps.KeyedReverseIndexStore[K, T, digestmaps.DigestSymbol],
	sketchSize ...int,
) (*KeyedReconcilableStore[K, T], error) {
	rs, err := WrapStore(base, sketchSize...)
	if err != nil {
		return nil, err
	}
	return &KeyedReconcilableStore[K, T]{
		ReconcilableStore: rs,
		keyed:             base,
	}, nil
}

// GetByKey retrieves all items currently stored under key.
func (s *KeyedReconcilableStore[K, T]) GetByKey(key K) ([]digestmaps.Item[K, T], bool, error) {
	return s.keyed.GetByKey(key)
}

// ContainsKey reports whether at least one item with key exists in the store.
func (s *KeyedReconcilableStore[K, T]) ContainsKey(key K) bool {
	return s.keyed.ContainsKey(key)
}

// Copy returns an independent deep clone wrapped in a KeyedReconcilableStore.
func (s *KeyedReconcilableStore[K, T]) Copy() (digestmaps.ReverseIndexStore[digestmaps.Item[K, T], digestmaps.DigestSymbol], error) {
	s.Store.mu.RLock()
	defer s.Store.mu.RUnlock()

	cloneable, ok := s.keyed.(digestmaps.CloneableStore[digestmaps.Item[K, T], digestmaps.DigestSymbol])
	if !ok {
		return nil, errors.New("ratelessIBLT: underlying keyed store is not cloneable")
	}
	cpRaw, err := cloneable.Copy()
	if err != nil {
		return nil, err
	}
	baseCopy, ok := cpRaw.(digestmaps.KeyedReverseIndexStore[K, T, digestmaps.DigestSymbol])
	if !ok {
		return nil, errors.New("ratelessIBLT: cloned store does not implement KeyedReverseIndexStore")
	}
	return &KeyedReconcilableStore[K, T]{
		ReconcilableStore: &ReconcilableStore[digestmaps.Item[K, T]]{
			Store: &Store[digestmaps.Item[K, T], digestmaps.DigestSymbol]{
				ReverseIndexStore: baseCopy,
				sketch:            slices.Clone(s.Store.sketch),
			},
		},
		keyed: baseCopy,
	}, nil
}

//////// 	Needed for future implementation of					///////////////////
//////// 	compaction/garbage collecting the grow-only stores  ///////////////////
//////// 	Also used in core/discovery/view.go for testing 	///////////////////

// Remove deletes elem from the underlying store (if mutable) and updates the RIBLT sketch.
func (s *Store[T, S]) Remove(elem T) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	m, ok := s.ReverseIndexStore.(digestmaps.MutableReverseIndexStore[T, S])
	if !ok {
		return false, nil
	}
	digest := s.ReverseIndexStore.Digest(elem)
	removed, err := m.Remove(elem)
	if err != nil || !removed {
		return false, err
	}
	if len(s.sketch) > 0 {
		s.sketch.RemoveSymbol(digest)
	}
	return true, nil
}

// RemoveByDigest deletes the item matching digest (if mutable) and updates the RIBLT sketch.
func (s *Store[T, S]) RemoveByDigest(digest S) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	m, ok := s.ReverseIndexStore.(digestmaps.MutableReverseIndexStore[T, S])
	if !ok {
		return false, nil
	}
	removed, err := m.RemoveByDigest(digest)
	if err != nil || !removed {
		return false, err
	}
	if len(s.sketch) > 0 {
		s.sketch.RemoveSymbol(digest)
	}
	return true, nil
}

/////////////////////////////////////////////////////////////////////////////////////////////////////////////////
