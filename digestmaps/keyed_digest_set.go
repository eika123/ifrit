package digestmaps

import (
	"encoding/json"
	"errors"
	"slices"
	"sync"
)

type keyedDigestSet[K comparable, T any, S Symbol[S]] struct {
	ReverseIndexStore[Item[K, T], S]

	// secondaryIndex maps each key K to all distinct item digests stored under K
	// (Dynamo-style sibling buckets for concurrent conflicting writes).
	secondaryIndex map[K][]S

	mu sync.RWMutex
}

// NewKeyedDigestSet creates a new grow-only KeyedReverseIndexStore backed by an in-memory
// digest set with a secondary key-to-digests index.
// An explicit, non-nil Hasher over Item[K, T] must be provided.
func NewKeyedDigestSet[K comparable, T any, S Symbol[S]](hasher Hasher[Item[K, T], S]) (KeyedReverseIndexStore[K, T, S], error) {
	base, err := NewDigestSet(hasher)
	if err != nil {
		return nil, err
	}
	return &keyedDigestSet[K, T, S]{
		ReverseIndexStore: base,
		secondaryIndex:    make(map[K][]S),
	}, nil
}

// GetByKey retrieves all items currently stored under key.
// Returns the matching items and true if at least one item exists for key, or nil and false otherwise.
func (kds *keyedDigestSet[K, T, S]) GetByKey(key K) ([]Item[K, T], bool, error) {
	kds.mu.RLock()
	defer kds.mu.RUnlock()

	digests, exists := kds.secondaryIndex[key]
	if !exists || len(digests) == 0 {
		return nil, false, nil
	}
	elems, _, err := kds.ReverseIndexStore.GetByDigests(digests)
	if err != nil {
		return nil, false, err
	}
	if len(elems) == 0 {
		return nil, false, nil
	}
	return elems, true, nil
}

// ContainsKey reports whether at least one item with key exists in the store.
func (kds *keyedDigestSet[K, T, S]) ContainsKey(key K) bool {
	kds.mu.RLock()
	defer kds.mu.RUnlock()

	digests, exists := kds.secondaryIndex[key]
	return exists && len(digests) > 0
}

func (kds *keyedDigestSet[K, T, S]) insertItemLocked(item Item[K, T]) (digest S, newlyAdded bool, err error) {
	digest, newlyAdded, err = kds.ReverseIndexStore.Insert(item)
	if err != nil {
		return digest, false, err
	}
	if newlyAdded {
		if kds.secondaryIndex == nil {
			kds.secondaryIndex = make(map[K][]S)
		}
		kds.secondaryIndex[item.Key] = append(kds.secondaryIndex[item.Key], digest)
	}
	return digest, newlyAdded, nil
}

// Insert adds item to the store and indexes its digest under item.Key.
func (kds *keyedDigestSet[K, T, S]) Insert(item Item[K, T]) (digest S, newlyAdded bool, err error) {
	kds.mu.Lock()
	defer kds.mu.Unlock()
	return kds.insertItemLocked(item)
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// InsertBatch adds multiple items to the store and returns the count of newly added items.
func (kds *keyedDigestSet[K, T, S]) InsertBatch(elems ...Item[K, T]) (int, error) {
	if len(elems) == 0 {
		return 0, nil
	}

	kds.mu.Lock()
	defer kds.mu.Unlock()

	sumNew := 0
	for _, e := range elems {
		_, newlyAdded, err := kds.insertItemLocked(e)
		if err != nil {
			return sumNew, err
		}
		sumNew += boolToInt(newlyAdded)
	}
	return sumNew, nil
}

// Copy returns an independent, deep clone of the keyedDigestSet, including its secondary index.
// Satisfies CloneableStore when the underlying store is cloneable.
func (kds *keyedDigestSet[K, T, S]) Copy() (ReverseIndexStore[Item[K, T], S], error) {
	kds.mu.RLock()
	defer kds.mu.RUnlock()

	cloneable, ok := kds.ReverseIndexStore.(CloneableStore[Item[K, T], S])
	if !ok {
		return nil, errors.New("digestmaps: underlying store is not cloneable")
	}
	baseCopy, err := cloneable.Copy()
	if err != nil {
		return nil, err
	}

	indexCopy := make(map[K][]S, len(kds.secondaryIndex))
	for k, digests := range kds.secondaryIndex {
		indexCopy[k] = slices.Clone(digests)
	}
	return &keyedDigestSet[K, T, S]{
		ReverseIndexStore: baseCopy,
		secondaryIndex:    indexCopy,
	}, nil
}

// MarshalJSON serializes the set as a JSON array of elements.
func (kds *keyedDigestSet[K, T, S]) MarshalJSON() ([]byte, error) {
	elems, err := Collect(kds.ReverseIndexStore)
	if err != nil {
		return nil, err
	}
	return json.Marshal(elems)
}

// UnmarshalJSON populates both the primary digest set and the secondary key index from a JSON array of items.
func (kds *keyedDigestSet[K, T, S]) UnmarshalJSON(data []byte) error {
	var items []Item[K, T]
	if err := json.Unmarshal(data, &items); err != nil {
		return err
	}

	kds.mu.Lock()
	defer kds.mu.Unlock()

	if kds.ReverseIndexStore == nil {
		return ErrNilHasher
	}
	for _, item := range items {
		if _, _, err := kds.insertItemLocked(item); err != nil {
			return err
		}
	}
	return nil
}
