package digestmaps

import (
	"encoding/binary"
	"errors"
	"io"
	"unsafe"

	"github.com/dchest/siphash"
	"github.com/yangl1996/riblt"
)

// ErrStopIteration may be returned by a ReverseIndexStore.ForEach callback to
// terminate iteration early without reporting an error.
var ErrStopIteration = errors.New("digestmaps: stop iteration")

// Symbol defines the operations required for a digest symbol in set reconciliation.
type Symbol[S any] interface {
	comparable
	riblt.Symbol[S] // XOR(other S) S and Hash() uint64
}

// DigestSymbol represents a concrete 64-bit digest symbol satisfying Symbol[DigestSymbol].
type DigestSymbol uint64

// DigestSymbolSize is the wire size in bytes of a DigestSymbol.
const DigestSymbolSize = int(unsafe.Sizeof(DigestSymbol(0)))

// CryptographicIdentity represents elements that supply a canonical byte or string
// representation intended for cryptographic hashing (e.g., SHA-256) rather than FNV-1a.
type CryptographicIdentity interface {
	CryptographicIdentity() []byte
}

// Fingerprinter represents any collection or container that exposes a cumulative commutative fingerprint.
type Fingerprinter[S Symbol[S]] interface {
	Fingerprint() S
}

// XOR implements riblt.Symbol[DigestSymbol].
func (d DigestSymbol) XOR(other DigestSymbol) DigestSymbol {
	return d ^ other
}

// Hash implements riblt.Symbol[DigestSymbol] (must be non-homomorphic to XOR).
func (d DigestSymbol) Hash() uint64 {
	buf := [8]byte{}
	binary.LittleEndian.PutUint64(buf[:], uint64(d))
	return siphash.Hash(50683, 19283, buf[:])
}

// AsDigestSymbols casts a []uint64 slice to []DigestSymbol with zero allocations.
// Safe because DigestSymbol is defined with underlying type uint64 (identical size, alignment, and GC layout).
func AsDigestSymbols(in []uint64) []DigestSymbol {
	if len(in) == 0 {
		return nil
	}
	return unsafe.Slice((*DigestSymbol)(unsafe.Pointer(unsafe.SliceData(in))), len(in))
}

// AsUint64Slice casts a []DigestSymbol slice to []uint64 with zero allocations.
func AsUint64Slice(in []DigestSymbol) []uint64 {
	if len(in) == 0 {
		return nil
	}
	return unsafe.Slice((*uint64)(unsafe.Pointer(unsafe.SliceData(in))), len(in))
}

// ReverseIndexStore defines the standard contract that all data stores must comply with
// in order to participate in set reconciliation. It provides set operations,
// deterministic 64-bit fingerprinting, O(1) reverse lookup by digest, and streaming
// iteration suitable for both in-memory and disk-backed stores.
type ReverseIndexStore[T any, S Symbol[S]] interface {
	io.Closer

	// Insert adds an element to the store and returns its digest symbol, whether it was newly inserted,
	// and any storage error encountered. On error, neither the digest index nor Fingerprint is mutated.
	Insert(elem T) (digest S, newlyAdded bool, err error)

	// InsertBatch adds multiple elements to the store and returns the count of newly added elements
	// and any storage error encountered.
	InsertBatch(elems ...T) (added int, err error)

	// Digest returns the deterministic digest symbol for an element according to the store's configured hasher.
	Digest(elem T) S

	// Contains retrieves the stored element matching elem's digest.
	// Returns the stored element and true if found, or zero value and false otherwise.
	// Returning (T, bool, error) enables callers to verify full field equality and guard against hash collisions.
	Contains(elem T) (stored T, found bool, err error)

	// ContainsDigest returns true if an element with the given digest exists in the store.
	ContainsDigest(digest S) bool

	// GetByDigest retrieves an element by its digest.
	GetByDigest(digest S) (elem T, found bool, err error)

	// GetByDigests retrieves multiple elements by their digests in a single operation.
	// Returns a slice containing all found elements and true if all requested digests were present in the store,
	// or false if one or more digests were missing.
	GetByDigests(digests []S) (elems []T, found bool, err error)

	// DigestsCopy returns a newly allocated slice containing a snapshot of all digests currently in the store.
	DigestsCopy() ([]S, error)

	// Fingerprint returns the commutative XOR sum of all element digests in the store.
	Fingerprint() S

	// Size returns the total number of elements in the store.
	Size() int

	// Empty returns true if the store contains no elements.
	Empty() bool

	// ForEach invokes fn for every element currently in the store.
	// Returning ErrStopIteration stops iteration early and causes ForEach to return nil;
	// any other non-nil error stops iteration and is returned to the caller.
	ForEach(fn func(elem T) error) error
}

// CloneableStore is optionally implemented by in-memory stores that support deep cloning.
// Disk-backed stores intentionally omit this interface because cloning multi-GB storage is unsafe.
type CloneableStore[T any, S Symbol[S]] interface {
	Copy() (ReverseIndexStore[T, S], error)
}

// Collect materializes all elements of store into a newly allocated slice via ForEach.
// Intended for small/in-memory stores (such as control-plane views and tests); avoid on multi-GB stores.
func Collect[T any, S Symbol[S]](store ReverseIndexStore[T, S]) ([]T, error) {
	if store == nil {
		return nil, nil
	}
	elems := make([]T, 0, store.Size())
	err := store.ForEach(func(elem T) error {
		elems = append(elems, elem)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return elems, nil
}

// Item pairs a comparable lookup key K with an arbitrary value T for use in a KeyedReverseIndexStore.
type Item[K comparable, T any] struct {
	Key   K
	Value T
}

// KeyedReverseIndexStore extends ReverseIndexStore with lookup by key K.
// Because concurrent writes on different replicas may produce distinct items with the same key,
// GetByKey returns all stored sibling items associated with key.
type KeyedReverseIndexStore[K comparable, T any, S Symbol[S]] interface {
	ReverseIndexStore[Item[K, T], S]

	// GetByKey retrieves all items currently stored under key.
	// Returns the matching items and true if at least one item exists for key, or nil and false otherwise.
	GetByKey(key K) ([]Item[K, T], bool, error)

	// ContainsKey reports whether at least one item with key exists in the store.
	ContainsKey(key K) bool
}

// MutableReverseIndexStore extends ReverseIndexStore with element removal operations
// for locally mutable stores (such as live peer membership) or future epoch compaction.
type MutableReverseIndexStore[T any, S Symbol[S]] interface {
	ReverseIndexStore[T, S]

	// Remove removes an element from the store. Returns true if present and removed.
	Remove(elem T) (bool, error)

	// RemoveByDigest removes an element by its digest. Returns true if present and removed.
	RemoveByDigest(digest S) (bool, error)
}

// ZeroCopyStagedStore is optionally implemented by backing stores that persist
// uncommitted items on disk and promote them metadata-only into committed storage by FullDigest.
type ZeroCopyStagedStore[FullDigest comparable] interface {
	PromoteStaged(fullDigests []FullDigest) ([]DigestSymbol, error)
}

// VersionedItem wraps an arbitrary value T with a monotonically ordered uint64 version.
type VersionedItem[T any] struct {
	Item    T
	Version uint64
}

// ItemHasher computes the combined digest symbol of the item and its version.
type ItemHasher[T any, S Symbol[S]] func(item VersionedItem[T]) S

// KeyExtractor extracts the identity key from an item (excluding the version number).
type KeyExtractor[T any, K comparable] func(item T) K

// VersionVector defines the common query and fingerprinting contract for any version vector.
// Key type K is decoupled from Symbol type S, allowing arbitrary comparable identity keys (e.g. string, struct).
type VersionVector[K comparable, T any, S Symbol[S]] interface {
	GetOne(key K) (item VersionedItem[T], found bool)

	GetMany(keys []K) (items []VersionedItem[T])

	// ContainsKey reports whether an entry for key exists.
	ContainsKey(key K) bool

	// ContainsKeyVersion reports whether an entry for key exists with the specified version.
	ContainsKeyVersion(key K, version uint64) bool

	// Fingerprint returns the current cumulative XOR fingerprint in O(1).
	Fingerprint() S

	// Epoch returns the monotonically increasing mutation counter for the entire vector.
	Epoch() uint64

	// Size returns the count of active identity slots.
	Size() int

	// Empty reports whether the version vector contains no items.
	Empty() bool

	// Elements returns all current items as a slice.
	Elements() []VersionedItem[T]

	// Versions returns a map of all keys and their latest version numbers.
	Versions() map[K]uint64

	// DigestsCopy returns a slice of all digests currently contributing to the fingerprint.
	DigestsCopy() []S
}

// VersionVectorImmutable defines the generic interface for an immutable version vector
// with incremental 64-bit commutative XOR fingerprinting.
// Key type K is decoupled from Symbol type S, allowing arbitrary comparable identity keys (e.g. string, struct).
// Any mutation returns a completely new VersionVectorImmutable instance.
type VersionVectorImmutable[K comparable, T any, S Symbol[S]] interface {
	VersionVector[K, T, S]

	// AddItem applies an item with a given version number.
	// Returns a new VersionVectorImmutable and true if the item was added or upgraded (new version > current version).
	// Returns the unmodified instance and false if an existing entry has an equal or newer version.
	AddItem(item VersionedItem[T]) (VersionVectorImmutable[K, T, S], bool)

	// AddItemBumpVersion inserts or updates item, automatically bumping its version to
	// max(item.Version, curr.Version+1) when the key already exists.
	// If the key exists with curr.Version >= item.Version and equal != nil && equal(curr.Item, item.Item),
	// it is a no-op and returns (unmodified instance, false).
	AddItemBumpVersion(item VersionedItem[T], equal func(a, b T) bool) (VersionVectorImmutable[K, T, S], bool)

	// Remove evicts an item by key, subtracting its digest from the fingerprint.
	// Returns a new VersionVectorImmutable and true if present; otherwise returns unmodified instance and false.
	Remove(key K) (VersionVectorImmutable[K, T, S], bool)

	RemoveVersion(key K, version uint64) (VersionVectorImmutable[K, T, S], bool)
}

// VersionVectorMutable defines the generic interface for an identity-keyed version vector
// with monotonically increasing versions and incremental 64-bit commutative XOR fingerprinting.
// Key type K is decoupled from Symbol type S, allowing arbitrary comparable identity keys (e.g. string, struct).
// Importantly, when running e.g GetOne, GetMany, Elements or Remove, one must check
// the version of the item returned as the hash does not include the version.
type VersionVectorMutable[K comparable, T any, S Symbol[S]] interface {
	VersionVector[K, T, S]

	// AddItem applies an item with a given version number.
	// Returns true if the item was added or upgraded (new version > current version).
	// Returns false if an existing entry has an equal or newer version.
	AddItem(item VersionedItem[T]) (*VersionedItem[T], bool)

	// Remove evicts an item by key, subtracting its digest from the fingerprint.
	// Returns true if an item was present and removed.
	Remove(key K) (VersionedItem[T], bool)

	RemoveVersion(key K, version uint64) bool

	// Clear removes all entries and resets the fingerprint to zero.
	Clear()
}
