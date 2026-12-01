package digestmaps

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"hash/fnv"

	"github.com/dchest/siphash"
)

// DigestSize is the byte length of full cryptographic content digests (currently SHA-256).
// Centralizing DigestSize and SumDigest here allows upgrading the underlying hash
// function (e.g. SHA-512) in a single place.
const DigestSize = sha256.Size

// Digest is a fixed-size cryptographic digest used for content-addressed items and manifests.
type Digest [DigestSize]byte

// NewDigestHash returns a streaming hash.Hash producing DigestSize-byte digests.
func NewDigestHash() hash.Hash {
	return sha256.New()
}

// SumDigest computes the Digest of data.
func SumDigest(data []byte) Digest {
	return Digest(sha256.Sum256(data))
}

// DigestFromBytes converts a raw byte slice of length DigestSize into a Digest.
func DigestFromBytes(b []byte) (Digest, bool) {
	var d Digest
	if len(b) != DigestSize {
		return d, false
	}
	copy(d[:], b)
	return d, true
}

// Symbol truncates the Digest's leading DigestSymbolSize bytes into a 64-bit DigestSymbol.
func (d Digest) Symbol() DigestSymbol {
	return DigestSymbol(binary.BigEndian.Uint64(d[:DigestSymbolSize]))
}

// Hasher computes a deterministic, cross-platform digest for an element.
type Hasher[T any, S Symbol[S]] func(item T) S

var ErrUnhashableType = errors.New("type cannot be deterministically hashed")

// DefaultHasher returns a deterministic 64-bit hasher for type T after validating at factory time
// that T satisfies an explicit deterministic identity contract:
//   - If T is []byte or *[]byte, it returns a zero-allocation SHA-256 hasher truncated to 64-bit BigEndian.
//   - If T is string, it returns an FNV-1a hasher.
//   - If T implements DigestSymbol, it returns an identity hasher.
//   - If T implements Digest() uint64/DigestSymbol, it invokes that method directly.
//   - If T implements CryptographicIdentity() []byte/string, it computes a SHA-256 digest truncated to 64-bit BigEndian.
//   - If T implements ID() string, it computes an FNV-1a hash of the ID.
//
// If T does not satisfy any of these deterministic contracts, an error wrapping ErrUnhashableType is returned.
// Arbitrary structs must explicitly implement an identity contract (such as CryptographicIdentity() []byte
// or ID() string) or supply a custom Hasher to NewDigestSet.
func DefaultHasher[T any]() (Hasher[T, DigestSymbol], error) {
	var zero T

	// 1. Concrete primitive/fast-path types
	switch any(zero).(type) {
	case []byte:
		return func(item T) DigestSymbol {
			return SumDigest(any(item).([]byte)).Symbol()
		}, nil
	case *[]byte:
		return func(item T) DigestSymbol {
			bPtr := any(item).(*[]byte)
			if bPtr == nil {
				return 0
			}
			return SumDigest(*bPtr).Symbol()
		}, nil
	case string:
		return func(item T) DigestSymbol {
			s := any(item).(string)
			h := fnv.New64a()
			_, _ = h.Write([]byte(s))
			return DigestSymbol(h.Sum64())
		}, nil
	case DigestSymbol:
		return func(item T) DigestSymbol {
			return any(item).(DigestSymbol)
		}, nil
	}

	// 2. Custom interfaces implemented by T
	if _, ok := any(zero).(DigestSymbol); ok {
		return func(item T) DigestSymbol {
			return any(item).(DigestSymbol)
		}, nil
	}
	if _, ok := any(zero).(interface{ Digest() uint64 }); ok {
		return func(item T) DigestSymbol {
			if d, ok := any(item).(interface{ Digest() uint64 }); ok {
				return DigestSymbol(d.Digest())
			}
			return 0
		}, nil
	}
	if _, ok := any(zero).(interface{ Digest() DigestSymbol }); ok {
		return func(item T) DigestSymbol {
			if d, ok := any(item).(interface{ Digest() DigestSymbol }); ok {
				return d.Digest()
			}
			return 0
		}, nil
	}
	if _, ok := any(zero).(interface{ CryptographicIdentity() []byte }); ok {
		return func(item T) DigestSymbol {
			if c, ok := any(item).(interface{ CryptographicIdentity() []byte }); ok {
				return SumDigest(c.CryptographicIdentity()).Symbol()
			}
			return 0
		}, nil
	}
	if _, ok := any(zero).(interface{ CryptographicIdentity() string }); ok {
		return func(item T) DigestSymbol {
			if c, ok := any(item).(interface{ CryptographicIdentity() string }); ok {
				return SumDigest([]byte(c.CryptographicIdentity())).Symbol()
			}
			return 0
		}, nil
	}
	if _, ok := any(zero).(interface{ ID() string }); ok {
		return func(item T) DigestSymbol {
			if id, ok := any(item).(interface{ ID() string }); ok {
				h := fnv.New64a()
				_, _ = h.Write([]byte(id.ID()))
				return DigestSymbol(h.Sum64())
			}
			return 0
		}, nil
	}

	return nil, fmt.Errorf("%w: type %T does not implement CryptographicIdentity, Digest(), ID(), nor is it a native []byte or string", ErrUnhashableType, zero)
}

// MustDefaultHasher returns DefaultHasher[T]() or panics if T is not deterministically hashable.
// Intended for package initialization or tests with statically known types.
func MustDefaultHasher[T any]() Hasher[T, DigestSymbol] {
	h, err := DefaultHasher[T]()
	if err != nil {
		panic(err)
	}
	return h
}

// CollectionHasher returns a deterministic, non-linear 64-bit Hasher for collections
// or version vectors whose items implement Fingerprinter[DigestSymbol].
//
// It derives a digest from the collection's cumulative fingerprint using SipHash with
// dedicated domain separation keys ("COLL", "VV01" -> 0x434f4c4c, 0x56563031).
// This guarantees that:
//  1. Nested collections do not cancel out with underlying leaf elements (H(x) ^ H(col(x, y)) != H(y)).
//  2. Empty collections (fingerprint 0) map to a deterministic, non-zero digest.
//  3. Platform endianness conversions are handled automatically and consistently.
func CollectionHasher[C Fingerprinter[DigestSymbol]]() Hasher[C, DigestSymbol] {
	return func(col C) DigestSymbol {
		var buf [DigestSymbolSize]byte
		binary.LittleEndian.PutUint64(buf[:], uint64(col.Fingerprint()))
		return DigestSymbol(siphash.Hash(0x434f4c4c, 0x56563031, buf[:]))
	}
}

// CryptographicCollectionHasher returns a collision-resistant Hasher for collections
// in adversarial settings. It applies the package's cryptographic digest hash over an
// optional domain string and the collection's cumulative fingerprint, truncating to
// DigestSymbolSize-byte BigEndian.
//
// Like CollectionHasher, this ensures domain separation between collections and leaf items
// and maps empty collections to a deterministic non-zero digest.
func CryptographicCollectionHasher[C Fingerprinter[DigestSymbol]](domain string) Hasher[C, DigestSymbol] {
	prefix := []byte(domain)
	return func(col C) DigestSymbol {
		h := NewDigestHash()
		if len(prefix) > 0 {
			_, _ = h.Write(prefix)
		}
		var buf [DigestSymbolSize]byte
		binary.BigEndian.PutUint64(buf[:], uint64(col.Fingerprint()))
		_, _ = h.Write(buf[:])
		sum := h.Sum(nil)
		return DigestSymbol(binary.BigEndian.Uint64(sum[:DigestSymbolSize]))
	}
}
