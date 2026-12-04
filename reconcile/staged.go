package reconcile

import (
	"errors"

	"github.com/eika123/ifrit/digestmaps"
)

// SupportsStagedPromotion reports whether store (or the backing store underneath any
// UnwrappableStore wrappers) implements digestmaps.ZeroCopyStagedStore[FullDigest].
func SupportsStagedPromotion[FullDigest comparable, T any](store digestmaps.ReverseIndexStore[T, digestmaps.DigestSymbol]) bool {
	cur := store
	for cur != nil {
		if _, ok := cur.(digestmaps.ZeroCopyStagedStore[FullDigest]); ok {
			return true
		}
		u, ok := cur.(UnwrappableStore[T])
		if !ok {
			return false
		}
		cur = u.Unwrap()
	}
	return false
}

// PromoteStaged atomically promotes previously staged items by FullDigest through store
// without coupling the caller to any specific reconciliation protocol. Protocol wrappers
// implementing StagedPromotionCoordinator hold their write lock across promotion and
// fold newly committed symbols into protocol state (e.g., an incremental IBLT sketch).
func PromoteStaged[FullDigest comparable, T any](
	store digestmaps.ReverseIndexStore[T, digestmaps.DigestSymbol],
	fullDigests []FullDigest,
) ([]digestmaps.DigestSymbol, error) {
	if store == nil {
		return nil, ErrMissingStore
	}
	if coord, ok := store.(StagedPromotionCoordinator[T]); ok {
		return coord.RunStagedPromotion(func(base digestmaps.ReverseIndexStore[T, digestmaps.DigestSymbol]) ([]digestmaps.DigestSymbol, error) {
			return promoteOnBase(base, fullDigests)
		})
	}
	if u, ok := store.(UnwrappableStore[T]); ok {
		return PromoteStaged(u.Unwrap(), fullDigests)
	}
	return promoteOnBase(store, fullDigests)
}

func promoteOnBase[FullDigest comparable, T any](
	base digestmaps.ReverseIndexStore[T, digestmaps.DigestSymbol],
	fullDigests []FullDigest,
) ([]digestmaps.DigestSymbol, error) {
	staged, ok := base.(digestmaps.ZeroCopyStagedStore[FullDigest])
	if !ok {
		return nil, errors.New("reconcile: store does not support zero-copy staged promotion")
	}
	return staged.PromoteStaged(fullDigests)
}
