package reconcile

import (
	"errors"

	"github.com/eika123/ifrit/digestmaps"
)

// SupportsStagedPromotion reports whether store (or the backing store underneath any
// UnwrappableStore wrappers) implements digestmaps.StagedKeyStore[K].
func SupportsStagedPromotion[K comparable, T any](store digestmaps.ReverseIndexStore[T, digestmaps.DigestSymbol]) bool {
	cur := store
	for cur != nil {
		if _, ok := cur.(digestmaps.StagedKeyStore[K]); ok {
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

// PromoteStaged atomically promotes previously staged keys through store without
// coupling the caller to any specific reconciliation protocol. Protocol wrappers
// implementing StagedPromotionCoordinator hold their write lock across promotion and
// fold newly committed symbols into protocol state (e.g., an incremental IBLT sketch).
func PromoteStaged[K comparable, T any](
	store digestmaps.ReverseIndexStore[T, digestmaps.DigestSymbol],
	keys []K,
) ([]digestmaps.DigestSymbol, error) {
	if store == nil {
		return nil, ErrMissingStore
	}
	if coord, ok := store.(StagedPromotionCoordinator[T]); ok {
		return coord.RunStagedPromotion(func(base digestmaps.ReverseIndexStore[T, digestmaps.DigestSymbol]) ([]digestmaps.DigestSymbol, error) {
			return promoteOnBase[K, T](base, keys)
		})
	}
	if u, ok := store.(UnwrappableStore[T]); ok {
		return PromoteStaged[K, T](u.Unwrap(), keys)
	}
	return promoteOnBase[K, T](store, keys)
}

func promoteOnBase[K comparable, T any](
	base digestmaps.ReverseIndexStore[T, digestmaps.DigestSymbol],
	keys []K,
) ([]digestmaps.DigestSymbol, error) {
	staged, ok := base.(digestmaps.StagedKeyStore[K])
	if !ok {
		return nil, errors.New("reconcile: store does not support staged key promotion")
	}
	return staged.PromoteStagedBatch(keys)
}
