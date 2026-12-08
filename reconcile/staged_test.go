package reconcile_test

import (
	"testing"

	"github.com/eika123/ifrit/digestmaps"
	"github.com/eika123/ifrit/reconcile"
	"github.com/eika123/ifrit/reconcile/naive"
	"github.com/eika123/ifrit/reconcile/ratelessIBLT"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type stagedTestStore struct {
	digestmaps.ReverseIndexStore[string, digestmaps.DigestSymbol]
	staged map[string]string
}

func (s *stagedTestStore) PromoteStaged(keys []string) ([]digestmaps.DigestSymbol, error) {
	var added []digestmaps.DigestSymbol
	for _, k := range keys {
		val, ok := s.staged[k]
		if !ok {
			continue
		}
		delete(s.staged, k)
		sym, inserted, err := s.Insert(val)
		if err != nil {
			return nil, err
		}
		if inserted {
			added = append(added, sym)
		}
	}
	return added, nil
}

func TestStagedPromotion_ProtocolAgnosticAndCapabilitySignaling(t *testing.T) {
	// 1. Nil and plain in-memory stores signal SupportsStagedPromotion == false cleanly.
	assert.False(t, reconcile.SupportsStagedPromotion[string, string](nil))
	_, err := reconcile.PromoteStaged[string, string](nil, []string{"k1"})
	require.ErrorIs(t, err, reconcile.ErrMissingStore)

	plainBase, err := digestmaps.NewDigestSet(digestmaps.MustDefaultHasher[string]())
	require.NoError(t, err)
	assert.False(t, reconcile.SupportsStagedPromotion[string](plainBase))

	plainRIBLT, err := ratelessIBLT.WrapStore(plainBase, 64)
	require.NoError(t, err)
	assert.False(t, reconcile.SupportsStagedPromotion[string](plainRIBLT))
	_, err = reconcile.PromoteStaged(plainRIBLT, []string{"k1"})
	require.Error(t, err)

	plainNaive := naive.WrapStore(plainBase)
	assert.False(t, reconcile.SupportsStagedPromotion[string](plainNaive))
	_, err = reconcile.PromoteStaged(plainNaive, []string{"k1"})
	require.Error(t, err)

	// 2. Both ratelessIBLT and naive wrappers preserve capability signaling, atomic promotion,
	//    and StoreReconcilerEngine.Store() access cleanly.
	protocols := []struct {
		name string
		wrap func(digestmaps.ReverseIndexStore[string, digestmaps.DigestSymbol]) (reconcile.Store[string], error)
	}{
		{
			name: "ratelessIBLT",
			wrap: func(base digestmaps.ReverseIndexStore[string, digestmaps.DigestSymbol]) (reconcile.Store[string], error) {
				return ratelessIBLT.WrapStore(base, 64)
			},
		},
		{
			name: "naive",
			wrap: func(base digestmaps.ReverseIndexStore[string, digestmaps.DigestSymbol]) (reconcile.Store[string], error) {
				return naive.WrapStore(base), nil
			},
		},
		{
			name: "unwrapped",
			wrap: func(base digestmaps.ReverseIndexStore[string, digestmaps.DigestSymbol]) (reconcile.Store[string], error) {
				// Wrap via naive outside StoreReconcilerEngine test, or return raw base for direct test:
				return nil, nil
			},
		},
	}

	refBase, err := digestmaps.NewDigestSet(digestmaps.MustDefaultHasher[string]())
	require.NoError(t, err)
	refRIBLT, err := ratelessIBLT.WrapStore(refBase, 64)
	require.NoError(t, err)
	_, err = refRIBLT.InsertBatch("val-1", "val-2")
	require.NoError(t, err)

	for _, tc := range protocols {
		t.Run(tc.name, func(t *testing.T) {
			base, err := digestmaps.NewDigestSet(digestmaps.MustDefaultHasher[string]())
			require.NoError(t, err)
			staged := &stagedTestStore{
				ReverseIndexStore: base,
				staged:            map[string]string{"k1": "val-1", "k2": "val-2"},
			}

			var store digestmaps.ReverseIndexStore[string, digestmaps.DigestSymbol]
			var neg reconcile.Negotiator = naive.NewNegotiator()
			if tc.name == "unwrapped" {
				store = staged
			} else {
				wrapped, wrapErr := tc.wrap(staged)
				require.NoError(t, wrapErr)
				store = wrapped
				neg = wrapped.Negotiator()
			}

			eng, err := reconcile.NewStoreReconcilerEngine(store, reconcile.Config[string]{
				Negotiator: neg,
				Codec:      reconcile.DefaultItemCodec[string](),
				Detector:   reconcile.AcceptAll[string](),
				Applier:    reconcile.NoopApplier[string],
			})
			require.NoError(t, err)

			assert.True(t, reconcile.SupportsStagedPromotion[string](eng.Store()))
			syms, err := reconcile.PromoteStaged(eng.Store(), []string{"k1", "k2", "missing"})
			require.NoError(t, err)
			require.Len(t, syms, 2)
			assert.Equal(t, 2, store.Size())
			assert.Equal(t, refRIBLT.Fingerprint(), store.Fingerprint())

			if rs, ok := store.(*ratelessIBLT.ReconcilableStore[string]); ok {
				assert.Equal(t, refRIBLT.SnapshotSketch(), rs.SnapshotSketch())
			}
		})
	}
}
