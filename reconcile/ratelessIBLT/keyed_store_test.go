package ratelessIBLT

import (
	"crypto/sha256"
	"encoding/binary"
	"testing"

	"github.com/eika123/ifrit/digestmaps"
	"github.com/eika123/ifrit/reconcile"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testKeyedHasher(item digestmaps.Item[string, string]) digestmaps.DigestSymbol {
	h := sha256.New()
	_, _ = h.Write([]byte(item.Key))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(item.Value))
	sum := h.Sum(nil)
	return digestmaps.DigestSymbol(binary.BigEndian.Uint64(sum[:8]))
}

func TestKeyedReconcilableStore_InterfaceLookupSketchAndCopy(t *testing.T) {
	store, err := NewKeyedReconcilableStore[string, string](testKeyedHasher, 64)
	require.NoError(t, err)

	// Compile-time / runtime interface checks: satisfies both reconcile.Store and KeyedReverseIndexStore.
	var _ reconcile.Store[digestmaps.Item[string, string]] = store
	var _ digestmaps.KeyedReverseIndexStore[string, string, digestmaps.DigestSymbol] = store

	item1 := digestmaps.Item[string, string]{Key: "a", Value: "v1"}
	item2 := digestmaps.Item[string, string]{Key: "a", Value: "v2"}
	_, err = store.InsertBatch(item1, item2)
	require.NoError(t, err)

	assert.True(t, store.ContainsKey("a"))
	got, ok, err := store.GetByKey("a")
	require.NoError(t, err)
	require.True(t, ok)
	assert.ElementsMatch(t, []digestmaps.Item[string, string]{item1, item2}, got)
	assert.NotNil(t, store.SnapshotSketch())
	assert.NotNil(t, store.Negotiator())

	// Copy preserves keyed interface and independent sketch/index state.
	cpAny, err := store.Copy()
	require.NoError(t, err)
	cp, ok := cpAny.(*KeyedReconcilableStore[string, string])
	require.True(t, ok)
	assert.Equal(t, store.Fingerprint(), cp.Fingerprint())

	_, _, err = store.Insert(digestmaps.Item[string, string]{Key: "b", Value: "v3"})
	require.NoError(t, err)
	assert.False(t, cp.ContainsKey("b"))
	cpGot, ok, err := cp.GetByKey("a")
	require.NoError(t, err)
	require.True(t, ok)
	assert.ElementsMatch(t, []digestmaps.Item[string, string]{item1, item2}, cpGot)
}

type mockStagedStringStore struct {
	digestmaps.ReverseIndexStore[string, digestmaps.DigestSymbol]
	staged map[string]string
}

func (m *mockStagedStringStore) PromoteStagedBatch(keys []string) ([]digestmaps.DigestSymbol, error) {
	var added []digestmaps.DigestSymbol
	for _, k := range keys {
		val, ok := m.staged[k]
		if !ok {
			continue
		}
		delete(m.staged, k)
		sym, inserted, err := m.Insert(val)
		if err != nil {
			return nil, err
		}
		if inserted {
			added = append(added, sym)
		}
	}
	return added, nil
}

func TestPromoteStaged_SuccessAndErrors(t *testing.T) {
	// 1. Nil store returns an explicit error.
	_, err := PromoteStaged[string, string](nil, []string{"k1"})
	require.Error(t, err)

	// 2. Store without stagedBatchPromoter returns an explicit error.
	plainBase, err := digestmaps.NewDigestSet(digestmaps.MustDefaultHasher[string]())
	require.NoError(t, err)
	plainStore, err := WrapStore(plainBase, 64)
	require.NoError(t, err)
	_, err = PromoteStaged(plainStore, []string{"k1"})
	require.Error(t, err)

	// 3. Staged promotion updates both underlying store and incremental RIBLT sketch atomically.
	base, err := digestmaps.NewDigestSet(digestmaps.MustDefaultHasher[string]())
	require.NoError(t, err)
	stagedBase := &mockStagedStringStore{
		ReverseIndexStore: base,
		staged:            map[string]string{"k1": "val-1", "k2": "val-2"},
	}
	store, err := WrapStore(stagedBase, 64)
	require.NoError(t, err)

	syms, err := PromoteStaged(store, []string{"k1", "k2", "missing"})
	require.NoError(t, err)
	require.Len(t, syms, 2)
	assert.Equal(t, 2, store.Size())

	refBase, err := digestmaps.NewDigestSet(digestmaps.MustDefaultHasher[string]())
	require.NoError(t, err)
	refStore, err := WrapStore(refBase, 64)
	require.NoError(t, err)
	_, err = refStore.InsertBatch("val-1", "val-2")
	require.NoError(t, err)

	assert.Equal(t, refStore.Fingerprint(), store.Fingerprint())
	assert.Equal(t, refStore.SnapshotSketch(), store.SnapshotSketch())
}
