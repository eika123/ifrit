package pebblekv_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/eika123/ifrit/digestmaps"
	"github.com/eika123/ifrit/digestmaps/pebblekv"
	"github.com/eika123/ifrit/reconcile"
	"github.com/eika123/ifrit/reconcile/ratelessIBLT"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

type stringCodec struct{}

func (stringCodec) Encode(s string) ([]byte, error) { return []byte(s), nil }
func (stringCodec) Decode(b []byte) (string, error) { return string(b), nil }

type keyedItem struct {
	Key  [32]byte
	Data []byte
}

type keyedItemCodec struct{}

func (keyedItemCodec) Encode(item keyedItem) ([]byte, error) {
	buf := make([]byte, 32+len(item.Data))
	copy(buf[:32], item.Key[:])
	copy(buf[32:], item.Data)
	return buf, nil
}

func (keyedItemCodec) Decode(b []byte) (keyedItem, error) {
	if len(b) < 32 {
		return keyedItem{}, fmt.Errorf("short keyedItem: %d bytes", len(b))
	}
	var item keyedItem
	copy(item.Key[:], b[:32])
	item.Data = append([]byte(nil), b[32:]...)
	return item, nil
}

func keyedItemHasher(item keyedItem) digestmaps.DigestSymbol {
	return digestmaps.DigestSymbol(binary.BigEndian.Uint64(item.Key[:8]))
}

func TestEngine_CRUD_Batch_Scan_DeleteRange_Reopen(t *testing.T) {
	dir := t.TempDir()
	eng, err := pebblekv.Open(pebblekv.Config{Dir: dir})
	require.NoError(t, err)

	// Missing key returns found=false, err=nil
	val, found, err := eng.Get([]byte("missing"))
	require.NoError(t, err)
	assert.False(t, found)
	assert.Nil(t, val)

	// Set & Get (both sync=false and sync=true)
	require.NoError(t, eng.Set([]byte("a/1"), []byte("one"), false))
	require.NoError(t, eng.Set([]byte("a/2"), []byte("two"), true))
	require.NoError(t, eng.Set([]byte("b/1"), []byte("beta"), false))

	val, found, err = eng.Get([]byte("a/2"))
	require.NoError(t, err)
	assert.True(t, found)
	assert.Equal(t, []byte("two"), val)

	// Returned slice must be owned by caller (mutating it must not mutate DB)
	val[0] = 'X'
	val2, found, err := eng.Get([]byte("a/2"))
	require.NoError(t, err)
	assert.True(t, found)
	assert.Equal(t, []byte("two"), val2)

	// ApplyBatch (atomic Set + Delete)
	require.NoError(t, eng.ApplyBatch([]digestmaps.BatchOp{
		{Kind: digestmaps.BatchSet, Key: []byte("a/3"), Value: []byte("three")},
		{Kind: digestmaps.BatchDelete, Key: []byte("a/1")},
	}, true))

	_, found, err = eng.Get([]byte("a/1"))
	require.NoError(t, err)
	assert.False(t, found)

	// ScanKeys with prefix "a/"
	var keys []string
	require.NoError(t, eng.ScanKeys([]byte("a/"), func(k []byte) error {
		keys = append(keys, string(k))
		return nil
	}))
	assert.Equal(t, []string{"a/2", "a/3"}, keys)

	// ScanKeys early stop via ErrStopIteration
	var stopped []string
	require.NoError(t, eng.ScanKeys([]byte("a/"), func(k []byte) error {
		stopped = append(stopped, string(k))
		return digestmaps.ErrStopIteration
	}))
	assert.Equal(t, []string{"a/2"}, stopped)

	// ScanPrefix
	pairs := make(map[string]string)
	require.NoError(t, eng.ScanPrefix([]byte("a/"), func(k, v []byte) error {
		pairs[string(k)] = string(v)
		return nil
	}))
	assert.Equal(t, map[string]string{"a/2": "two", "a/3": "three"}, pairs)

	// DeleteRange [a/0, a/9)
	require.NoError(t, eng.DeleteRange([]byte("a/0"), []byte("a/9"), true))
	keys = nil
	require.NoError(t, eng.ScanKeys([]byte("a/"), func(k []byte) error {
		keys = append(keys, string(k))
		return nil
	}))
	assert.Empty(t, keys)

	// b/1 survives DeleteRange and persists across Close + Reopen
	require.NoError(t, eng.Close())

	// Operations on closed engine return ErrStoreClosed
	_, _, err = eng.Get([]byte("b/1"))
	assert.ErrorIs(t, err, digestmaps.ErrStoreClosed)
	assert.ErrorIs(t, eng.Set([]byte("x"), []byte("y"), false), digestmaps.ErrStoreClosed)
	assert.NoError(t, eng.Close()) // idempotent close

	// Reopen
	eng2, err := pebblekv.Open(pebblekv.Config{Dir: dir})
	require.NoError(t, err)
	defer func() { assert.NoError(t, eng2.Close()) }()

	val, found, err = eng2.Get([]byte("b/1"))
	require.NoError(t, err)
	assert.True(t, found)
	assert.Equal(t, []byte("beta"), val)
}

func TestEngine_LargeBlobValueSeparationAndCompact(t *testing.T) {
	dir := t.TempDir()
	eng, err := pebblekv.Open(pebblekv.Config{
		Dir:                    dir,
		ValueSeparationMinSize: 4096,
	})
	require.NoError(t, err)

	const numBlobs = 6
	const blobSize = 1 << 20 // 1 MiB chunks
	payloads := make(map[string][]byte, numBlobs)

	for i := range numBlobs {
		buf := make([]byte, blobSize)
		_, err := rand.Read(buf)
		require.NoError(t, err)
		key := fmt.Sprintf("chunk/%02d", i)
		payloads[key] = buf
		require.NoError(t, eng.Set([]byte(key), buf, false))
	}

	// Flush + compact to materialize SSTables and Pebble v2 blob files (.blog)
	require.NoError(t, eng.Compact())

	// Verify ScanKeys works without reading blob payloads
	var scanned []string
	require.NoError(t, eng.ScanKeys([]byte("chunk/"), func(k []byte) error {
		scanned = append(scanned, string(k))
		return nil
	}))
	assert.Len(t, scanned, numBlobs)

	// Verify .blob files were produced on disk by Pebble v2 value separation
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	var blobCount int
	for _, entry := range entries {
		if filepath.Ext(entry.Name()) == ".blob" {
			blobCount++
		}
	}
	assert.GreaterOrEqual(t, blobCount, 1, "expected Pebble v2 value separation to create at least one .blob file")

	// Close & Reopen and verify byte-for-byte integrity of every 1 MiB blob
	require.NoError(t, eng.Close())

	eng2, err := pebblekv.Open(pebblekv.Config{
		Dir:                    dir,
		ValueSeparationMinSize: 4096,
	})
	require.NoError(t, err)
	defer func() { assert.NoError(t, eng2.Close()) }()

	for k, expected := range payloads {
		got, found, err := eng2.Get([]byte(k))
		require.NoError(t, err)
		require.True(t, found, "missing blob %s after reopen", k)
		assert.True(t, bytes.Equal(expected, got), "blob %s corrupted after reopen", k)
	}
}

func TestKVStore_FullCRUD_Reopen_AndSharedNamespaceIsolation(t *testing.T) {
	dir := t.TempDir()
	eng, err := pebblekv.Open(pebblekv.Config{Dir: dir})
	require.NoError(t, err)

	hasher := digestmaps.MustDefaultHasher[string]()
	namespaces := []string{"certs", "notes", "accs", "services", "service_accs"}
	stores := make(map[string]*digestmaps.KVStore[string], len(namespaces))

	for _, ns := range namespaces {
		s, err := digestmaps.NewKVStore(digestmaps.KVStoreConfig[string]{
			Engine:             eng,
			Namespace:          ns,
			Hasher:             hasher,
			Codec:              stringCodec{},
			SyncMode:           digestmaps.SyncAlways,
			CloseEngineOnClose: false,
		})
		require.NoError(t, err)
		stores[ns] = s
	}

	// Insert distinct items per namespace
	for _, ns := range namespaces {
		for i := range 5 {
			item := fmt.Sprintf("%s-item-%d", ns, i)
			d, added, err := stores[ns].Insert(item)
			require.NoError(t, err)
			assert.True(t, added)
			assert.True(t, stores[ns].ContainsDigest(d))
		}
		assert.Equal(t, 5, stores[ns].Size())
	}

	// Duplicate insert is a no-op
	d0, added, err := stores["certs"].Insert("certs-item-0")
	require.NoError(t, err)
	assert.False(t, added)
	assert.Equal(t, 5, stores["certs"].Size())

	// Delete (CRUD test on KVStore)
	removed, err := stores["certs"].RemoveByDigest(d0)
	require.NoError(t, err)
	assert.True(t, removed)
	assert.False(t, stores["certs"].ContainsDigest(d0))
	assert.Equal(t, 4, stores["certs"].Size())

	// Removing absent digest returns false, nil
	removed, err = stores["certs"].RemoveByDigest(d0)
	require.NoError(t, err)
	assert.False(t, removed)

	// Other namespaces remain untouched
	assert.Equal(t, 5, stores["notes"].Size())

	// ForEach with early stop
	visited := 0
	require.NoError(t, stores["notes"].ForEach(func(s string) error {
		visited++
		if visited == 2 {
			return digestmaps.ErrStopIteration
		}
		return nil
	}))
	assert.Equal(t, 2, visited)

	// Close individual stores (shared engine stays open) then close engine
	for _, ns := range namespaces {
		require.NoError(t, stores[ns].Close())
	}
	require.NoError(t, eng.Close())

	// Reopen shared engine and verify key-only startup index recovery per namespace
	eng2, err := pebblekv.Open(pebblekv.Config{Dir: dir})
	require.NoError(t, err)
	defer func() { assert.NoError(t, eng2.Close()) }()

	for _, ns := range namespaces {
		s, err := digestmaps.NewKVStore(digestmaps.KVStoreConfig[string]{
			Engine:             eng2,
			Namespace:          ns,
			Hasher:             hasher,
			Codec:              stringCodec{},
			SyncMode:           digestmaps.SyncAlways,
			CloseEngineOnClose: false,
		})
		require.NoError(t, err)
		defer func(st *digestmaps.KVStore[string]) { assert.NoError(t, st.Close()) }(s)

		expectedCount := 5
		if ns == "certs" {
			expectedCount = 4
		}
		assert.Equal(t, expectedCount, s.Size(), "namespace %s recovered wrong count", ns)

		elems, err := digestmaps.Collect[string, digestmaps.DigestSymbol](s)
		require.NoError(t, err)
		assert.Len(t, elems, expectedCount)
		if ns == "certs" {
			assert.NotContains(t, elems, "certs-item-0")
		}
	}
}

func TestUniqueKeyedKVStore_AtomicPersistenceAndReopen(t *testing.T) {
	dir := t.TempDir()
	eng, err := pebblekv.Open(pebblekv.Config{Dir: dir})
	require.NoError(t, err)

	makeStore := func(engine digestmaps.KVEngine) *digestmaps.UniqueKeyedKVStore[[32]byte, keyedItem] {
		s, err := digestmaps.NewUniqueKeyedKVStore(digestmaps.UniqueKeyedKVStoreConfig[[32]byte, keyedItem]{
			Engine:       engine,
			Namespace:    "chunks",
			Hasher:       keyedItemHasher,
			KeyExtractor: func(it keyedItem) [32]byte { return it.Key },
			KeyEncode:    func(k [32]byte) []byte { return k[:] },
			KeyDecode: func(b []byte) ([32]byte, error) {
				var k [32]byte
				if len(b) != 32 {
					return k, fmt.Errorf("invalid key length %d", len(b))
				}
				copy(k[:], b)
				return k, nil
			},
			Codec:              keyedItemCodec{},
			SyncMode:           digestmaps.SyncNever,
			CloseEngineOnClose: false,
		})
		require.NoError(t, err)
		return s
	}

	s1 := makeStore(eng)
	items := make([]keyedItem, 10)
	for i := range items {
		data := []byte(fmt.Sprintf("chunk-payload-%03d-%s", i, bytes.Repeat([]byte("A"), 8192)))
		items[i] = keyedItem{
			Key:  sha256.Sum256(data),
			Data: data,
		}
		d, added, err := s1.Insert(items[i])
		require.NoError(t, err)
		assert.True(t, added)
		assert.True(t, s1.ContainsDigest(d))
		assert.True(t, s1.ContainsKey(items[i].Key))
	}

	// Remove one item by digest and verify both primary & secondary index removed
	dDel := keyedItemHasher(items[3])
	removed, err := s1.RemoveByDigest(dDel)
	require.NoError(t, err)
	assert.True(t, removed)
	assert.False(t, s1.ContainsDigest(dDel))
	assert.False(t, s1.ContainsKey(items[3].Key))
	_, ok, err := s1.GetByKey(items[3].Key)
	require.NoError(t, err)
	assert.False(t, ok)

	require.NoError(t, s1.Close())
	require.NoError(t, eng.Close())

	// Reopen and verify O(1) lookup by both digest and full 32B key
	eng2, err := pebblekv.Open(pebblekv.Config{Dir: dir})
	require.NoError(t, err)
	defer func() { assert.NoError(t, eng2.Close()) }()

	s2 := makeStore(eng2)
	defer func() { assert.NoError(t, s2.Close()) }()

	assert.Equal(t, 9, s2.Size())
	assert.False(t, s2.ContainsKey(items[3].Key))

	for i, it := range items {
		if i == 3 {
			continue
		}
		assert.True(t, s2.ContainsKey(it.Key))
		got, found, err := s2.GetByKey(it.Key)
		require.NoError(t, err)
		require.True(t, found)
		assert.Equal(t, it.Data, got.Data)
	}
}

func TestUniqueKeyedKVStore_StagingZeroCopyPromoteAndCrashSweep(t *testing.T) {
	dir := t.TempDir()
	eng, err := pebblekv.Open(pebblekv.Config{Dir: dir})
	require.NoError(t, err)

	makeStore := func(engine digestmaps.KVEngine) *digestmaps.UniqueKeyedKVStore[[32]byte, keyedItem] {
		s, err := digestmaps.NewUniqueKeyedKVStore(digestmaps.UniqueKeyedKVStoreConfig[[32]byte, keyedItem]{
			Engine:       engine,
			Namespace:    "chunks",
			Hasher:       keyedItemHasher,
			KeyExtractor: func(it keyedItem) [32]byte { return it.Key },
			KeyEncode:    func(k [32]byte) []byte { return k[:] },
			KeyDecode: func(b []byte) ([32]byte, error) {
				var k [32]byte
				if len(b) != 32 {
					return k, fmt.Errorf("invalid key length %d", len(b))
				}
				copy(k[:], b)
				return k, nil
			},
			Codec:              keyedItemCodec{},
			SyncMode:           digestmaps.SyncNever,
			CloseEngineOnClose: false,
		})
		require.NoError(t, err)
		return s
	}

	makeItem := func(tag string) keyedItem {
		data := []byte(fmt.Sprintf("%s-%s", tag, bytes.Repeat([]byte("Z"), 2048)))
		return keyedItem{Key: sha256.Sum256(data), Data: data}
	}

	s1 := makeStore(eng)
	staged := []keyedItem{
		makeItem("stage-0"),
		makeItem("stage-1"),
		makeItem("stage-2-delete"),
		makeItem("stage-3-crash-orphan"),
	}

	require.NoError(t, s1.StageBatch(staged...))

	// Staged entries must remain invisible to committed reads, ForEach, Size, and Fingerprint.
	assert.Equal(t, 0, s1.Size())
	assert.Equal(t, digestmaps.DigestSymbol(0), s1.Fingerprint())
	for _, it := range staged {
		assert.False(t, s1.ContainsKey(it.Key))
		_, committed, err := s1.GetByKey(it.Key)
		require.NoError(t, err)
		assert.False(t, committed)

		got, found, err := s1.GetStaged(it.Key)
		require.NoError(t, err)
		require.True(t, found)
		assert.Equal(t, it.Data, got.Data)
	}

	// Insert one normal committed item alongside staged entries.
	baseItem := makeItem("committed-base")
	baseSym, added, err := s1.Insert(baseItem)
	require.NoError(t, err)
	require.True(t, added)

	// Zero-copy promote staged[0] and staged[1] into committed storage.
	promotedSyms, err := s1.PromoteStagedBatch([][32]byte{staged[0].Key, staged[1].Key})
	require.NoError(t, err)
	require.Len(t, promotedSyms, 2)
	assert.Equal(t, 3, s1.Size())
	expectedFP := baseSym.XOR(promotedSyms[0]).XOR(promotedSyms[1])
	assert.Equal(t, expectedFP, s1.Fingerprint())

	// ForEach must yield only committed items (never remaining staged items).
	var visited [][32]byte
	require.NoError(t, s1.ForEach(func(it keyedItem) error {
		visited = append(visited, it.Key)
		return nil
	}))
	assert.ElementsMatch(t, [][32]byte{baseItem.Key, staged[0].Key, staged[1].Key}, visited)

	// Promoted staging leases must be cleared while committed data remains intact.
	for _, k := range [][32]byte{staged[0].Key, staged[1].Key} {
		_, stillStaged, err := s1.GetStaged(k)
		require.NoError(t, err)
		assert.False(t, stillStaged)
	}
	for _, it := range []keyedItem{baseItem, staged[0], staged[1]} {
		got, found, err := s1.GetByKey(it.Key)
		require.NoError(t, err)
		require.True(t, found)
		assert.Equal(t, it.Data, got.Data)
	}

	// Deleting staged[2] and an already-promoted key must remove staged[2] without touching staged[0].
	require.NoError(t, s1.DeleteStagedBatch([][32]byte{staged[2].Key, staged[0].Key}))
	_, stillStaged2, err := s1.GetStaged(staged[2].Key)
	require.NoError(t, err)
	assert.False(t, stillStaged2)
	got0, found0, err := s1.GetByKey(staged[0].Key)
	require.NoError(t, err)
	require.True(t, found0)
	assert.Equal(t, staged[0].Data, got0.Data)

	// Leave staged[3] uncommitted and reopen Pebble (simulating crash recovery).
	require.NoError(t, s1.Close())
	require.NoError(t, eng.Close())

	eng2, err := pebblekv.Open(pebblekv.Config{Dir: dir})
	require.NoError(t, err)
	defer func() { assert.NoError(t, eng2.Close()) }()

	s2 := makeStore(eng2)
	defer func() { assert.NoError(t, s2.Close()) }()

	// Startup must sweep stale staging/ leases and uncommitted digests/, leaving committed state exact.
	var stagingKeys int
	require.NoError(t, eng2.ScanKeys([]byte("chunks/staging/"), func(_ []byte) error {
		stagingKeys++
		return nil
	}))
	assert.Equal(t, 0, stagingKeys)
	_, found3, err := s2.GetStaged(staged[3].Key)
	require.NoError(t, err)
	assert.False(t, found3)
	assert.Equal(t, 3, s2.Size())
	assert.Equal(t, expectedFP, s2.Fingerprint())

	for _, it := range []keyedItem{baseItem, staged[0], staged[1]} {
		got, found, err := s2.GetByKey(it.Key)
		require.NoError(t, err)
		require.True(t, found)
		assert.Equal(t, it.Data, got.Data)
	}
}

func TestPebbleKVStore_RatelessIBLTReconcileEndToEnd(t *testing.T) {
	dirA := t.TempDir()
	dirB := t.TempDir()

	engA, err := pebblekv.Open(pebblekv.Config{Dir: dirA})
	require.NoError(t, err)
	defer func() { assert.NoError(t, engA.Close()) }()

	engB, err := pebblekv.Open(pebblekv.Config{Dir: dirB})
	require.NoError(t, err)
	defer func() { assert.NoError(t, engB.Close()) }()

	hasher := digestmaps.MustDefaultHasher[string]()

	kvA, err := digestmaps.NewKVStore(digestmaps.KVStoreConfig[string]{
		Engine:    engA,
		Namespace: "items",
		Hasher:    hasher,
		Codec:     stringCodec{},
		SyncMode:  digestmaps.SyncNever,
	})
	require.NoError(t, err)
	defer func() { assert.NoError(t, kvA.Close()) }()

	kvB, err := digestmaps.NewKVStore(digestmaps.KVStoreConfig[string]{
		Engine:    engB,
		Namespace: "items",
		Hasher:    hasher,
		Codec:     stringCodec{},
		SyncMode:  digestmaps.SyncNever,
	})
	require.NoError(t, err)
	defer func() { assert.NoError(t, kvB.Close()) }()

	storeA, err := ratelessIBLT.NewRatelessIBLTStore[string, digestmaps.DigestSymbol](kvA, 256)
	require.NoError(t, err)
	storeB, err := ratelessIBLT.NewRatelessIBLTStore[string, digestmaps.DigestSymbol](kvB, 256)
	require.NoError(t, err)

	// Shared items 0..29; A-only 30..44; B-only 45..59
	for i := range 30 {
		item := fmt.Sprintf("shared-%03d", i)
		_, _, err := storeA.Insert(item)
		require.NoError(t, err)
		_, _, err = storeB.Insert(item)
		require.NoError(t, err)
	}
	for i := 30; i < 45; i++ {
		_, _, err := storeA.Insert(fmt.Sprintf("only-a-%03d", i))
		require.NoError(t, err)
	}
	for i := 45; i < 60; i++ {
		_, _, err := storeB.Insert(fmt.Sprintf("only-b-%03d", i))
		require.NoError(t, err)
	}

	applierFor := func(st *ratelessIBLT.Store[string, digestmaps.DigestSymbol]) reconcile.ItemApplier[string] {
		return func(_ context.Context, item string) error {
			_, _, err := st.Insert(item)
			return err
		}
	}

	// Start gRPC loopback server for B
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := grpc.NewServer()
	muxB := reconcile.NewMux()

	engineB, err := reconcile.NewEngine(storeB, reconcile.Config[string]{
		StoreID:    "pebble-test",
		Negotiator: ratelessIBLT.NewNegotiator(),
		Codec:      reconcile.JSONCodec[string]{},
		Detector:   reconcile.AcceptAll[string](),
		Applier:    applierFor(storeB),
		Auth:       reconcile.NoopAuthenticator,
	})
	require.NoError(t, err)
	require.NoError(t, muxB.RegisterStore("pebble-test", engineB))
	muxB.Register(srv)
	go func() {
		if err := srv.Serve(lis); err != nil && !errors.Is(err, grpc.ErrServerStopped) {
			t.Logf("grpc serve: %v", err)
		}
	}()
	t.Cleanup(srv.Stop)

	cc, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = cc.Close() })

	engineA, err := reconcile.NewEngine(storeA, reconcile.Config[string]{
		StoreID:      "pebble-test",
		Negotiator:   ratelessIBLT.NewNegotiator(),
		Codec:        reconcile.JSONCodec[string]{},
		Detector:     reconcile.AcceptAll[string](),
		Applier:      applierFor(storeA),
		Auth:         reconcile.NoopAuthenticator,
		ConnProvider: func(context.Context, string) (grpc.ClientConnInterface, error) { return cc, nil },
	})
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	res, err := engineA.ReconcileWithPeer(ctx, lis.Addr().String())
	require.NoError(t, err)
	assert.Equal(t, 15, res.ItemsSent)
	assert.Equal(t, 15, res.ItemsReceived)

	// Both Pebble-backed stores now hold all 60 identical items
	assert.Equal(t, 60, storeA.Size())
	assert.Equal(t, 60, storeB.Size())

	elemsA, err := digestmaps.Collect[string, digestmaps.DigestSymbol](storeA)
	require.NoError(t, err)
	elemsB, err := digestmaps.Collect[string, digestmaps.DigestSymbol](storeB)
	require.NoError(t, err)
	sort.Strings(elemsA)
	sort.Strings(elemsB)
	assert.Equal(t, elemsA, elemsB)
}
