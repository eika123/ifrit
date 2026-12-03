package main

import (
	"encoding/json"
	"fmt"
	"sync"
	"testing"

	"github.com/eika123/ifrit"
	"github.com/eika123/ifrit/digestmaps"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSetUnionMerging(t *testing.T) {
	hasher := ifrit.MustDefaultHasher[user]()
	s1, err := ifrit.NewDigestSet(hasher)
	require.NoError(t, err)
	_, _, err = s1.Insert(user{ID: "node1-1", FirstName: "User-1", AddedBy: "node1"})
	require.NoError(t, err)
	_, _, err = s1.Insert(user{ID: "node1-2", FirstName: "User-2", AddedBy: "node1"})
	require.NoError(t, err)

	s2, err := ifrit.NewDigestSet(hasher)
	require.NoError(t, err)
	_, _, err = s2.Insert(user{ID: "node1-2", FirstName: "User-2", AddedBy: "node1"}) // Duplicate
	require.NoError(t, err)
	_, _, err = s2.Insert(user{ID: "node2-1", FirstName: "User-1", AddedBy: "node2"})
	require.NoError(t, err)

	// Verify delta merging into an independent copy
	cloneable, ok := s1.(digestmaps.CloneableStore[user, digestmaps.DigestSymbol])
	require.True(t, ok)
	merged, err := cloneable.Copy()
	require.NoError(t, err)
	s2Elems, err := digestmaps.Collect(s2)
	require.NoError(t, err)
	added, err := merged.InsertBatch(s2Elems...)
	require.NoError(t, err)
	assert.Equal(t, 1, added) // Only s2's node2-1 is new
	assert.Equal(t, 3, merged.Size())
	assert.Equal(t, 2, s1.Size()) // s1 remains untouched

	// Verify JSON serialization and deserialization
	raw1, err := json.Marshal(s1)
	require.NoError(t, err)

	decoded, err := ifrit.NewDigestSet(hasher)
	require.NoError(t, err)
	err = json.Unmarshal(raw1, decoded)
	require.NoError(t, err)
	assert.Equal(t, 2, decoded.Size())
}

func TestApplicationGossipSetIntegration(t *testing.T) {
	gSet, err := ifrit.NewDigestSet[user](ifrit.MustDefaultHasher[user]())
	require.NoError(t, err)
	defer gSet.Close()

	app := &application{
		store:    gSet,
		exitChan: make(chan struct{}),
		hostname: "test-node",
	}

	// Add local users
	app.addRandomUser()
	app.addRandomUser()
	assert.Equal(t, 2, app.store.Size())

	// Simulate 10 concurrent peers bombarding the node with overlapping sets
	var wgPeers sync.WaitGroup
	peerCount := 10
	itemsPerPeer := 5

	for p := 0; p < peerCount; p++ {
		wgPeers.Add(1)
		go func(peerIdx int) {
			defer wgPeers.Done()
			peerSet, err := ifrit.NewDigestSet(ifrit.MustDefaultHasher[user]())
			require.NoError(t, err)
			for i := 0; i < itemsPerPeer; i++ {
				_, _, err = peerSet.Insert(user{
					ID:        fmt.Sprintf("node-%d-item-%d", peerIdx, i),
					FirstName: fmt.Sprintf("User-%d", i),
					AddedBy:   fmt.Sprintf("node-%d", peerIdx),
				})
				require.NoError(t, err)
			}
			// Add an overlap element shared across all peers
			_, _, err = peerSet.Insert(user{
				ID:        "shared-user",
				FirstName: "Shared",
				AddedBy:   "common",
			})
			require.NoError(t, err)

			raw, err := json.Marshal(peerSet)
			if err == nil {
				// Inject gossip bytes directly into the node's store
				var items []user
				require.NoError(t, json.Unmarshal(raw, &items))
				_, err = app.store.InsertBatch(items...)
				require.NoError(t, err)
			}
		}(p)
	}

	wgPeers.Wait()

	// Total expected unique items: 2 local items + 10 peers * 5 items + 1 shared item = 53 items
	expectedTotal := 2 + (peerCount * itemsPerPeer) + 1
	assert.Equal(t, expectedTotal, app.store.Size())

	// Verify Collect returns all elements
	elems, err := digestmaps.Collect(app.store)
	require.NoError(t, err)
	assert.Equal(t, expectedTotal, len(elems))
}
