package blobdht_test

import (
	"crypto/sha256"
	"github.com/eika123/ifrit/digestmaps"
	"testing"
	"time"

	"github.com/eika123/ifrit/services/blobdht"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPartition_DeterminismAndValidation(t *testing.T) {
	// Bucket validation.
	assert.NoError(t, blobdht.ValidateBucket("user1-bucket"))
	assert.NoError(t, blobdht.ValidateBucket("my.bucket_01"))
	assert.ErrorIs(t, blobdht.ValidateBucket(""), blobdht.ErrInvalidBucket)
	assert.ErrorIs(t, blobdht.ValidateBucket("UPPER"), blobdht.ErrInvalidBucket)
	assert.ErrorIs(t, blobdht.ValidateBucket("bad/slash"), blobdht.ErrInvalidBucket)

	// Key validation.
	assert.NoError(t, blobdht.ValidateObjectKey("movies/james-bond.mp4"))
	assert.NoError(t, blobdht.ValidateObjectKey("backups/2026/all-my-files.tar"))
	assert.ErrorIs(t, blobdht.ValidateObjectKey(""), blobdht.ErrInvalidKey)
	assert.ErrorIs(t, blobdht.ValidateObjectKey("/leading"), blobdht.ErrInvalidKey)
	assert.ErrorIs(t, blobdht.ValidateObjectKey("trailing/"), blobdht.ErrInvalidKey)
	assert.ErrorIs(t, blobdht.ValidateObjectKey("a//b"), blobdht.ErrInvalidKey)
	assert.ErrorIs(t, blobdht.ValidateObjectKey("a/../b"), blobdht.ErrInvalidKey)
	assert.ErrorIs(t, blobdht.ValidateObjectKey("bad\nkey"), blobdht.ErrInvalidKey)

	// Deterministic partition assignment.
	p1 := blobdht.ExpectedPeerPartition("peer-raw-id-1", "media", 8)
	p2 := blobdht.ExpectedPeerPartition("peer-raw-id-1", "media", 8)
	assert.Equal(t, p1, p2)
	assert.Less(t, p1, uint64(8))

	d := digestmaps.Digest(sha256.Sum256([]byte("chunk-payload")))
	assert.Equal(t, blobdht.ChunkPartition(d, 4), blobdht.ChunkPartition(d, 4))
	assert.Equal(t, uint64(0), blobdht.ChunkPartition(d, 1))
	assert.Equal(t, "media.p3", blobdht.PartitionServiceID("media", 3))
}

func TestPartition_ByzantineServiceNotePartitionSpoofingRejected(t *testing.T) {
	caAddr := startTestCA(t)

	cA := newFastClient(t, caAddr)
	cByz := newFastClient(t, caAddr)

	const numParts = uint64(4)
	sA, err := blobdht.Open(cA, "spoof-test", blobdht.WithPartitions(numParts))
	require.NoError(t, err)
	defer func() { _ = sA.Close() }()

	// cByz's true assigned partition vs. a spoofed partition it does NOT hash to.
	truePart := blobdht.ExpectedPeerPartition(cByz.Self().ID, "spoof-test", numParts)
	spoofedPart := (truePart + 1) % numParts
	spoofedSvcID := blobdht.PartitionServiceID("spoof-test", spoofedPart)

	// cByz joins the global service AND maliciously advertises spoofedPart in its ServiceNote!
	_, err = cByz.RegisterService("spoof-test", 1, nil)
	require.NoError(t, err)
	_, err = cByz.RegisterService(spoofedSvcID, 1, nil)
	require.NoError(t, err)

	go cA.Start()
	go cByz.Start()

	// Wait until cA's Fireflies ServiceDirectory sees cByz advertising spoofedSvcID.
	require.Eventually(t, func() bool {
		return len(cA.LiveServiceMembers(spoofedSvcID)) > 0
	}, 8*time.Second, 100*time.Millisecond, "Fireflies ServiceDirectory must propagate cByz's raw spoofed ServiceNote")

	// ValidPartitionMembers must strictly filter cByz OUT of spoofedPart!
	valid := blobdht.ValidPartitionMembers(cA, "spoof-test", spoofedPart, numParts)
	assert.Empty(t, valid, "Byzantine peer advertising wrong partition in ServiceNote must be rejected")
}
