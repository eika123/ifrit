package blobdht

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/eika123/ifrit/core/discovery"
	"github.com/eika123/ifrit/digestmaps"
	"github.com/eika123/ifrit/services"
)

const (
	MaxBucketLength = 63
	MaxKeyLength    = 512
)

var (
	ErrInvalidBucket = errors.New("blobdht: invalid bucket name (must match [a-z0-9._-]{1,63})")
	ErrInvalidKey    = errors.New("blobdht: invalid object key")
)

// ObjectPath returns the canonical flat manifest store key "<bucket>/<key>".
func ObjectPath(bucket, key string) string {
	return bucket + "/" + key
}

// ExpectedPeerPartition deterministically maps a peer's CA-assigned certificate ID
// and base serviceID to its assigned partition in [0, numPartitions).
// Because certID (SubjectKeyId) is a CA-generated 32-byte CSPRNG nonce, peers cannot
// grind keys to pick their partition.
func ExpectedPeerPartition(peerID, baseServiceID string, numPartitions uint64) uint64 {
	if numPartitions <= 1 {
		return 0
	}
	h := digestmaps.NewDigestHash()
	_, _ = h.Write([]byte(peerID))
	_, _ = h.Write([]byte("--"))
	_, _ = h.Write([]byte(baseServiceID))
	sum := h.Sum(nil)
	return binary.BigEndian.Uint64(sum[:digestmaps.DigestSymbolSize]) % numPartitions
}

// ChunkPartition deterministically maps a chunk digestmaps.Digest to its owning partition in [0, numPartitions).
func ChunkPartition(chunkDigest digestmaps.Digest, numPartitions uint64) uint64 {
	if numPartitions <= 1 {
		return 0
	}
	return binary.BigEndian.Uint64(chunkDigest[:digestmaps.DigestSymbolSize]) % numPartitions
}

// PartitionServiceID returns the Fireflies ServiceDirectory sub-service ID for
// partition p of baseServiceID (e.g. "media.p0").
func PartitionServiceID(baseServiceID string, partition uint64) string {
	return fmt.Sprintf("%s.p%d", baseServiceID, partition)
}

// ValidPartitionMembers returns all live, non-evicted remote peers advertising
// PartitionServiceID(baseServiceID, partition) whose CA-assigned peer ID actually
// hashes to partition, defeating Byzantine ServiceNote partition spoofing.
func ValidPartitionMembers(
	host services.Host,
	baseServiceID string,
	partition uint64,
	numPartitions uint64,
) []discovery.PeerInfo {
	if host == nil {
		return nil
	}
	partSvcID := PartitionServiceID(baseServiceID, partition)
	raw := host.LiveServiceMembers(partSvcID)
	valid := make([]discovery.PeerInfo, 0, len(raw))
	for _, p := range raw {
		if ExpectedPeerPartition(p.ID, baseServiceID, numPartitions) == partition {
			valid = append(valid, p)
		}
	}
	return valid
}
