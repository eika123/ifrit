package blobdht

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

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

// ValidateBucket checks that bucket is a valid S3-like identifier matching [a-z0-9._-]{1,63}.
func ValidateBucket(bucket string) error {
	if len(bucket) == 0 || len(bucket) > MaxBucketLength {
		return fmt.Errorf("%w: %q", ErrInvalidBucket, bucket)
	}
	for i := range len(bucket) {
		c := bucket[i]
		valid := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'
		if !valid {
			return fmt.Errorf("%w: %q", ErrInvalidBucket, bucket)
		}
	}
	return nil
}

// ValidateObjectKey checks that key is a clean, relative logical object path
// (e.g. "movies/james-bond.mp4") without control chars, leading/trailing '/', empty
// segments, or '..' traversal segments.
func ValidateObjectKey(key string) error {
	if len(key) == 0 || len(key) > MaxKeyLength {
		return fmt.Errorf("%w: length %d", ErrInvalidKey, len(key))
	}
	if strings.HasPrefix(key, "/") || strings.HasSuffix(key, "/") {
		return fmt.Errorf("%w: leading or trailing slash in %q", ErrInvalidKey, key)
	}
	if strings.ContainsFunc(key, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return fmt.Errorf("%w: control character in %q", ErrInvalidKey, key)
	}
	for seg := range strings.SplitSeq(key, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("%w: invalid path segment %q in %q", ErrInvalidKey, seg, key)
		}
	}
	return nil
}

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
