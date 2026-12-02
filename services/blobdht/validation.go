package blobdht

import (
	"context"
	"fmt"
	"strings"

	"github.com/eika123/ifrit/digestmaps"
	"github.com/eika123/ifrit/services"
	blobdhtpb "github.com/eika123/ifrit/services/blobdht/proto"
)

// manifestTamperDetector validates reconciled *blobdhtpb.Manifest items before admission.
type manifestTamperDetector struct {
	maxChunkBytes uint32
}

func (d manifestTamperDetector) ValidateItem(_ context.Context, m *blobdhtpb.Manifest) error {
	return ValidateManifest(m, d.maxChunkBytes)
}

func (manifestTamperDetector) OnMisbehavior(context.Context, error, []byte) {}

// chunkTamperDetector validates reconciled *blobdhtpb.Chunk items before admission:
//   - verifies SHA-256(chunk.Data) == chunk.digestmaps.Digest and size <= maxChunkBytes,
//   - verifies ChunkPartition(digest, numPartitions) == selfPartition,
//   - verifies the sending mTLS peer's cert SubjectKeyId hashes to selfPartition
//     (preventing Byzantine partition spoofing on intra-partition anti-entropy).
type chunkTamperDetector struct {
	host          services.Host
	baseServiceID string
	selfPartition uint64
	numPartitions uint64
	maxChunkBytes uint32
}

func (d chunkTamperDetector) ValidateItem(ctx context.Context, c *blobdhtpb.Chunk) error {
	if c == nil {
		return ErrDigestMismatch
	}
	digest, ok := digestmaps.DigestFromBytes(c.GetDigest())
	if !ok {
		return ErrDigestMismatch
	}
	if d.maxChunkBytes > 0 && uint32(len(c.GetData())) > d.maxChunkBytes {
		return ErrChunkTooLarge
	}
	if digestmaps.SumDigest(c.GetData()) != digest {
		return ErrDigestMismatch
	}
	if ChunkPartition(digest, d.numPartitions) != d.selfPartition {
		return ErrWrongPartition
	}
	if d.host != nil {
		if cert, err := d.host.ValidatePeerCtx(ctx); err == nil && cert != nil && len(cert.SubjectKeyId) > 0 {
			senderID := string(cert.SubjectKeyId)
			if ExpectedPeerPartition(senderID, d.baseServiceID, d.numPartitions) != d.selfPartition {
				return ErrSpoofedSender
			}
		}
	}
	return nil
}

func (chunkTamperDetector) OnMisbehavior(context.Context, error, []byte) {}

func manifestsHaveIdenticalContent(a, b *blobdhtpb.Manifest) bool {
	if a.GetTotalSize() != b.GetTotalSize() || a.GetChunkSize() != b.GetChunkSize() {
		return false
	}
	da, db := a.GetChunkDigests(), b.GetChunkDigests()
	if len(da) != len(db) {
		return false
	}
	for i := range da {
		if string(da[i]) != string(db[i]) {
			return false
		}
	}
	return true
}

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
