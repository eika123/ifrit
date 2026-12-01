package blobdht

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/eika123/ifrit/digestmaps"
	"github.com/eika123/ifrit/services"
	blobdhtpb "github.com/eika123/ifrit/services/blobdht/proto"
	"google.golang.org/protobuf/proto"
)

const (
	// MaxChunksPerManifest bounds manifest size against Byzantine peers.
	// At 1 MiB per chunk, 65,536 chunks = 64 GiB per object.
	MaxChunksPerManifest = 65536
)

var (
	ErrInvalidManifest = errors.New("blobdht: invalid manifest")
	ErrObjectExists    = errors.New("blobdht: object already exists with different content (Phase 1 write-once)")
	ErrObjectNotFound  = errors.New("blobdht: object not found")
	ErrSpoofedSender   = errors.New("blobdht: caller peer does not belong to this partition")
)

var deterministicProtoMarshal = proto.MarshalOptions{Deterministic: true}

// ManifestDigest returns the canonical digestmaps.Digest of a deterministically
// marshaled Manifest protobuf.
func ManifestDigest(m *blobdhtpb.Manifest) (digestmaps.Digest, error) {
	var zero digestmaps.Digest
	if m == nil {
		return zero, ErrInvalidManifest
	}
	b, err := deterministicProtoMarshal.Marshal(m)
	if err != nil {
		return zero, fmt.Errorf("%w: marshal: %v", ErrInvalidManifest, err)
	}
	return digestmaps.SumDigest(b), nil
}

// ValidateManifest validates structural bounds on m before accepting it from a peer or client.
func ValidateManifest(m *blobdhtpb.Manifest, maxChunkBytes uint32) error {
	if m == nil {
		return fmt.Errorf("%w: nil", ErrInvalidManifest)
	}
	if err := ValidateBucket(m.GetBucket()); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidManifest, err)
	}
	if err := ValidateObjectKey(m.GetKey()); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidManifest, err)
	}
	if m.GetVersion() == 0 {
		return fmt.Errorf("%w: version must be >= 1", ErrInvalidManifest)
	}
	chunkSize := m.GetChunkSize()
	if chunkSize == 0 || (maxChunkBytes > 0 && chunkSize > maxChunkBytes) {
		return fmt.Errorf("%w: invalid chunk_size %d (max %d)", ErrInvalidManifest, chunkSize, maxChunkBytes)
	}
	digests := m.GetChunkDigests()
	if len(digests) > MaxChunksPerManifest {
		return fmt.Errorf("%w: too many chunks %d > %d", ErrInvalidManifest, len(digests), MaxChunksPerManifest)
	}
	var expectedCount uint64
	if m.GetTotalSize() > 0 {
		expectedCount = (m.GetTotalSize() + uint64(chunkSize) - 1) / uint64(chunkSize)
	}
	if uint64(len(digests)) != expectedCount {
		return fmt.Errorf("%w: chunk_digests len %d does not match total_size %d / chunk_size %d (expected %d)",
			ErrInvalidManifest, len(digests), m.GetTotalSize(), chunkSize, expectedCount)
	}
	for i, d := range digests {
		if len(d) != digestmaps.DigestSize {
			return fmt.Errorf("%w: chunk %d digest length %d != %d", ErrInvalidManifest, i, len(d), digestmaps.DigestSize)
		}
	}
	return nil
}

func hashManifest(m *blobdhtpb.Manifest) digestmaps.DigestSymbol {
	d, err := ManifestDigest(m)
	if err != nil {
		return 0
	}
	return d.Symbol()
}

func hashChunk(c *blobdhtpb.Chunk) digestmaps.DigestSymbol {
	if c == nil {
		return 0
	}
	if d := c.GetDigest(); len(d) >= digestmaps.DigestSymbolSize {
		return digestmaps.DigestSymbol(binary.BigEndian.Uint64(d[:digestmaps.DigestSymbolSize]))
	}
	return digestmaps.SumDigest(c.GetData()).Symbol()
}

// manifestEntry holds a Manifest alongside its precomputed canonical digestmaps.Digest.
type manifestEntry struct {
	manifest *blobdhtpb.Manifest
	digest   digestmaps.Digest
}

// manifestIndex maintains an O(1) secondary lookup over the global ratelessIBLT
// Manifest store keyed by "<bucket>/<key>".
// In Phase 1 (write-once), if two nodes concurrently raced conflicting manifests for
// the same path, all honest nodes deterministically retain the lexicographically
// smallest ManifestDigest so the index converges identically across the cluster.
type manifestIndex struct {
	mu    sync.RWMutex
	byKey map[string]manifestEntry
}

func newManifestIndex() *manifestIndex {
	return &manifestIndex{
		byKey: make(map[string]manifestEntry),
	}
}

// PutLocal inserts a locally uploaded manifest enforcing strict Phase 1 write-once semantics:
//
// returns:
//   - (entry, newlyCreated, nil) on fresh insert or identical idempotent re-upload
//   - ErrObjectExists if a different manifest is already stored at bucket/key.
func (idx *manifestIndex) PutLocal(m *blobdhtpb.Manifest) (manifestEntry, bool, error) {
	d, err := ManifestDigest(m)
	if err != nil {
		return manifestEntry{}, false, err
	}
	path := ObjectPath(m.GetBucket(), m.GetKey())
	cloned := proto.Clone(m).(*blobdhtpb.Manifest)

	idx.mu.Lock()
	defer idx.mu.Unlock()

	if existing, ok := idx.byKey[path]; ok {
		if existing.digest == d {
			return existing, false, nil
		}
		return manifestEntry{}, false, ErrObjectExists
	}
	entry := manifestEntry{manifest: cloned, digest: d}
	idx.byKey[path] = entry
	return entry, true, nil
}

// PutReconciled merges a manifest learned via ratelessIBLT anti-entropy using a
// deterministic tie-breaker (lowest SHA-256 digest wins on concurrent conflicting writes).
func (idx *manifestIndex) PutReconciled(m *blobdhtpb.Manifest) (manifestEntry, bool) {
	d, err := ManifestDigest(m)
	if err != nil {
		return manifestEntry{}, false
	}
	path := ObjectPath(m.GetBucket(), m.GetKey())
	cloned := proto.Clone(m).(*blobdhtpb.Manifest)

	idx.mu.Lock()
	defer idx.mu.Unlock()

	if existing, ok := idx.byKey[path]; ok {
		if existing.digest == d || bytes.Compare(existing.digest[:], d[:]) < 0 {
			return existing, false
		}
	}
	entry := manifestEntry{manifest: cloned, digest: d}
	idx.byKey[path] = entry
	return entry, true
}

func (idx *manifestIndex) Get(bucket, key string) (*blobdhtpb.Manifest, digestmaps.Digest, bool) {
	path := ObjectPath(bucket, key)
	idx.mu.RLock()
	entry, ok := idx.byKey[path]
	idx.mu.RUnlock()
	if !ok {
		return nil, digestmaps.Digest{}, false
	}
	return proto.Clone(entry.manifest).(*blobdhtpb.Manifest), entry.digest, true
}

func (idx *manifestIndex) ListBuckets() []string {
	idx.mu.RLock()
	seen := make(map[string]struct{})
	for _, entry := range idx.byKey {
		seen[entry.manifest.GetBucket()] = struct{}{}
	}
	idx.mu.RUnlock()

	out := make([]string, 0, len(seen))
	for b := range seen {
		out = append(out, b)
	}
	slices.Sort(out)
	return out
}

func (idx *manifestIndex) ListPrefix(bucket, prefix string) []manifestEntry {
	idx.mu.RLock()
	var out []manifestEntry
	for _, entry := range idx.byKey {
		if entry.manifest.GetBucket() != bucket {
			continue
		}
		if prefix != "" && !strings.HasPrefix(entry.manifest.GetKey(), prefix) {
			continue
		}
		out = append(out, manifestEntry{
			manifest: proto.Clone(entry.manifest).(*blobdhtpb.Manifest),
			digest:   entry.digest,
		})
	}
	idx.mu.RUnlock()

	slices.SortFunc(out, func(a, b manifestEntry) int {
		return cmp.Compare(a.manifest.GetKey(), b.manifest.GetKey())
	})
	return out
}

// chunkIndex maintains an O(1) lookup by digestmaps.Digest over this node's
// committed intra-partition ratelessIBLT Chunk store.
type chunkIndex struct {
	mu       sync.RWMutex
	byDigest map[digestmaps.Digest][]byte
}

func newChunkIndex() *chunkIndex {
	return &chunkIndex{
		byDigest: make(map[digestmaps.Digest][]byte),
	}
}

func (ci *chunkIndex) Put(digest digestmaps.Digest, data []byte) {
	ci.mu.Lock()
	if _, exists := ci.byDigest[digest]; !exists {
		ci.byDigest[digest] = slices.Clone(data)
	}
	ci.mu.Unlock()
}

func (ci *chunkIndex) Get(digest digestmaps.Digest) ([]byte, bool) {
	ci.mu.RLock()
	b, ok := ci.byDigest[digest]
	ci.mu.RUnlock()
	if !ok {
		return nil, false
	}
	return slices.Clone(b), true
}

func (ci *chunkIndex) Has(digest digestmaps.Digest) bool {
	ci.mu.RLock()
	_, ok := ci.byDigest[digest]
	ci.mu.RUnlock()
	return ok
}

func (ci *chunkIndex) Len() int {
	ci.mu.RLock()
	defer ci.mu.RUnlock()
	return len(ci.byDigest)
}

// manifestDetector validates reconciled *blobdhtpb.Manifest items before admission.
type manifestDetector struct {
	maxChunkBytes uint32
}

func (d manifestDetector) ValidateItem(_ context.Context, m *blobdhtpb.Manifest) error {
	return ValidateManifest(m, d.maxChunkBytes)
}

func (manifestDetector) OnMisbehavior(context.Context, error, []byte) {}

// chunkDetector validates reconciled *blobdhtpb.Chunk items before admission:
//   - verifies SHA-256(chunk.Data) == chunk.digestmaps.Digest and size <= maxChunkBytes,
//   - verifies ChunkPartition(digest, numPartitions) == selfPartition,
//   - verifies the sending mTLS peer's cert SubjectKeyId hashes to selfPartition
//     (preventing Byzantine partition spoofing on intra-partition anti-entropy).
type chunkDetector struct {
	host          services.Host
	baseServiceID string
	selfPartition uint64
	numPartitions uint64
	maxChunkBytes uint32
}

func (d chunkDetector) ValidateItem(ctx context.Context, c *blobdhtpb.Chunk) error {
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

func (chunkDetector) OnMisbehavior(context.Context, error, []byte) {}
