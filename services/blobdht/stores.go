package blobdht

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"

	"github.com/eika123/ifrit/digestmaps"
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

// ObjectSummary describes an object returned by ListPrefix.
type ObjectSummary struct {
	Bucket         string `json:"bucket"`
	Key            string `json:"key"`
	TotalSize      uint64 `json:"total_size"`
	ChunkSize      uint32 `json:"chunk_size"`
	ChunkCount     int    `json:"chunk_count"`
	ContentType    string `json:"content_type"`
	ManifestDigest string `json:"manifest_digest"`
}

// ManifestStore stores canonical Manifest protobufs and maintains the (bucket, key)
// metadata index, while implementing digestmaps.ReverseIndexStore so ratelessIBLT
// can reconcile it directly.
type ManifestStore interface {
	digestmaps.ReverseIndexStore[*blobdhtpb.Manifest, digestmaps.DigestSymbol]
	io.Closer

	// Get retrieves the full Manifest and its canonical 32-byte digest for bucket/key.
	Get(bucket, key string) (*blobdhtpb.Manifest, digestmaps.Digest, bool, error)

	// GetDigest retrieves the canonical 32-byte digest and version for bucket/key
	// without loading the full chunk-digest list payload from disk.
	GetDigest(bucket, key string) (digestmaps.Digest, uint64, bool, error)

	// ListBuckets returns all known buckets in sorted lexicographical order.
	ListBuckets() ([]string, error)

	// ListPrefix returns sorted ObjectSummary records for objects in bucket matching prefix,
	// reading only inline metadata without loading full manifest payloads.
	ListPrefix(bucket, prefix string) ([]ObjectSummary, error)
}

// ChunkStore stores verified committed chunks for a single partition and implements
// digestmaps.ReverseIndexStore so ratelessIBLT can reconcile it directly.
type ChunkStore interface {
	digestmaps.ReverseIndexStore[*blobdhtpb.Chunk, digestmaps.DigestSymbol]
	io.Closer

	// HasChunk reports whether the full 32-byte content digest is committed locally.
	HasChunk(digest digestmaps.Digest) bool

	// GetChunk retrieves an owned copy of the committed chunk payload for digest.
	GetChunk(digest digestmaps.Digest) ([]byte, bool, error)
}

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

func extractChunkKey(c *blobdhtpb.Chunk) digestmaps.Digest {
	if c == nil {
		return digestmaps.Digest{}
	}
	if d, ok := digestmaps.DigestFromBytes(c.GetDigest()); ok {
		return d
	}
	return digestmaps.SumDigest(c.GetData())
}

// manifestEntry holds a Manifest alongside its precomputed canonical digestmaps.Digest.
type manifestEntry struct {
	manifest *blobdhtpb.Manifest
	digest   digestmaps.Digest
}

// memManifestStore is the default in-memory ManifestStore used when DataDir is empty.
// It unifies the ReverseIndexStore (keyed by DigestSymbol) and the (bucket, key) index
// with deterministic lowest-digest tie-breaking on concurrent conflicting writes.
type memManifestStore struct {
	mu          sync.RWMutex
	byDigest    map[digestmaps.DigestSymbol]*blobdhtpb.Manifest
	byKey       map[string]manifestEntry
	fingerprint digestmaps.DigestSymbol
}

var _ ManifestStore = (*memManifestStore)(nil)

func newMemManifestStore() *memManifestStore {
	return &memManifestStore{
		byDigest: make(map[digestmaps.DigestSymbol]*blobdhtpb.Manifest),
		byKey:    make(map[string]manifestEntry),
	}
}

func (s *memManifestStore) Digest(m *blobdhtpb.Manifest) digestmaps.DigestSymbol {
	return hashManifest(m)
}

func (s *memManifestStore) Insert(m *blobdhtpb.Manifest) (digestmaps.DigestSymbol, bool, error) {
	d, err := ManifestDigest(m)
	if err != nil {
		return 0, false, err
	}
	sym := d.Symbol()
	path := ObjectPath(m.GetBucket(), m.GetKey())
	cloned, ok := proto.Clone(m).(*blobdhtpb.Manifest)
	if !ok {
		return 0, false, ErrInvalidManifest
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	addedToSet := false
	if _, exists := s.byDigest[sym]; !exists {
		s.byDigest[sym] = cloned
		s.fingerprint = s.fingerprint.XOR(sym)
		addedToSet = true
	}

	if existing, exists := s.byKey[path]; !exists || bytes.Compare(d[:], existing.digest[:]) < 0 {
		s.byKey[path] = manifestEntry{manifest: cloned, digest: d}
	}
	return sym, addedToSet, nil
}

func (s *memManifestStore) InsertBatch(elems ...*blobdhtpb.Manifest) (int, error) {
	added := 0
	for _, m := range elems {
		_, ok, err := s.Insert(m)
		if err != nil {
			return added, err
		}
		if ok {
			added++
		}
	}
	return added, nil
}

func (s *memManifestStore) Contains(m *blobdhtpb.Manifest) (*blobdhtpb.Manifest, bool, error) {
	return s.GetByDigest(s.Digest(m))
}

func (s *memManifestStore) ContainsDigest(sym digestmaps.DigestSymbol) bool {
	s.mu.RLock()
	_, ok := s.byDigest[sym]
	s.mu.RUnlock()
	return ok
}

func (s *memManifestStore) GetByDigest(sym digestmaps.DigestSymbol) (*blobdhtpb.Manifest, bool, error) {
	s.mu.RLock()
	m, ok := s.byDigest[sym]
	s.mu.RUnlock()
	if !ok {
		return nil, false, nil
	}
	cloned, ok := proto.Clone(m).(*blobdhtpb.Manifest)
	if !ok {
		return nil, false, ErrInvalidManifest
	}
	return cloned, true, nil
}

func (s *memManifestStore) GetByDigests(digests []digestmaps.DigestSymbol) ([]*blobdhtpb.Manifest, bool, error) {
	if len(digests) == 0 {
		return nil, true, nil
	}
	out := make([]*blobdhtpb.Manifest, 0, len(digests))
	allFound := true
	for _, sym := range digests {
		m, found, err := s.GetByDigest(sym)
		if err != nil {
			return nil, false, err
		}
		if !found {
			allFound = false
			continue
		}
		out = append(out, m)
	}
	return out, allFound, nil
}

func (s *memManifestStore) ForEach(fn func(*blobdhtpb.Manifest) error) error {
	s.mu.RLock()
	items := make([]*blobdhtpb.Manifest, 0, len(s.byDigest))
	for _, m := range s.byDigest {
		if cloned, ok := proto.Clone(m).(*blobdhtpb.Manifest); ok {
			items = append(items, cloned)
		}
	}
	s.mu.RUnlock()

	for _, m := range items {
		if err := fn(m); err != nil {
			if errors.Is(err, digestmaps.ErrStopIteration) {
				return nil
			}
			return err
		}
	}
	return nil
}

func (s *memManifestStore) DigestsCopy() ([]digestmaps.DigestSymbol, error) {
	s.mu.RLock()
	out := make([]digestmaps.DigestSymbol, 0, len(s.byDigest))
	for sym := range s.byDigest {
		out = append(out, sym)
	}
	s.mu.RUnlock()
	return out, nil
}

func (s *memManifestStore) Size() int {
	s.mu.RLock()
	n := len(s.byDigest)
	s.mu.RUnlock()
	return n
}

func (s *memManifestStore) Empty() bool {
	return s.Size() == 0
}

func (s *memManifestStore) Fingerprint() digestmaps.DigestSymbol {
	s.mu.RLock()
	fp := s.fingerprint
	s.mu.RUnlock()
	return fp
}

func (s *memManifestStore) Get(bucket, key string) (*blobdhtpb.Manifest, digestmaps.Digest, bool, error) {
	path := ObjectPath(bucket, key)
	s.mu.RLock()
	entry, ok := s.byKey[path]
	s.mu.RUnlock()
	if !ok {
		return nil, digestmaps.Digest{}, false, nil
	}
	cloned, ok := proto.Clone(entry.manifest).(*blobdhtpb.Manifest)
	if !ok {
		return nil, digestmaps.Digest{}, false, ErrInvalidManifest
	}
	return cloned, entry.digest, true, nil
}

func (s *memManifestStore) GetDigest(bucket, key string) (digestmaps.Digest, uint64, bool, error) {
	path := ObjectPath(bucket, key)
	s.mu.RLock()
	entry, ok := s.byKey[path]
	s.mu.RUnlock()
	if !ok {
		return digestmaps.Digest{}, 0, false, nil
	}
	return entry.digest, entry.manifest.GetVersion(), true, nil
}

func (s *memManifestStore) ListBuckets() ([]string, error) {
	s.mu.RLock()
	seen := make(map[string]struct{})
	for _, entry := range s.byKey {
		seen[entry.manifest.GetBucket()] = struct{}{}
	}
	s.mu.RUnlock()

	out := make([]string, 0, len(seen))
	for b := range seen {
		out = append(out, b)
	}
	slices.Sort(out)
	return out, nil
}

func (s *memManifestStore) ListPrefix(bucket, prefix string) ([]ObjectSummary, error) {
	s.mu.RLock()
	var out []ObjectSummary
	for _, entry := range s.byKey {
		m := entry.manifest
		if m.GetBucket() != bucket {
			continue
		}
		if prefix != "" && !strings.HasPrefix(m.GetKey(), prefix) {
			continue
		}
		out = append(out, ObjectSummary{
			Bucket:         m.GetBucket(),
			Key:            m.GetKey(),
			TotalSize:      m.GetTotalSize(),
			ChunkSize:      m.GetChunkSize(),
			ChunkCount:     len(m.GetChunkDigests()),
			ContentType:    m.GetContentType(),
			ManifestDigest: fmt.Sprintf("%x", entry.digest),
		})
	}
	s.mu.RUnlock()

	slices.SortFunc(out, func(a, b ObjectSummary) int {
		return cmp.Compare(a.Key, b.Key)
	})
	return out, nil
}

func (s *memManifestStore) Close() error { return nil }

// memChunkStore is the default in-memory ChunkStore used when DataDir is empty.
// It implements ChunkStore and MutableReverseIndexStore for testing and future GC.
type memChunkStore struct {
	mu          sync.RWMutex
	byDigest    map[digestmaps.DigestSymbol]*blobdhtpb.Chunk
	byKey       map[digestmaps.Digest]digestmaps.DigestSymbol
	fingerprint digestmaps.DigestSymbol
}

var (
	_ ChunkStore                                                                     = (*memChunkStore)(nil)
	_ digestmaps.MutableReverseIndexStore[*blobdhtpb.Chunk, digestmaps.DigestSymbol] = (*memChunkStore)(nil)
)

func newMemChunkStore() *memChunkStore {
	return &memChunkStore{
		byDigest: make(map[digestmaps.DigestSymbol]*blobdhtpb.Chunk),
		byKey:    make(map[digestmaps.Digest]digestmaps.DigestSymbol),
	}
}

func (s *memChunkStore) Digest(c *blobdhtpb.Chunk) digestmaps.DigestSymbol {
	return hashChunk(c)
}

func (s *memChunkStore) Insert(c *blobdhtpb.Chunk) (digestmaps.DigestSymbol, bool, error) {
	if c == nil {
		return 0, false, ErrDigestMismatch
	}
	key := extractChunkKey(c)
	sym := key.Symbol()
	cloned := &blobdhtpb.Chunk{
		Digest: slices.Clone(key[:]),
		Data:   slices.Clone(c.GetData()),
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.byDigest[sym]; exists {
		return sym, false, nil
	}
	s.byDigest[sym] = cloned
	s.byKey[key] = sym
	s.fingerprint = s.fingerprint.XOR(sym)
	return sym, true, nil
}

func (s *memChunkStore) InsertBatch(elems ...*blobdhtpb.Chunk) (int, error) {
	added := 0
	for _, c := range elems {
		_, ok, err := s.Insert(c)
		if err != nil {
			return added, err
		}
		if ok {
			added++
		}
	}
	return added, nil
}

func (s *memChunkStore) Remove(c *blobdhtpb.Chunk) (bool, error) {
	return s.RemoveByDigest(s.Digest(c))
}

func (s *memChunkStore) RemoveByDigest(sym digestmaps.DigestSymbol) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.byDigest[sym]
	if !ok {
		return false, nil
	}
	key := extractChunkKey(c)
	delete(s.byDigest, sym)
	delete(s.byKey, key)
	s.fingerprint = s.fingerprint.XOR(sym)
	return true, nil
}

func (s *memChunkStore) Contains(c *blobdhtpb.Chunk) (*blobdhtpb.Chunk, bool, error) {
	return s.GetByDigest(s.Digest(c))
}

func (s *memChunkStore) ContainsDigest(sym digestmaps.DigestSymbol) bool {
	s.mu.RLock()
	_, ok := s.byDigest[sym]
	s.mu.RUnlock()
	return ok
}

func (s *memChunkStore) GetByDigest(sym digestmaps.DigestSymbol) (*blobdhtpb.Chunk, bool, error) {
	s.mu.RLock()
	c, ok := s.byDigest[sym]
	s.mu.RUnlock()
	if !ok {
		return nil, false, nil
	}
	return &blobdhtpb.Chunk{
		Digest: slices.Clone(c.GetDigest()),
		Data:   slices.Clone(c.GetData()),
	}, true, nil
}

func (s *memChunkStore) GetByDigests(digests []digestmaps.DigestSymbol) ([]*blobdhtpb.Chunk, bool, error) {
	if len(digests) == 0 {
		return nil, true, nil
	}
	out := make([]*blobdhtpb.Chunk, 0, len(digests))
	allFound := true
	for _, sym := range digests {
		c, found, err := s.GetByDigest(sym)
		if err != nil {
			return nil, false, err
		}
		if !found {
			allFound = false
			continue
		}
		out = append(out, c)
	}
	return out, allFound, nil
}

func (s *memChunkStore) ForEach(fn func(*blobdhtpb.Chunk) error) error {
	s.mu.RLock()
	items := make([]*blobdhtpb.Chunk, 0, len(s.byDigest))
	for _, c := range s.byDigest {
		items = append(items, &blobdhtpb.Chunk{
			Digest: slices.Clone(c.GetDigest()),
			Data:   slices.Clone(c.GetData()),
		})
	}
	s.mu.RUnlock()

	for _, c := range items {
		if err := fn(c); err != nil {
			if errors.Is(err, digestmaps.ErrStopIteration) {
				return nil
			}
			return err
		}
	}
	return nil
}

func (s *memChunkStore) DigestsCopy() ([]digestmaps.DigestSymbol, error) {
	s.mu.RLock()
	out := make([]digestmaps.DigestSymbol, 0, len(s.byDigest))
	for sym := range s.byDigest {
		out = append(out, sym)
	}
	s.mu.RUnlock()
	return out, nil
}

func (s *memChunkStore) Size() int {
	s.mu.RLock()
	n := len(s.byDigest)
	s.mu.RUnlock()
	return n
}

func (s *memChunkStore) Empty() bool {
	return s.Size() == 0
}

func (s *memChunkStore) Fingerprint() digestmaps.DigestSymbol {
	s.mu.RLock()
	fp := s.fingerprint
	s.mu.RUnlock()
	return fp
}

func (s *memChunkStore) HasChunk(digest digestmaps.Digest) bool {
	s.mu.RLock()
	_, ok := s.byKey[digest]
	s.mu.RUnlock()
	return ok
}

func (s *memChunkStore) GetChunk(digest digestmaps.Digest) ([]byte, bool, error) {
	s.mu.RLock()
	sym, ok := s.byKey[digest]
	if !ok {
		s.mu.RUnlock()
		return nil, false, nil
	}
	c, exists := s.byDigest[sym]
	s.mu.RUnlock()
	if !exists || c == nil {
		return nil, false, nil
	}
	return slices.Clone(c.GetData()), true, nil
}

func (s *memChunkStore) Close() error { return nil }
