package blobdht

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"github.com/eika123/ifrit/digestmaps"
	blobdhtpb "github.com/eika123/ifrit/services/blobdht/proto"
	"google.golang.org/protobuf/proto"
)

const (
	manifestMetaPrefix    = "meta/"
	manifestBucketPrefix  = "buckets/"
	manifestPayloadPrefix = "payloads/"

	manifestMetaFormatVersion uint8 = 1
	// manifestMetaFixedSize:
	// [formatVersion:1][indirectionLevel:1][deleted:1][reserved:1]
	// [manifestDigest:32][digestSymbol:8][version:8][totalSize:8][chunkSize:4][chunkCount:4][createdUnixNano:8][contentTypeLen:2]
	manifestMetaFixedSize = 1 + 1 + 1 + 1 + 32 + 8 + 8 + 8 + 4 + 4 + 8 + 2 // 78 bytes
)

// manifestMeta is the compact inline LSM record stored at meta/<bucket>\x00<key>.
// At ~100 bytes it stays inline in Pebble SSTables (below the 4 KiB value-separation
// threshold), allowing GetDigest and ListPrefix to execute without touching .blob files.
// IndirectionLevel is 0 for Layer-1 direct manifests and reserved for future Layer-2
// indirect manifests (manifests referencing chunk-digest-list chunks).
type manifestMeta struct {
	IndirectionLevel uint8
	Deleted          bool
	Digest           digestmaps.Digest
	Symbol           digestmaps.DigestSymbol
	Version          uint64
	TotalSize        uint64
	ChunkSize        uint32
	ChunkCount       uint32
	CreatedUnixNano  int64
	ContentType      string
}

func encodeManifestMeta(m manifestMeta) ([]byte, error) {
	if len(m.ContentType) > 65535 {
		return nil, fmt.Errorf("blobdht: content type too long (%d bytes)", len(m.ContentType))
	}
	buf := make([]byte, manifestMetaFixedSize+len(m.ContentType))
	buf[0] = manifestMetaFormatVersion
	buf[1] = m.IndirectionLevel
	if m.Deleted {
		buf[2] = 1
	}
	buf[3] = 0
	off := 4
	copy(buf[off:off+digestmaps.DigestSize], m.Digest[:])
	off += digestmaps.DigestSize
	binary.BigEndian.PutUint64(buf[off:off+8], uint64(m.Symbol))
	off += 8
	binary.BigEndian.PutUint64(buf[off:off+8], m.Version)
	off += 8
	binary.BigEndian.PutUint64(buf[off:off+8], m.TotalSize)
	off += 8
	binary.BigEndian.PutUint32(buf[off:off+4], m.ChunkSize)
	off += 4
	binary.BigEndian.PutUint32(buf[off:off+4], m.ChunkCount)
	off += 4
	binary.BigEndian.PutUint64(buf[off:off+8], uint64(m.CreatedUnixNano))
	off += 8
	binary.BigEndian.PutUint16(buf[off:off+2], uint16(len(m.ContentType)))
	off += 2
	copy(buf[off:], m.ContentType)
	return buf, nil
}

func decodeManifestMeta(raw []byte) (manifestMeta, error) {
	if len(raw) < manifestMetaFixedSize {
		return manifestMeta{}, fmt.Errorf("blobdht: truncated manifest metadata (%d bytes)", len(raw))
	}
	if raw[0] != manifestMetaFormatVersion {
		return manifestMeta{}, fmt.Errorf("blobdht: unsupported manifest metadata format version %d", raw[0])
	}
	var m manifestMeta
	m.IndirectionLevel = raw[1]
	m.Deleted = raw[2] != 0
	off := 4
	copy(m.Digest[:], raw[off:off+digestmaps.DigestSize])
	off += digestmaps.DigestSize
	m.Symbol = digestmaps.DigestSymbol(binary.BigEndian.Uint64(raw[off : off+8]))
	off += 8
	m.Version = binary.BigEndian.Uint64(raw[off : off+8])
	off += 8
	m.TotalSize = binary.BigEndian.Uint64(raw[off : off+8])
	off += 8
	m.ChunkSize = binary.BigEndian.Uint32(raw[off : off+4])
	off += 4
	m.ChunkCount = binary.BigEndian.Uint32(raw[off : off+4])
	off += 4
	m.CreatedUnixNano = int64(binary.BigEndian.Uint64(raw[off : off+8]))
	off += 8
	ctLen := int(binary.BigEndian.Uint16(raw[off : off+2]))
	off += 2
	if len(raw) != off+ctLen {
		return manifestMeta{}, fmt.Errorf("blobdht: manifest metadata length mismatch: got %d, want %d", len(raw), off+ctLen)
	}
	m.ContentType = string(raw[off:])
	return m, nil
}

// KVManifestStoreConfig configures a PersistenceEngine-backed ManifestStore.
type KVManifestStoreConfig struct {
	Engine             digestmaps.PersistenceEngine
	SyncMode           digestmaps.SyncMode
	CloseEngineOnClose bool
}

// KVManifestStore implements ManifestStore over any digestmaps.PersistenceEngine (such as
// Pebble v2). Keys are partitioned into three prefixes:
//   - meta/<bucket>\x00<key>     -> compact inline manifestMeta (~100B, stays in LSM)
//   - buckets/<bucket>           -> empty marker for O(buckets) ListBuckets
//   - payloads/<8B DigestSymbol> -> canonical marshaled Manifest protobuf (separated into .blob when large)
type KVManifestStore struct {
	mu          sync.RWMutex
	engine      digestmaps.PersistenceEngine
	syncWrites  bool
	closeEngine bool
	closed      bool

	digests     map[digestmaps.DigestSymbol]struct{}
	fingerprint digestmaps.DigestSymbol
}

var _ ManifestStore = (*KVManifestStore)(nil)

// NewKVManifestStore opens a KVManifestStore over cfg.Engine and rebuilds its
// in-memory DigestSymbol set via a key-only scan of payloads/ without reading manifest payloads.
func NewKVManifestStore(cfg KVManifestStoreConfig) (*KVManifestStore, error) {
	if cfg.Engine == nil {
		return nil, digestmaps.ErrNilEngine
	}

	s := &KVManifestStore{
		engine:      cfg.Engine,
		syncWrites:  cfg.SyncMode == digestmaps.SyncAlways,
		closeEngine: cfg.CloseEngineOnClose,
		digests:     make(map[digestmaps.DigestSymbol]struct{}),
	}

	prefix := []byte(manifestPayloadPrefix)
	expectedLen := len(prefix) + digestmaps.DigestSymbolSize
	if err := cfg.Engine.ScanKeys(prefix, func(k []byte) error {
		if len(k) != expectedLen {
			return fmt.Errorf("blobdht: corrupt manifest payload key length %d (want %d)", len(k), expectedLen)
		}
		sym := digestmaps.DigestSymbol(binary.BigEndian.Uint64(k[len(prefix):]))
		if _, dup := s.digests[sym]; !dup {
			s.digests[sym] = struct{}{}
			s.fingerprint = s.fingerprint.XOR(sym)
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("blobdht: scan manifest keys on startup: %w", err)
	}

	return s, nil
}

func makeManifestMetaKey(bucket, key string) []byte {
	buf := make([]byte, 0, len(manifestMetaPrefix)+len(bucket)+1+len(key))
	buf = append(buf, manifestMetaPrefix...)
	buf = append(buf, bucket...)
	buf = append(buf, 0x00)
	buf = append(buf, key...)
	return buf
}

func makeManifestBucketKey(bucket string) []byte {
	buf := make([]byte, 0, len(manifestBucketPrefix)+len(bucket))
	buf = append(buf, manifestBucketPrefix...)
	buf = append(buf, bucket...)
	return buf
}

func makeManifestPayloadKey(sym digestmaps.DigestSymbol) []byte {
	buf := make([]byte, len(manifestPayloadPrefix)+digestmaps.DigestSymbolSize)
	copy(buf, manifestPayloadPrefix)
	binary.BigEndian.PutUint64(buf[len(manifestPayloadPrefix):], uint64(sym))
	return buf
}

func (s *KVManifestStore) Digest(m *blobdhtpb.Manifest) digestmaps.DigestSymbol {
	return hashManifest(m)
}

// Insert persists m atomically (p/ payload + m/ inline metadata with lowest-digest tie-breaker + b/ bucket marker).
// Returns (sym, true, nil) iff sym was newly added to the primary digest set.
func (s *KVManifestStore) Insert(m *blobdhtpb.Manifest) (digestmaps.DigestSymbol, bool, error) {
	if m == nil {
		return 0, false, ErrInvalidManifest
	}
	raw, err := deterministicProtoMarshal.Marshal(m)
	if err != nil {
		return 0, false, fmt.Errorf("%w: marshal: %v", ErrInvalidManifest, err)
	}
	digest := digestmaps.SumDigest(raw)
	sym := digest.Symbol()

	meta := manifestMeta{
		IndirectionLevel: 0,
		Deleted:          false,
		Digest:           digest,
		Symbol:           sym,
		Version:          m.GetVersion(),
		TotalSize:        m.GetTotalSize(),
		ChunkSize:        m.GetChunkSize(),
		ChunkCount:       uint32(len(m.GetChunkDigests())),
		CreatedUnixNano:  m.GetCreatedUnixNano(),
		ContentType:      m.GetContentType(),
	}
	encodedMeta, err := encodeManifestMeta(meta)
	if err != nil {
		return 0, false, err
	}

	metaKey := makeManifestMetaKey(m.GetBucket(), m.GetKey())
	bucketKey := makeManifestBucketKey(m.GetBucket())
	payloadKey := makeManifestPayloadKey(sym)

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, false, digestmaps.ErrStoreClosed
	}

	_, payloadExists := s.digests[sym]
	updateMeta := true

	existingRaw, foundMeta, err := s.engine.Get(metaKey)
	if err != nil {
		return 0, false, fmt.Errorf("blobdht: read existing manifest meta: %w", err)
	}
	if foundMeta {
		existingMeta, decErr := decodeManifestMeta(existingRaw)
		if decErr != nil {
			return 0, false, decErr
		}
		if existingMeta.Digest == digest || bytes.Compare(existingMeta.Digest[:], digest[:]) < 0 {
			updateMeta = false
		}
	}

	var ops []digestmaps.BatchOp
	if !payloadExists {
		ops = append(ops, digestmaps.BatchOp{
			Kind:  digestmaps.BatchSet,
			Key:   payloadKey,
			Value: raw,
		})
	}
	if updateMeta {
		ops = append(ops,
			digestmaps.BatchOp{
				Kind:  digestmaps.BatchSet,
				Key:   metaKey,
				Value: encodedMeta,
			},
			digestmaps.BatchOp{
				Kind:  digestmaps.BatchSet,
				Key:   bucketKey,
				Value: nil,
			},
		)
	}

	if len(ops) > 0 {
		if err := s.engine.ApplyBatch(ops, s.syncWrites); err != nil {
			return 0, false, fmt.Errorf("blobdht: persist manifest: %w", err)
		}
	}

	if !payloadExists {
		s.digests[sym] = struct{}{}
		s.fingerprint = s.fingerprint.XOR(sym)
		return sym, true, nil
	}
	return sym, false, nil
}

func (s *KVManifestStore) InsertBatch(elems ...*blobdhtpb.Manifest) (int, error) {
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

func (s *KVManifestStore) Contains(m *blobdhtpb.Manifest) (*blobdhtpb.Manifest, bool, error) {
	return s.GetByDigest(s.Digest(m))
}

func (s *KVManifestStore) ContainsDigest(sym digestmaps.DigestSymbol) bool {
	s.mu.RLock()
	_, ok := s.digests[sym]
	s.mu.RUnlock()
	return ok
}

func (s *KVManifestStore) GetByDigest(sym digestmaps.DigestSymbol) (*blobdhtpb.Manifest, bool, error) {
	s.mu.RLock()
	if s.closed {
		s.mu.RUnlock()
		return nil, false, digestmaps.ErrStoreClosed
	}
	if _, ok := s.digests[sym]; !ok {
		s.mu.RUnlock()
		return nil, false, nil
	}
	s.mu.RUnlock()

	raw, found, err := s.engine.Get(makeManifestPayloadKey(sym))
	if err != nil {
		return nil, false, fmt.Errorf("blobdht: get manifest payload: %w", err)
	}
	if !found {
		return nil, false, nil
	}
	m := &blobdhtpb.Manifest{}
	if err := proto.Unmarshal(raw, m); err != nil {
		return nil, false, fmt.Errorf("blobdht: unmarshal manifest payload: %w", err)
	}
	return m, true, nil
}

func (s *KVManifestStore) GetByDigests(digests []digestmaps.DigestSymbol) ([]*blobdhtpb.Manifest, bool, error) {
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

func (s *KVManifestStore) ForEach(fn func(*blobdhtpb.Manifest) error) error {
	syms, err := s.DigestsCopy()
	if err != nil {
		return err
	}
	for _, sym := range syms {
		m, found, err := s.GetByDigest(sym)
		if err != nil {
			return err
		}
		if !found {
			continue
		}
		if err := fn(m); err != nil {
			if errors.Is(err, digestmaps.ErrStopIteration) {
				return nil
			}
			return err
		}
	}
	return nil
}

func (s *KVManifestStore) DigestsCopy() ([]digestmaps.DigestSymbol, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return nil, digestmaps.ErrStoreClosed
	}
	out := make([]digestmaps.DigestSymbol, 0, len(s.digests))
	for sym := range s.digests {
		out = append(out, sym)
	}
	return out, nil
}

func (s *KVManifestStore) Size() int {
	s.mu.RLock()
	n := len(s.digests)
	s.mu.RUnlock()
	return n
}

func (s *KVManifestStore) Empty() bool {
	return s.Size() == 0
}

func (s *KVManifestStore) Fingerprint() digestmaps.DigestSymbol {
	s.mu.RLock()
	fp := s.fingerprint
	s.mu.RUnlock()
	return fp
}

// Get retrieves the full Manifest and canonical 32-byte digest for bucket/key.
func (s *KVManifestStore) Get(bucket, key string) (*blobdhtpb.Manifest, digestmaps.Digest, bool, error) {
	s.mu.RLock()
	if s.closed {
		s.mu.RUnlock()
		return nil, digestmaps.Digest{}, false, digestmaps.ErrStoreClosed
	}
	s.mu.RUnlock()

	rawMeta, found, err := s.engine.Get(makeManifestMetaKey(bucket, key))
	if err != nil {
		return nil, digestmaps.Digest{}, false, fmt.Errorf("blobdht: get manifest meta: %w", err)
	}
	if !found {
		return nil, digestmaps.Digest{}, false, nil
	}
	meta, err := decodeManifestMeta(rawMeta)
	if err != nil {
		return nil, digestmaps.Digest{}, false, err
	}
	if meta.Deleted {
		return nil, digestmaps.Digest{}, false, nil
	}

	rawPayload, found, err := s.engine.Get(makeManifestPayloadKey(meta.Symbol))
	if err != nil {
		return nil, digestmaps.Digest{}, false, fmt.Errorf("blobdht: get manifest payload for %s/%s: %w", bucket, key, err)
	}
	if !found {
		return nil, digestmaps.Digest{}, false, nil
	}
	m := &blobdhtpb.Manifest{}
	if err := proto.Unmarshal(rawPayload, m); err != nil {
		return nil, digestmaps.Digest{}, false, fmt.Errorf("blobdht: unmarshal manifest for %s/%s: %w", bucket, key, err)
	}
	return m, meta.Digest, true, nil
}

// GetDigest retrieves the 32-byte manifest digest and version from inline LSM metadata
// without reading the full manifest protobuf payload.
func (s *KVManifestStore) GetDigest(bucket, key string) (digestmaps.Digest, uint64, bool, error) {
	s.mu.RLock()
	if s.closed {
		s.mu.RUnlock()
		return digestmaps.Digest{}, 0, false, digestmaps.ErrStoreClosed
	}
	s.mu.RUnlock()

	rawMeta, found, err := s.engine.Get(makeManifestMetaKey(bucket, key))
	if err != nil {
		return digestmaps.Digest{}, 0, false, fmt.Errorf("blobdht: get manifest digest meta: %w", err)
	}
	if !found {
		return digestmaps.Digest{}, 0, false, nil
	}
	meta, err := decodeManifestMeta(rawMeta)
	if err != nil {
		return digestmaps.Digest{}, 0, false, err
	}
	if meta.Deleted {
		return digestmaps.Digest{}, 0, false, nil
	}
	return meta.Digest, meta.Version, true, nil
}

// ListBuckets returns all known buckets in sorted lexicographical order using a key-only scan of b/.
func (s *KVManifestStore) ListBuckets() ([]string, error) {
	s.mu.RLock()
	if s.closed {
		s.mu.RUnlock()
		return nil, digestmaps.ErrStoreClosed
	}
	s.mu.RUnlock()

	prefix := []byte(manifestBucketPrefix)
	var buckets []string
	if err := s.engine.ScanKeys(prefix, func(k []byte) error {
		buckets = append(buckets, string(k[len(prefix):]))
		return nil
	}); err != nil {
		return nil, fmt.Errorf("blobdht: list buckets: %w", err)
	}
	return buckets, nil
}

// ListPrefix returns sorted ObjectSummary entries matching bucket and prefix by scanning
// inline LSM metadata (m/<bucket>\x00<prefix>) without reading .blob manifest payloads.
func (s *KVManifestStore) ListPrefix(bucket, prefix string) ([]ObjectSummary, error) {
	s.mu.RLock()
	if s.closed {
		s.mu.RUnlock()
		return nil, digestmaps.ErrStoreClosed
	}
	s.mu.RUnlock()

	bucketPrefixLen := len(manifestMetaPrefix) + len(bucket) + 1
	scanPrefix := makeManifestMetaKey(bucket, prefix)

	var out []ObjectSummary
	if err := s.engine.ScanPrefix(scanPrefix, func(k, v []byte) error {
		if len(k) < bucketPrefixLen {
			return nil
		}
		meta, err := decodeManifestMeta(v)
		if err != nil {
			return err
		}
		if meta.Deleted {
			return nil
		}
		out = append(out, ObjectSummary{
			Bucket:         bucket,
			Key:            string(k[bucketPrefixLen:]),
			TotalSize:      meta.TotalSize,
			ChunkSize:      meta.ChunkSize,
			ChunkCount:     int(meta.ChunkCount),
			ContentType:    meta.ContentType,
			ManifestDigest: fmt.Sprintf("%x", meta.Digest),
		})
		return nil
	}); err != nil {
		return nil, fmt.Errorf("blobdht: list prefix %s/%s: %w", bucket, prefix, err)
	}
	return out, nil
}

// Close closes the store (and its underlying PersistenceEngine if CloseEngineOnClose is true).
func (s *KVManifestStore) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	shouldClose := s.closeEngine
	s.mu.Unlock()

	if shouldClose {
		return s.engine.Close()
	}
	return nil
}
