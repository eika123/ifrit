package blobdht

import (
	"fmt"
	"slices"

	"github.com/eika123/ifrit/digestmaps"
	blobdhtpb "github.com/eika123/ifrit/services/blobdht/proto"
)

// chunkKVCodec serializes *blobdhtpb.Chunk directly as [digest:32B][data...]
// with zero protobuf reflection/escaping overhead for 1-2 MiB chunk payloads.
type chunkKVCodec struct{}

func (chunkKVCodec) Encode(c *blobdhtpb.Chunk) ([]byte, error) {
	if c == nil {
		return nil, ErrDigestMismatch
	}
	d, ok := digestmaps.DigestFromBytes(c.GetDigest())
	if !ok {
		return nil, fmt.Errorf("%w: chunk digest length %d != %d", ErrDigestMismatch, len(c.GetDigest()), digestmaps.DigestSize)
	}
	data := c.GetData()
	buf := make([]byte, digestmaps.DigestSize+len(data))
	copy(buf[:digestmaps.DigestSize], d[:])
	copy(buf[digestmaps.DigestSize:], data)
	return buf, nil
}

func (chunkKVCodec) Decode(raw []byte) (*blobdhtpb.Chunk, error) {
	if len(raw) < digestmaps.DigestSize {
		return nil, fmt.Errorf("%w: truncated chunk record (%d bytes)", ErrDigestMismatch, len(raw))
	}
	return &blobdhtpb.Chunk{
		Digest: slices.Clone(raw[:digestmaps.DigestSize]),
		Data:   slices.Clone(raw[digestmaps.DigestSize:]),
	}, nil
}

// KVChunkStoreConfig configures a KVEngine-backed ChunkStore.
type KVChunkStoreConfig struct {
	Engine             digestmaps.KVEngine
	Namespace          string
	SyncMode           digestmaps.SyncMode
	CloseEngineOnClose bool
}

// KVChunkStore implements ChunkStore and MutableReverseIndexStore over
// digestmaps.UniqueKeyedKVStore[digestmaps.Digest, *blobdhtpb.Chunk].
//
// Large chunk payloads (>= 4 KiB) are separated into Pebble v2 .blob files while
// startup scans only keys and tiny 8-byte secondary entries. HasChunk is an O(1)
// in-memory map check with zero disk I/O.
type KVChunkStore struct {
	*digestmaps.UniqueKeyedKVStore[digestmaps.Digest, *blobdhtpb.Chunk]
}

var (
	_ ChunkStore                                                                     = (*KVChunkStore)(nil)
	_ digestmaps.MutableReverseIndexStore[*blobdhtpb.Chunk, digestmaps.DigestSymbol] = (*KVChunkStore)(nil)
)

// NewKVChunkStore opens a KVChunkStore backed by cfg.Engine.
func NewKVChunkStore(cfg KVChunkStoreConfig) (*KVChunkStore, error) {
	ns := cfg.Namespace
	if ns == "" {
		ns = "chunks"
	}
	store, err := digestmaps.NewUniqueKeyedKVStore(digestmaps.UniqueKeyedKVStoreConfig[digestmaps.Digest, *blobdhtpb.Chunk]{
		Engine:       cfg.Engine,
		Namespace:    ns,
		Hasher:       hashChunk,
		Codec:        chunkKVCodec{},
		KeyExtractor: extractChunkKey,
		KeyEncode: func(d digestmaps.Digest) []byte {
			return d[:]
		},
		KeyDecode: func(b []byte) (digestmaps.Digest, error) {
			d, ok := digestmaps.DigestFromBytes(b)
			if !ok {
				return digestmaps.Digest{}, fmt.Errorf("blobdht: corrupt chunk secondary key length %d", len(b))
			}
			return d, nil
		},
		SyncMode:           cfg.SyncMode,
		CloseEngineOnClose: cfg.CloseEngineOnClose,
	})
	if err != nil {
		return nil, fmt.Errorf("blobdht: open kv chunk store: %w", err)
	}
	return &KVChunkStore{UniqueKeyedKVStore: store}, nil
}

// HasChunk reports whether digest is committed locally (O(1) RAM lookup, zero disk I/O).
func (s *KVChunkStore) HasChunk(digest digestmaps.Digest) bool {
	return s.ContainsKey(digest)
}

// GetChunk retrieves an owned copy of the committed chunk payload for digest.
func (s *KVChunkStore) GetChunk(digest digestmaps.Digest) ([]byte, bool, error) {
	chunk, found, err := s.GetByKey(digest)
	return chunkDataResult(chunk, found, err)
}

func chunkDataResult(chunk *blobdhtpb.Chunk, found bool, err error) ([]byte, bool, error) {
	if err != nil || !found || chunk == nil {
		return nil, false, err
	}
	return chunk.GetData(), true, nil
}

// stagedChunkStore is an optional capability implemented by ChunkStores backed by
// UniqueKeyedKVStore, enabling single-write staging inside the same KV database and
// zero-copy metadata-only promotion into the committed index.
type stagedChunkStore interface {
	StageChunks(chunks ...*blobdhtpb.Chunk) error
	GetStagedChunk(digest digestmaps.Digest) ([]byte, bool, error)
	PromoteStagedBatch(digests []digestmaps.Digest) ([]digestmaps.DigestSymbol, error)
	DeleteStagedChunks(digests []digestmaps.Digest) error
}

// StageChunks persists uncommitted chunks into the store's staging namespace without
// exposing them as committed chunks.
func (s *KVChunkStore) StageChunks(chunks ...*blobdhtpb.Chunk) error {
	return s.StageBatch(chunks...)
}

// GetStagedChunk retrieves the payload bytes of a staged (uncommitted) chunk.
func (s *KVChunkStore) GetStagedChunk(digest digestmaps.Digest) ([]byte, bool, error) {
	chunk, found, err := s.GetStaged(digest)
	return chunkDataResult(chunk, found, err)
}

// DeleteStagedChunks deletes uncommitted staged chunks and their unreferenced digests.
func (s *KVChunkStore) DeleteStagedChunks(digests []digestmaps.Digest) error {
	return s.DeleteStagedBatch(digests)
}
