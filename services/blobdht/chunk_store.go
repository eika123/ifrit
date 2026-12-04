package blobdht

import (
	"fmt"
	"slices"

	"github.com/eika123/ifrit/digestmaps"
	blobdhtpb "github.com/eika123/ifrit/services/blobdht/proto"
)

// chunkBinaryCodec serializes *blobdhtpb.Chunk directly as [digest:32B][data...]
// with zero protobuf reflection/escaping overhead for 1-2 MiB chunk payloads.
type chunkBinaryCodec struct{}

func (chunkBinaryCodec) Encode(c *blobdhtpb.Chunk) ([]byte, error) {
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

func (chunkBinaryCodec) Decode(raw []byte) (*blobdhtpb.Chunk, error) {
	if len(raw) < digestmaps.DigestSize {
		return nil, fmt.Errorf("%w: truncated chunk record (%d bytes)", ErrDigestMismatch, len(raw))
	}
	return &blobdhtpb.Chunk{
		Digest: slices.Clone(raw[:digestmaps.DigestSize]),
		Data:   slices.Clone(raw[digestmaps.DigestSize:]),
	}, nil
}

// PersistentChunkStoreConfig configures a PersistenceEngine-backed ChunkStore.
type PersistentChunkStoreConfig struct {
	Engine             digestmaps.PersistenceEngine
	Namespace          string
	SyncMode           digestmaps.SyncMode
	CloseEngineOnClose bool
}

// PersistentChunkStore implements ChunkStore and MutableReverseIndexStore over
// digestmaps.StagedPersistentStore[digestmaps.Digest, *blobdhtpb.Chunk].
//
// Large chunk payloads (>= 4 KiB) are separated into Pebble v2 .blob files while
// startup scans only prefixes and tiny 8-byte metadata entries. HasChunk is an O(1)
// in-memory map check with zero disk I/O.
type PersistentChunkStore struct {
	*digestmaps.StagedPersistentStore[digestmaps.Digest, *blobdhtpb.Chunk]
}

var (
	_ ChunkStore                                                                     = (*PersistentChunkStore)(nil)
	_ digestmaps.MutableReverseIndexStore[*blobdhtpb.Chunk, digestmaps.DigestSymbol] = (*PersistentChunkStore)(nil)
	_ digestmaps.ZeroCopyStagedStore[digestmaps.Digest]                              = (*PersistentChunkStore)(nil)
	_ zeroCopyChunkStore                                                             = (*PersistentChunkStore)(nil)
)

// NewPersistentChunkStore opens a PersistentChunkStore backed by cfg.Engine.
func NewPersistentChunkStore(cfg PersistentChunkStoreConfig) (*PersistentChunkStore, error) {
	ns := cfg.Namespace
	if ns == "" {
		ns = "chunks"
	}
	store, err := digestmaps.NewStagedPersistentStore(digestmaps.StagedPersistentStoreConfig[digestmaps.Digest, *blobdhtpb.Chunk]{
		Engine:              cfg.Engine,
		Namespace:           ns,
		Hasher:              hashChunk,
		Codec:               chunkBinaryCodec{},
		FullDigestExtractor: extractChunkKey,
		EncodeFullDigest: func(d digestmaps.Digest) []byte {
			return d[:]
		},
		DecodeFullDigest: func(b []byte) (digestmaps.Digest, error) {
			d, ok := digestmaps.DigestFromBytes(b)
			if !ok {
				return digestmaps.Digest{}, fmt.Errorf("blobdht: corrupt chunk full digest length %d", len(b))
			}
			return d, nil
		},
		SyncMode:           cfg.SyncMode,
		CloseEngineOnClose: cfg.CloseEngineOnClose,
	})
	if err != nil {
		return nil, fmt.Errorf("blobdht: open persistent chunk store: %w", err)
	}
	return &PersistentChunkStore{StagedPersistentStore: store}, nil
}

// HasChunk reports whether digest is committed locally (O(1) RAM lookup, zero disk I/O).
func (s *PersistentChunkStore) HasChunk(digest digestmaps.Digest) bool {
	return s.ContainsFullDigest(digest)
}

// GetChunk retrieves an owned copy of the committed chunk payload for digest.
func (s *PersistentChunkStore) GetChunk(digest digestmaps.Digest) ([]byte, bool, error) {
	chunk, found, err := s.GetByFullDigest(digest)
	return chunkDataResult(chunk, found, err)
}

func chunkDataResult(chunk *blobdhtpb.Chunk, found bool, err error) ([]byte, bool, error) {
	if err != nil || !found || chunk == nil {
		return nil, false, err
	}
	return chunk.GetData(), true, nil
}

// zeroCopyChunkStore is an optional capability implemented by ChunkStores backed by
// StagedPersistentStore, enabling single-write disk staging inside the same database and
// zero-copy metadata-only promotion into the committed index.
type zeroCopyChunkStore interface {
	digestmaps.ZeroCopyStagedStore[digestmaps.Digest]
	StageChunks(chunks ...*blobdhtpb.Chunk) error
	GetStagedChunk(digest digestmaps.Digest) ([]byte, bool, error)
	DeleteStagedChunks(digests []digestmaps.Digest) error
}

// StageChunks persists uncommitted chunks into the store's on-disk staging namespace without
// exposing them as committed chunks.
func (s *PersistentChunkStore) StageChunks(chunks ...*blobdhtpb.Chunk) error {
	return s.StageBatch(chunks...)
}

// GetStagedChunk retrieves the payload bytes of a staged (uncommitted) chunk.
func (s *PersistentChunkStore) GetStagedChunk(digest digestmaps.Digest) ([]byte, bool, error) {
	chunk, found, err := s.GetStaged(digest)
	return chunkDataResult(chunk, found, err)
}

// DeleteStagedChunks deletes uncommitted staged chunks and their unreferenced symbols/ payloads.
func (s *PersistentChunkStore) DeleteStagedChunks(digests []digestmaps.Digest) error {
	return s.DeleteStaged(digests)
}
