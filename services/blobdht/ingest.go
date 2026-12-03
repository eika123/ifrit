package blobdht

import (
	"context"
	"encoding/hex"
	"errors"

	"fmt"
	"io"
	"math/rand/v2"
	"mime"
	"path/filepath"
	"sync"
	"time"

	"github.com/eika123/ifrit/digestmaps"

	"github.com/eika123/ifrit/core/discovery"
	blobdhtpb "github.com/eika123/ifrit/services/blobdht/proto"
)

var (
	ErrPartitionUnavailable = errors.New("blobdht: no live reachable replica available for target partition")
)

// ChunkSpan describes the exact byte range and content digest of one chunk within an object.
type ChunkSpan struct {
	Index     int    `json:"index"`
	ByteStart uint64 `json:"byte_start"` // inclusive
	ByteEnd   uint64 `json:"byte_end"`   // exclusive
	SHA256Hex string `json:"sha256"`
	Partition uint64 `json:"partition"`
}

// UploadReceipt is returned by Put and HTTP PUT so an uploading client can independently
// verify that the gateway chunked its input stream honestly and then confirm via K other
// peers that the exact manifest_digest propagated without equivocation.
type UploadReceipt struct {
	Bucket         string              `json:"bucket"`
	Key            string              `json:"key"`
	Version        uint64              `json:"version"`
	ManifestDigest string              `json:"manifest_digest"` // hex SHA-256 of canonical Manifest
	IngestPeerID   string              `json:"ingest_peer_id"`  // hex Fireflies peer ID of the ingest node
	TotalSize      uint64              `json:"total_size"`
	ChunkSize      uint32              `json:"chunk_size"`
	ContentType    string              `json:"content_type"`
	Chunks         []ChunkSpan         `json:"chunks"`
	Manifest       *blobdhtpb.Manifest `json:"manifest"`
}

// BuildUploadReceipt constructs an UploadReceipt with explicit byte ranges and partition
// assignments for manifest.
func BuildUploadReceipt(m *blobdhtpb.Manifest, digest digestmaps.Digest, ingestPeerIDHex string, numPartitions uint64) *UploadReceipt {
	chunkSize := uint64(m.GetChunkSize())
	totalSize := m.GetTotalSize()
	rawDigests := m.GetChunkDigests()
	spans := make([]ChunkSpan, len(rawDigests))
	for i, raw := range rawDigests {
		start := uint64(i) * chunkSize
		end := min(start+chunkSize, totalSize)
		d, _ := digestmaps.DigestFromBytes(raw)
		spans[i] = ChunkSpan{
			Index:     i,
			ByteStart: start,
			ByteEnd:   end,
			SHA256Hex: hex.EncodeToString(raw),
			Partition: ChunkPartition(d, numPartitions),
		}
	}
	return &UploadReceipt{
		Bucket:         m.GetBucket(),
		Key:            m.GetKey(),
		Version:        m.GetVersion(),
		ManifestDigest: hex.EncodeToString(digest[:]),
		IngestPeerID:   ingestPeerIDHex,
		TotalSize:      totalSize,
		ChunkSize:      m.GetChunkSize(),
		ContentType:    m.GetContentType(),
		Chunks:         spans,
		Manifest:       m,
	}
}

type ingestJob struct {
	index  int
	digest digestmaps.Digest
	data   []byte
}

// Put streams r chunk-by-chunk into bounded TTL staging caches on each chunk's target
// partition replicas, commits the Manifest into the global ratelessIBLT store once all
// chunks are staged, sends fast-path CommitChunks hints, and returns an UploadReceipt.
//
// Phase 1 write-once semantics:
//   - Returns (receipt, true, nil) for a newly created object.
//   - Returns (receipt, false, nil) if an identical object (same ManifestDigest) already exists.
//   - Returns (nil, false, ErrObjectExists) if bucket/key already exists with different content.
func (s *Service) Put(
	ctx context.Context,
	bucket string,
	key string,
	contentType string,
	r io.Reader,
) (*UploadReceipt, bool, error) {
	if err := ValidateBucket(bucket); err != nil {
		return nil, false, err
	}
	if err := ValidateObjectKey(key); err != nil {
		return nil, false, err
	}
	if r == nil {
		return nil, false, errors.New("blobdht: reader cannot be nil")
	}
	if err := s.checkReady(s.cfg.FaultTolerance); err != nil {
		return nil, false, err
	}
	if contentType == "" {
		if inferred := mime.TypeByExtension(filepath.Ext(key)); inferred != "" {
			contentType = inferred
		} else {
			contentType = "application/octet-stream"
		}
	}

	digests, totalSize, stagedByPeer, err := s.streamAndStageChunks(ctx, r)
	if err != nil {
		return nil, false, err
	}

	selfID := s.host.Self().ID
	manifest := &blobdhtpb.Manifest{
		Bucket:          bucket,
		Key:             key,
		Version:         1,
		TotalSize:       totalSize,
		ChunkSize:       s.cfg.ChunkSize,
		ContentType:     contentType,
		CreatedUnixNano: time.Now().UnixNano(),
		ChunkDigests:    digests,
		PublisherId:     []byte(selfID),
	}

	// For idempotency checks on Phase 1 write-once objects, compare chunk digests + metadata
	// if bucket/key already exists (ignoring CreatedUnixNano/PublisherId differences).
	s.manifestPutMu.Lock()
	existing, existingDigest, exists, err := s.manifests.Get(bucket, key)
	if err != nil {
		s.manifestPutMu.Unlock()
		return nil, false, fmt.Errorf("blobdht: check existing manifest: %w", err)
	}
	if exists {
		s.manifestPutMu.Unlock()
		if manifestsHaveIdenticalContent(existing, manifest) {
			return BuildUploadReceipt(existing, existingDigest, hex.EncodeToString([]byte(selfID)), s.cfg.Partitions), false, nil
		}
		return nil, false, ErrObjectExists
	}

	entryDigest, err := ManifestDigest(manifest)
	if err != nil {
		s.manifestPutMu.Unlock()
		return nil, false, err
	}
	_, created, err := s.manifestsStore.Insert(manifest)
	s.manifestPutMu.Unlock()
	if err != nil {
		return nil, false, fmt.Errorf("blobdht: insert manifest: %w", err)
	}
	if created {
		s.promoteManifestChunks(manifest)
		s.sendCommitHints(ctx, stagedByPeer)
	}

	return BuildUploadReceipt(manifest, entryDigest, hex.EncodeToString([]byte(selfID)), s.cfg.Partitions), created, nil
}

// streamAndStageChunks reads r in fixed-size chunks, hashes each chunk, and fans out
// staging across the target partition replicas using a bounded worker pool.
func (s *Service) streamAndStageChunks(
	ctx context.Context,
	r io.Reader,
) ([][]byte, uint64, map[string][][]byte, error) {
	uploadCtx, cancelUpload := context.WithCancel(ctx)
	defer cancelUpload()

	chunkSize := int(s.cfg.ChunkSize)
	workers := s.cfg.StreamConcurrency
	jobs := make(chan ingestJob, workers)

	var (
		mu           sync.Mutex
		stagedByPeer = make(map[string][][]byte)
		firstErr     error
		errOnce      sync.Once
	)
	setErr := func(err error) {
		errOnce.Do(func() {
			firstErr = err
			cancelUpload()
		})
	}

	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for job := range jobs {
				if uploadCtx.Err() != nil {
					return
				}
				peers, err := s.stageChunkToPartition(uploadCtx, job.digest, job.data)
				if err != nil {
					setErr(fmt.Errorf("stage chunk %d: %w", job.index, err))
					return
				}
				mu.Lock()
				for _, addr := range peers {
					stagedByPeer[addr] = append(stagedByPeer[addr], append([]byte(nil), job.digest[:]...))
				}
				mu.Unlock()
			}
		})
	}

	digests, totalSize, readErr := enqueueUploadChunks(uploadCtx, r, chunkSize, jobs)
	if readErr != nil {
		setErr(readErr)
	}
	close(jobs)
	wg.Wait()

	if firstErr != nil {
		return nil, 0, nil, firstErr
	}
	if ctx.Err() != nil {
		return nil, 0, nil, ctx.Err()
	}
	return digests, totalSize, stagedByPeer, nil
}

// enqueueUploadChunks reads r in chunkSize pieces, hashes each chunk, and sends
// ingestJobs onto jobs until EOF, error, or ctx cancellation.
func enqueueUploadChunks(
	ctx context.Context,
	r io.Reader,
	chunkSize int,
	jobs chan<- ingestJob,
) ([][]byte, uint64, error) {
	var (
		digests   [][]byte
		totalSize uint64
		chunkIdx  int
	)
	for {
		buf := make([]byte, chunkSize)
		n, readErr := readFullChunk(r, buf)
		if n > 0 {
			if chunkIdx >= MaxChunksPerManifest {
				return nil, 0, fmt.Errorf("%w: object exceeds max %d chunks", ErrInvalidManifest, MaxChunksPerManifest)
			}
			chunkData := buf[:n]
			d := digestmaps.SumDigest(chunkData)
			digests = append(digests, append([]byte(nil), d[:]...))
			totalSize += uint64(n)

			select {
			case jobs <- ingestJob{index: chunkIdx, digest: d, data: chunkData}:
				chunkIdx++
			case <-ctx.Done():
				return digests, totalSize, nil
			}
		}
		if errors.Is(readErr, io.EOF) {
			return digests, totalSize, nil
		}
		if readErr != nil {
			return nil, 0, fmt.Errorf("read upload stream: %w", readErr)
		}
		if ctx.Err() != nil {
			return digests, totalSize, nil
		}
	}
}

// readFullChunk reads up to len(buf) bytes from r, returning (n, nil) when buf is filled,
// (n, io.EOF) ONLY when r genuinely signals io.EOF, and (n, err) on any other stream error
// (including io.ErrUnexpectedEOF from a truncated HTTP body).
func readFullChunk(r io.Reader, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := r.Read(buf[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

// stageChunkToPartition stages (digest, data) to the correct partiton;
// up to IngestReplicaFanout valid live in the target partition,
// returning the remote peer addresses that staged it.
func (s *Service) stageChunkToPartition(ctx context.Context, digest digestmaps.Digest, data []byte) ([]string, error) {
	part := ChunkPartition(digest, s.cfg.Partitions)
	fanout := s.cfg.IngestReplicaFanout
	acked := 0
	var stagedRemote []string

	if part == s.selfPartition {
		if !s.HasLocalCommittedChunk(digest) {
			if err := s.staging.Put(digest, data); err != nil {
				return nil, err
			}
		}
		acked++
	}

	if acked >= fanout {
		return stagedRemote, nil
	}

	candidates := ValidPartitionMembers(s.host, s.serviceID, part, s.cfg.Partitions)
	rand.Shuffle(len(candidates), func(i, j int) {
		candidates[i], candidates[j] = candidates[j], candidates[i]
	})

	var lastErr error
	for _, peer := range candidates {
		if acked >= fanout {
			break
		}
		if err := s.putChunkToPeer(ctx, peer, digest, data); err != nil {
			lastErr = err
			continue
		}
		acked++
		stagedRemote = append(stagedRemote, peer.Addr)
	}

	if acked == 0 {
		if lastErr != nil {
			return nil, fmt.Errorf("%w (partition %d): %v", ErrPartitionUnavailable, part, lastErr)
		}
		return nil, fmt.Errorf("%w (partition %d has 0 live valid members)", ErrPartitionUnavailable, part)
	}
	return stagedRemote, nil
}

func (s *Service) putChunkToPeer(ctx context.Context, peer discovery.PeerInfo, digest digestmaps.Digest, data []byte) error {
	rpcCtx, cancel := context.WithTimeout(withBlobServiceMetadata(ctx, s.serviceID), s.cfg.RPCTimeout)
	defer cancel()

	cc, err := s.globalEp.ConnProvider()(rpcCtx, peer.Addr)
	if err != nil {
		return err
	}
	stream, err := blobdhtpb.NewBlobDHTClient(cc).PutChunks(rpcCtx)
	if err != nil {
		return err
	}
	if err := stream.Send(&blobdhtpb.Chunk{
		Digest: digest[:],
		Data:   data,
	}); err != nil {
		return err
	}
	_, err = stream.CloseAndRecv()
	return err
}

func (s *Service) sendCommitHints(ctx context.Context, stagedByPeer map[string][][]byte) {
	if len(stagedByPeer) == 0 {
		return
	}
	var wg sync.WaitGroup
	for addr, digests := range stagedByPeer {
		wg.Add(1)
		go func(peerAddr string, ds [][]byte) {
			defer wg.Done()
			rpcCtx, cancel := context.WithTimeout(withBlobServiceMetadata(ctx, s.serviceID), s.cfg.RPCTimeout)
			defer cancel()
			cc, err := s.globalEp.ConnProvider()(rpcCtx, peerAddr)
			if err != nil {
				return
			}
			_, _ = blobdhtpb.NewBlobDHTClient(cc).CommitChunks(rpcCtx, &blobdhtpb.CommitChunksRequest{
				ChunkDigests: ds,
			})
		}(addr, digests)
	}
	wg.Wait()
}
