package blobdht

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"sync"

	"github.com/eika123/ifrit/core/discovery"
	"github.com/eika123/ifrit/digestmaps"
	blobdhtpb "github.com/eika123/ifrit/services/blobdht/proto"
)

var (
	ErrManifestQuorumFailed = errors.New("blobdht: manifest sample failed to reach strict majority quorum")
	ErrChunkUnavailable     = errors.New("blobdht: no honest replica could serve verified chunk")
	ErrInvalidRange         = errors.New("blobdht: invalid byte range")
)

// ReadOptions overrides per-request manifest resolution behavior.
type ReadOptions struct {
	// FaultTolerance overrides the service's default FaultToleranceMode when non-nil.
	FaultTolerance *FaultToleranceMode
	// LocalOnly bypasses remote sampling and reads solely from this node's local manifest
	// store (used by HTTP ?local=1 when an external client performs its own multi-node K-sampling).
	LocalOnly bool
}

// ResolveManifest looks up the Manifest for bucket/key using either:
//   - LocalOnly: direct local store lookup (for external HTTP K-sampling),
//   - FaultToleranceCFT (K=1): 0-RTT local fast-path with 1-peer remote fallback, or
//   - FaultToleranceBFT (K=SampleK): fail-closed bootstrap check -> Phase 1 parallel
//     GetManifestDigest across K random distinct members -> Phase 2 0-RTT local match
//     or verified preimage walk across voters V(D*).
func (s *Service) ResolveManifest(
	ctx context.Context,
	bucket string,
	key string,
	opts ...ReadOptions,
) (*blobdhtpb.Manifest, digestmaps.Digest, error) {
	if err := ValidateBucket(bucket); err != nil {
		return nil, digestmaps.Digest{}, err
	}
	if err := ValidateObjectKey(key); err != nil {
		return nil, digestmaps.Digest{}, err
	}

	var opt ReadOptions
	if len(opts) > 0 {
		opt = opts[0]
	}

	if opt.LocalOnly {
		m, d, ok, err := s.manifests.Get(bucket, key)
		if err != nil {
			return nil, digestmaps.Digest{}, fmt.Errorf("blobdht: local manifest lookup: %w", err)
		}
		if !ok {
			return nil, digestmaps.Digest{}, ErrObjectNotFound
		}
		return m, d, nil
	}

	mode := s.cfg.FaultTolerance
	if opt.FaultTolerance != nil {
		mode = *opt.FaultTolerance
	}
	if err := s.checkReady(mode); err != nil {
		return nil, digestmaps.Digest{}, err
	}

	if mode == FaultToleranceCFT {
		return s.resolveManifestCFT(ctx, bucket, key)
	}
	return s.resolveManifestBFT(ctx, bucket, key)
}

func (s *Service) resolveManifestCFT(ctx context.Context, bucket, key string) (*blobdhtpb.Manifest, digestmaps.Digest, error) {
	if m, d, ok, err := s.manifests.Get(bucket, key); err == nil && ok {
		return m, d, nil
	}
	peers := s.globalEp.LiveMembers()
	rand.Shuffle(len(peers), func(i, j int) {
		peers[i], peers[j] = peers[j], peers[i]
	})
	for _, peer := range peers {
		m, found, err := s.fetchManifestFromPeer(ctx, peer, bucket, key)
		if err != nil || !found {
			continue
		}
		if err := ValidateManifest(m, s.cfg.MaxChunkBytes); err != nil {
			continue
		}
		d, err := ManifestDigest(m)
		if err != nil {
			continue
		}
		return m, d, nil
	}
	return nil, digestmaps.Digest{}, ErrObjectNotFound
}

// resolveManifestBFT resolves the Manifest for bucket/key using a two-phase,
// digests-first probabilistic BFT quorum over s.sampleK distinct members (self +
// globalEp.LiveMembers):
//
//   - Phase 1 (lightweight digest vote): Queries k randomly sampled peers in parallel
//     via GetManifestDigest (or local manifestsIdx if self is sampled) to collect
//     32-byte manifest digests without transferring full chunk-digest lists. Requires
//     a strict majority (quorum = k/2 + 1): returns ErrObjectNotFound if >= quorum
//     report missing, or ErrManifestQuorumFailed if no digest reaches quorum.
//
//   - Phase 2 (0-RTT local check & verified preimage walk): Let D* be the winning
//     32-byte manifest digest that reached strict majority quorum in Phase 1, and
//     V(D*) be the subset of sampled peers that voted for D*. If this node's local
//     manifest already hashes to D*, returns it immediately with zero extra RPCs.
//     Otherwise walks V(D*) in random order via GetManifest until one returns a
//     structurally valid Manifest whose ManifestDigest equals D*, rejecting any
//     Phase 2 liar.
func (s *Service) resolveManifestBFT(ctx context.Context, bucket, key string) (*blobdhtpb.Manifest, digestmaps.Digest, error) {
	selfPeer := s.host.Self()
	remote := s.globalEp.LiveMembers()
	pool := make([]discovery.PeerInfo, 0, len(remote)+1)
	pool = append(pool, selfPeer)
	pool = append(pool, remote...)

	k := s.sampleK
	if len(pool) < k {
		return nil, digestmaps.Digest{}, fmt.Errorf("%w: live=%d need=%d", ErrServiceBootstrapping, len(pool), k)
	}

	rand.Shuffle(len(pool), func(i, j int) {
		pool[i], pool[j] = pool[j], pool[i]
	})
	sampled := pool[:k]
	quorum := k/2 + 1

	// Phase 1: parallel lightweight manifest digest sampling.
	type digestVote struct {
		peer   discovery.PeerInfo
		found  bool
		digest digestmaps.Digest
		err    error
	}
	votes := make(chan digestVote, k)
	for _, peer := range sampled {
		go func(p discovery.PeerInfo) {
			if p.ID == selfPeer.ID {
				d, _, ok, err := s.manifests.GetDigest(bucket, key)
				votes <- digestVote{peer: p, found: ok, digest: d, err: err}
				return
			}
			d, found, err := s.fetchManifestDigestFromPeer(ctx, p, bucket, key)
			votes <- digestVote{peer: p, found: found, digest: d, err: err}
		}(peer)
	}

	votersByDigest := make(map[digestmaps.Digest][]discovery.PeerInfo)
	notFoundVotes := 0
	var (
		winningDigest digestmaps.Digest
		winningVoters []discovery.PeerInfo
	)

	for range k {
		v := <-votes
		if v.err != nil {
			continue
		}
		if !v.found {
			notFoundVotes++
			continue
		}
		votersByDigest[v.digest] = append(votersByDigest[v.digest], v.peer)
		if len(votersByDigest[v.digest]) > len(winningVoters) {
			winningDigest = v.digest
			winningVoters = votersByDigest[v.digest]
		}
	}

	if notFoundVotes >= quorum {
		return nil, digestmaps.Digest{}, ErrObjectNotFound
	}
	if len(winningVoters) < quorum {
		return nil, digestmaps.Digest{}, fmt.Errorf("%w: top digest votes=%d notFound=%d need=%d (sampleK=%d)",
			ErrManifestQuorumFailed, len(winningVoters), notFoundVotes, quorum, k)
	}

	// Phase 2 (0-RTT local fast-path): check local store against winningDigest D*.
	if localM, localD, ok, err := s.manifests.Get(bucket, key); err == nil && ok && localD == winningDigest {
		return localM, localD, nil
	}

	// Phase 2 (verified voter walk): fetch full Manifest from voters in V(D*) until
	// one returns a structurally valid preimage hashing to D*.
	rand.Shuffle(len(winningVoters), func(i, j int) {
		winningVoters[i], winningVoters[j] = winningVoters[j], winningVoters[i]
	})
	for _, voter := range winningVoters {
		if voter.ID == selfPeer.ID {
			continue
		}
		m, found, err := s.fetchManifestFromPeer(ctx, voter, bucket, key)
		if err != nil || !found {
			continue
		}
		if err := ValidateManifest(m, s.cfg.MaxChunkBytes); err != nil {
			continue
		}
		d, err := ManifestDigest(m)
		if err != nil || d != winningDigest {
			continue // liar in Phase 2: try next voter in V(D*)
		}
		return m, d, nil
	}
	return nil, digestmaps.Digest{}, fmt.Errorf("%w: no voter in V(%x) returned a valid preimage", ErrManifestQuorumFailed, winningDigest)
}

func (s *Service) fetchManifestDigestFromPeer(
	ctx context.Context,
	peer discovery.PeerInfo,
	bucket, key string,
) (digestmaps.Digest, bool, error) {
	var zero digestmaps.Digest
	rpcCtx, cancel := context.WithTimeout(withBlobServiceMetadata(ctx, s.serviceID), s.cfg.RPCTimeout)
	defer cancel()

	cc, err := s.globalEp.ConnProvider()(rpcCtx, peer.Addr)
	if err != nil {
		return zero, false, err
	}
	resp, err := blobdhtpb.NewBlobDHTClient(cc).GetManifestDigest(rpcCtx, &blobdhtpb.GetManifestRequest{
		Bucket: bucket,
		Key:    key,
	})
	if err != nil {
		return zero, false, err
	}
	if !resp.GetFound() {
		return zero, false, nil
	}
	d, ok := digestmaps.DigestFromBytes(resp.GetManifestDigest())
	if !ok {
		return zero, false, ErrInvalidManifest
	}
	return d, true, nil
}

func (s *Service) fetchManifestFromPeer(
	ctx context.Context,
	peer discovery.PeerInfo,
	bucket, key string,
) (*blobdhtpb.Manifest, bool, error) {
	rpcCtx, cancel := context.WithTimeout(withBlobServiceMetadata(ctx, s.serviceID), s.cfg.RPCTimeout)
	defer cancel()

	cc, err := s.globalEp.ConnProvider()(rpcCtx, peer.Addr)
	if err != nil {
		return nil, false, err
	}
	resp, err := blobdhtpb.NewBlobDHTClient(cc).GetManifest(rpcCtx, &blobdhtpb.GetManifestRequest{
		Bucket: bucket,
		Key:    key,
	})
	if err != nil {
		return nil, false, err
	}
	if !resp.GetFound() || resp.GetManifest() == nil {
		return nil, false, nil
	}
	return resp.GetManifest(), true, nil
}

// Get resolves bucket/key and opens a streaming io.ReadCloser over the entire object.
func (s *Service) Get(ctx context.Context, bucket, key string, opts ...ReadOptions) (io.ReadCloser, *blobdhtpb.Manifest, error) {
	m, _, err := s.ResolveManifest(ctx, bucket, key, opts...)
	if err != nil {
		return nil, nil, err
	}
	if m.GetTotalSize() == 0 {
		return io.NopCloser(bytes.NewReader(nil)), m, nil
	}
	rc, err := s.OpenRangeReader(ctx, m, 0, m.GetTotalSize()-1)
	if err != nil {
		return nil, nil, err
	}
	return rc, m, nil
}

// OpenRangeReader opens a bounded sliding-window parallel reader covering the inclusive
// byte range [byteStart, byteEnd] of manifest. Chunks are fetched concurrently across
// partitions and (S x C) DataPlane lanes, SHA-256 verified on arrival, and failed over
// across partition replicas on timeout or corruption.
func (s *Service) OpenRangeReader(
	ctx context.Context,
	manifest *blobdhtpb.Manifest,
	byteStart uint64,
	byteEnd uint64,
) (io.ReadCloser, error) {
	if manifest == nil {
		return nil, ErrInvalidManifest
	}
	totalSize := manifest.GetTotalSize()
	if totalSize == 0 {
		if byteStart == 0 && byteEnd == 0 {
			return io.NopCloser(bytes.NewReader(nil)), nil
		}
		return nil, ErrInvalidRange
	}
	if byteStart > byteEnd || byteEnd >= totalSize {
		return nil, fmt.Errorf("%w: [%d, %d] out of total_size %d", ErrInvalidRange, byteStart, byteEnd, totalSize)
	}

	chunkSize := uint64(manifest.GetChunkSize())
	firstChunk := int(byteStart / chunkSize)
	lastChunk := int(byteEnd / chunkSize)
	numChunks := lastChunk - firstChunk + 1

	readCtx, cancel := context.WithCancel(ctx)
	window := max(min(s.cfg.PrefetchChunks, numChunks), 1)
	workers := max(min(s.cfg.StreamConcurrency, numChunks), 1)

	slots := make([]chan chunkSlotResult, numChunks)
	for i := range slots {
		slots[i] = make(chan chunkSlotResult, 1)
	}

	// Backpressure semaphore bounds RAM to at most PrefetchChunks in flight / buffered.
	sem := make(chan struct{}, window)
	jobs := make(chan int, workers)

	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for relIdx := range jobs {
				absIdx := firstChunk + relIdx
				d, ok := digestmaps.DigestFromBytes(manifest.GetChunkDigests()[absIdx])
				if !ok {
					slots[relIdx] <- chunkSlotResult{err: ErrInvalidManifest}
					continue
				}

				expectedStart := uint64(absIdx) * chunkSize
				expectedLen := int(min(chunkSize, totalSize-expectedStart))

				data, err := s.fetchVerifiedChunk(readCtx, d, expectedLen)
				slots[relIdx] <- chunkSlotResult{data: data, err: err}
			}
		})
	}

	// Feeder goroutine acquires a window token before enqueueing each chunk.
	wg.Go(func() {
		defer close(jobs)
		for relIdx := range numChunks {
			select {
			case sem <- struct{}{}:
			case <-readCtx.Done():
				return
			}
			select {
			case jobs <- relIdx:
			case <-readCtx.Done():
				return
			}
		}
	})

	return &rangeReader{
		ctx:        readCtx,
		cancel:     cancel,
		wg:         &wg,
		slots:      slots,
		sem:        sem,
		chunkSize:  chunkSize,
		firstChunk: firstChunk,
		lastChunk:  lastChunk,
		byteStart:  byteStart,
		byteEnd:    byteEnd,
		nextRelIdx: 0,
	}, nil
}

type chunkSlotResult struct {
	data []byte
	err  error
}

// rangeReader streams [byteStart, byteEnd] in order from an out-of-order parallel
// chunk-fetcher pool while bounding buffered RAM via a sliding-window semaphore:
//   - slots[i] decouples parallel worker completion order from sequential Read() order.
//   - sem (capacity = window <= PrefetchChunks) limits total in-flight and buffered
//     unconsumed chunks; the feeder acquires a token per chunk, and Read() releases it
//     when taking ownership of slots[nextRelIdx].
type rangeReader struct {
	ctx        context.Context
	cancel     context.CancelFunc
	wg         *sync.WaitGroup
	slots      []chan chunkSlotResult
	sem        chan struct{}
	chunkSize  uint64
	firstChunk int
	lastChunk  int
	byteStart  uint64
	byteEnd    uint64
	nextRelIdx int
	cur        []byte
	closeOnce  sync.Once
}

// Read copies the next bytes of [byteStart, byteEnd] into p, advancing the sliding
// window as each chunk is consumed and trimming the first/last chunks to exact range
// boundaries. Any chunk fetch error cancels remaining prefetch workers immediately.
func (rr *rangeReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for len(rr.cur) == 0 {
		if rr.nextRelIdx >= len(rr.slots) {
			return 0, io.EOF
		}
		var res chunkSlotResult
		select {
		case res = <-rr.slots[rr.nextRelIdx]:
		case <-rr.ctx.Done():
			return 0, rr.ctx.Err()
		}
		relIdx := rr.nextRelIdx
		rr.nextRelIdx++
		// Release sliding-window token now that we took ownership of this chunk.
		select {
		case <-rr.sem:
		default:
		}
		if res.err != nil {
			rr.cancel()
			return 0, res.err
		}
		slice := res.data
		absIdx := rr.firstChunk + relIdx
		if absIdx == rr.lastChunk {
			endOff := int(rr.byteEnd%rr.chunkSize) + 1
			if endOff < len(slice) {
				slice = slice[:endOff]
			}
		}
		if absIdx == rr.firstChunk {
			startOff := int(rr.byteStart % rr.chunkSize)
			if startOff > len(slice) {
				return 0, ErrInvalidRange
			}
			slice = slice[startOff:]
		}
		rr.cur = slice
	}

	n := copy(p, rr.cur)
	rr.cur = rr.cur[n:]
	return n, nil
}

// Close cancels any in-flight prefetch workers and waits for the worker pool and
// feeder goroutine to exit so early closes (e.g. client disconnects or seeks) leak nothing.
func (rr *rangeReader) Close() error {
	rr.closeOnce.Do(func() {
		rr.cancel()
		rr.wg.Wait()
	})
	return nil
}

// fetchVerifiedChunk retrieves the chunk matching digest and expectedLen, checking local
// storage first and otherwise failing over across all valid live replicas in digest's
// partition while strictly verifying SHA-256(data) == digest on every response.
func (s *Service) fetchVerifiedChunk(ctx context.Context, digest digestmaps.Digest, expectedLen int) ([]byte, error) {
	part := ChunkPartition(digest, s.cfg.Partitions)

	// 0-RTT local fast-path if this node belongs to part.
	if part == s.selfPartition {
		if data, ok := s.getLocalCommittedChunk(digest); ok && len(data) == expectedLen && digestmaps.SumDigest(data) == digest {
			return data, nil
		}
		if data, ok := s.staging.Get(digest); ok && len(data) == expectedLen && digestmaps.SumDigest(data) == digest {
			return data, nil
		}
	}

	candidates := ValidPartitionMembers(s.host, s.serviceID, part, s.cfg.Partitions)
	rand.Shuffle(len(candidates), func(i, j int) {
		candidates[i], candidates[j] = candidates[j], candidates[i]
	})

	var lastErr error
	for _, peer := range candidates {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		data, err := s.fetchChunkFromPeer(ctx, peer, digest, expectedLen)
		if err != nil {
			lastErr = err
			continue // timeout, not found, or Byzantine corruption -> fail over!
		}
		return data, nil
	}
	if lastErr != nil {
		return nil, fmt.Errorf("%w (digest=%x partition=%d): %v", ErrChunkUnavailable, digest[:digestmaps.DigestSymbolSize], part, lastErr)
	}
	return nil, fmt.Errorf("%w (digest=%x partition=%d: 0 live replicas)", ErrChunkUnavailable, digest[:digestmaps.DigestSymbolSize], part)
}

func (s *Service) fetchChunkFromPeer(
	ctx context.Context,
	peer discovery.PeerInfo,
	digest digestmaps.Digest,
	expectedLen int,
) ([]byte, error) {
	rpcCtx, cancel := context.WithTimeout(withBlobServiceMetadata(ctx, s.serviceID), s.cfg.RPCTimeout)
	defer cancel()

	cc, err := s.globalEp.ConnProvider()(rpcCtx, peer.Addr)
	if err != nil {
		return nil, err
	}
	stream, err := blobdhtpb.NewBlobDHTClient(cc).StreamChunks(rpcCtx)
	if err != nil {
		return nil, err
	}
	if err := stream.Send(&blobdhtpb.GetChunkRequest{ChunkDigest: digest[:]}); err != nil {
		return nil, err
	}
	_ = stream.CloseSend()

	frame, err := stream.Recv()
	if err != nil {
		return nil, err
	}
	if !frame.GetFound() || frame.GetChunk() == nil {
		return nil, ErrChunkUnavailable
	}
	data := frame.GetChunk().GetData()
	if len(data) != expectedLen {
		return nil, fmt.Errorf("%w: got %d bytes, expected %d", ErrDigestMismatch, len(data), expectedLen)
	}
	if digestmaps.SumDigest(data) != digest {
		return nil, ErrDigestMismatch
	}
	return data, nil
}
