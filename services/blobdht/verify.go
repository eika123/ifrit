package blobdht

import (
	"context"
	"encoding/hex"
	"errors"

	"fmt"
	"github.com/eika123/ifrit/digestmaps"
	"io"
	"math/rand/v2"
	"time"

	"github.com/eika123/ifrit/core/discovery"
	blobdhtpb "github.com/eika123/ifrit/services/blobdht/proto"
)

var (
	ErrReceiptMismatch         = errors.New("blobdht: upload receipt does not match source stream")
	ErrManifestEquivocation    = errors.New("blobdht: cluster peers report conflicting manifest digest (gateway equivocation)")
	ErrManifestNotPropagated   = errors.New("blobdht: manifest did not reach cluster quorum before deadline")
	ErrChunksWithheld          = errors.New("blobdht: one or more chunks missing from target partitions")
	ErrInsufficientClusterSize = errors.New("blobdht: insufficient distinct live peers for requested quorum")
)

// VerifyUploadReceipt locally verifies that r chunks cleanly into the exact byte ranges,
// SHA-256 digests, partition assignments, and canonical ManifestDigest reported in receipt.
// Any external or in-cluster uploader can run this against its source file to catch a
// lying or corrupting ingest gateway before trusting the upload.
func VerifyUploadReceipt(r io.Reader, receipt *UploadReceipt, numPartitions uint64) error {
	if r == nil {
		return fmt.Errorf("%w: nil source reader", ErrReceiptMismatch)
	}
	if receipt == nil || receipt.Manifest == nil {
		return fmt.Errorf("%w: nil receipt or manifest", ErrReceiptMismatch)
	}
	m := receipt.Manifest
	if err := ValidateManifest(m, 0); err != nil {
		return fmt.Errorf("%w: %v", ErrReceiptMismatch, err)
	}
	if receipt.Bucket != m.GetBucket() || receipt.Key != m.GetKey() {
		return fmt.Errorf("%w: receipt bucket/key %q/%q != manifest %q/%q",
			ErrReceiptMismatch, receipt.Bucket, receipt.Key, m.GetBucket(), m.GetKey())
	}
	if receipt.TotalSize != m.GetTotalSize() || receipt.ChunkSize != m.GetChunkSize() {
		return fmt.Errorf("%w: receipt size/chunk_size mismatch with manifest", ErrReceiptMismatch)
	}

	computedManifestDigest, err := ManifestDigest(m)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrReceiptMismatch, err)
	}
	if hex.EncodeToString(computedManifestDigest[:]) != receipt.ManifestDigest {
		return fmt.Errorf("%w: receipt manifest_digest %s != computed %x",
			ErrReceiptMismatch, receipt.ManifestDigest, computedManifestDigest)
	}

	rawDigests := m.GetChunkDigests()
	if len(receipt.Chunks) != len(rawDigests) {
		return fmt.Errorf("%w: receipt chunk span count %d != manifest %d",
			ErrReceiptMismatch, len(receipt.Chunks), len(rawDigests))
	}

	chunkSize := uint64(receipt.ChunkSize)
	var offset uint64
	buf := make([]byte, chunkSize)

	for i, span := range receipt.Chunks {
		if span.Index != i {
			return fmt.Errorf("%w: chunk %d has index %d", ErrReceiptMismatch, i, span.Index)
		}
		if span.ByteStart != offset {
			return fmt.Errorf("%w: chunk %d byte_start %d != expected %d", ErrReceiptMismatch, i, span.ByteStart, offset)
		}
		expectedLen := min(chunkSize, receipt.TotalSize-offset)
		if span.ByteEnd != offset+expectedLen {
			return fmt.Errorf("%w: chunk %d byte_end %d != expected %d", ErrReceiptMismatch, i, span.ByteEnd, offset+expectedLen)
		}
		if expectedLen == 0 {
			return fmt.Errorf("%w: zero-length chunk %d", ErrReceiptMismatch, i)
		}

		n, readErr := io.ReadFull(r, buf[:expectedLen])
		if uint64(n) != expectedLen || (readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF)) {
			return fmt.Errorf("%w: source stream ended early at chunk %d (read %d/%d): %v",
				ErrReceiptMismatch, i, n, expectedLen, readErr)
		}
		actualDigest := digestmaps.SumDigest(buf[:n])
		actualHex := hex.EncodeToString(actualDigest[:])
		if span.SHA256Hex != actualHex || hex.EncodeToString(rawDigests[i]) != actualHex {
			return fmt.Errorf("%w: chunk %d digest mismatch (receipt=%s manifest=%x source=%s)",
				ErrReceiptMismatch, i, span.SHA256Hex, rawDigests[i], actualHex)
		}
		if numPartitions > 0 {
			expectedPart := ChunkPartition(actualDigest, numPartitions)
			if span.Partition != expectedPart {
				return fmt.Errorf("%w: chunk %d partition %d != expected %d",
					ErrReceiptMismatch, i, span.Partition, expectedPart)
			}
		}
		offset += uint64(n)
	}

	if offset != receipt.TotalSize {
		return fmt.Errorf("%w: total bytes verified %d != receipt total_size %d", ErrReceiptMismatch, offset, receipt.TotalSize)
	}

	// Ensure source stream has no extra trailing bytes beyond receipt.TotalSize.
	var extra [1]byte
	if n, err := r.Read(extra[:]); n > 0 || (err != nil && !errors.Is(err, io.EOF)) {
		return fmt.Errorf("%w: source stream has trailing bytes beyond total_size %d", ErrReceiptMismatch, receipt.TotalSize)
	}
	return nil
}

// VerifyCommitOptions controls post-write K-peer cluster verification behavior.
type VerifyCommitOptions struct {
	// SampleK overrides the service's derived BFT SampleK when > 0.
	SampleK int
	// VerifyChunksPresent probes target partition replicas via HasChunks to ensure the
	// ingest gateway did not withhold raw chunk bytes after gossiping the manifest.
	VerifyChunksPresent bool
	// PollInterval sets how frequently to re-poll while ratelessIBLT converges.
	PollInterval time.Duration
}

// VerifyClusterCommit samples K distinct live peers (explicitly EXCLUDING receipt.IngestPeerID)
// to verify that the exact receipt.ManifestDigest propagated to a majority quorum without
// gateway blackholing or manifest equivocation. Optionally verifies chunk presence across
// all touched partitions via HasChunks.
func (s *Service) VerifyClusterCommit(
	ctx context.Context,
	receipt *UploadReceipt,
	opts ...VerifyCommitOptions,
) error {
	if receipt == nil {
		return fmt.Errorf("%w: nil receipt", ErrReceiptMismatch)
	}
	expectedBytes, err := hex.DecodeString(receipt.ManifestDigest)
	expectedDigest, ok := digestmaps.DigestFromBytes(expectedBytes)
	if err != nil || !ok {
		return fmt.Errorf("%w: invalid manifest_digest %q", ErrReceiptMismatch, receipt.ManifestDigest)
	}

	var opt VerifyCommitOptions
	if len(opts) > 0 {
		opt = opts[0]
	}
	k := opt.SampleK
	if k <= 0 {
		k = s.sampleK
	}
	pollInterval := opt.PollInterval
	if pollInterval <= 0 {
		pollInterval = DefaultVerifyPollInterval
	}

	// Build candidate list excluding the ingest gateway peer.
	selfPeer := s.host.Self()
	isIngestPeer := func(peerID string) bool {
		if receipt.IngestPeerID == "" {
			return false
		}
		return peerID == receipt.IngestPeerID || hex.EncodeToString([]byte(peerID)) == receipt.IngestPeerID
	}

	var candidates []discovery.PeerInfo
	if !isIngestPeer(selfPeer.ID) {
		candidates = append(candidates, selfPeer)
	}
	for _, p := range s.globalEp.LiveMembers() {
		if !isIngestPeer(p.ID) {
			candidates = append(candidates, p)
		}
	}
	if len(candidates) < k {
		return fmt.Errorf("%w: need %d non-ingest peers, have %d", ErrInsufficientClusterSize, k, len(candidates))
	}

	rand.Shuffle(len(candidates), func(i, j int) {
		candidates[i], candidates[j] = candidates[j], candidates[i]
	})
	sampled := candidates[:k]
	quorum := k/2 + 1

	// Poll the K sampled peers until expectedDigest reaches majority, conflicting digest
	// exposes equivocation, or ctx expires (blackhole).
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for {
		matched, conflictDigest, conflictCount := s.pollManifestDigestSample(ctx,
			sampled, receipt.Bucket, receipt.Key, expectedDigest)

		if conflictCount >= quorum {
			return fmt.Errorf("%w: %d/%d peers report digest %x != receipt %x",
				ErrManifestEquivocation, conflictCount, k, conflictDigest, expectedDigest)
		}
		if matched >= quorum {
			break
		}
		select {
		case <-ctx.Done():
			if conflictCount > 0 {
				return fmt.Errorf("%w: %d/%d peers reported conflicting digest %x (matched=%d)",
					ErrManifestEquivocation, conflictCount, k, conflictDigest, matched)
			}
			return fmt.Errorf("%w: only %d/%d non-ingest peers confirmed %x (need %d)",
				ErrManifestNotPropagated, matched, k, expectedDigest, quorum)
		case <-ticker.C:
		}
	}

	if opt.VerifyChunksPresent && len(receipt.Chunks) > 0 {
		if err := s.verifyChunksPresentInPartitions(ctx, receipt, isIngestPeer); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) pollManifestDigestSample(
	ctx context.Context,
	peers []discovery.PeerInfo,
	bucket, key string,
	expected digestmaps.Digest,
) (matched int, topConflict digestmaps.Digest, topConflictCount int) {
	type res struct {
		found  bool
		digest digestmaps.Digest
	}
	results := make(chan res, len(peers))
	selfID := s.host.Self().ID

	for _, p := range peers {
		go func(peer discovery.PeerInfo) {
			if peer.ID == selfID {
				d, _, ok, err := s.manifests.GetDigest(bucket, key)
				if err != nil {
					results <- res{found: false}
					return
				}
				results <- res{found: ok, digest: d}
				return
			}
			d, found, err := s.fetchManifestDigestFromPeer(ctx, peer, bucket, key)
			if err != nil {
				results <- res{found: false}
				return
			}
			results <- res{found: found, digest: d}
		}(p)
	}

	// listen on completing go-routines via channel and process
	conflicts := make(map[digestmaps.Digest]int)
	for range len(peers) {
		r := <-results
		if !r.found {
			continue
		}
		if r.digest == expected {
			matched++
		} else {
			conflicts[r.digest]++
			if conflicts[r.digest] > topConflictCount {
				topConflictCount = conflicts[r.digest]
				topConflict = r.digest
			}
		}
	}
	return matched, topConflict, topConflictCount
}

// Checks that digests present in the receipt also have corresponding chunks
// present in the corresponding partitions. Only compares digest, not direct chunks
func (s *Service) verifyChunksPresentInPartitions(
	ctx context.Context,
	receipt *UploadReceipt,
	isIngestPeer func(string) bool,
) error {

	// walk the receipt and fill in [partition]-> [array if digests] for the receipt
	byPart := make(map[uint64][]digestmaps.Digest)
	for _, span := range receipt.Chunks {
		b, err := hex.DecodeString(span.SHA256Hex)
		d, ok := digestmaps.DigestFromBytes(b)
		if err != nil || !ok {
			return fmt.Errorf("%w: invalid chunk digest %q", ErrReceiptMismatch, span.SHA256Hex)
		}
		byPart[span.Partition] = append(byPart[span.Partition], d)
	}

	selfID := s.host.Self().ID
	for part, digests := range byPart {
		foundMask := make([]bool, len(digests))
		remaining := len(digests)

		// Check local if self is in this partition and is not the untrusted ingest gateway.
		if part == s.selfPartition && !isIngestPeer(selfID) {
			for i, d := range digests {
				if s.HasLocalCommittedChunk(d) || s.staging.Has(d) {
					foundMask[i] = true
					remaining--
				}
			}
			if remaining == 0 {
				continue
			}
		}

		// Probe valid non-ingest peers in this partition via HasChunks.
		peers := ValidPartitionMembers(s.host, s.serviceID, part, s.cfg.Partitions)
		rawDigests := make([][]byte, len(digests))
		for i, d := range digests {
			rawDigests[i] = append([]byte(nil), d[:]...)
		}
		for _, p := range peers {
			if isIngestPeer(p.ID) {
				continue
			}
			rpcCtx, cancel := context.WithTimeout(withBlobServiceMetadata(ctx, s.serviceID), s.cfg.RPCTimeout)
			cc, err := s.globalEp.ConnProvider()(rpcCtx, p.Addr)
			if err != nil {
				cancel()
				continue
			}
			resp, err := blobdhtpb.NewBlobDHTClient(cc).HasChunks(rpcCtx, &blobdhtpb.HasChunksRequest{
				ChunkDigests: rawDigests,
			})
			cancel()
			if err != nil || len(resp.GetPresent()) != len(digests) {
				continue
			}
			for i, ok := range resp.GetPresent() {
				if ok && !foundMask[i] {
					foundMask[i] = true
					remaining--
				}
			}
			if remaining == 0 {
				break
			}
		}
		if remaining > 0 {
			return fmt.Errorf("%w: %d/%d chunks missing in partition %d", ErrChunksWithheld, remaining, len(digests), part)
		}
	}
	return nil
}
