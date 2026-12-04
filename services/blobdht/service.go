package blobdht

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/eika123/ifrit/core/discovery"
	"github.com/eika123/ifrit/digestmaps"
	"github.com/eika123/ifrit/digestmaps/pebblekv"
	"github.com/eika123/ifrit/reconcile"
	"github.com/eika123/ifrit/reconcile/naive"
	"github.com/eika123/ifrit/reconcile/ratelessIBLT"
	"github.com/eika123/ifrit/services"
	blobdhtpb "github.com/eika123/ifrit/services/blobdht/proto"
	log "github.com/inconshreveable/log15"
)

var (
	// ErrServiceBootstrapping is returned (and mapped to HTTP 503) when a client data
	// operation is attempted before the cluster meets the required membership threshold
	// (e.g. liveMembers < N_min in BFT mode, or unpopulated partitions when required).
	ErrServiceBootstrapping = errors.New("blobdht: service is bootstrapping and not yet ready for data traffic")
)

// ReadinessStatus describes the node's current cluster bootstrap readiness.
type ReadinessStatus struct {
	Ready               bool               `json:"ready"`
	Mode                FaultToleranceMode `json:"mode"`
	LiveMembers         int                `json:"live_members"`
	MinMembers          int                `json:"min_members"`
	SampleK             int                `json:"sample_k"`
	PopulatedPartitions int                `json:"populated_partitions"`
	TotalPartitions     uint64             `json:"total_partitions"`
	SelfPartition       uint64             `json:"self_partition"`
}

// Service is a partitioned, fault-tolerant S3-style streaming blob store running
// on top of an Ifrit Host and optional configurable services.DataPlane.
type Service struct {
	host          services.Host
	serviceID     string
	cfg           Config
	selfPartition uint64
	minClusterN   int
	sampleK       int

	dp       *services.DataPlane
	ownsDP   bool
	globalEp *services.Endpoint
	partEp   *services.Endpoint
	rpcMux   *blobRPCMux

	manifests      ManifestStore
	ownsManifests  bool
	manifestsStore reconcile.Store[*blobdhtpb.Manifest]
	manifestPutMu  sync.Mutex

	chunks      ChunkStore
	ownsChunks  bool
	chunksStore reconcile.Store[*blobdhtpb.Chunk]
	staging     *stagingCache

	ctx       context.Context
	cancel    context.CancelFunc
	closeOnce sync.Once
}

// Open initializes a BlobDHT Service on host under serviceID:
//  1. Opens or uses the configured ManifestStore and ChunkStore (in-memory when DataDir
//     is empty; Pebble v2 or custom EngineFactory when DataDir is set) plus staging cache.
//  2. Joins the global service "<serviceID>" hosting the reconciled manifests store.
//  3. Joins the deterministic partition sub-service "<serviceID>.p<k>" hosting the
//     strictly intra-partition reconciled chunks store.
//  4. Mounts both endpoints and the BlobDHT gRPC service onto a shared services.DataPlane
//     (when configured), offloading chunk streaming and intra-partition chunk anti-entropy
//     off the Fireflies control gRPC server.
func Open(host services.Host, serviceID string, opts ...Option) (*Service, error) {
	if host == nil {
		return nil, errors.New("blobdht: host cannot be nil")
	}
	if err := discovery.ValidateServiceID(serviceID); err != nil {
		return nil, err
	}

	cfg := DefaultConfig()
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	minN, sampleK, err := cfg.applyDefaultsAndValidate()
	if err != nil {
		return nil, err
	}

	self := host.Self()
	selfPart := ExpectedPeerPartition(self.ID, serviceID, cfg.Partitions)
	partSvcID := PartitionServiceID(serviceID, selfPart)
	if err := discovery.ValidateServiceID(partSvcID); err != nil {
		return nil, fmt.Errorf("blobdht: partition service id %q invalid: %w", partSvcID, err)
	}

	closeLogged := func(name string, fn func() error) {
		if err := fn(); err != nil {
			log.Warn("blobdht: rollback close failed", "service", serviceID, "resource", name, "err", err)
		}
	}

	// 1. Open ManifestStore, ChunkStore, and staging cache BEFORE joining endpoints so
	//    any persisted state is ready to serve and reconcile immediately on startup.
	engineFactory := cfg.EngineFactory
	if engineFactory == nil {
		engineFactory = pebblekv.OpenDir
	}

	var (
		manifests     ManifestStore
		ownsManifests bool
	)
	if cfg.ManifestStore != nil {
		manifests = cfg.ManifestStore
	} else if cfg.DataDir != "" {
		manifestDir := filepath.Join(cfg.DataDir, serviceID, "manifests")
		eng, err := engineFactory(manifestDir, pebblekv.DefaultValueSeparationMinSize)
		if err != nil {
			return nil, fmt.Errorf("blobdht: open manifest kv engine %q: %w", manifestDir, err)
		}
		kvManifests, err := NewKVManifestStore(KVManifestStoreConfig{
			Engine:             eng,
			SyncMode:           cfg.ManifestSyncMode,
			CloseEngineOnClose: true,
		})
		if err != nil {
			closeLogged("manifest_engine", eng.Close)
			return nil, err
		}
		manifests = kvManifests
		ownsManifests = true
	} else {
		manifests = newMemManifestStore()
		ownsManifests = true
	}

	closeManifests := func() {
		if ownsManifests && manifests != nil {
			closeLogged("manifests_store", manifests.Close)
		}
	}

	var (
		chunks     ChunkStore
		ownsChunks bool
	)
	if cfg.ChunkStore != nil {
		chunks = cfg.ChunkStore
	} else if cfg.DataDir != "" {
		chunkDir := filepath.Join(cfg.DataDir, serviceID, fmt.Sprintf("chunks-p%d", selfPart))
		eng, err := engineFactory(chunkDir, pebblekv.DefaultValueSeparationMinSize)
		if err != nil {
			closeManifests()
			return nil, fmt.Errorf("blobdht: open chunk persistence engine %q: %w", chunkDir, err)
		}
		persistentChunks, err := NewPersistentChunkStore(PersistentChunkStoreConfig{
			Engine:             eng,
			Namespace:          "chunks",
			SyncMode:           cfg.ChunkSyncMode,
			CloseEngineOnClose: true,
		})
		if err != nil {
			closeLogged("chunk_engine", eng.Close)
			closeManifests()
			return nil, err
		}
		chunks = persistentChunks
		ownsChunks = true
	} else {
		chunks = newMemChunkStore()
		ownsChunks = true
	}

	closeStores := func() {
		if ownsChunks && chunks != nil {
			closeLogged("chunks_store", chunks.Close)
		}
		closeManifests()
	}

	stagingCfg := StagingConfig{
		MaxMemBytes:  cfg.StagingMaxBytes,
		MaxDiskBytes: cfg.StagingMaxDiskBytes,
		TTL:          cfg.StagingTTL,
	}
	if zeroCopyStore, ok := chunks.(zeroCopyChunkStore); ok {
		stagingCfg.SpillBackend = newZeroCopySpillBackend(zeroCopyStore)
		legacyDir := cfg.StagingDir
		if legacyDir == "" && cfg.DataDir != "" {
			legacyDir = filepath.Join(cfg.DataDir, serviceID, "staging")
		}
		if legacyDir != "" {
			if err := cleanupStaleStageFiles(legacyDir); err != nil {
				log.Error("blobdht: cleanup legacy staging files failed", "service", serviceID, "dir", legacyDir, "err", err)
			}
		}
	} else {
		stagingCfg.Dir = cfg.StagingDir
	}
	staging, err := newStagingCacheWithConfig(stagingCfg)
	if err != nil {
		closeStores()
		return nil, err
	}

	closeLocalState := func() {
		closeLogged("staging_cache", staging.Close)
		closeStores()
	}

	manifestsStore, err := wrapReconcileStore(manifests, cfg.ReconciliationStrategy)
	if err != nil {
		closeLocalState()
		return nil, fmt.Errorf("blobdht: wrap manifests store: %w", err)
	}
	chunksStore, err := wrapReconcileStore(chunks, cfg.ReconciliationStrategy)
	if err != nil {
		closeLocalState()
		return nil, fmt.Errorf("blobdht: wrap chunks store: %w", err)
	}

	var (
		dp     *services.DataPlane
		ownsDP bool
	)
	if cfg.SharedDataPlane != nil {
		dp = cfg.SharedDataPlane
	} else if cfg.hasDataPlaneCfg && (cfg.DataPlane.GRPCServers != 0 || cfg.DataPlane.ConnsPerServer != 0 || len(cfg.DataPlane.Ports) > 0) {
		dp, err = services.NewDataPlane(host, cfg.DataPlane)
		if err != nil {
			closeLocalState()
			return nil, err
		}
		ownsDP = true
	}

	cleanupDP := func() {
		if ownsDP && dp != nil {
			closeLogged("data_plane", dp.Close)
		}
	}

	globalOpts := slices.Clone(cfg.ServiceOpts)
	partOpts := slices.Clone(cfg.ServiceOpts)
	if dp != nil {
		globalOpts = append(globalOpts, services.WithSharedDataPlane(dp))
		partOpts = append(partOpts, services.WithSharedDataPlane(dp))
	}

	globalEp, err := services.NewEndpoint(host, serviceID, globalOpts...)
	if err != nil {
		cleanupDP()
		closeLocalState()
		return nil, err
	}
	partEp, err := services.NewEndpoint(host, partSvcID, partOpts...)
	if err != nil {
		closeLogged("global_endpoint", globalEp.Close)
		cleanupDP()
		closeLocalState()
		return nil, err
	}

	rollbackEndpoints := func() {
		closeLogged("partition_endpoint", partEp.Close)
		closeLogged("global_endpoint", globalEp.Close)
		cleanupDP()
		closeLocalState()
	}

	ctx, cancel := context.WithCancel(context.Background())
	svc := &Service{
		host:           host,
		serviceID:      serviceID,
		cfg:            cfg,
		selfPartition:  selfPart,
		minClusterN:    minN,
		sampleK:        sampleK,
		dp:             dp,
		ownsDP:         ownsDP,
		globalEp:       globalEp,
		partEp:         partEp,
		manifests:      manifests,
		ownsManifests:  ownsManifests,
		manifestsStore: manifestsStore,
		chunks:         chunks,
		ownsChunks:     ownsChunks,
		chunksStore:    chunksStore,
		staging:        staging,
		ctx:            ctx,
		cancel:         cancel,
	}

	rollback := func() {
		cancel()
		if svc.rpcMux != nil {
			svc.rpcMux.unregister(serviceID)
		}
		rollbackEndpoints()
	}

	// Attach global manifests store (reconciled across all N members of <serviceID>).
	if err := services.AttachStore(globalEp, "manifests", manifestsStore,
		services.WithStoreDetector(manifestTamperDetector{maxChunkBytes: cfg.MaxChunkBytes}),
		services.WithStoreApplier(func(_ context.Context, m *blobdhtpb.Manifest) error {
			if _, _, err := manifestsStore.Insert(m); err != nil {
				return fmt.Errorf("blobdht: insert reconciled manifest: %w", err)
			}
			svc.promoteManifestChunks(m)
			return nil
		}),
	); err != nil {
		rollback()
		return nil, fmt.Errorf("blobdht: attach manifests store: %w", err)
	}

	// Attach strictly intra-partition chunks store (reconciled ONLY across <serviceID>.p<selfPart>,
	// offloaded onto DataPlane by AttachStore).
	if err := services.AttachStore(partEp, "chunks", chunksStore,
		services.WithStoreDetector(chunkTamperDetector{
			host:          host,
			baseServiceID: serviceID,
			selfPartition: selfPart,
			numPartitions: cfg.Partitions,
			maxChunkBytes: cfg.MaxChunkBytes,
		}),
		services.WithStoreApplier(func(_ context.Context, chunk *blobdhtpb.Chunk) error {
			if dig, ok := digestmaps.DigestFromBytes(chunk.GetDigest()); ok {
				return svc.commitChunkLocal(dig, chunk.GetData())
			}
			return nil
		}),
		services.WithStoreMaxItemBytes[*blobdhtpb.Chunk](int64(cfg.MaxChunkBytes)+4096),
	); err != nil {
		rollback()
		return nil, fmt.Errorf("blobdht: attach chunks store: %w", err)
	}

	// Mount BlobDHT gRPC service on DataPlane (when S >= 1) or Host (when S == 0).
	mux, err := ensureBlobRPCMux(globalEp.TransportHost())
	if err != nil {
		rollback()
		return nil, fmt.Errorf("blobdht: register gRPC service: %w", err)
	}
	mux.register(serviceID, svc)
	svc.rpcMux = mux

	if ownsDP && dp != nil {
		dp.Start()
	}
	svc.staging.StartSweeper(ctx)
	return svc, nil
}

// ID returns the base service identifier (e.g. "media").
func (s *Service) ID() string { return s.serviceID }

// Partition returns this node's deterministic partition index in [0, Partitions).
func (s *Service) Partition() uint64 { return s.selfPartition }

// Partitions returns the total number of partitions configured for this service.
func (s *Service) Partitions() uint64 { return s.cfg.Partitions }

// MinClusterSize returns the derived N_min threshold for BFT mode.
func (s *Service) MinClusterSize() int { return s.minClusterN }

// SampleK returns the derived minimal odd manifest sample size K for BFT mode.
func (s *Service) SampleK() int { return s.sampleK }

// DataAddrs returns this service's dedicated data-plane gRPC addresses (nil when S == 0).
func (s *Service) DataAddrs() []string { return s.globalEp.DataAddrs() }

// GlobalEndpoint returns the underlying global services.Endpoint (<serviceID>).
func (s *Service) GlobalEndpoint() *services.Endpoint { return s.globalEp }

// PartitionEndpoint returns the underlying partition services.Endpoint (<serviceID>.p<k>).
func (s *Service) PartitionEndpoint() *services.Endpoint { return s.partEp }

// LocalCommittedChunkCount returns the number of committed chunks stored in this node's partition.
func (s *Service) LocalCommittedChunkCount() int { return s.chunksStore.Size() }

// LocalStagedChunkCount returns the number of currently staged uncommitted chunks on this node.
func (s *Service) LocalStagedChunkCount() int { return s.staging.Len() }

// HasLocalCommittedChunk reports whether digest is in this node's committed partition store
// using an O(1) in-memory lookup with zero disk I/O.
func (s *Service) HasLocalCommittedChunk(digest digestmaps.Digest) bool {
	return s.chunks.HasChunk(digest)
}

// getLocalCommittedChunk retrieves an owned copy of the committed chunk bytes for digest.
func (s *Service) getLocalCommittedChunk(digest digestmaps.Digest) ([]byte, bool) {
	data, ok, err := s.chunks.GetChunk(digest)
	if err != nil {
		log.Error("blobdht: chunks.GetChunk failed", "service", s.serviceID, "err", err)
		return nil, false
	}
	return data, ok
}

// Readiness evaluates the node's live bootstrap readiness against its configured FaultToleranceMode.
func (s *Service) Readiness() ReadinessStatus {
	return s.readinessForMode(s.cfg.FaultTolerance)
}

func (s *Service) readinessForMode(mode FaultToleranceMode) ReadinessStatus {
	liveMembers := len(s.globalEp.LiveMembers()) + 1 // remote live members + self
	minMembers := 1
	sampleK := 1
	if mode == FaultToleranceBFT {
		minMembers = s.minClusterN
		sampleK = s.sampleK
	}

	populated := 0
	for p := uint64(0); p < s.cfg.Partitions; p++ {
		if p == s.selfPartition || len(ValidPartitionMembers(s.host, s.serviceID, p, s.cfg.Partitions)) > 0 {
			populated++
		}
	}

	ready := liveMembers >= minMembers
	if s.cfg.RequireAllPartitionsPopulated && uint64(populated) < s.cfg.Partitions {
		ready = false
	}

	return ReadinessStatus{
		Ready:               ready,
		Mode:                mode,
		LiveMembers:         liveMembers,
		MinMembers:          minMembers,
		SampleK:             sampleK,
		PopulatedPartitions: populated,
		TotalPartitions:     s.cfg.Partitions,
		SelfPartition:       s.selfPartition,
	}
}

// Ready reports whether this node is ready to serve client data traffic.
func (s *Service) Ready() bool { return s.Readiness().Ready }

// WaitReady blocks until Ready() becomes true or ctx is cancelled.
func (s *Service) WaitReady(ctx context.Context) error {
	if s.Ready() {
		return nil
	}
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-s.ctx.Done():
			return errors.New("blobdht: service closed while waiting for readiness")
		case <-ticker.C:
			if s.Ready() {
				return nil
			}
		}
	}
}

func (s *Service) checkReady(mode FaultToleranceMode) error {
	st := s.readinessForMode(mode)
	if !st.Ready {
		return fmt.Errorf("%w: mode=%s live_members=%d/%d populated_partitions=%d/%d",
			ErrServiceBootstrapping, st.Mode, st.LiveMembers, st.MinMembers, st.PopulatedPartitions, st.TotalPartitions)
	}
	return nil
}

// commitChunkLocal inserts a verified chunk into this node's intra-partition ratelessIBLT store
// (idempotent).
func (s *Service) commitChunkLocal(digest digestmaps.Digest, data []byte) error {
	if s.HasLocalCommittedChunk(digest) {
		return nil
	}
	chunk := &blobdhtpb.Chunk{
		Digest: slices.Clone(digest[:]),
		Data:   slices.Clone(data),
	}
	if _, _, err := s.chunksStore.Insert(chunk); err != nil {
		return fmt.Errorf("blobdht: insert committed chunk: %w", err)
	}
	return nil
}

// promoteManifestChunks promotes any locally staged chunks referenced by m that belong to
// this node's partition into the committed ratelessIBLT chunks store.
func (s *Service) promoteManifestChunks(m *blobdhtpb.Manifest) int {
	if m == nil {
		return 0
	}
	return int(s.promoteDigests(m.GetChunkDigests()))
}

func wrapReconcileStore[T any](base digestmaps.ReverseIndexStore[T, digestmaps.DigestSymbol], strategy string) (reconcile.Store[T], error) {
	useNaive, err := parseReconciliationStrategy(strategy)
	if err != nil {
		return nil, err
	}
	if useNaive {
		return naive.WrapStore(base), nil
	}
	return ratelessIBLT.WrapStore(base)
}

// promoteDigests promotes the specified digests from local staging into the committed
// partition store (invoked by the fast-path CommitChunks RPC and manifest applier).
// Resident RAM chunks commit in one InsertBatch call; zero-copy spilled chunks promote via
// a single metadata-only reconcile.PromoteStaged batch with zero payload reads or rewrites.
func (s *Service) promoteDigests(rawDigests [][]byte) uint32 {
	eligible := make([]digestmaps.Digest, 0, len(rawDigests))
	for _, raw := range rawDigests {
		d, ok := digestmaps.DigestFromBytes(raw)
		if !ok || ChunkPartition(d, s.cfg.Partitions) != s.selfPartition {
			continue
		}
		eligible = append(eligible, d)
	}
	if len(eligible) == 0 {
		return 0
	}

	var zeroCopyAdded int
	var zeroCopyPromote func([]digestmaps.Digest) error
	if reconcile.SupportsStagedPromotion[digestmaps.Digest](s.chunksStore) {
		zeroCopyPromote = func(spilledDigests []digestmaps.Digest) error {
			syms, err := reconcile.PromoteStaged(s.chunksStore, spilledDigests)
			if err != nil {
				return err
			}
			zeroCopyAdded = len(syms)
			return nil
		}
	}

	ramChunks, _, zeroCopyErr := s.staging.TakeForPromotion(eligible, zeroCopyPromote)
	if zeroCopyErr != nil {
		log.Error("blobdht: zero-copy promote staged chunks failed", "service", s.serviceID, "err", zeroCopyErr)
	}

	promoted := uint32(zeroCopyAdded)
	if len(ramChunks) > 0 {
		added, err := s.chunksStore.InsertBatch(ramChunks...)
		if err != nil {
			log.Error("blobdht: batch promote staged chunks failed", "service", s.serviceID, "count", len(ramChunks), "err", err)
		} else {
			promoted += uint32(added)
		}
	}
	return promoted
}

// ListBuckets returns the sorted list of buckets present in this node's manifest store.
func (s *Service) ListBuckets() ([]string, error) {
	return s.manifests.ListBuckets()
}

// ListPrefix returns sorted object summaries in bucket whose key starts with prefix.
func (s *Service) ListPrefix(bucket, prefix string) ([]ObjectSummary, error) {
	return s.manifests.ListPrefix(bucket, prefix)
}

// Close detaches the gRPC handler, stops background reconciliation endpoints BEFORE
// closing local storage, cleans up staging spill files, closes owned persistent stores,
// and closes any privately owned DataPlane.
func (s *Service) Close() error {
	var firstErr error
	s.closeOnce.Do(func() {
		s.cancel()
		if s.rpcMux != nil {
			s.rpcMux.unregister(s.serviceID)
		}
		if err := s.partEp.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		if err := s.globalEp.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		if s.staging != nil {
			if err := s.staging.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if s.ownsChunks && s.chunks != nil {
			if err := s.chunks.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if s.ownsManifests && s.manifests != nil {
			if err := s.manifests.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if s.ownsDP && s.dp != nil {
			if err := s.dp.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	})
	return firstErr
}
