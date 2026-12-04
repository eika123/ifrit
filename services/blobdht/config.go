package blobdht

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/eika123/ifrit/digestmaps"
	"github.com/eika123/ifrit/reconcile/naive"
	"github.com/eika123/ifrit/reconcile/ratelessIBLT"
	"github.com/eika123/ifrit/services"
	"github.com/spf13/viper"
)

const (
	DefaultPartitions         uint64        = 4
	DefaultChunkSize          uint32        = 1 * 1024 * 1024 // 1 MiB (safely below grpc-go's 4 MiB default)
	DefaultMaxChunkBytes      uint32        = 2 * 1024 * 1024 // 2 MiB hard per-chunk ceiling
	DefaultIngestFanout       int           = 2               // target partition replicas that must synchronously stage each chunk during Put
	DefaultStreamConcurrency  int           = 8
	DefaultPrefetchChunks     int           = 16
	DefaultStagingMaxBytes    int64         = 128 * 1024 * 1024 // 128 MiB
	DefaultStagingTTL         time.Duration = 5 * time.Minute
	DefaultRPCTimeout         time.Duration = 10 * time.Second
	DefaultByzantineProb      float64       = 0.20
	DefaultMaxSampleFailProb  float64       = 0.02 // yields K=9 at f=0.20 (~1.96%)
	DefaultVerifyPollInterval time.Duration = 100 * time.Millisecond
)

var (
	ErrInvalidConfig = errors.New("blobdht: invalid configuration")
)

// FaultToleranceMode controls whether manifest reads and bootstrap readiness use
// crash-fault-tolerant single-peer lookup or probabilistic Byzantine K-sampling.
type FaultToleranceMode int

const (
	// FaultToleranceCFT uses K=1 manifest lookup (local fast-path or 1 live peer)
	// paired with SHA-256 self-verifying chunk streaming and replica failover.
	FaultToleranceCFT FaultToleranceMode = iota
	// FaultToleranceBFT uses digests-first K-peer manifest sampling derived from
	// BFTPolicy (ByzantineProb, MaxSampleFailureProb, optional MaxPartitionLossProb),
	// failing closed during cluster bootstrap while live membership < N_min.
	FaultToleranceBFT
)

func (m FaultToleranceMode) String() string {
	switch m {
	case FaultToleranceCFT:
		return "cft"
	case FaultToleranceBFT:
		return "bft"
	default:
		return fmt.Sprintf("unknown(%d)", int(m))
	}
}

// ParseFaultToleranceMode parses "cft" or "bft" (case-insensitive).
func ParseFaultToleranceMode(s string) (FaultToleranceMode, error) {
	switch s {
	case "", "cft", "CFT":
		return FaultToleranceCFT, nil
	case "bft", "BFT":
		return FaultToleranceBFT, nil
	default:
		return FaultToleranceCFT, fmt.Errorf("%w: unknown fault tolerance mode %q", ErrInvalidConfig, s)
	}
}

// BFTPolicy parameterizes probabilistic Byzantine fault tolerance for manifest
// sampling and fail-closed minimum cluster sizing.
type BFTPolicy struct {
	// ByzantineProb (f) is the assumed independent probability that a cluster node is faulty,
	// in (0, 0.5). Defaults to DefaultByzantineProb (0.20) when FaultToleranceBFT is selected.
	ByzantineProb float64
	// MaxSampleFailureProb (eps_sample) is the user-chosen upper bound on the probability
	// that a K-node manifest sample contains a faulty majority, in (0, 1).
	// Defaults to DefaultMaxSampleFailProb (0.02) when FaultToleranceBFT is selected.
	MaxSampleFailureProb float64
	// MaxPartitionLossProb (eps_part, optional) bounds the union-bound probability across
	// all P partitions that any partition has zero honest replicas: P * (1 - (1-f)/P)^N <= eps_part.
	// When 0, N_min is gated solely by N_min >= SampleK.
	MaxPartitionLossProb float64
}

// EngineFactory opens a digestmaps.PersistenceEngine at dir with the requested value-separation threshold.
// Used as the strategy hook to swap Pebble v2 for another embedded engine (e.g., for benchmarks).
type EngineFactory func(dir string, valueSepMinSize int) (digestmaps.PersistenceEngine, error)

// Config configures a BlobDHT Service opened via Open.
type Config struct {
	Partitions                    uint64
	ChunkSize                     uint32
	MaxChunkBytes                 uint32
	IngestReplicaFanout           int
	FaultTolerance                FaultToleranceMode
	BFT                           BFTPolicy
	RequireAllPartitionsPopulated bool
	StreamConcurrency             int
	PrefetchChunks                int
	StagingMaxBytes               int64
	StagingMaxDiskBytes           int64
	StagingDir                    string
	StagingTTL                    time.Duration
	RPCTimeout                    time.Duration

	// Persistent storage & reconciliation configuration (empty DataDir defaults to in-memory stores).
	DataDir                string
	ChunkSyncMode          digestmaps.SyncMode
	ManifestSyncMode       digestmaps.SyncMode
	ReconciliationStrategy string
	ChunkStore             ChunkStore
	ManifestStore          ManifestStore
	EngineFactory          EngineFactory

	DataPlane       services.DataPlaneConfig
	hasDataPlaneCfg bool
	SharedDataPlane *services.DataPlane
	ServiceOpts     []services.ServiceOption
}

// DefaultConfig returns a Config populated with sensible defaults.
func DefaultConfig() Config {
	return Config{
		Partitions:          DefaultPartitions,
		ChunkSize:           DefaultChunkSize,
		MaxChunkBytes:       DefaultMaxChunkBytes,
		IngestReplicaFanout: DefaultIngestFanout,
		FaultTolerance:      FaultToleranceCFT,
		BFT: BFTPolicy{
			ByzantineProb:        DefaultByzantineProb,
			MaxSampleFailureProb: DefaultMaxSampleFailProb,
		},
		StreamConcurrency:   DefaultStreamConcurrency,
		PrefetchChunks:      DefaultPrefetchChunks,
		StagingMaxBytes:     DefaultStagingMaxBytes,
		StagingMaxDiskBytes: DefaultStagingMaxDiskBytes,
		StagingTTL:          DefaultStagingTTL,
		RPCTimeout:          DefaultRPCTimeout,
		ChunkSyncMode:       digestmaps.SyncNever,
		ManifestSyncMode:    digestmaps.SyncAlways,
	}
}

// LoadConfigFromFile loads a BlobDHT Config from a YAML/JSON/TOML configuration file,
// starting from DefaultConfig() and applying any configured keys.
func LoadConfigFromFile(path string) (Config, error) {
	v := viper.New()
	v.SetConfigFile(path)
	if err := v.ReadInConfig(); err != nil {
		return Config{}, fmt.Errorf("blobdht: read config %q: %w", path, err)
	}

	cfg := DefaultConfig()
	if v.IsSet("partitions") {
		cfg.Partitions = v.GetUint64("partitions")
	}
	if v.IsSet("chunk_size") {
		cfg.ChunkSize = v.GetUint32("chunk_size")
	}
	if v.IsSet("max_chunk_bytes") {
		cfg.MaxChunkBytes = v.GetUint32("max_chunk_bytes")
	}
	if v.IsSet("ingest_replica_fanout") {
		cfg.IngestReplicaFanout = v.GetInt("ingest_replica_fanout")
	}
	if v.IsSet("fault_tolerance") {
		mode, err := ParseFaultToleranceMode(v.GetString("fault_tolerance"))
		if err != nil {
			return Config{}, err
		}
		cfg.FaultTolerance = mode
	}
	if v.IsSet("bft.byzantine_prob") {
		cfg.BFT.ByzantineProb = v.GetFloat64("bft.byzantine_prob")
	}
	if v.IsSet("bft.max_sample_failure_prob") {
		cfg.BFT.MaxSampleFailureProb = v.GetFloat64("bft.max_sample_failure_prob")
	}
	if v.IsSet("bft.max_partition_loss_prob") {
		cfg.BFT.MaxPartitionLossProb = v.GetFloat64("bft.max_partition_loss_prob")
	}
	if v.IsSet("require_all_partitions_populated") {
		cfg.RequireAllPartitionsPopulated = v.GetBool("require_all_partitions_populated")
	}
	if v.IsSet("stream_concurrency") {
		cfg.StreamConcurrency = v.GetInt("stream_concurrency")
	}
	if v.IsSet("prefetch_chunks") {
		cfg.PrefetchChunks = v.GetInt("prefetch_chunks")
	}
	if v.IsSet("staging_max_mem_bytes") {
		cfg.StagingMaxBytes = v.GetInt64("staging_max_mem_bytes")
	} else if v.IsSet("staging_max_bytes") {
		cfg.StagingMaxBytes = v.GetInt64("staging_max_bytes")
	}
	if v.IsSet("staging_max_disk_bytes") {
		cfg.StagingMaxDiskBytes = v.GetInt64("staging_max_disk_bytes")
	}
	if v.IsSet("staging_dir") {
		cfg.StagingDir = v.GetString("staging_dir")
	}
	if v.IsSet("staging_ttl") {
		cfg.StagingTTL = v.GetDuration("staging_ttl")
	}
	if v.IsSet("rpc_timeout") {
		cfg.RPCTimeout = v.GetDuration("rpc_timeout")
	}
	if v.IsSet("data_dir") {
		cfg.DataDir = v.GetString("data_dir")
	}
	if v.IsSet("chunk_sync_mode") {
		mode, err := digestmaps.ParseSyncMode(v.GetString("chunk_sync_mode"), digestmaps.SyncNever)
		if err != nil {
			return Config{}, fmt.Errorf("%w: chunk_sync_mode: %v", ErrInvalidConfig, err)
		}
		cfg.ChunkSyncMode = mode
	}
	if v.IsSet("manifest_sync_mode") {
		mode, err := digestmaps.ParseSyncMode(v.GetString("manifest_sync_mode"), digestmaps.SyncAlways)
		if err != nil {
			return Config{}, fmt.Errorf("%w: manifest_sync_mode: %v", ErrInvalidConfig, err)
		}
		cfg.ManifestSyncMode = mode
	}
	if v.IsSet("reconciliation_strategy") {
		cfg.ReconciliationStrategy = v.GetString("reconciliation_strategy")
	}
	return cfg, nil
}

func parseReconciliationStrategy(raw string) (useNaive bool, err error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "ratelessiblt", "riblt", ratelessIBLT.ProtocolName:
		return false, nil
	case "naive", naive.ProtocolName:
		return true, nil
	default:
		return false, fmt.Errorf("%w: unknown reconciliation_strategy %q", ErrInvalidConfig, raw)
	}
}

func (c *Config) applyDefaultsAndValidate() (minN int, sampleK int, err error) {
	if c.Partitions == 0 {
		c.Partitions = DefaultPartitions
	}
	if c.ChunkSize == 0 {
		c.ChunkSize = DefaultChunkSize
	}
	if c.MaxChunkBytes == 0 {
		c.MaxChunkBytes = max(DefaultMaxChunkBytes, c.ChunkSize)
	}
	if c.ChunkSize > c.MaxChunkBytes {
		return 0, 0, fmt.Errorf("%w: chunk_size %d exceeds max_chunk_bytes %d", ErrInvalidConfig, c.ChunkSize, c.MaxChunkBytes)
	}
	if c.IngestReplicaFanout <= 0 {
		c.IngestReplicaFanout = DefaultIngestFanout
	}
	if c.StreamConcurrency <= 0 {
		c.StreamConcurrency = DefaultStreamConcurrency
	}
	if c.PrefetchChunks <= 0 {
		c.PrefetchChunks = DefaultPrefetchChunks
	}
	if c.StagingMaxBytes <= 0 {
		c.StagingMaxBytes = DefaultStagingMaxBytes
	}
	if c.StagingMaxDiskBytes <= 0 {
		c.StagingMaxDiskBytes = DefaultStagingMaxDiskBytes
	}
	if c.StagingTTL <= 0 {
		c.StagingTTL = DefaultStagingTTL
	}
	if c.RPCTimeout <= 0 {
		c.RPCTimeout = DefaultRPCTimeout
	}
	if _, err := parseReconciliationStrategy(c.ReconciliationStrategy); err != nil {
		return 0, 0, err
	}
	if c.hasDataPlaneCfg && c.SharedDataPlane != nil {
		return 0, 0, services.ErrConflictingDataPlaneOptions
	}

	// Always validate/compute BFT parameters when either FaultToleranceBFT is default
	// OR explicit BFTPolicy fields were supplied (so per-request ?fault_mode=bft overrides work).
	if c.BFT.ByzantineProb == 0 && c.BFT.MaxSampleFailureProb == 0 {
		c.BFT.ByzantineProb = DefaultByzantineProb
		c.BFT.MaxSampleFailureProb = DefaultMaxSampleFailProb
	} else {
		if c.BFT.ByzantineProb == 0 {
			c.BFT.ByzantineProb = DefaultByzantineProb
		}
		if c.BFT.MaxSampleFailureProb == 0 {
			c.BFT.MaxSampleFailureProb = DefaultMaxSampleFailProb
		}
	}
	minN, sampleK, err = ComputeMinClusterSize(
		c.Partitions,
		c.BFT.ByzantineProb,
		c.BFT.MaxSampleFailureProb,
		c.BFT.MaxPartitionLossProb,
	)
	if err != nil {
		return 0, 0, err
	}
	return minN, sampleK, nil
}

// Option configures a BlobDHT Service opened via Open.
type Option func(*Config)

func WithConfig(cfg Config) Option {
	return func(c *Config) {
		*c = cfg
		if cfg.DataPlane.GRPCServers != 0 || cfg.DataPlane.ConnsPerServer != 0 || len(cfg.DataPlane.Ports) > 0 {
			c.hasDataPlaneCfg = true
		}
	}
}

func WithPartitions(p uint64) Option {
	return func(c *Config) { c.Partitions = p }
}

func WithChunkSize(bytes uint32) Option {
	return func(c *Config) { c.ChunkSize = bytes }
}

func WithMaxChunkBytes(bytes uint32) Option {
	return func(c *Config) { c.MaxChunkBytes = bytes }
}

func WithIngestReplicaFanout(n int) Option {
	return func(c *Config) { c.IngestReplicaFanout = n }
}

func WithFaultTolerance(mode FaultToleranceMode) Option {
	return func(c *Config) { c.FaultTolerance = mode }
}

func WithBFTPolicy(policy BFTPolicy) Option {
	return func(c *Config) { c.BFT = policy }
}

func WithRequireAllPartitionsPopulated(req bool) Option {
	return func(c *Config) { c.RequireAllPartitionsPopulated = req }
}

func WithStreamConcurrency(n int) Option {
	return func(c *Config) { c.StreamConcurrency = n }
}

func WithPrefetchChunks(n int) Option {
	return func(c *Config) { c.PrefetchChunks = n }
}

func WithStaging(maxBytes int64, ttl time.Duration) Option {
	return func(c *Config) {
		c.StagingMaxBytes = maxBytes
		c.StagingTTL = ttl
	}
}

// WithStagingSpill enables disk-spilling staging into dir up to maxDiskBytes
// when RAM staging exceeds StagingMaxBytes (for RAM-only ChunkStores without DataDir).
func WithStagingSpill(dir string, maxDiskBytes int64) Option {
	return func(c *Config) {
		c.StagingDir = dir
		c.StagingMaxDiskBytes = maxDiskBytes
	}
}

// WithStagingMaxDiskBytes configures the disk spill budget (default: 2 GiB) for
// PersistentChunkStore zero-copy disk staging when WithDataDir is enabled.
func WithStagingMaxDiskBytes(maxDiskBytes int64) Option {
	return func(c *Config) {
		c.StagingMaxDiskBytes = maxDiskBytes
	}
}

// WithDataDir enables persistent Pebble v2 (or EngineFactory) storage under dir
// for chunks and manifests (with zero-copy on-disk chunk staging).
func WithDataDir(dir string) Option {
	return func(c *Config) { c.DataDir = dir }
}

// WithChunkSyncMode configures fsync durability for persisted chunks (default: SyncNever).
func WithChunkSyncMode(mode digestmaps.SyncMode) Option {
	return func(c *Config) { c.ChunkSyncMode = mode }
}

// WithManifestSyncMode configures fsync durability for persisted manifests (default: SyncAlways).
func WithManifestSyncMode(mode digestmaps.SyncMode) Option {
	return func(c *Config) { c.ManifestSyncMode = mode }
}

// WithChunkStore injects a custom ChunkStore implementation (caller owns Close if desired).
func WithChunkStore(store ChunkStore) Option {
	return func(c *Config) { c.ChunkStore = store }
}

// WithManifestStore injects a custom ManifestStore implementation.
func WithManifestStore(store ManifestStore) Option {
	return func(c *Config) { c.ManifestStore = store }
}

// WithEngineFactory overrides the default Pebble v2 PersistenceEngine factory used when DataDir is set.
func WithEngineFactory(fn EngineFactory) Option {
	return func(c *Config) { c.EngineFactory = fn }
}

// WithReconciliationStrategy selects the set-reconciliation protocol used for manifests
// and partition chunk stores ("riblt/1" / "ratelessiblt" default, or "naive/1" / "naive").
func WithReconciliationStrategy(strategy string) Option {
	return func(c *Config) { c.ReconciliationStrategy = strategy }
}

func WithRPCTimeout(d time.Duration) Option {
	return func(c *Config) { c.RPCTimeout = d }
}

func WithDataPlane(dpCfg services.DataPlaneConfig) Option {
	return func(c *Config) {
		c.DataPlane = dpCfg
		c.hasDataPlaneCfg = true
	}
}

func WithSharedDataPlane(dp *services.DataPlane) Option {
	return func(c *Config) {
		c.SharedDataPlane = dp
	}
}

func WithServiceOptions(opts ...services.ServiceOption) Option {
	return func(c *Config) {
		c.ServiceOpts = append(c.ServiceOpts, opts...)
	}
}
