package core

import (
	"net"
	"strings"
	"time"

	"github.com/eika123/ifrit/digestmaps"
)

// ControlEngineFactory opens a digestmaps.PersistenceEngine at dir for Fireflies control store
// persistence (certs, notes, accusations, services, service_accs). When nil, Pebble v2
// (pebblekv.OpenDir) is used whenever ControlStoreDir is non-empty.
type ControlEngineFactory func(dir string, valueSepMinSize int) (digestmaps.PersistenceEngine, error)

// Options configures a Fireflies Node at construction time.
// Zero-valued fields fall back to DefaultOptions() when passed to NewNode.
type Options struct {
	GossipInterval         time.Duration
	MonitorInterval        time.Duration
	ViewUpdateInterval     time.Duration
	RemovalTimeout         time.Duration
	PingLimit              uint32
	PingsPerInterval       int
	PingTimeout            time.Duration
	UDPConn                *net.UDPConn
	ReconciliationStrategy string
	EntryAddrs             []string
	SyncConfig             SyncConfig
	UseViz                 bool
	VizAddr                string
	VizUpdateInterval      time.Duration

	// ControlStoreDir enables persistent Fireflies control stores (all 5 stores share
	// one PersistenceEngine via key prefixes) when non-empty. Empty string uses in-memory stores.
	ControlStoreDir string
	// ControlStoreSyncMode controls fsync durability for control store writes:
	// "always" (default, fsync every write) or "never" (OS page cache writeback).
	ControlStoreSyncMode string
	// ControlEngineFactory optionally overrides Pebble v2 for benchmarking/custom engines.
	ControlEngineFactory ControlEngineFactory
}

// DefaultOptions returns standard Node configuration defaults.
func DefaultOptions() Options {
	return Options{
		GossipInterval:         10 * time.Second,
		MonitorInterval:        10 * time.Second,
		ViewUpdateInterval:     10 * time.Second,
		RemovalTimeout:         60 * time.Second,
		PingLimit:              3,
		PingsPerInterval:       3,
		ReconciliationStrategy: "riblt",
		SyncConfig:             DefaultSyncConfig(),
		VizUpdateInterval:      10 * time.Second,
		ControlStoreSyncMode:   "always",
	}
}

func (o Options) withDefaults() Options {
	def := DefaultOptions()
	if o.GossipInterval <= 0 {
		o.GossipInterval = def.GossipInterval
	}
	if o.MonitorInterval <= 0 {
		o.MonitorInterval = def.MonitorInterval
	}
	if o.ViewUpdateInterval <= 0 {
		o.ViewUpdateInterval = def.ViewUpdateInterval
	}
	if o.RemovalTimeout <= 0 {
		o.RemovalTimeout = def.RemovalTimeout
	}
	if o.PingLimit == 0 {
		o.PingLimit = def.PingLimit
	}
	if o.PingsPerInterval <= 0 {
		o.PingsPerInterval = def.PingsPerInterval
	}
	o.ReconciliationStrategy = strings.ToLower(strings.TrimSpace(o.ReconciliationStrategy))
	if o.ReconciliationStrategy == "" {
		o.ReconciliationStrategy = def.ReconciliationStrategy
	}
	if o.SyncConfig.Timeout <= 0 && o.SyncConfig.MaxItemBytes == 0 {
		o.SyncConfig = def.SyncConfig
	} else if o.SyncConfig.Timeout <= 0 {
		o.SyncConfig.Timeout = def.SyncConfig.Timeout
	}
	if o.VizUpdateInterval <= 0 {
		o.VizUpdateInterval = def.VizUpdateInterval
	}
	o.ControlStoreSyncMode = strings.ToLower(strings.TrimSpace(o.ControlStoreSyncMode))
	if o.ControlStoreSyncMode == "" {
		o.ControlStoreSyncMode = def.ControlStoreSyncMode
	}
	return o
}
