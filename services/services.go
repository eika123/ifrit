package services

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"slices"
	"sync"

	"github.com/eika123/ifrit/comm"
	"github.com/eika123/ifrit/core/discovery"
	"github.com/eika123/ifrit/reconcile"
	log "github.com/inconshreveable/log15"
	"google.golang.org/grpc"
)

// TransportHost is the minimal mTLS gRPC transport surface required by opt-in
// services in services/. *ifrit.Client, *core.Node, and *services.DataPlane
// all implement TransportHost.
type TransportHost interface {
	// RegisterGRPCService mounts impl exclusively for desc.ServiceName before Start(),
	// failing if desc.ServiceName is already registered. Use for single-instance gRPC services.
	RegisterGRPCService(desc *grpc.ServiceDesc, impl any) error

	// EnsureGRPCService gets or mounts a shared singleton implementation for desc.ServiceName
	// before Start(): the first caller invokes factory() and mounts the result; subsequent
	// callers receive that same instance.
	//
	// This is the standard hook for mounting metadata-routing multiplexers when multiple
	// logical serviceIDs or stores share one Host or DataPlane (e.g. AttachStore mounts
	// reconcile.Mux keyed by "store-id", and multi-instance service packages mount their
	// own RPC mux keyed by serviceID metadata).
	EnsureGRPCService(desc *grpc.ServiceDesc, factory func() (any, error)) (any, error)

	ConnProvider() comm.ConnProvider
	PeerAuthenticator() comm.PeerAuthenticator
	ValidatePeerCtx(ctx context.Context) (*x509.Certificate, error)
}

// TLSHost is an optional interface implemented by hosts (such as *ifrit.Client and
// *core.Node) that can supply cloned mTLS server/client tls.Configs for dedicated
// data-plane gRPC servers and connection pools.
type TLSHost interface {
	ServerTLSConfig() *tls.Config
	ClientTLSConfig() *tls.Config
}

// DataPlaneDefaultsHost is an optional interface implemented by hosts (such as
// *ifrit.Client) that supply node-level data-plane transport defaults loaded from config.
type DataPlaneDefaultsHost interface {
	DataPlaneDefaults() comm.DataPlaneDefaults
}

// Host extends TransportHost with Fireflies ServiceDirectory discovery,
// super-overlay membership, service accusations, and store reconciliation mounting.
// Both *ifrit.Client and *core.Node implement Host.
type Host interface {
	TransportHost
	Self() discovery.PeerInfo
	LivePeers() []discovery.PeerInfo
	RegisterService(serviceID string, version uint64, healthCheck func() bool, dataAddrs ...string) (*discovery.RingSuperOverlay, error)
	UnregisterService(serviceID string) error
	LiveServiceMembers(serviceID string) []discovery.PeerInfo
	AllServiceMembers(serviceID string) []discovery.PeerInfo
	IsLiveServiceMember(serviceID, peerID string) bool
	ServiceDataAddrs(serviceID, peerID string) []string
	ServiceNeighbours(serviceID string) []discovery.PeerInfo
	AccuseServicePeer(serviceID, peerID string, ringNum uint32) error
	RegisterServiceStoreReconciler(serviceID, storeName string, rec reconcile.StoreReconciler) error
}

// ErrConflictingDataPlaneOptions is returned when both a private DataPlane config
// (WithDataPlane / WithGRPCServers / WithConnsPerServer) and WithSharedDataPlane
// are passed to NewEndpoint or Open.
var ErrConflictingDataPlaneOptions = errors.New("services: cannot combine WithDataPlane/WithGRPCServers/WithConnsPerServer with WithSharedDataPlane")

type serviceConfig struct {
	version         uint64
	healthCheck     func() bool
	dataAddrs       []string
	dataPlaneCfg    DataPlaneConfig
	hasDataPlaneCfg bool
	sharedDataPlane *DataPlane
}

// ServiceOption configures how a service announces itself in Fireflies ServiceDirectory
// and optionally configures a private or shared services.DataPlane for it.
type ServiceOption func(*serviceConfig)

// WithServiceVersion sets the initial service version published in this node's ServiceNote.
func WithServiceVersion(version uint64) ServiceOption {
	return func(cfg *serviceConfig) {
		if version > 0 {
			cfg.version = version
		}
	}
}

// WithHealthCheck registers a local health callback invoked before rebutting a ServiceAccusation
// targeting this service. Returning false unregisters the service instead of rebutting.
func WithHealthCheck(fn func() bool) ServiceOption {
	return func(cfg *serviceConfig) {
		cfg.healthCheck = fn
	}
}

// WithDataAddrs advertises dedicated data-plane gRPC server host:port addresses for this
// service inside the node's ECDSA-signed ServiceNote.
func WithDataAddrs(addrs ...string) ServiceOption {
	return func(cfg *serviceConfig) {
		cfg.dataAddrs = append(cfg.dataAddrs, slices.Clone(addrs)...)
	}
}

// WithDataPlane configures a private owned DataPlane for this endpoint.
// Dedicated servers (GRPCServers >= 1) are published in ServiceNote, auto-started on Open,
// and stopped when Endpoint.Close() is called.
func WithDataPlane(dpCfg DataPlaneConfig) ServiceOption {
	return func(cfg *serviceConfig) {
		cfg.dataPlaneCfg = dpCfg
		cfg.hasDataPlaneCfg = true
	}
}

// WithGRPCServers is a convenience option setting DataPlaneConfig.GRPCServers for a
// private owned DataPlane on this endpoint.
func WithGRPCServers(n int) ServiceOption {
	return func(cfg *serviceConfig) {
		cfg.dataPlaneCfg.GRPCServers = n
		cfg.hasDataPlaneCfg = true
	}
}

// WithConnsPerServer is a convenience option setting DataPlaneConfig.ConnsPerServer for a
// private owned DataPlane on this endpoint.
func WithConnsPerServer(n int) ServiceOption {
	return func(cfg *serviceConfig) {
		cfg.dataPlaneCfg.ConnsPerServer = n
		cfg.hasDataPlaneCfg = true
	}
}

// WithSharedDataPlane mounts this endpoint onto a caller-owned *DataPlane shared across
// multiple services. The caller remains responsible for calling dp.Start() after mounting
// all services and dp.Close() on shutdown.
func WithSharedDataPlane(dp *DataPlane) ServiceOption {
	return func(cfg *serviceConfig) {
		cfg.sharedDataPlane = dp
	}
}

// Endpoint is a scoped handle for a third-party service running atop an Ifrit Host,
// providing super-overlay discovery, service-level accusations, optional dedicated or
// shared DataPlane transport, and named store reconciler attachment.
type Endpoint struct {
	host          Host
	serviceID     string
	dataPlane     *DataPlane
	ownsDataPlane bool

	closeMu sync.Mutex
	onClose []func()
}

// NewEndpoint announces serviceID on host, initializing its deterministic RingSuperOverlay
// over S_svc, creating any configured private DataPlane (without starting its servers yet so
// callers can register gRPC services first), and publishing a signed ServiceNote.
func NewEndpoint(host Host, serviceID string, opts ...ServiceOption) (*Endpoint, error) {
	if host == nil {
		return nil, errors.New("services: host cannot be nil")
	}
	cfg := serviceConfig{version: 1}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.hasDataPlaneCfg && cfg.sharedDataPlane != nil {
		return nil, ErrConflictingDataPlaneOptions
	}

	var (
		dp            *DataPlane
		ownsDataPlane bool
		err           error
	)
	if cfg.sharedDataPlane != nil {
		dp = cfg.sharedDataPlane
	} else if cfg.hasDataPlaneCfg && (cfg.dataPlaneCfg.GRPCServers != 0 || cfg.dataPlaneCfg.ConnsPerServer != 0 || len(cfg.dataPlaneCfg.Ports) > 0) {
		dp, err = NewDataPlane(host, cfg.dataPlaneCfg)
		if err != nil {
			return nil, err
		}
		ownsDataPlane = true
	}

	dataAddrs := cfg.dataAddrs
	if dp != nil && len(dp.Addrs()) > 0 {
		dataAddrs = append(slices.Clone(dataAddrs), dp.Addrs()...)
	}

	if _, err := host.RegisterService(serviceID, cfg.version, cfg.healthCheck, dataAddrs...); err != nil {
		if ownsDataPlane && dp != nil {
			if closeErr := dp.Close(); closeErr != nil {
				log.Warn("services: rollback data plane close failed", "service", serviceID, "err", closeErr)
			}
		}
		return nil, err
	}
	return &Endpoint{
		host:          host,
		serviceID:     serviceID,
		dataPlane:     dp,
		ownsDataPlane: ownsDataPlane,
	}, nil
}

// ID returns the validated service identifier for this endpoint.
func (e *Endpoint) ID() string {
	return e.serviceID
}

// Host returns the underlying Host this endpoint is bound to.
func (e *Endpoint) Host() Host {
	return e.host
}

// Self returns the local node's identity and RPC address.
func (e *Endpoint) Self() discovery.PeerInfo {
	return e.host.Self()
}

// LivePeers returns all live cluster members in the base Fireflies view.
func (e *Endpoint) LivePeers() []discovery.PeerInfo {
	return e.host.LivePeers()
}

// LiveMembers returns all live, non-evicted peers currently hosting this service (excluding self, sorted by ID).
func (e *Endpoint) LiveMembers() []discovery.PeerInfo {
	return e.host.LiveServiceMembers(e.serviceID)
}

// IsLiveMember reports in O(1) whether peerID is currently a live, non-evicted member hosting this service.
func (e *Endpoint) IsLiveMember(peerID string) bool {
	return e.host.IsLiveServiceMember(e.serviceID, peerID)
}

// MemberDataAddrs returns peerID's signed dedicated data-plane gRPC server addresses
// for this service (cloned at ServiceNote.DataAddrs), or nil if dead, evicted, or S=0.
func (e *Endpoint) MemberDataAddrs(peerID string) []string {
	return e.host.ServiceDataAddrs(e.serviceID, peerID)
}

// DataPlane returns the private or shared DataPlane attached to this endpoint,
// or nil when the endpoint uses the host's default Fireflies control plane (S=0, C=0).
func (e *Endpoint) DataPlane() *DataPlane {
	if e == nil {
		return nil
	}
	return e.dataPlane
}

// DataAddrs returns this endpoint's dedicated data-plane gRPC server addresses,
// or nil when sharing the host's Fireflies gRPC server (S=0).
func (e *Endpoint) DataAddrs() []string {
	if e == nil || e.dataPlane == nil {
		return nil
	}
	return e.dataPlane.Addrs()
}

// TransportHost returns the TransportHost on which this endpoint's gRPC services should
// be registered: its DataPlane when dedicated servers are enabled (S >= 1), or Host otherwise.
func (e *Endpoint) TransportHost() TransportHost {
	if e != nil && e.dataPlane != nil && len(e.dataPlane.Addrs()) > 0 {
		return e.dataPlane
	}
	return e.host
}

// ConnProvider returns a comm.ConnProvider backed by this endpoint's DataPlane
// (resolving remote peers' signed DataAddrs and striping across S × C lanes) when a
// DataPlane is configured, or Host.ConnProvider() otherwise.
func (e *Endpoint) ConnProvider() comm.ConnProvider {
	if e != nil && e.dataPlane != nil {
		return e.dataPlane.ConnProviderForEndpoint(e)
	}
	return e.host.ConnProvider()
}

// LiveMemberAddrs returns the RPC addresses of all live, non-evicted peers currently hosting this service.
func (e *Endpoint) LiveMemberAddrs() []string {
	members := e.LiveMembers()
	addrs := make([]string, 0, len(members))
	for _, p := range members {
		addrs = append(addrs, p.Addr)
	}
	return addrs
}

// Members returns all known peers (dead/evicted and alive, excluding self, sorted by ID)
// whose latest ServiceNote advertises this service.
func (e *Endpoint) Members() []discovery.PeerInfo {
	return e.host.AllServiceMembers(e.serviceID)
}

// MemberAddrs returns the RPC addresses of all known peers (dead/evicted and alive)
// whose latest ServiceNote advertises this service.
func (e *Endpoint) MemberAddrs() []string {
	members := e.Members()
	addrs := make([]string, 0, len(members))
	for _, p := range members {
		addrs = append(addrs, p.Addr)
	}
	return addrs
}

// Neighbours returns the deterministic k-ring neighbors from this service's RingSuperOverlay.
func (e *Endpoint) Neighbours() []discovery.PeerInfo {
	return e.host.ServiceNeighbours(e.serviceID)
}

// NeighbourAddrs returns the RPC addresses of this service's deterministic k-ring neighbors.
func (e *Endpoint) NeighbourAddrs() []string {
	neighbours := e.Neighbours()
	addrs := make([]string, 0, len(neighbours))
	for _, p := range neighbours {
		addrs = append(addrs, p.Addr)
	}
	return addrs
}

// AccusePeer signs and publishes a ServiceAccusation against peerID on ringNum of this
// service's RingSuperOverlay when peerID's service instance crashes or behaves malignantly.
func (e *Endpoint) AccusePeer(peerID string, ringNum uint32) error {
	return e.host.AccuseServicePeer(e.serviceID, peerID, ringNum)
}

// RegisterStoreReconciler mounts a StoreReconciler (typically a *reconcile.StoreReconcilerEngine[T])
// for this service under "service/<serviceID>/<storeName>" and enables automatic
// background anti-entropy across Neighbours(). For standard ReverseIndexStore instances,
// prefer AttachStore[T].
func (e *Endpoint) RegisterStoreReconciler(storeName string, rec reconcile.StoreReconciler) error {
	return e.host.RegisterServiceStoreReconciler(e.serviceID, storeName, rec)
}

// Close detaches any DataPlane-mounted store handlers, stops any privately owned DataPlane,
// detaches this service's store reconcilers and super-overlay, and publishes an updated
// ServiceNote epoch without this service.
func (e *Endpoint) Close() error {
	e.closeMu.Lock()
	hooks := e.onClose
	e.onClose = nil
	e.closeMu.Unlock()
	for _, fn := range hooks {
		fn()
	}
	var closeErrs []error
	if e.ownsDataPlane && e.dataPlane != nil {
		if err := e.dataPlane.Close(); err != nil {
			log.Warn("services: data plane close failed", "service", e.serviceID, "err", err)
			closeErrs = append(closeErrs, err)
		}
	}
	if err := e.host.UnregisterService(e.serviceID); err != nil {
		closeErrs = append(closeErrs, err)
	}
	return errors.Join(closeErrs...)
}

func (e *Endpoint) addCloseHook(fn func()) {
	if e == nil || fn == nil {
		return
	}
	e.closeMu.Lock()
	e.onClose = append(e.onClose, fn)
	e.closeMu.Unlock()
}

// Open announces serviceID on host (creating an *Endpoint) and binds a service
// implementation via attach. If the endpoint owns a private DataPlane, its servers
// are started automatically once attach succeeds. If attach fails, the Fireflies
// ServiceDirectory announcement and any owned DataPlane are rolled back via ep.Close().
func Open[T any](
	host Host,
	serviceID string,
	attach func(Host, *Endpoint) (T, error),
	opts ...ServiceOption,
) (T, error) {
	var zero T
	if host == nil {
		return zero, errors.New("services: host cannot be nil")
	}
	if attach == nil {
		return zero, errors.New("services: attach function cannot be nil")
	}
	ep, err := NewEndpoint(host, serviceID, opts...)
	if err != nil {
		return zero, err
	}
	svc, err := attach(host, ep)
	if err != nil {
		if closeErr := ep.Close(); closeErr != nil {
			log.Warn("services: rollback endpoint close failed", "service", serviceID, "err", closeErr)
		}
		return zero, err
	}
	if ep.ownsDataPlane && ep.dataPlane != nil {
		ep.dataPlane.Start()
	}
	return svc, nil
}
