package services

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"

	"github.com/eika123/ifrit/comm"
	"github.com/eika123/ifrit/core"
	"github.com/eika123/ifrit/core/discovery"
	"github.com/eika123/ifrit/reconcile"
	"google.golang.org/grpc"
)

var (
	// ErrInvalidDataPlaneConfig is returned when DataPlaneConfig contains invalid dimensions or ports.
	ErrInvalidDataPlaneConfig = errors.New("services: invalid data plane config")
	// ErrTLSUnavailable is returned when dedicated servers or pooled connections are requested
	// on a TransportHost that does not expose mTLS credentials via TLSHost.
	ErrTLSUnavailable = errors.New("services: host does not provide mTLS configs for dedicated data plane")
	// ErrDataEndpointUnavailable is returned when dialing a peer that is not a live member
	// of the service or has no reachable endpoint.
	ErrDataEndpointUnavailable = errors.New("services: remote data endpoint unavailable")
)

// DataPlaneConfig configures a service's gRPC transport topology along two orthogonal axes:
//   - GRPCServers (S): 0 = share Host's Fireflies gRPC server; >=1 = N dedicated mTLS servers.
//   - ConnsPerServer (C): 0 (when S=0) = share Host's control ClientConn; >=1 = N parallel TCP/HTTP2 conns/server.
//
// Zero sizing fields inherit node-level defaults from ifrit_config.yaml / ifrit.Config
// (when host implements DataPlaneDefaultsHost), falling back to grpc-go's built-in defaults.
type DataPlaneConfig struct {
	GRPCServers       int
	ConnsPerServer    int
	BindHost          string
	AdvertisedHost    string
	Ports             []int
	StreamWindowSize  int32
	ConnWindowSize    int32
	MaxMsgSize        int
	MaxStreamsPerConn uint32
	Compression       *bool
}

// DataPlane is a reusable, configurable mTLS gRPC transport plane implementing
// services.TransportHost. A DataPlane may be owned privately by a single service
// or shared across multiple non-control services (e.g. messaging + blobs) isolated
// from Ifrit's internal Fireflies control gRPC server.
type DataPlane struct {
	host       TransportHost
	cfg        DataPlaneConfig
	effective  comm.DataPlaneDefaults
	serverPool *comm.ServerPool
	connPool   *comm.ConnPool

	mu                 sync.Mutex
	started            bool
	closed             bool
	registeredServices map[string]any
}

// NewDataPlane constructs a DataPlane according to cfg.
// When cfg.GRPCServers >= 1, all S listeners are bound synchronously so Addrs() is
// immediately ready for signed ServiceNote publication before Start() is called.
func NewDataPlane(host TransportHost, cfg DataPlaneConfig) (*DataPlane, error) {
	if host == nil {
		return nil, errors.New("services: host cannot be nil")
	}
	if cfg.GRPCServers < 0 {
		return nil, fmt.Errorf("%w: GRPCServers must be >= 0, got %d", ErrInvalidDataPlaneConfig, cfg.GRPCServers)
	}
	if cfg.ConnsPerServer < 0 {
		return nil, fmt.Errorf("%w: ConnsPerServer must be >= 0, got %d", ErrInvalidDataPlaneConfig, cfg.ConnsPerServer)
	}
	if len(cfg.Ports) > 0 && cfg.GRPCServers == 0 {
		return nil, fmt.Errorf("%w: Ports requires GRPCServers >= 1", ErrInvalidDataPlaneConfig)
	}
	if len(cfg.Ports) != 0 && len(cfg.Ports) != cfg.GRPCServers {
		return nil, fmt.Errorf("%w: Ports length (%d) must be 0 or match GRPCServers (%d)", ErrInvalidDataPlaneConfig, len(cfg.Ports), cfg.GRPCServers)
	}

	// Merge node-level defaults with per-service overrides field-by-field.
	var nodeDefaults comm.DataPlaneDefaults
	if dh, ok := host.(DataPlaneDefaultsHost); ok {
		nodeDefaults = dh.DataPlaneDefaults().Sanitize()
	}
	effective := nodeDefaults
	if cfg.MaxMsgSize > 0 {
		effective.MaxMsgBytes = cfg.MaxMsgSize
	}
	if cfg.StreamWindowSize > 0 {
		effective.StreamWindowBytes = cfg.StreamWindowSize
	}
	if cfg.ConnWindowSize > 0 {
		effective.ConnWindowBytes = cfg.ConnWindowSize
	}
	if cfg.MaxStreamsPerConn > 0 {
		effective.MaxStreamsPerConn = cfg.MaxStreamsPerConn
	}

	// Normalize ConnsPerServer when dedicated servers are enabled.
	connsPerServer := cfg.ConnsPerServer
	if cfg.GRPCServers > 0 && connsPerServer == 0 {
		connsPerServer = 1
	}
	cfg.ConnsPerServer = connsPerServer
	cfg.Ports = slices.Clone(cfg.Ports)

	dp := &DataPlane{
		host:               host,
		cfg:                cfg,
		effective:          effective,
		registeredServices: make(map[string]any),
	}

	// (S=0, C=0): pure zero-overhead passthrough to host's control plane.
	if cfg.GRPCServers == 0 && connsPerServer == 0 {
		return dp, nil
	}

	tlsHost, ok := host.(TLSHost)
	if !ok {
		return nil, ErrTLSUnavailable
	}

	if cfg.GRPCServers > 0 {
		serverTLS := tlsHost.ServerTLSConfig()
		if serverTLS == nil {
			return nil, ErrTLSUnavailable
		}

		bindHost := cfg.BindHost
		advHost := cfg.AdvertisedHost
		if selfHost := extractSelfHost(host); selfHost != "" {
			if advHost == "" {
				advHost = selfHost
			}
			if bindHost == "" {
				bindHost = selfHost
			}
		}

		var serverOpts []comm.DataServerOption
		if effective.StreamWindowBytes > 0 || effective.ConnWindowBytes > 0 {
			serverOpts = append(serverOpts, comm.WithServerWindowSizes(effective.StreamWindowBytes, effective.ConnWindowBytes))
		}
		if effective.MaxMsgBytes > 0 {
			serverOpts = append(serverOpts,
				comm.WithServerMaxRecvMsgSize(effective.MaxMsgBytes),
				comm.WithServerMaxSendMsgSize(effective.MaxMsgBytes),
			)
		}
		if effective.MaxStreamsPerConn > 0 {
			serverOpts = append(serverOpts, comm.WithServerMaxConcurrentStreams(effective.MaxStreamsPerConn))
		}

		sp, err := comm.ListenServerPool(serverTLS, bindHost, advHost, cfg.GRPCServers, cfg.Ports, serverOpts...)
		if err != nil {
			return nil, err
		}
		dp.serverPool = sp
	}

	if connsPerServer > 0 {
		clientTLS := tlsHost.ClientTLSConfig()
		if clientTLS == nil {
			if dp.serverPool != nil {
				dp.serverPool.Stop()
			}
			return nil, ErrTLSUnavailable
		}

		var poolOpts []comm.PoolOption
		if cfg.Compression != nil {
			poolOpts = append(poolOpts, comm.WithPoolCompression(*cfg.Compression))
		}
		if effective.StreamWindowBytes > 0 || effective.ConnWindowBytes > 0 {
			poolOpts = append(poolOpts, comm.WithPoolWindowSizes(effective.StreamWindowBytes, effective.ConnWindowBytes))
		}
		if effective.MaxMsgBytes > 0 {
			poolOpts = append(poolOpts, comm.WithPoolMaxMsgSize(effective.MaxMsgBytes))
		}

		cp, err := comm.NewConnPool(clientTLS, connsPerServer, poolOpts...)
		if err != nil {
			if dp.serverPool != nil {
				dp.serverPool.Stop()
			}
			return nil, err
		}
		dp.connPool = cp
	}

	return dp, nil
}

func extractSelfHost(host TransportHost) string {
	type selfProvider interface {
		Self() discovery.PeerInfo
	}
	sp, ok := host.(selfProvider)
	if !ok {
		return ""
	}
	h, _, err := net.SplitHostPort(sp.Self().Addr)
	if err != nil {
		return ""
	}
	return h
}

// Config returns a copy of the normalized DataPlaneConfig.
func (dp *DataPlane) Config() DataPlaneConfig {
	c := dp.cfg
	c.Ports = slices.Clone(dp.cfg.Ports)
	return c
}

// EffectiveDefaults returns the resolved transport sizing parameters after merging
// node-level defaults with per-service DataPlaneConfig overrides.
func (dp *DataPlane) EffectiveDefaults() comm.DataPlaneDefaults {
	return dp.effective
}

// Addrs returns a defensive copy of the S dedicated data-plane server host:port
// addresses, or nil when GRPCServers == 0.
func (dp *DataPlane) Addrs() []string {
	if dp == nil || dp.serverPool == nil {
		return nil
	}
	return dp.serverPool.Addrs()
}

// RegisterGRPCService mounts desc and impl on all S dedicated servers (or delegates to
// host when S == 0). Enforces the same pre-Start() and duplicate guards as core.Node.
func (dp *DataPlane) RegisterGRPCService(desc *grpc.ServiceDesc, impl any) error {
	if desc == nil {
		return errors.New("services: gRPC service descriptor cannot be nil")
	}
	if dp.serverPool == nil {
		return dp.host.RegisterGRPCService(desc, impl)
	}

	dp.mu.Lock()
	defer dp.mu.Unlock()
	if _, exists := dp.registeredServices[desc.ServiceName]; exists {
		return core.ErrGRPCServiceAlreadyRegistered
	}
	if dp.started {
		return core.ErrAlreadyStarted
	}
	dp.serverPool.RegisterService(desc, impl)
	dp.registeredServices[desc.ServiceName] = impl
	return nil
}

// EnsureGRPCService returns the cached singleton implementation for desc.ServiceName if
// already mounted on this DataPlane; otherwise invokes factory() and mounts it on all S
// dedicated servers before Start(). Callers use this to share a single metadata-routing
// multiplexer (such as reconcile.Mux or a service-specific RPC mux) across multiple
// stores or logical serviceIDs. When S == 0, delegates to host.EnsureGRPCService.
func (dp *DataPlane) EnsureGRPCService(desc *grpc.ServiceDesc, factory func() (any, error)) (any, error) {
	if desc == nil {
		return nil, errors.New("services: gRPC service descriptor cannot be nil")
	}
	if dp.serverPool == nil {
		return dp.host.EnsureGRPCService(desc, factory)
	}

	dp.mu.Lock()
	defer dp.mu.Unlock()
	if existing, ok := dp.registeredServices[desc.ServiceName]; ok {
		return existing, nil
	}
	if dp.started {
		return nil, core.ErrAlreadyStarted
	}
	if factory == nil {
		return nil, errors.New("services: gRPC service factory cannot be nil")
	}
	impl, err := factory()
	if err != nil {
		return nil, err
	}
	dp.serverPool.RegisterService(desc, impl)
	dp.registeredServices[desc.ServiceName] = impl
	return impl, nil
}

// PeerAuthenticator delegates to the underlying host's mTLS + live-view authenticator.
func (dp *DataPlane) PeerAuthenticator() reconcile.PeerAuthenticator {
	return dp.host.PeerAuthenticator()
}

// ValidatePeerCtx delegates to the underlying host's mTLS certificate validator.
func (dp *DataPlane) ValidatePeerCtx(ctx context.Context) (*x509.Certificate, error) {
	return dp.host.ValidatePeerCtx(ctx)
}

// ConnProvider returns a reconcile.ConnProvider backed by this DataPlane's ConnPool
// (or the host's shared control ConnProvider when ConnsPerServer == 0).
func (dp *DataPlane) ConnProvider() reconcile.ConnProvider {
	if dp.connPool == nil {
		return dp.host.ConnProvider()
	}
	return func(_ context.Context, addr string) (grpc.ClientConnInterface, error) {
		return dp.connPool.ClientConn(addr)
	}
}

// ConnProviderForEndpoint returns a reconcile.ConnProvider scoped to ep:
//   - (S=0, C=0): delegates to host.ConnProvider().
//   - (S=0, C>=1): dials C pooled connections to addr.
//   - (S>=1, C>=1): resolves ep's self address or live members' signed DataAddrs from
//     ServiceNote and stripes across all S × C TCP/HTTP2 connections (with seamless
//     fallback to peer.Addr for live S=0 peers in heterogeneous clusters).
func (dp *DataPlane) ConnProviderForEndpoint(ep *Endpoint) reconcile.ConnProvider {
	if dp.connPool == nil {
		return dp.host.ConnProvider()
	}
	if dp.serverPool == nil || ep == nil {
		return dp.ConnProvider()
	}

	return func(_ context.Context, addr string) (grpc.ClientConnInterface, error) {
		if addr == "" {
			return nil, ErrDataEndpointUnavailable
		}

		// 1. Loopback / self-dial check (ep.LiveMembers excludes Self).
		self := ep.Self()
		if addr == self.Addr {
			localAddrs := dp.Addrs()
			if len(localAddrs) > 0 {
				return dp.connPool.ClientConnAny(localAddrs)
			}
			return dp.connPool.ClientConn(addr)
		}
		if slices.Contains(dp.Addrs(), addr) {
			return dp.connPool.ClientConn(addr)
		}

		// 2. Match against live service members by control Addr or direct DataAddr.
		for _, member := range ep.LiveMembers() {
			dataAddrs := ep.MemberDataAddrs(member.ID)
			if member.Addr == addr {
				if len(dataAddrs) > 0 {
					return dp.connPool.ClientConnAny(dataAddrs)
				}
				// Heterogeneous cluster fallback: remote live member runs S=0.
				return dp.connPool.ClientConn(member.Addr)
			}
			if slices.Contains(dataAddrs, addr) {
				return dp.connPool.ClientConn(addr)
			}
		}

		return nil, fmt.Errorf("%w: %q is not a live member of service %q", ErrDataEndpointUnavailable, addr, ep.ID())
	}
}

// Start launches all dedicated gRPC servers in this DataPlane. Idempotent.
func (dp *DataPlane) Start() {
	dp.mu.Lock()
	if dp.started || dp.closed {
		dp.mu.Unlock()
		return
	}
	dp.started = true
	sp := dp.serverPool
	dp.mu.Unlock()

	if sp != nil {
		sp.Start()
	}
}

// Close stops all dedicated gRPC servers and closes all pooled client connections.
// Safe to call multiple times or before Start().
func (dp *DataPlane) Close() error {
	dp.mu.Lock()
	if dp.closed {
		dp.mu.Unlock()
		return nil
	}
	dp.closed = true
	sp := dp.serverPool
	cp := dp.connPool
	dp.mu.Unlock()

	if sp != nil {
		sp.Stop()
	}
	if cp != nil {
		cp.CloseAll()
	}
	return nil
}
