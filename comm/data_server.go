package comm

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"sync"
	"time"

	log "github.com/inconshreveable/log15"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
)

type dataServerOptions struct {
	streamWindowBytes  int32
	connWindowBytes    int32
	maxRecvMsgBytes    int
	maxSendMsgBytes    int
	maxConcurrent      uint32
	unaryInterceptors  []grpc.UnaryServerInterceptor
	streamInterceptors []grpc.StreamServerInterceptor
}

// DataServerOption configures dedicated data-plane gRPC servers created by ListenServerPool.
type DataServerOption func(*dataServerOptions)

// WithServerWindowSizes sets HTTP/2 initial stream and connection flow-control window sizes.
// Zero values leave grpc-go's built-in defaults unchanged.
func WithServerWindowSizes(streamWin, connWin int32) DataServerOption {
	return func(o *dataServerOptions) {
		if streamWin > 0 {
			o.streamWindowBytes = streamWin
		}
		if connWin > 0 {
			o.connWindowBytes = connWin
		}
	}
}

// WithServerMaxRecvMsgSize sets the maximum inbound gRPC message size in bytes.
// Values <= 0 leave grpc-go's built-in default (4 MiB) unchanged.
func WithServerMaxRecvMsgSize(n int) DataServerOption {
	return func(o *dataServerOptions) {
		if n > 0 {
			o.maxRecvMsgBytes = n
		}
	}
}

// WithServerMaxSendMsgSize sets the maximum outbound gRPC message size in bytes.
// Values <= 0 leave grpc-go's built-in default unchanged.
func WithServerMaxSendMsgSize(n int) DataServerOption {
	return func(o *dataServerOptions) {
		if n > 0 {
			o.maxSendMsgBytes = n
		}
	}
}

// WithServerMaxConcurrentStreams sets the HTTP/2 MAX_CONCURRENT_STREAMS limit per connection.
// Zero leaves grpc-go's built-in default unchanged.
func WithServerMaxConcurrentStreams(n uint32) DataServerOption {
	return func(o *dataServerOptions) {
		if n > 0 {
			o.maxConcurrent = n
		}
	}
}

// WithServerUnaryInterceptors appends unary server interceptors to all servers in the pool.
func WithServerUnaryInterceptors(interceptors ...grpc.UnaryServerInterceptor) DataServerOption {
	return func(o *dataServerOptions) {
		for _, i := range interceptors {
			if i != nil {
				o.unaryInterceptors = append(o.unaryInterceptors, i)
			}
		}
	}
}

// WithServerStreamInterceptors appends stream server interceptors to all servers in the pool.
func WithServerStreamInterceptors(interceptors ...grpc.StreamServerInterceptor) DataServerOption {
	return func(o *dataServerOptions) {
		for _, i := range interceptors {
			if i != nil {
				o.streamInterceptors = append(o.streamInterceptors, i)
			}
		}
	}
}

// ServerPool manages S >= 1 independent mTLS *grpc.Server + net.Listener instances
// for a dedicated data plane, implementing grpc.ServiceRegistrar across all S servers.
type ServerPool struct {
	mu        sync.Mutex
	started   bool
	stopped   bool
	servers   []*grpc.Server
	listeners []net.Listener
	addrs     []string
}

// ListenServerPool binds count TCP listeners (using explicit ports[i] when > 0, or
// OS-assigned ephemeral port :0 when 0 or ports is omitted) and constructs count
// independent mTLS gRPC servers. On partial bind failure, any already-bound listeners
// are closed before returning the error.
func ListenServerPool(
	tlsCfg *tls.Config,
	bindHost string,
	advertisedHost string,
	count int,
	ports []int,
	opts ...DataServerOption,
) (*ServerPool, error) {
	if tlsCfg == nil {
		return nil, errNilConfig
	}
	if count <= 0 {
		return nil, fmt.Errorf("comm: server pool count must be >= 1, got %d", count)
	}
	if len(ports) != 0 && len(ports) != count {
		return nil, fmt.Errorf("comm: ports length (%d) must be 0 or match count (%d)", len(ports), count)
	}
	for i, p := range ports {
		if p < 0 || p > 65535 {
			return nil, fmt.Errorf("comm: invalid port %d at index %d", p, i)
		}
	}

	var cfg dataServerOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	listeners := make([]net.Listener, 0, count)
	addrs := make([]string, 0, count)
	closeListeners := func() {
		for _, l := range listeners {
			_ = l.Close()
		}
	}

	for i := range count {
		port := 0
		if len(ports) > 0 {
			port = ports[i]
		}
		bindAddr := net.JoinHostPort(bindHost, strconv.Itoa(port))
		lis, err := net.Listen("tcp", bindAddr)
		if err != nil {
			closeListeners()
			return nil, fmt.Errorf("comm: listen data server %d on %q: %w", i, bindAddr, err)
		}
		listeners = append(listeners, lis)

		if advertisedHost != "" {
			_, actualPort, splitErr := net.SplitHostPort(lis.Addr().String())
			if splitErr != nil {
				closeListeners()
				return nil, fmt.Errorf("comm: parse bound address %q: %w", lis.Addr().String(), splitErr)
			}
			addrs = append(addrs, net.JoinHostPort(advertisedHost, actualPort))
		} else {
			addrs = append(addrs, lis.Addr().String())
		}
	}

	servers := make([]*grpc.Server, 0, count)
	for range count {
		serverOpts := buildDataServerOptions(tlsCfg, cfg)
		servers = append(servers, grpc.NewServer(serverOpts...))
	}

	return &ServerPool{
		servers:   servers,
		listeners: listeners,
		addrs:     addrs,
	}, nil
}

func buildDataServerOptions(tlsCfg *tls.Config, cfg dataServerOptions) []grpc.ServerOption {
	keepAlive := keepalive.ServerParameters{
		MaxConnectionIdle: 5 * time.Minute,
		Time:              5 * time.Minute,
	}
	keepAlivePolicy := keepalive.EnforcementPolicy{
		MinTime:             30 * time.Second,
		PermitWithoutStream: true,
	}

	serverOpts := []grpc.ServerOption{
		grpc.Creds(credentials.NewTLS(tlsCfg.Clone())),
		grpc.KeepaliveParams(keepAlive),
		grpc.KeepaliveEnforcementPolicy(keepAlivePolicy),
	}
	if cfg.streamWindowBytes > 0 {
		serverOpts = append(serverOpts, grpc.InitialWindowSize(cfg.streamWindowBytes))
	}
	if cfg.connWindowBytes > 0 {
		serverOpts = append(serverOpts, grpc.InitialConnWindowSize(cfg.connWindowBytes))
	}
	if cfg.maxRecvMsgBytes > 0 {
		serverOpts = append(serverOpts, grpc.MaxRecvMsgSize(cfg.maxRecvMsgBytes))
	}
	if cfg.maxSendMsgBytes > 0 {
		serverOpts = append(serverOpts, grpc.MaxSendMsgSize(cfg.maxSendMsgBytes))
	}
	if cfg.maxConcurrent > 0 {
		serverOpts = append(serverOpts, grpc.MaxConcurrentStreams(cfg.maxConcurrent))
	}
	if len(cfg.unaryInterceptors) > 0 {
		serverOpts = append(serverOpts, grpc.ChainUnaryInterceptor(cfg.unaryInterceptors...))
	}
	if len(cfg.streamInterceptors) > 0 {
		serverOpts = append(serverOpts, grpc.ChainStreamInterceptor(cfg.streamInterceptors...))
	}
	return serverOpts
}

// RegisterService registers desc and impl on every gRPC server in the pool.
// Must be called before Start().
func (sp *ServerPool) RegisterService(desc *grpc.ServiceDesc, impl any) {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	for _, s := range sp.servers {
		s.RegisterService(desc, impl)
	}
}

// Addrs returns a defensive copy of all advertised host:port addresses in the pool.
func (sp *ServerPool) Addrs() []string {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	return slices.Clone(sp.addrs)
}

// Start launches Serve goroutines for all S servers in the pool. Idempotent.
func (sp *ServerPool) Start() {
	sp.mu.Lock()
	if sp.started || sp.stopped {
		sp.mu.Unlock()
		return
	}
	sp.started = true
	servers := slices.Clone(sp.servers)
	listeners := slices.Clone(sp.listeners)
	sp.mu.Unlock()

	for i := range servers {
		go func(srv *grpc.Server, lis net.Listener) {
			if err := srv.Serve(lis); err != nil && !errors.Is(err, grpc.ErrServerStopped) {
				log.Debug("comm: data server stopped", "addr", lis.Addr().String(), "err", err)
			}
		}(servers[i], listeners[i])
	}
}

// Stop stops all servers and closes any listeners (safe even if Start was never called). Idempotent.
func (sp *ServerPool) Stop() {
	sp.mu.Lock()
	if sp.stopped {
		sp.mu.Unlock()
		return
	}
	sp.stopped = true
	started := sp.started
	servers := slices.Clone(sp.servers)
	listeners := slices.Clone(sp.listeners)
	sp.mu.Unlock()

	for i, s := range servers {
		if started {
			s.Stop()
		} else {
			_ = listeners[i].Close()
		}
	}
}
