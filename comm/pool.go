package comm

import (
	"crypto/tls"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/encoding/gzip"
	"google.golang.org/grpc/keepalive"
)

var (
	// ErrPoolClosed is returned when requesting a connection from a closed ConnPool.
	ErrPoolClosed = errors.New("comm: connection pool is closed")
	// ErrNoTargetAddrs is returned when ClientConnAny receives no usable addresses.
	ErrNoTargetAddrs = errors.New("comm: no target addresses provided")
)

// DataPlaneDefaults holds node-level gRPC data-plane transport defaults loaded
// from ifrit_config.yaml or ifrit.Config. Zero values preserve grpc-go's built-in
// defaults (e.g. 4 MiB max message size) and can be overridden per service.
type DataPlaneDefaults struct {
	MaxMsgBytes       int
	StreamWindowBytes int32
	ConnWindowBytes   int32
	MaxStreamsPerConn uint32
}

// Sanitize clamps negative values to 0 (grpc-go built-in default).
func (d DataPlaneDefaults) Sanitize() DataPlaneDefaults {
	if d.MaxMsgBytes < 0 {
		d.MaxMsgBytes = 0
	}
	if d.StreamWindowBytes < 0 {
		d.StreamWindowBytes = 0
	}
	if d.ConnWindowBytes < 0 {
		d.ConnWindowBytes = 0
	}
	return d
}

type poolOptions struct {
	compression        bool
	streamWindowBytes  int32
	connWindowBytes    int32
	maxMsgBytes        int
	unaryInterceptors  []grpc.UnaryClientInterceptor
	streamInterceptors []grpc.StreamClientInterceptor
}

// PoolOption configures a ConnPool created by NewConnPool.
type PoolOption func(*poolOptions)

// WithPoolCompression enables or disables gzip compression on pooled connections.
func WithPoolCompression(enabled bool) PoolOption {
	return func(o *poolOptions) {
		o.compression = enabled
	}
}

// WithPoolWindowSizes sets HTTP/2 initial stream and connection flow-control window sizes.
// Zero values leave grpc-go's built-in defaults unchanged.
func WithPoolWindowSizes(streamWin, connWin int32) PoolOption {
	return func(o *poolOptions) {
		if streamWin > 0 {
			o.streamWindowBytes = streamWin
		}
		if connWin > 0 {
			o.connWindowBytes = connWin
		}
	}
}

// WithPoolMaxMsgSize sets the maximum send/recv gRPC protobuf message size in bytes.
// Values <= 0 leave grpc-go's built-in default (4 MiB) unchanged.
func WithPoolMaxMsgSize(n int) PoolOption {
	return func(o *poolOptions) {
		if n > 0 {
			o.maxMsgBytes = n
		}
	}
}

// WithPoolUnaryInterceptors appends unary client interceptors to pooled connections.
func WithPoolUnaryInterceptors(interceptors ...grpc.UnaryClientInterceptor) PoolOption {
	return func(o *poolOptions) {
		for _, i := range interceptors {
			if i != nil {
				o.unaryInterceptors = append(o.unaryInterceptors, i)
			}
		}
	}
}

// WithPoolStreamInterceptors appends stream client interceptors to pooled connections.
func WithPoolStreamInterceptors(interceptors ...grpc.StreamClientInterceptor) PoolOption {
	return func(o *poolOptions) {
		for _, i := range interceptors {
			if i != nil {
				o.streamInterceptors = append(o.streamInterceptors, i)
			}
		}
	}
}

// ConnPool manages C >= 1 parallel mTLS *grpc.ClientConn instances per remote
// server address, distributing calls round-robin across servers and connections.
type ConnPool struct {
	mu           sync.RWMutex
	closed       bool
	conns        map[string][]*grpc.ClientConn
	rr           atomic.Uint64
	connsPerAddr int
	dialOptions  []grpc.DialOption
}

// NewConnPool creates a new mTLS gRPC connection pool maintaining connsPerAddr
// independent TCP/HTTP2 connections per target address.
func NewConnPool(tlsCfg *tls.Config, connsPerAddr int, opts ...PoolOption) (*ConnPool, error) {
	if tlsCfg == nil {
		return nil, errNilConfig
	}
	if connsPerAddr <= 0 {
		return nil, fmt.Errorf("comm: connsPerAddr must be >= 1, got %d", connsPerAddr)
	}

	cfg := poolOptions{
		compression: false,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	var dialOpts []grpc.DialOption
	if len(cfg.unaryInterceptors) > 0 {
		dialOpts = append(dialOpts, grpc.WithChainUnaryInterceptor(cfg.unaryInterceptors...))
	}
	if len(cfg.streamInterceptors) > 0 {
		dialOpts = append(dialOpts, grpc.WithChainStreamInterceptor(cfg.streamInterceptors...))
	}

	creds := credentials.NewTLS(tlsCfg.Clone())
	dialOpts = append(dialOpts,
		grpc.WithTransportCredentials(creds),
		grpc.WithBackoffMaxDelay(time.Minute),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{
			Time:                time.Minute,
			Timeout:             30 * time.Second,
			PermitWithoutStream: true,
		}),
	)

	if cfg.streamWindowBytes > 0 {
		dialOpts = append(dialOpts, grpc.WithInitialWindowSize(cfg.streamWindowBytes))
	}
	if cfg.connWindowBytes > 0 {
		dialOpts = append(dialOpts, grpc.WithInitialConnWindowSize(cfg.connWindowBytes))
	}

	var callOpts []grpc.CallOption
	if cfg.compression {
		callOpts = append(callOpts, grpc.UseCompressor(gzip.Name))
	}
	if cfg.maxMsgBytes > 0 {
		callOpts = append(callOpts,
			grpc.MaxCallRecvMsgSize(cfg.maxMsgBytes),
			grpc.MaxCallSendMsgSize(cfg.maxMsgBytes),
		)
	}
	if len(callOpts) > 0 {
		dialOpts = append(dialOpts, grpc.WithDefaultCallOptions(callOpts...))
	}

	return &ConnPool{
		conns:        make(map[string][]*grpc.ClientConn),
		connsPerAddr: connsPerAddr,
		dialOptions:  dialOpts,
	}, nil
}

// ConnsPerAddr returns the configured number of parallel connections per target address.
func (p *ConnPool) ConnsPerAddr() int {
	return p.connsPerAddr
}

// ClientConn returns one of the C pooled mTLS connections for addr in round-robin order.
func (p *ConnPool) ClientConn(addr string) (grpc.ClientConnInterface, error) {
	if addr == "" {
		return nil, ErrNoTargetAddrs
	}
	conns, err := p.ensureConns(addr)
	if err != nil {
		return nil, err
	}
	idx := (p.rr.Add(1) - 1) % uint64(len(conns))
	return conns[idx], nil
}

// ClientConnAny distributes calls evenly across all S addresses × C connections per address
// using balanced 2D round-robin indexing: addrIdx = n % S, connIdx = (n / S) % C.
func (p *ConnPool) ClientConnAny(addrs []string) (grpc.ClientConnInterface, error) {
	valid := make([]string, 0, len(addrs))
	for _, a := range addrs {
		if a != "" {
			valid = append(valid, a)
		}
	}
	if len(valid) == 0 {
		return nil, ErrNoTargetAddrs
	}

	n := p.rr.Add(1) - 1
	s := uint64(len(valid))
	addr := valid[n%s]

	conns, err := p.ensureConns(addr)
	if err != nil {
		return nil, err
	}
	connIdx := (n / s) % uint64(len(conns))
	return conns[connIdx], nil
}

func (p *ConnPool) ensureConns(addr string) ([]*grpc.ClientConn, error) {
	p.mu.RLock()
	if p.closed {
		p.mu.RUnlock()
		return nil, ErrPoolClosed
	}
	if existing := p.conns[addr]; len(existing) > 0 {
		p.mu.RUnlock()
		return existing, nil
	}
	p.mu.RUnlock()

	p.mu.Lock()
	defer p.mu.Unlock()

	if p.closed {
		return nil, ErrPoolClosed
	}
	if existing := p.conns[addr]; len(existing) > 0 {
		return existing, nil
	}

	conns := make([]*grpc.ClientConn, 0, p.connsPerAddr)
	for range p.connsPerAddr {
		cc, err := grpc.NewClient(addr, p.dialOptions...)
		if err != nil {
			for _, created := range conns {
				_ = created.Close()
			}
			return nil, err
		}
		conns = append(conns, cc)
	}
	p.conns[addr] = conns
	return conns, nil
}

// CloseAddr closes and removes all pooled connections for addr.
// Subsequent ClientConn calls for addr will transparently redial if the pool is still open.
func (p *ConnPool) CloseAddr(addr string) {
	p.mu.Lock()
	conns := p.conns[addr]
	delete(p.conns, addr)
	p.mu.Unlock()

	for _, cc := range conns {
		if cc != nil {
			_ = cc.Close()
		}
	}
}

// CloseAll marks the pool closed and closes every pooled connection. Idempotent.
func (p *ConnPool) CloseAll() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	all := p.conns
	p.conns = nil
	p.mu.Unlock()

	for _, conns := range all {
		for _, cc := range conns {
			if cc != nil {
				_ = cc.Close()
			}
		}
	}
}
