package comm

import (
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"

	log "github.com/inconshreveable/log15"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	grpcPeer "google.golang.org/grpc/peer"
)

var (
	errNilCert     = errors.New("Given certificate was nil")
	errNilPriv     = errors.New("Given private key was nil")
	ErrNoPeerInCtx = errors.New("no peer information found in context")
	ErrNoTLSInfo   = errors.New("no TLS info provided in peer context")
	ErrNoCert      = errors.New("no peer certificate present in TLS context")
)

// ConnProvider returns a gRPC ClientConnInterface for the given peer address.
// Pooled connections returned by a ConnProvider are NOT closed by callers.
type ConnProvider func(ctx context.Context, addr string) (grpc.ClientConnInterface, error)

// PeerAuthenticator validates an incoming gRPC stream context (e.g. mTLS cert / view admission).
type PeerAuthenticator func(ctx context.Context) error

type commOptions struct {
	advertisedAddr           string
	compression              bool
	unaryClientInterceptors  []grpc.UnaryClientInterceptor
	streamClientInterceptors []grpc.StreamClientInterceptor
	unaryServerInterceptors  []grpc.UnaryServerInterceptor
	streamServerInterceptors []grpc.StreamServerInterceptor
	closeHooks               []func() error
}

// Option configures optional Comm transport behavior (advertised address, compression, gRPC interceptors, close hooks).
type Option func(*commOptions)

// WithAdvertisedAddr overrides the address returned by Comm.Addr().
func WithAdvertisedAddr(addr string) Option {
	return func(o *commOptions) {
		o.advertisedAddr = addr
	}
}

// WithCompression enables or disables gzip compression on outgoing gRPC calls (enabled by default).
func WithCompression(enabled bool) Option {
	return func(o *commOptions) {
		o.compression = enabled
	}
}

// WithUnaryClientInterceptor appends a unary client interceptor to the gRPC client pool.
func WithUnaryClientInterceptor(i grpc.UnaryClientInterceptor) Option {
	return func(o *commOptions) {
		if i != nil {
			o.unaryClientInterceptors = append(o.unaryClientInterceptors, i)
		}
	}
}

// WithStreamClientInterceptor appends a stream client interceptor to the gRPC client pool.
func WithStreamClientInterceptor(i grpc.StreamClientInterceptor) Option {
	return func(o *commOptions) {
		if i != nil {
			o.streamClientInterceptors = append(o.streamClientInterceptors, i)
		}
	}
}

// WithUnaryServerInterceptor appends a unary server interceptor to the gRPC server.
func WithUnaryServerInterceptor(i grpc.UnaryServerInterceptor) Option {
	return func(o *commOptions) {
		if i != nil {
			o.unaryServerInterceptors = append(o.unaryServerInterceptors, i)
		}
	}
}

// WithStreamServerInterceptor appends a stream server interceptor to the gRPC server.
func WithStreamServerInterceptor(i grpc.StreamServerInterceptor) Option {
	return func(o *commOptions) {
		if i != nil {
			o.streamServerInterceptors = append(o.streamServerInterceptors, i)
		}
	}
}

// WithCloseHook registers a cleanup callback invoked during Comm.Stop().
func WithCloseHook(fn func() error) Option {
	return func(o *commOptions) {
		if fn != nil {
			o.closeHooks = append(o.closeHooks, fn)
		}
	}
}

type Comm struct {
	s *gRPCServer
	*gRPCClient
	serverTLS  *tls.Config
	clientTLS  *tls.Config
	closeHooks []func() error
}

func NewComm(cert, caCert *x509.Certificate, priv *ecdsa.PrivateKey, l net.Listener, opts ...Option) (*Comm, error) {
	if cert == nil {
		return nil, errNilCert
	}

	if priv == nil {
		return nil, errNilPriv
	}

	cfg := commOptions{
		compression: true,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	serverConf := serverConfig(cert, caCert, priv)

	server, err := newServer(serverConf, l, cfg.unaryServerInterceptors, cfg.streamServerInterceptors, cfg.advertisedAddr)
	if err != nil {
		return nil, err
	}

	clientConf := clientConfig(cert, caCert, priv)

	client, err := newClient(clientConf, cfg.compression, cfg.unaryClientInterceptors, cfg.streamClientInterceptors)
	if err != nil {
		return nil, err
	}

	return &Comm{
		s:          server,
		gRPCClient: client,
		serverTLS:  serverConf,
		clientTLS:  clientConf,
		closeHooks: cfg.closeHooks,
	}, nil
}

// ServerTLSConfig returns a clone of the node's mTLS server tls.Config so
// callers can create dedicated data-plane gRPC servers without mutating Comm's config.
func (c *Comm) ServerTLSConfig() *tls.Config {
	if c == nil || c.serverTLS == nil {
		return nil
	}
	return c.serverTLS.Clone()
}

// ClientTLSConfig returns a clone of the node's mTLS client tls.Config so
// callers can create dedicated data-plane connection pools without mutating Comm's config.
func (c *Comm) ClientTLSConfig() *tls.Config {
	if c == nil || c.clientTLS == nil {
		return nil
	}
	return c.clientTLS.Clone()
}

// RegisterService registers an arbitrary gRPC service implementation on the node's mTLS server,
// satisfying grpc.ServiceRegistrar.
func (c *Comm) RegisterService(desc *grpc.ServiceDesc, impl any) {
	c.s.rpcServer.RegisterService(desc, impl)
}

// PeerCertFromContext extracts the leaf client certificate from an incoming gRPC mTLS context.
func PeerCertFromContext(ctx context.Context) (*x509.Certificate, error) {
	p, ok := grpcPeer.FromContext(ctx)
	if !ok {
		return nil, ErrNoPeerInCtx
	}
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok {
		return nil, ErrNoTLSInfo
	}
	if len(tlsInfo.State.PeerCertificates) < 1 {
		return nil, ErrNoCert
	}
	return tlsInfo.State.PeerCertificates[0], nil
}

func (c *Comm) Start() {
	c.s.start()
}

func (c *Comm) Stop() {
	c.s.stop()
	c.gRPCClient.CloseAll()

	for _, hook := range c.closeHooks {
		if err := hook(); err != nil {
			log.Error("failed to close comm hook", "err", err)
		}
	}
}

func (c *Comm) Addr() string {
	return c.s.addr()
}

func serverConfig(c, caCert *x509.Certificate, key *ecdsa.PrivateKey) *tls.Config {
	tlsCert := tls.Certificate{
		Certificate: [][]byte{c.Raw},
		PrivateKey:  key,
	}

	conf := &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
	}

	if caCert == nil {
		conf.ClientAuth = tls.RequestClientCert
	} else {
		pool := x509.NewCertPool()
		pool.AddCert(caCert)
		conf.ClientCAs = pool
		conf.ClientAuth = tls.RequireAndVerifyClientCert
	}

	return conf
}

func clientConfig(c, caCert *x509.Certificate, key *ecdsa.PrivateKey) *tls.Config {
	tlsCert := tls.Certificate{
		Certificate: [][]byte{c.Raw},
		PrivateKey:  key,
	}

	conf := &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
	}

	if caCert != nil {
		pool := x509.NewCertPool()
		pool.AddCert(caCert)
		conf.RootCAs = pool
	} else {
		conf.InsecureSkipVerify = true
	}

	return conf
}
