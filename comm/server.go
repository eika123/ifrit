package comm

import (
	"crypto/tls"
	"errors"
	"net"
	"time"

	log "github.com/inconshreveable/log15"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	_ "google.golang.org/grpc/encoding/gzip"
	"google.golang.org/grpc/keepalive"
)

var (
	errInvalidInterface = errors.New("Provided interface is invalid")
	errNoPort           = errors.New("Listener has no port")
	errNoAddr           = errors.New("Can't lookup own hostname")
)

const (
	defaultPort = 8300
)

type gRPCServer struct {
	rpcServer *grpc.Server

	listener   net.Listener
	listenAddr string
}

func newServer(
	config *tls.Config,
	listener net.Listener,
	unaryInterceptors []grpc.UnaryServerInterceptor,
	streamInterceptors []grpc.StreamServerInterceptor,
	advertisedAddr string,
) (*gRPCServer, error) {
	var serverOpts []grpc.ServerOption

	if config == nil {
		return nil, errNilConfig
	}

	// server initiated keep alives
	keepAlive := keepalive.ServerParameters{
		MaxConnectionIdle: time.Minute * 5,
		Time:              time.Minute * 5,
	}

	// server accepted keep alives
	keepAlivePolicy := keepalive.EnforcementPolicy{
		MinTime:             30 * time.Second,
		PermitWithoutStream: true,
	}

	creds := credentials.NewTLS(config)

	serverOpts = append(serverOpts, grpc.Creds(creds))
	serverOpts = append(serverOpts, grpc.KeepaliveParams(keepAlive))
	serverOpts = append(serverOpts, grpc.KeepaliveEnforcementPolicy(keepAlivePolicy))
	if len(unaryInterceptors) > 0 {
		serverOpts = append(serverOpts, grpc.ChainUnaryInterceptor(unaryInterceptors...))
	}
	if len(streamInterceptors) > 0 {
		serverOpts = append(serverOpts, grpc.ChainStreamInterceptor(streamInterceptors...))
	}

	listenAddr := listener.Addr().String()
	if advertisedAddr != "" {
		listenAddr = advertisedAddr
	}

	return &gRPCServer{
		listener:   listener,
		listenAddr: listenAddr,
		rpcServer:  grpc.NewServer(serverOpts...),
	}, nil
}

func (s *gRPCServer) start() error {
	err := s.rpcServer.Serve(s.listener)
	if err != nil {
		log.Error(err.Error())
	}

	return err
}

func (s *gRPCServer) stop() {
	s.rpcServer.Stop()
}

func (s *gRPCServer) addr() string {
	return s.listenAddr
}
