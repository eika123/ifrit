package comm

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	pb "github.com/eika123/ifrit/protobuf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	grpcPeer "google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

func TestComm_TLSConfigClonesAreIsolated(t *testing.T) {
	var nilComm *Comm
	assert.Nil(t, nilComm.ServerTLSConfig())
	assert.Nil(t, nilComm.ClientTLSConfig())

	caPriv, caCert := genTestKeyAndCert(t, nil, nil, []byte("ca-tls-clone"))
	priv, cert := genTestKeyAndCert(t, caCert, caPriv, []byte("peer-tls-clone"))
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	c, err := NewComm(cert, caCert, priv, lis)
	require.NoError(t, err)
	defer c.Stop()

	srvClone := c.ServerTLSConfig()
	cliClone := c.ClientTLSConfig()
	require.NotNil(t, srvClone)
	require.NotNil(t, cliClone)

	// Mutating returned clones must not mutate Comm's internal configs.
	srvClone.ServerName = "mutated-server"
	cliClone.InsecureSkipVerify = true
	assert.Empty(t, c.ServerTLSConfig().ServerName)
	assert.False(t, c.ClientTLSConfig().InsecureSkipVerify)
}

func TestConnPool_ValidationExactSocketsAndConcurrentColdDial(t *testing.T) {
	caPriv, caCert := genTestKeyAndCert(t, nil, nil, []byte("ca-pool"))
	privA, certA := genTestKeyAndCert(t, caCert, caPriv, []byte("peer-a-pool"))
	privB, certB := genTestKeyAndCert(t, caCert, caPriv, []byte("peer-b-pool"))

	clientTLS := clientConfig(certA, caCert, privA)
	serverTLS := serverConfig(certB, caCert, privB)

	// Validation errors.
	_, err := NewConnPool(nil, 2)
	require.Error(t, err)
	_, err = NewConnPool(clientTLS, 0)
	require.Error(t, err)
	_, err = NewConnPool(clientTLS, -1)
	require.Error(t, err)

	// Start a single mTLS server recording unique client remote TCP addresses.
	sp, err := ListenServerPool(serverTLS, "127.0.0.1", "127.0.0.1", 1, nil)
	require.NoError(t, err)
	defer sp.Stop()

	var mu sync.Mutex
	seenAddrs := make(map[string]int)
	sp.RegisterService(&pb.Fireflies_ServiceDesc, &testFirefliesService{
		onAnnounce: func(ctx context.Context, _ *pb.AnnounceRequest) (*pb.AnnounceResponse, error) {
			p, ok := grpcPeer.FromContext(ctx)
			if ok && p.Addr != nil {
				mu.Lock()
				seenAddrs[p.Addr.String()]++
				mu.Unlock()
			}
			return &pb.AnnounceResponse{}, nil
		},
	})
	sp.Start()
	targetAddr := sp.Addrs()[0]

	pool, err := NewConnPool(clientTLS, 3)
	require.NoError(t, err)
	defer pool.CloseAll()

	// Empty / nil address guards (must never panic on % 0).
	_, err = pool.ClientConn("")
	assert.ErrorIs(t, err, ErrNoTargetAddrs)
	_, err = pool.ClientConnAny(nil)
	assert.ErrorIs(t, err, ErrNoTargetAddrs)
	_, err = pool.ClientConnAny([]string{"", ""})
	assert.ErrorIs(t, err, ErrNoTargetAddrs)

	// 50 concurrent goroutines cold-dialing must open exactly 3 distinct TCP sockets (no thundering herd).
	const workers = 50
	var wg sync.WaitGroup
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cc, dialErr := pool.ClientConn(targetAddr)
			if !assert.NoError(t, dialErr) {
				return
			}
			_, rpcErr := pb.NewFirefliesClient(cc).Announce(ctx, &pb.AnnounceRequest{})
			assert.NoError(t, rpcErr)
		}()
	}
	wg.Wait()

	mu.Lock()
	assert.Len(t, seenAddrs, 3, "ConnPool(3) must open exactly 3 distinct TCP connections under 50-way concurrency")
	mu.Unlock()

	// CloseAddr closes existing sockets and allows clean redial on subsequent calls.
	pool.CloseAddr(targetAddr)
	cc, err := pool.ClientConn(targetAddr)
	require.NoError(t, err)
	_, err = pb.NewFirefliesClient(cc).Announce(ctx, &pb.AnnounceRequest{})
	require.NoError(t, err)

	// CloseAll is idempotent and prevents post-close dials.
	pool.CloseAll()
	pool.CloseAll()
	_, err = pool.ClientConn(targetAddr)
	assert.ErrorIs(t, err, ErrPoolClosed)
}

func TestServerPool_DistributesAcrossMixedPortsIPv6AndRollback(t *testing.T) {
	caPriv, caCert := genTestKeyAndCert(t, nil, nil, []byte("ca-srvpool"))
	privA, certA := genTestKeyAndCert(t, caCert, caPriv, []byte("peer-a-srvpool"))
	privB, certB := genTestKeyAndCert(t, caCert, caPriv, []byte("peer-b-srvpool"))

	clientTLS := clientConfig(certA, caCert, privA)
	serverTLS := serverConfig(certB, caCert, privB)

	// Validation errors.
	_, err := ListenServerPool(nil, "127.0.0.1", "127.0.0.1", 1, nil)
	require.Error(t, err)
	_, err = ListenServerPool(serverTLS, "127.0.0.1", "127.0.0.1", 0, nil)
	require.Error(t, err)
	_, err = ListenServerPool(serverTLS, "127.0.0.1", "127.0.0.1", 2, []int{12345})
	require.Error(t, err)
	_, err = ListenServerPool(serverTLS, "127.0.0.1", "127.0.0.1", 1, []int{-1})
	require.Error(t, err)

	// Partial-bind rollback: hold one port busy so server #2 fails; server #1 must be closed cleanly.
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer occupied.Close()
	occupiedPort := occupied.Addr().(*net.TCPAddr).Port

	freeProbe, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	freePort := freeProbe.Addr().(*net.TCPAddr).Port
	require.NoError(t, freeProbe.Close())

	_, err = ListenServerPool(serverTLS, "127.0.0.1", "127.0.0.1", 2, []int{freePort, occupiedPort})
	require.Error(t, err)

	// Verify freePort was released on rollback by re-binding it immediately.
	rebindFree, err := net.Listen("tcp", freeProbe.Addr().String())
	require.NoError(t, err, "partial bind failure must close already-bound listener")
	require.NoError(t, rebindFree.Close())

	// Stop before Start must be safe and idempotent.
	unstarted, err := ListenServerPool(serverTLS, "127.0.0.1", "127.0.0.1", 1, nil)
	require.NoError(t, err)
	unstarted.Stop()
	unstarted.Stop()

	// Mixed explicit fixed port + ephemeral :0 port across 2 servers × 3 connections = 6 TCP sockets.
	sp, err := ListenServerPool(serverTLS, "127.0.0.1", "127.0.0.1", 2, []int{freePort, 0})
	require.NoError(t, err)
	defer sp.Stop()

	addrs := sp.Addrs()
	require.Len(t, addrs, 2)
	assert.Equal(t, freeProbe.Addr().String(), addrs[0], "server 0 must bind the explicit fixed port")
	assert.NotEqual(t, addrs[0], addrs[1])

	var mu sync.Mutex
	seenClientAddrs := make(map[string]int)
	var hits atomic.Int64
	sp.RegisterService(&pb.Fireflies_ServiceDesc, &testFirefliesService{
		onAnnounce: func(ctx context.Context, _ *pb.AnnounceRequest) (*pb.AnnounceResponse, error) {
			hits.Add(1)
			if p, ok := grpcPeer.FromContext(ctx); ok && p.Addr != nil {
				mu.Lock()
				seenClientAddrs[p.Addr.String()]++
				mu.Unlock()
			}
			return &pb.AnnounceResponse{}, nil
		},
	})
	sp.Start()
	sp.Start() // idempotent

	pool, err := NewConnPool(clientTLS, 3)
	require.NoError(t, err)
	defer pool.CloseAll()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for range 30 {
		cc, dialErr := pool.ClientConnAny(addrs)
		require.NoError(t, dialErr)
		_, rpcErr := pb.NewFirefliesClient(cc).Announce(ctx, &pb.AnnounceRequest{})
		require.NoError(t, rpcErr)
	}

	assert.Equal(t, int64(30), hits.Load())
	mu.Lock()
	assert.Len(t, seenClientAddrs, 6, "2 servers × 3 conns/server must establish exactly 6 distinct TCP sockets")
	mu.Unlock()

	// IPv6 loopback formatting check (skip if host kernel has IPv6 disabled).
	if v6Lis, v6Err := net.Listen("tcp", "[::1]:0"); v6Err == nil {
		_ = v6Lis.Close()
		spV6, err := ListenServerPool(serverTLS, "::1", "::1", 1, nil)
		require.NoError(t, err)
		defer spV6.Stop()
		host, _, splitErr := net.SplitHostPort(spV6.Addrs()[0])
		require.NoError(t, splitErr)
		assert.Equal(t, "::1", host)
	}
}

func TestPoolAndServer_MaxMsgSizeAndCompressionOptions(t *testing.T) {
	caPriv, caCert := genTestKeyAndCert(t, nil, nil, []byte("ca-opts"))
	privA, certA := genTestKeyAndCert(t, caCert, caPriv, []byte("peer-a-opts"))
	privB, certB := genTestKeyAndCert(t, caCert, caPriv, []byte("peer-b-opts"))

	clientTLS := clientConfig(certA, caCert, privA)
	serverTLS := serverConfig(certB, caCert, privB)

	var srvIntercepted atomic.Int32
	var cliIntercepted atomic.Int32

	// Configure a tight 1 KiB max recv/send message limit on server and pool.
	sp, err := ListenServerPool(
		serverTLS, "127.0.0.1", "127.0.0.1", 1, nil,
		WithServerMaxRecvMsgSize(1024),
		WithServerMaxSendMsgSize(1024),
		WithServerWindowSizes(64*1024, 128*1024),
		WithServerMaxConcurrentStreams(32),
		WithServerUnaryInterceptors(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
			srvIntercepted.Add(1)
			return handler(ctx, req)
		}),
	)
	require.NoError(t, err)
	defer sp.Stop()

	sp.RegisterService(&pb.Fireflies_ServiceDesc, &testFirefliesService{
		onAnnounce: func(_ context.Context, _ *pb.AnnounceRequest) (*pb.AnnounceResponse, error) {
			return &pb.AnnounceResponse{}, nil
		},
	})
	sp.Start()

	pool, err := NewConnPool(
		clientTLS, 1,
		WithPoolCompression(false),
		WithPoolMaxMsgSize(1024),
		WithPoolWindowSizes(64*1024, 128*1024),
		WithPoolUnaryInterceptors(func(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoker grpc.UnaryInvoker, opts ...grpc.CallOption) error {
			cliIntercepted.Add(1)
			return invoker(ctx, method, req, reply, cc, opts...)
		}),
	)
	require.NoError(t, err)
	defer pool.CloseAll()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cc, err := pool.ClientConn(sp.Addrs()[0])
	require.NoError(t, err)

	// Small payload succeeds and hits both interceptors.
	_, err = pb.NewFirefliesClient(cc).Announce(ctx, &pb.AnnounceRequest{OwnNote: &pb.Note{Id: make([]byte, 128)}})
	require.NoError(t, err)
	assert.Equal(t, int32(1), srvIntercepted.Load())
	assert.Equal(t, int32(1), cliIntercepted.Load())

	// Oversized payload (> 1 KiB) fails with codes.ResourceExhausted.
	_, err = pb.NewFirefliesClient(cc).Announce(ctx, &pb.AnnounceRequest{OwnNote: &pb.Note{Id: make([]byte, 4096)}})
	require.Error(t, err)
	assert.Equal(t, codes.ResourceExhausted, status.Code(err))
}
