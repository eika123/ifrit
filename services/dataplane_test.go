package services_test

import (
	"context"
	"crypto/x509"
	"testing"
	"time"

	"github.com/eika123/ifrit"
	"github.com/eika123/ifrit/comm"
	"github.com/eika123/ifrit/core"
	pb "github.com/eika123/ifrit/protobuf"
	"github.com/eika123/ifrit/reconcile"
	"github.com/eika123/ifrit/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

type noTLSTransportHost struct{}

func (noTLSTransportHost) RegisterGRPCService(*grpc.ServiceDesc, any) error { return nil }
func (noTLSTransportHost) EnsureGRPCService(*grpc.ServiceDesc, func() (any, error)) (any, error) {
	return nil, nil
}
func (noTLSTransportHost) ConnProvider() reconcile.ConnProvider           { return nil }
func (noTLSTransportHost) PeerAuthenticator() reconcile.PeerAuthenticator { return nil }
func (noTLSTransportHost) ValidatePeerCtx(context.Context) (*x509.Certificate, error) {
	return nil, nil
}

type testEchoServer interface {
	Echo(context.Context, *pb.Ping) (*pb.Ping, error)
}

type testEchoFunc func(context.Context, *pb.Ping) (*pb.Ping, error)

func (f testEchoFunc) Echo(ctx context.Context, req *pb.Ping) (*pb.Ping, error) {
	return f(ctx, req)
}

func testEchoDesc(name string) *grpc.ServiceDesc {
	return &grpc.ServiceDesc{
		ServiceName: name,
		HandlerType: (*testEchoServer)(nil),
		Methods: []grpc.MethodDesc{
			{
				MethodName: "Echo",
				Handler: func(srv any, ctx context.Context, dec func(any) error, _ grpc.UnaryServerInterceptor) (any, error) {
					in := new(pb.Ping)
					if err := dec(in); err != nil {
						return nil, err
					}
					return srv.(testEchoServer).Echo(ctx, in)
				},
			},
		},
	}
}

func TestDataPlane_ValidationDefaultsInheritanceAndLifecycle(t *testing.T) {
	// Invalid configs.
	_, err := services.NewDataPlane(nil, services.DataPlaneConfig{})
	require.Error(t, err)

	_, err = services.NewDataPlane(noTLSTransportHost{}, services.DataPlaneConfig{GRPCServers: -1})
	assert.ErrorIs(t, err, services.ErrInvalidDataPlaneConfig)

	_, err = services.NewDataPlane(noTLSTransportHost{}, services.DataPlaneConfig{ConnsPerServer: -1})
	assert.ErrorIs(t, err, services.ErrInvalidDataPlaneConfig)

	_, err = services.NewDataPlane(noTLSTransportHost{}, services.DataPlaneConfig{GRPCServers: 0, Ports: []int{9000}})
	assert.ErrorIs(t, err, services.ErrInvalidDataPlaneConfig)

	_, err = services.NewDataPlane(noTLSTransportHost{}, services.DataPlaneConfig{GRPCServers: 2, Ports: []int{9000}})
	assert.ErrorIs(t, err, services.ErrInvalidDataPlaneConfig)

	// Requesting dedicated servers or pooled connections without TLSHost fails cleanly.
	_, err = services.NewDataPlane(noTLSTransportHost{}, services.DataPlaneConfig{GRPCServers: 1})
	assert.ErrorIs(t, err, services.ErrTLSUnavailable)
	_, err = services.NewDataPlane(noTLSTransportHost{}, services.DataPlaneConfig{ConnsPerServer: 2})
	assert.ErrorIs(t, err, services.ErrTLSUnavailable)

	// (0, 0) passthrough succeeds even without TLSHost.
	passDP, err := services.NewDataPlane(noTLSTransportHost{}, services.DataPlaneConfig{})
	require.NoError(t, err)
	assert.Nil(t, passDP.Addrs())
	passDP.Start()
	require.NoError(t, passDP.Close())
	require.NoError(t, passDP.Close())

	// Field-by-field inheritance from node DataPlaneDefaultsHost + partial per-service override.
	caAddr := startTestCA(t)
	client, err := ifrit.NewClient(&ifrit.Config{
		New:      true,
		Hostname: "127.0.0.1",
		CertPath: t.TempDir(),
		CAAddr:   caAddr,
		DataPlaneDefaults: &comm.DataPlaneDefaults{
			MaxMsgBytes:       8 * 1024 * 1024,
			StreamWindowBytes: 2 * 1024 * 1024,
			ConnWindowBytes:   4 * 1024 * 1024,
			MaxStreamsPerConn: 128,
		},
	})
	require.NoError(t, err)
	defer client.Stop()

	compFalse := false
	dp, err := services.NewDataPlane(client, services.DataPlaneConfig{
		GRPCServers: 2,
		MaxMsgSize:  32 * 1024 * 1024, // overrides MaxMsgBytes only; others inherit from client!
		Compression: &compFalse,
	})
	require.NoError(t, err)

	// ConnsPerServer normalized 0 -> 1 when GRPCServers >= 1.
	assert.Equal(t, 1, dp.Config().ConnsPerServer)
	assert.Equal(t, comm.DataPlaneDefaults{
		MaxMsgBytes:       32 * 1024 * 1024,
		StreamWindowBytes: 2 * 1024 * 1024,
		ConnWindowBytes:   4 * 1024 * 1024,
		MaxStreamsPerConn: 128,
	}, dp.EffectiveDefaults())

	// Addrs() returns defensive clone.
	addrs := dp.Addrs()
	require.Len(t, addrs, 2)
	orig0 := addrs[0]
	addrs[0] = "mutated:1"
	assert.Equal(t, orig0, dp.Addrs()[0])

	// Close without Start must cleanly close bound listeners and be idempotent.
	require.NoError(t, dp.Close())
	require.NoError(t, dp.Close())
}

func TestDataPlane_PreStartAndDuplicateRegistrationGuards(t *testing.T) {
	caAddr := startTestCA(t)
	client := newTestClient(t, caAddr)
	defer client.Stop()

	dp, err := services.NewDataPlane(client, services.DataPlaneConfig{GRPCServers: 1, ConnsPerServer: 1})
	require.NoError(t, err)
	defer func() { _ = dp.Close() }()

	desc1 := testEchoDesc("test.EchoOne")
	desc2 := testEchoDesc("test.EchoTwo")
	impl := testEchoFunc(func(_ context.Context, req *pb.Ping) (*pb.Ping, error) { return req, nil })

	// RegisterGRPCService succeeds once, rejects duplicate with ErrGRPCServiceAlreadyRegistered.
	require.NoError(t, dp.RegisterGRPCService(desc1, impl))
	assert.ErrorIs(t, dp.RegisterGRPCService(desc1, impl), core.ErrGRPCServiceAlreadyRegistered)

	dp.Start()
	dp.Start() // idempotent

	// After Start(), registering a new descriptor fails with ErrAlreadyStarted.
	assert.ErrorIs(t, dp.RegisterGRPCService(desc2, impl), core.ErrAlreadyStarted)
	_, err = dp.EnsureGRPCService(desc2, func() (any, error) { return impl, nil })
	assert.ErrorIs(t, err, core.ErrAlreadyStarted)

	// After Start(), EnsureGRPCService for an already-mounted descriptor returns cached impl.
	got, err := dp.EnsureGRPCService(desc1, func() (any, error) {
		t.Fatal("factory must not be invoked for already-registered descriptor")
		return nil, nil
	})
	require.NoError(t, err)
	assert.NotNil(t, got)
}

func TestDataPlane_ConnProviderSelfDialMixedTopologyAndEviction(t *testing.T) {
	caAddr := startTestCA(t)

	// clientA runs S=1 dedicated DataPlane; clientB runs lightweight S=0 (shared control server).
	clientA := newTestClient(t, caAddr)
	defer clientA.Stop()
	clientB := newTestClient(t, caAddr)
	defer clientB.Stop()

	dpA, err := services.NewDataPlane(clientA, services.DataPlaneConfig{GRPCServers: 1, ConnsPerServer: 1})
	require.NoError(t, err)
	defer func() { _ = dpA.Close() }()

	echoDesc := testEchoDesc("test.MixedEcho")
	require.NoError(t, dpA.RegisterGRPCService(echoDesc, testEchoFunc(func(_ context.Context, req *pb.Ping) (*pb.Ping, error) {
		return &pb.Ping{Nonce: append([]byte("from-A-dp:"), req.GetNonce()...)}, nil
	})))
	require.NoError(t, clientB.RegisterGRPCService(echoDesc, testEchoFunc(func(_ context.Context, req *pb.Ping) (*pb.Ping, error) {
		return &pb.Ping{Nonce: append([]byte("from-B-ctrl:"), req.GetNonce()...)}, nil
	})))

	epA, err := services.NewEndpoint(clientA, "mixed", services.WithDataAddrs(dpA.Addrs()...))
	require.NoError(t, err)
	defer func() { _ = epA.Close() }()

	epB, err := services.NewEndpoint(clientB, "mixed")
	require.NoError(t, err)
	defer func() { _ = epB.Close() }()

	dpA.Start()
	go clientA.Start()
	go clientB.Start()
	waitForListener(t, clientA.Addr())
	waitForListener(t, clientB.Addr())

	require.Eventually(t, func() bool {
		return len(epA.LiveMembers()) == 1
	}, 8*time.Second, 100*time.Millisecond)

	cp := dpA.ConnProviderForEndpoint(epA)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Self-dialing clientA.Addr() routes to dpA's dedicated server (not control port).
	ccSelf, err := cp(ctx, clientA.Addr())
	require.NoError(t, err)
	outSelf := new(pb.Ping)
	require.NoError(t, ccSelf.Invoke(ctx, "/test.MixedEcho/Echo", &pb.Ping{Nonce: []byte("hi")}, outSelf))
	assert.Equal(t, "from-A-dp:hi", string(outSelf.GetNonce()))

	// 2. Heterogeneous fallback: dialing live S=0 member clientB.Addr() reaches clientB's shared server.
	ccB, err := cp(ctx, clientB.Addr())
	require.NoError(t, err)
	outB := new(pb.Ping)
	require.NoError(t, ccB.Invoke(ctx, "/test.MixedEcho/Echo", &pb.Ping{Nonce: []byte("yo")}, outB))
	assert.Equal(t, "from-B-ctrl:yo", string(outB.GetNonce()))

	// 3. Dialing an unknown/non-member address fails cleanly with ErrDataEndpointUnavailable.
	_, err = cp(ctx, "127.0.0.1:59999")
	assert.ErrorIs(t, err, services.ErrDataEndpointUnavailable)
}
