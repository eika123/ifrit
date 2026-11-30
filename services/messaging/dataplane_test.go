package messaging_test

import (
	"context"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eika123/ifrit"
	"github.com/eika123/ifrit/comm"
	pb "github.com/eika123/ifrit/protobuf"
	"github.com/eika123/ifrit/services"
	"github.com/eika123/ifrit/services/messaging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	grpcPeer "google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

func newFastTestClient(t *testing.T, caAddr string, commOpts ...comm.Option) *ifrit.Client {
	t.Helper()
	c, err := ifrit.NewClient(&ifrit.Config{
		New:                true,
		Hostname:           "127.0.0.1",
		CertPath:           t.TempDir(),
		CAAddr:             caAddr,
		CommOptions:        commOpts,
		GossipInterval:     150 * time.Millisecond,
		MonitorInterval:    300 * time.Millisecond,
		ViewUpdateInterval: 200 * time.Millisecond,
	})
	require.NoError(t, err)
	t.Cleanup(c.Stop)
	return c
}

func waitTCP(t *testing.T, addr string) {
	t.Helper()
	require.Eventually(t, func() bool {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err != nil {
			return false
		}
		_ = conn.Close()
		return true
	}, 3*time.Second, 15*time.Millisecond)
}

func TestMessaging_DefaultUnchangedControlPlanePath(t *testing.T) {
	caAddr := startTestCA(t)

	var ctrlMessagingHits atomic.Int32
	clientA := newFastTestClient(t, caAddr)
	clientB := newFastTestClient(t, caAddr, comm.WithUnaryServerInterceptor(
		func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
			if info.FullMethod == "/messagingpb.Messaging/Send" {
				ctrlMessagingHits.Add(1)
			}
			return handler(ctx, req)
		},
	))

	epA, err := messaging.Open(clientA, "ctrl-only")
	require.NoError(t, err)
	defer func() { _ = epA.Close() }()

	epB, err := messaging.Open(clientB, "ctrl-only",
		messaging.WithMsgHandler(func(b []byte) ([]byte, error) {
			return append([]byte("ctrl:"), b...), nil
		}),
		messaging.WithStreamHandler(func(in, out chan []byte) {
			defer close(out)
			for m := range in {
				out <- append([]byte("ctrl-stream:"), m...)
			}
		}),
	)
	require.NoError(t, err)
	defer func() { _ = epB.Close() }()

	// Default (S=0, C=0) must publish zero DataAddrs.
	assert.Empty(t, epA.DataAddrs())
	assert.Empty(t, epB.DataAddrs())
	assert.Nil(t, clientB.ServiceDataAddrs("ctrl-only", clientB.Self().ID))

	go clientA.Start()
	go clientB.Start()
	waitTCP(t, clientA.Addr())
	waitTCP(t, clientB.Addr())

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Send, SendAsync, and OpenStream all traverse clientB's shared control gRPC server.
	got, err := epA.Send(ctx, clientB.Addr(), []byte("ping"))
	require.NoError(t, err)
	assert.Equal(t, "ctrl:ping", string(got))

	asyncMsg := <-epA.SendAsync(clientB.Addr(), []byte("async"))
	require.NoError(t, asyncMsg.Error)
	assert.Equal(t, "ctrl:async", string(asyncMsg.Data))

	inCh, outCh := epA.OpenStream(ctx, clientB.Addr())
	inCh <- []byte("s1")
	close(inCh)
	assert.Equal(t, "ctrl-stream:s1", string(<-outCh))

	assert.Equal(t, int32(2), ctrlMessagingHits.Load(), "default (0,0) messaging must hit the shared Fireflies gRPC server")
}

func TestMessaging_DataPlaneOptionsValidationRollbackAndLifecycle(t *testing.T) {
	caAddr := startTestCA(t)
	client := newFastTestClient(t, caAddr)

	sharedDP, err := services.NewDataPlane(client, services.DataPlaneConfig{GRPCServers: 1, ConnsPerServer: 1})
	require.NoError(t, err)
	defer func() { _ = sharedDP.Close() }()

	// 1. Conflicting options rejected cleanly.
	_, err = messaging.Open(client, "bad-combo",
		messaging.WithServiceOptions(
			services.WithGRPCServers(1),
			services.WithSharedDataPlane(sharedDP),
		),
	)
	assert.ErrorIs(t, err, services.ErrConflictingDataPlaneOptions)

	// 2. Failed Open (invalid serviceID) with explicit fixed port rolls back without binding/leaking port.
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	fixedPort := probe.Addr().(*net.TCPAddr).Port
	require.NoError(t, probe.Close())

	_, err = messaging.Open(client, "INVALID ID!",
		messaging.WithServiceOptions(
			services.WithDataPlane(services.DataPlaneConfig{GRPCServers: 1, Ports: []int{fixedPort}}),
		),
	)
	require.Error(t, err)
	rebind, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", fixedPort))
	require.NoError(t, err, "failed Open must not leak bound port")
	require.NoError(t, rebind.Close())

	// 3. Owned WithDataPlane auto-starts and Close() stops the owned DataPlane (releasing its port).
	ownedEp, err := messaging.Open(client, "owned-svc",
		messaging.WithServiceOptions(
			services.WithDataPlane(services.DataPlaneConfig{GRPCServers: 1, ConnsPerServer: 1, Ports: []int{fixedPort}}),
		),
		messaging.WithMsgHandler(func(b []byte) ([]byte, error) { return b, nil }),
	)
	require.NoError(t, err)
	require.Len(t, ownedEp.DataAddrs(), 1)
	assert.Equal(t, fmt.Sprintf("127.0.0.1:%d", fixedPort), ownedEp.DataAddrs()[0])
	assert.Equal(t, ownedEp.DataAddrs(), client.ServiceDataAddrs("owned-svc", client.Self().ID))

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got, err := ownedEp.Send(ctx, client.Addr(), []byte("loopback"))
	require.NoError(t, err)
	assert.Equal(t, "loopback", string(got))

	require.NoError(t, ownedEp.Close())
	// After Close(), owned DataPlane is stopped and subsequent Send fails.
	_, err = ownedEp.Send(ctx, client.Addr(), []byte("after-close"))
	require.Error(t, err)

	// 4. Shared WithSharedDataPlane: closing chatEp leaves sharedDP serving rpcEp until sharedDP.Close().
	chatEp, err := messaging.Open(client, "shared-chat",
		messaging.WithServiceOptions(services.WithSharedDataPlane(sharedDP)),
		messaging.WithMsgHandler(func(b []byte) ([]byte, error) { return append([]byte("chat:"), b...), nil }),
	)
	require.NoError(t, err)
	rpcEp, err := messaging.Open(client, "shared-rpc",
		messaging.WithServiceOptions(services.WithSharedDataPlane(sharedDP)),
		messaging.WithMsgHandler(func(b []byte) ([]byte, error) { return append([]byte("rpc:"), b...), nil }),
	)
	require.NoError(t, err)
	sharedDP.Start()

	gotChat, err := chatEp.Send(ctx, client.Addr(), []byte("1"))
	require.NoError(t, err)
	assert.Equal(t, "chat:1", string(gotChat))

	// Close chatEp -> rpcEp on the SAME sharedDP continues working!
	require.NoError(t, chatEp.Close())
	gotRPC, err := rpcEp.Send(ctx, client.Addr(), []byte("2"))
	require.NoError(t, err)
	assert.Equal(t, "rpc:2", string(gotRPC))
	_ = rpcEp.Close()
}

type customPingServer interface {
	Ping(context.Context, *pb.Ping) (*pb.Ping, error)
}

type customPingFunc func(context.Context, *pb.Ping) (*pb.Ping, error)

func (f customPingFunc) Ping(ctx context.Context, req *pb.Ping) (*pb.Ping, error) {
	return f(ctx, req)
}

func TestMessaging_CoexistingPlanesAndCrossPlaneIsolation(t *testing.T) {
	caAddr := startTestCA(t)

	// Track control-server Messaging calls and client TCP source ports on clientB.
	var ctrlMsgCalls atomic.Int32
	var ctrlMu sync.Mutex
	ctrlClientPorts := make(map[string]int)

	clientA := newFastTestClient(t, caAddr)
	clientB := newFastTestClient(t, caAddr, comm.WithUnaryServerInterceptor(
		func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
			if info.FullMethod == "/messagingpb.Messaging/Send" {
				ctrlMsgCalls.Add(1)
				if p, ok := grpcPeer.FromContext(ctx); ok && p.Addr != nil {
					ctrlMu.Lock()
					ctrlClientPorts[p.Addr.String()]++
					ctrlMu.Unlock()
				}
			}
			return handler(ctx, req)
		},
	))

	// Plane 1: (S=0, C=0) default control-plane service "ctrl-chat".
	ctrlA, err := messaging.Open(clientA, "ctrl-chat")
	require.NoError(t, err)
	defer func() { _ = ctrlA.Close() }()
	ctrlB, err := messaging.Open(clientB, "ctrl-chat", messaging.WithMsgHandler(func(b []byte) ([]byte, error) {
		return append([]byte("ctrl-chat:"), b...), nil
	}))
	require.NoError(t, err)
	defer func() { _ = ctrlB.Close() }()

	// Plane 2: (S=0, C=3) shared server + 3 dedicated TCP connections "pooled-chat".
	pooledA, err := messaging.Open(clientA, "pooled-chat", messaging.WithServiceOptions(services.WithConnsPerServer(3)))
	require.NoError(t, err)
	defer func() { _ = pooledA.Close() }()
	pooledB, err := messaging.Open(clientB, "pooled-chat", messaging.WithMsgHandler(func(b []byte) ([]byte, error) {
		return append([]byte("pooled:"), b...), nil
	}))
	require.NoError(t, err)
	defer func() { _ = pooledB.Close() }()

	// Plane 3: (S=2, C=2) private dedicated DataPlane "video" (ephemeral :0 ports, 4 lanes).
	videoA, err := messaging.Open(clientA, "video",
		messaging.WithServiceOptions(services.WithDataPlane(services.DataPlaneConfig{GRPCServers: 2, ConnsPerServer: 2})),
		messaging.WithMsgHandler(func(b []byte) ([]byte, error) {
			return append([]byte("videoA:"), b...), nil
		}),
	)
	require.NoError(t, err)
	defer func() { _ = videoA.Close() }()
	videoB, err := messaging.Open(clientB, "video",
		messaging.WithServiceOptions(services.WithDataPlane(services.DataPlaneConfig{GRPCServers: 2, ConnsPerServer: 2})),
		messaging.WithMsgHandler(func(b []byte) ([]byte, error) {
			return append([]byte("videoB:"), b...), nil
		}),
		messaging.WithStreamHandler(func(in, out chan []byte) {
			defer close(out)
			for m := range in {
				out <- append([]byte("vstream:"), m...)
			}
		}),
	)
	require.NoError(t, err)
	defer func() { _ = videoB.Close() }()
	require.Len(t, videoB.DataAddrs(), 2)

	// Plane 4: Shared non-control DataPlane (S=1, C=2) multiplexing "shared-a", "shared-b", AND a custom gRPC service!
	sharedA, err := services.NewDataPlane(clientA, services.DataPlaneConfig{GRPCServers: 1, ConnsPerServer: 2})
	require.NoError(t, err)
	defer func() { _ = sharedA.Close() }()
	sharedB, err := services.NewDataPlane(clientB, services.DataPlaneConfig{GRPCServers: 1, ConnsPerServer: 2})
	require.NoError(t, err)
	defer func() { _ = sharedB.Close() }()

	customDesc := &grpc.ServiceDesc{
		ServiceName: "custom.SharedPing",
		HandlerType: (*customPingServer)(nil),
		Methods: []grpc.MethodDesc{
			{
				MethodName: "Ping",
				Handler: func(srv any, ctx context.Context, dec func(any) error, _ grpc.UnaryServerInterceptor) (any, error) {
					in := new(pb.Ping)
					if err := dec(in); err != nil {
						return nil, err
					}
					return srv.(customPingServer).Ping(ctx, in)
				},
			},
		},
	}
	require.NoError(t, sharedB.RegisterGRPCService(customDesc, customPingFunc(func(_ context.Context, req *pb.Ping) (*pb.Ping, error) {
		return &pb.Ping{Nonce: append([]byte("pong:"), req.GetNonce()...)}, nil
	})))

	shEpA1, err := messaging.Open(clientA, "shared-a", messaging.WithServiceOptions(services.WithSharedDataPlane(sharedA)))
	require.NoError(t, err)
	defer func() { _ = shEpA1.Close() }()
	shEpB1, err := messaging.Open(clientB, "shared-a", messaging.WithServiceOptions(services.WithSharedDataPlane(sharedB)),
		messaging.WithMsgHandler(func(b []byte) ([]byte, error) { return append([]byte("shA:"), b...), nil }))
	require.NoError(t, err)
	defer func() { _ = shEpB1.Close() }()

	shEpA2, err := messaging.Open(clientA, "shared-b", messaging.WithServiceOptions(services.WithSharedDataPlane(sharedA)))
	require.NoError(t, err)
	defer func() { _ = shEpA2.Close() }()
	shEpB2, err := messaging.Open(clientB, "shared-b", messaging.WithServiceOptions(services.WithSharedDataPlane(sharedB)),
		messaging.WithMsgHandler(func(b []byte) ([]byte, error) { return append([]byte("shB:"), b...), nil }))
	require.NoError(t, err)
	defer func() { _ = shEpB2.Close() }()

	sharedA.Start()
	sharedB.Start()

	go clientA.Start()
	go clientB.Start()
	waitTCP(t, clientA.Addr())
	waitTCP(t, clientB.Addr())

	// Wait for Fireflies ServiceNote discovery so clientA learns clientB's signed DataAddrs.
	require.Eventually(t, func() bool {
		return len(videoA.MemberDataAddrs(clientB.Self().ID)) == 2 &&
			len(shEpA1.MemberDataAddrs(clientB.Self().ID)) == 1
	}, 8*time.Second, 100*time.Millisecond, "clientA must discover clientB's signed DataAddrs via ServiceNote")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. (S=0, C=3) pooled-chat opens 3 distinct TCP connections to clientB's shared server.
	for range 12 {
		resp, err := pooledA.Send(ctx, clientB.Addr(), []byte("p"))
		require.NoError(t, err)
		assert.Equal(t, "pooled:p", string(resp))
	}
	ctrlMu.Lock()
	assert.Len(t, ctrlClientPorts, 3, "(S=0, C=3) must establish 3 distinct TCP client connections")
	ctrlMu.Unlock()

	// 2. (S=2, C=2) video: Send, SendAsync, OpenStream, and self-dial all work with ZERO hits to control server!
	hitsBeforeVideo := ctrlMsgCalls.Load()
	for i := range 16 {
		resp, err := videoA.Send(ctx, clientB.Addr(), fmt.Appendf(nil, "frame-%d", i))
		require.NoError(t, err)
		assert.Equal(t, fmt.Sprintf("videoB:frame-%d", i), string(resp))
	}
	asyncV := <-videoA.SendAsync(clientB.Addr(), []byte("async-frame"))
	require.NoError(t, asyncV.Error)
	assert.Equal(t, "videoB:async-frame", string(asyncV.Data))

	inCh, outCh := videoA.OpenStream(ctx, clientB.Addr())
	inCh <- []byte("chunk-1")
	close(inCh)
	assert.Equal(t, "vstream:chunk-1", string(<-outCh))

	// Self-dial on videoA routes to videoA's own dedicated data server.
	selfResp, err := videoA.Send(ctx, clientA.Addr(), []byte("self"))
	require.NoError(t, err)
	assert.Equal(t, "videoA:self", string(selfResp))

	assert.Equal(t, hitsBeforeVideo, ctrlMsgCalls.Load(), "dedicated S=2 video plane must send ZERO RPCs to Fireflies control server")

	// 3. Shared non-control DataPlane multiplexes "shared-a", "shared-b", AND custom.SharedPing on ONE port!
	r1, err := shEpA1.Send(ctx, clientB.Addr(), []byte("m1"))
	require.NoError(t, err)
	assert.Equal(t, "shA:m1", string(r1))

	r2, err := shEpA2.Send(ctx, clientB.Addr(), []byte("m2"))
	require.NoError(t, err)
	assert.Equal(t, "shB:m2", string(r2))

	ccCustom, err := sharedA.ConnProviderForEndpoint(shEpA1.Endpoint)(ctx, clientB.Addr())
	require.NoError(t, err)
	customOut := new(pb.Ping)
	require.NoError(t, ccCustom.Invoke(ctx, "/custom.SharedPing/Ping", &pb.Ping{Nonce: []byte("abc")}, customOut))
	assert.Equal(t, "pong:abc", string(customOut.GetNonce()))

	assert.Equal(t, hitsBeforeVideo, ctrlMsgCalls.Load(), "shared non-control DataPlane must send ZERO RPCs to Fireflies control server")

	// 4. Cross-plane isolation: dialing videoB's dedicated data port with service-id "ctrl-chat" returns codes.NotFound.
	_, err = ctrlA.Send(ctx, videoB.DataAddrs()[0], []byte("wrong-plane"))
	require.Error(t, err)
	assert.Equal(t, codes.NotFound, status.Code(err))
}
