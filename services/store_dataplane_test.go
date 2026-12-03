package services_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eika123/ifrit"
	"github.com/eika123/ifrit/comm"
	"github.com/eika123/ifrit/digestmaps"
	pb "github.com/eika123/ifrit/protobuf"
	"github.com/eika123/ifrit/reconcile"
	"github.com/eika123/ifrit/reconcile/ratelessIBLT"
	"github.com/eika123/ifrit/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	grpcPeer "google.golang.org/grpc/peer"
)

func newTestClientWithOpts(t *testing.T, caAddr string, commOpts ...comm.Option) *ifrit.Client {
	t.Helper()
	c, err := ifrit.NewClient(&ifrit.Config{
		New:                true,
		Hostname:           "127.0.0.1",
		CertPath:           t.TempDir(),
		CAAddr:             caAddr,
		GossipInterval:     150 * time.Millisecond,
		MonitorInterval:    150 * time.Millisecond,
		ViewUpdateInterval: 150 * time.Millisecond,
		PingTimeout:        100 * time.Millisecond,
		PingLimit:          2,
		RemovalTimeout:     500 * time.Millisecond,
		CommOptions:        commOpts,
	})
	require.NoError(t, err)
	t.Cleanup(c.Stop)
	return c
}

// countServiceReconcileStreams returns a gRPC StreamServerInterceptor that counts
// inbound Reconcile streams whose "store-id" metadata starts with "service/".
func countServiceReconcileStreams(counter *atomic.Int32, peerAddrs *sync.Map) comm.Option {
	return comm.WithStreamServerInterceptor(
		func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
			if md, ok := metadata.FromIncomingContext(ss.Context()); ok {
				vals := md.Get(reconcile.StoreIDMetadataKey)
				if len(vals) > 0 && strings.HasPrefix(vals[0], "service/") {
					counter.Add(1)
					if peerAddrs != nil {
						if p, ok := grpcPeer.FromContext(ss.Context()); ok && p.Addr != nil {
							peerAddrs.Store(p.Addr.String(), true)
						}
					}
				}
			}
			return handler(srv, ss)
		},
	)
}

func newStringRIBLTStore(t *testing.T) *ratelessIBLT.ReconcilableStore[string] {
	t.Helper()
	s, err := ratelessIBLT.NewReconcilableStore(digestmaps.MustDefaultHasher[string]())
	require.NoError(t, err)
	return s
}

func hasItem[T any](s *ratelessIBLT.ReconcilableStore[T], item T) bool {
	_, ok, err := s.Contains(item)
	return err == nil && ok
}

func hashPingProto(p *pb.Ping) digestmaps.DigestSymbol {
	return digestmaps.MustDefaultHasher[[]byte]()(p.GetNonce())
}

func TestAttachStore_DefaultControlPlanePathUnchanged(t *testing.T) {
	caAddr := startTestCA(t)

	var ctrlSvcHitsA, ctrlSvcHitsB atomic.Int32
	clientA := newTestClientWithOpts(t, caAddr, countServiceReconcileStreams(&ctrlSvcHitsA, nil))
	clientB := newTestClientWithOpts(t, caAddr, countServiceReconcileStreams(&ctrlSvcHitsB, nil))

	storeA := newStringRIBLTStore(t)
	storeB := newStringRIBLTStore(t)

	epA, err := services.Open(clientA, "ctrl-store", func(_ services.Host, ep *services.Endpoint) (*services.Endpoint, error) {
		return ep, services.AttachStore(ep, "items", storeA)
	})
	require.NoError(t, err)
	defer func() { _ = epA.Close() }()

	epB, err := services.Open(clientB, "ctrl-store", func(_ services.Host, ep *services.Endpoint) (*services.Endpoint, error) {
		return ep, services.AttachStore(ep, "items", storeB)
	})
	require.NoError(t, err)
	defer func() { _ = epB.Close() }()

	assert.Empty(t, epA.DataAddrs())
	assert.Empty(t, epB.DataAddrs())

	storeA.Insert("from-a")
	storeB.Insert("from-b")

	go clientA.Start()
	go clientB.Start()
	waitForListener(t, clientA.Addr())
	waitForListener(t, clientB.Addr())

	require.Eventually(t, func() bool {
		return hasItem(storeA, "from-b") && hasItem(storeB, "from-a")
	}, 8*time.Second, 100*time.Millisecond, "default (0,0) stores must converge")

	assert.Greater(t, ctrlSvcHitsA.Load()+ctrlSvcHitsB.Load(), int32(0),
		"default (0,0) AttachStore must reconcile over the shared Fireflies control server")
}

func TestAttachStore_PooledControlAddr(t *testing.T) {
	caAddr := startTestCA(t)

	var ctrlSvcHitsA, ctrlSvcHitsB atomic.Int32
	clientA := newTestClientWithOpts(t, caAddr, countServiceReconcileStreams(&ctrlSvcHitsA, nil))
	clientB := newTestClientWithOpts(t, caAddr, countServiceReconcileStreams(&ctrlSvcHitsB, nil))

	storeA := newStringRIBLTStore(t)
	storeB := newStringRIBLTStore(t)

	epA, err := services.Open(clientA, "pooled-store", func(_ services.Host, ep *services.Endpoint) (*services.Endpoint, error) {
		return ep, services.AttachStore(ep, "items", storeA)
	}, services.WithConnsPerServer(3))
	require.NoError(t, err)
	defer func() { _ = epA.Close() }()

	epB, err := services.Open(clientB, "pooled-store", func(_ services.Host, ep *services.Endpoint) (*services.Endpoint, error) {
		return ep, services.AttachStore(ep, "items", storeB)
	}, services.WithConnsPerServer(3))
	require.NoError(t, err)
	defer func() { _ = epB.Close() }()

	assert.Empty(t, epA.DataAddrs(), "(S=0, C=3) must advertise no extra listening ports")
	assert.NotNil(t, epA.DataPlane())

	storeA.Insert("pooled-a-1")
	storeB.Insert("pooled-b-1")

	go clientA.Start()
	go clientB.Start()
	waitForListener(t, clientA.Addr())
	waitForListener(t, clientB.Addr())

	require.Eventually(t, func() bool {
		return hasItem(storeA, "pooled-b-1") && hasItem(storeB, "pooled-a-1")
	}, 8*time.Second, 100*time.Millisecond, "(S=0, C=3) pooled stores must converge")

	assert.Greater(t, ctrlSvcHitsA.Load()+ctrlSvcHitsB.Load(), int32(0),
		"(S=0, C=3) still targets peer's control server over pooled client connections")
}

func TestAttachStore_DedicatedDataPlaneZeroControlHits(t *testing.T) {
	caAddr := startTestCA(t)

	var ctrlSvcHitsA, ctrlSvcHitsB atomic.Int32
	clientA := newTestClientWithOpts(t, caAddr, countServiceReconcileStreams(&ctrlSvcHitsA, nil))
	clientB := newTestClientWithOpts(t, caAddr, countServiceReconcileStreams(&ctrlSvcHitsB, nil))

	// Use proto v2 *pb.Ping items to also verify DefaultItemCodec automatic protobuf marshaling.
	storeA, err := ratelessIBLT.NewReconcilableStore(hashPingProto)
	require.NoError(t, err)
	storeB, err := ratelessIBLT.NewReconcilableStore(hashPingProto)
	require.NoError(t, err)

	dpCfg := services.DataPlaneConfig{GRPCServers: 2, ConnsPerServer: 2}
	epA, err := services.Open(clientA, "dp-store", func(_ services.Host, ep *services.Endpoint) (*services.Endpoint, error) {
		return ep, services.AttachStore(ep, "chunks", storeA)
	}, services.WithDataPlane(dpCfg))
	require.NoError(t, err)
	defer func() { _ = epA.Close() }()

	epB, err := services.Open(clientB, "dp-store", func(_ services.Host, ep *services.Endpoint) (*services.Endpoint, error) {
		return ep, services.AttachStore(ep, "chunks", storeB)
	}, services.WithDataPlane(dpCfg))
	require.NoError(t, err)
	defer func() { _ = epB.Close() }()

	require.Len(t, epA.DataAddrs(), 2)
	require.Len(t, epB.DataAddrs(), 2)

	itemA := &pb.Ping{Nonce: []byte("proto-chunk-from-a")}
	itemB := &pb.Ping{Nonce: []byte("proto-chunk-from-b")}
	storeA.Insert(itemA)
	storeB.Insert(itemB)

	go clientA.Start()
	go clientB.Start()
	waitForListener(t, clientA.Addr())
	waitForListener(t, clientB.Addr())

	require.Eventually(t, func() bool {
		return hasItem(storeA, itemB) && hasItem(storeB, itemA)
	}, 8*time.Second, 100*time.Millisecond, "(S=2, C=2) dedicated DataPlane stores must converge")

	assert.Equal(t, int32(0), ctrlSvcHitsA.Load(), "node A control server must receive ZERO service-store reconcile streams")
	assert.Equal(t, int32(0), ctrlSvcHitsB.Load(), "node B control server must receive ZERO service-store reconcile streams")
}

func TestAttachStore_SharedDataPlaneMultiServiceAndMultiStore(t *testing.T) {
	caAddr := startTestCA(t)

	var ctrlSvcHitsA, ctrlSvcHitsB atomic.Int32
	clientA := newTestClientWithOpts(t, caAddr, countServiceReconcileStreams(&ctrlSvcHitsA, nil))
	clientB := newTestClientWithOpts(t, caAddr, countServiceReconcileStreams(&ctrlSvcHitsB, nil))

	sharedA, err := services.NewDataPlane(clientA, services.DataPlaneConfig{GRPCServers: 1, ConnsPerServer: 2})
	require.NoError(t, err)
	defer func() { _ = sharedA.Close() }()

	sharedB, err := services.NewDataPlane(clientB, services.DataPlaneConfig{GRPCServers: 1, ConnsPerServer: 2})
	require.NoError(t, err)
	defer func() { _ = sharedB.Close() }()

	a1Store1, a1Store2 := newStringRIBLTStore(t), newStringRIBLTStore(t)
	b1Store1, b1Store2 := newStringRIBLTStore(t), newStringRIBLTStore(t)
	a2Store, b2Store := newStringRIBLTStore(t), newStringRIBLTStore(t)

	// Service "svc-a" attaches two named stores ("store1", "store2") on shared DataPlane.
	epA1, err := services.Open(clientA, "svc-a", func(_ services.Host, ep *services.Endpoint) (*services.Endpoint, error) {
		if err := services.AttachStore(ep, "store1", a1Store1); err != nil {
			return nil, err
		}
		return ep, services.AttachStore(ep, "store2", a1Store2)
	}, services.WithSharedDataPlane(sharedA))
	require.NoError(t, err)
	defer func() { _ = epA1.Close() }()

	epB1, err := services.Open(clientB, "svc-a", func(_ services.Host, ep *services.Endpoint) (*services.Endpoint, error) {
		if err := services.AttachStore(ep, "store1", b1Store1); err != nil {
			return nil, err
		}
		return ep, services.AttachStore(ep, "store2", b1Store2)
	}, services.WithSharedDataPlane(sharedB))
	require.NoError(t, err)
	defer func() { _ = epB1.Close() }()

	// Second service "svc-b" shares the exact same DataPlane (reusing its reconcile.Mux!).
	epA2, err := services.Open(clientA, "svc-b", func(_ services.Host, ep *services.Endpoint) (*services.Endpoint, error) {
		return ep, services.AttachStore(ep, "store1", a2Store)
	}, services.WithSharedDataPlane(sharedA))
	require.NoError(t, err)
	defer func() { _ = epA2.Close() }()

	epB2, err := services.Open(clientB, "svc-b", func(_ services.Host, ep *services.Endpoint) (*services.Endpoint, error) {
		return ep, services.AttachStore(ep, "store1", b2Store)
	}, services.WithSharedDataPlane(sharedB))
	require.NoError(t, err)
	defer func() { _ = epB2.Close() }()

	sharedA.Start()
	sharedB.Start()

	a1Store1.Insert("svc-a-s1")
	a1Store2.Insert("svc-a-s2")
	a2Store.Insert("svc-b-s1")

	go clientA.Start()
	go clientB.Start()
	waitForListener(t, clientA.Addr())
	waitForListener(t, clientB.Addr())

	require.Eventually(t, func() bool {
		return hasItem(b1Store1, "svc-a-s1") &&
			hasItem(b1Store2, "svc-a-s2") &&
			hasItem(b2Store, "svc-b-s1")
	}, 8*time.Second, 100*time.Millisecond, "all multiplexed stores on shared DataPlane must converge")

	// Verify zero cross-store contamination and zero control-server hits.
	assert.False(t, hasItem(b1Store1, "svc-a-s2"))
	assert.False(t, hasItem(b1Store1, "svc-b-s1"))
	assert.False(t, hasItem(b2Store, "svc-a-s1"))
	assert.Equal(t, int32(0), ctrlSvcHitsA.Load())
	assert.Equal(t, int32(0), ctrlSvcHitsB.Load())

	// Closing svc-a detaches svc-a from shared DataPlane while svc-b keeps reconciling cleanly!
	require.NoError(t, epA1.Close())
	require.NoError(t, epB1.Close())

	b2Store.Insert("svc-b-after-a-closed")
	require.Eventually(t, func() bool {
		return hasItem(a2Store, "svc-b-after-a-closed")
	}, 8*time.Second, 100*time.Millisecond, "svc-b must continue reconciling after svc-a closes on shared DataPlane")
}

func TestAttachStore_HeterogeneousDataPlaneInterop(t *testing.T) {
	caAddr := startTestCA(t)

	clientA := newTestClientWithOpts(t, caAddr)
	clientB := newTestClientWithOpts(t, caAddr)

	storeA := newStringRIBLTStore(t)
	storeB := newStringRIBLTStore(t)

	// Node A uses dedicated (S=2, C=2) DataPlane; Node B stays on default (S=0, C=0).
	epA, err := services.Open(clientA, "het-store", func(_ services.Host, ep *services.Endpoint) (*services.Endpoint, error) {
		return ep, services.AttachStore(ep, "items", storeA)
	}, services.WithDataPlane(services.DataPlaneConfig{GRPCServers: 2, ConnsPerServer: 2}))
	require.NoError(t, err)
	defer func() { _ = epA.Close() }()

	epB, err := services.Open(clientB, "het-store", func(_ services.Host, ep *services.Endpoint) (*services.Endpoint, error) {
		return ep, services.AttachStore(ep, "items", storeB)
	})
	require.NoError(t, err)
	defer func() { _ = epB.Close() }()

	storeA.Insert("from-dedicated-a")
	storeB.Insert("from-control-b")

	go clientA.Start()
	go clientB.Start()
	waitForListener(t, clientA.Addr())
	waitForListener(t, clientB.Addr())

	require.Eventually(t, func() bool {
		return hasItem(storeA, "from-control-b") && hasItem(storeB, "from-dedicated-a")
	}, 8*time.Second, 100*time.Millisecond, "heterogeneous (S=2) <-> (S=0) stores must converge in both directions")
}

type prefixRejectDetector struct {
	prefix   string
	rejected *atomic.Int32
}

func (d prefixRejectDetector) ValidateItem(_ context.Context, item string) error {
	if strings.HasPrefix(item, d.prefix) {
		d.rejected.Add(1)
		return errors.New("tampered item rejected")
	}
	return nil
}

func (d prefixRejectDetector) OnMisbehavior(context.Context, error, []byte) {}

func TestAttachStore_WithStoreConnProviderOverrideAndDetector(t *testing.T) {
	caAddr := startTestCA(t)

	clientA := newTestClientWithOpts(t, caAddr)
	clientB := newTestClientWithOpts(t, caAddr)

	storeA := newStringRIBLTStore(t)
	storeB := newStringRIBLTStore(t)

	var customCPCalled atomic.Int32
	var rejectedTampered atomic.Int32

	dpCfg := services.DataPlaneConfig{GRPCServers: 1, ConnsPerServer: 1}
	epA, err := services.Open(clientA, "override-store", func(_ services.Host, ep *services.Endpoint) (*services.Endpoint, error) {
		baseCP := ep.ConnProvider()
		customCP := func(ctx context.Context, addr string) (grpc.ClientConnInterface, error) {
			customCPCalled.Add(1)
			return baseCP(ctx, addr)
		}
		return ep, services.AttachStore(ep, "items", storeA, services.WithStoreConnProvider[string](customCP))
	}, services.WithDataPlane(dpCfg))
	require.NoError(t, err)
	defer func() { _ = epA.Close() }()

	epB, err := services.Open(clientB, "override-store", func(_ services.Host, ep *services.Endpoint) (*services.Endpoint, error) {
		return ep, services.AttachStore(ep, "items", storeB,
			services.WithStoreDetector[string](prefixRejectDetector{prefix: "BAD:", rejected: &rejectedTampered}),
		)
	}, services.WithDataPlane(dpCfg))
	require.NoError(t, err)
	defer func() { _ = epB.Close() }()

	storeA.Insert("GOOD:valid-item")
	storeA.Insert("BAD:forged-item")

	go clientA.Start()
	go clientB.Start()
	waitForListener(t, clientA.Addr())
	waitForListener(t, clientB.Addr())

	require.Eventually(t, func() bool {
		return hasItem(storeB, "GOOD:valid-item") && rejectedTampered.Load() > 0 && customCPCalled.Load() > 0
	}, 8*time.Second, 100*time.Millisecond, "good item must converge, detector must reject tampered item, and custom ConnProvider must be invoked")

	assert.False(t, hasItem(storeB, "BAD:forged-item"), "tampered item must never enter storeB")
	assert.Greater(t, customCPCalled.Load(), int32(0), "WithStoreConnProvider override must be invoked")
}
