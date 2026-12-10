package core

import (
	"context"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"math/rand"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/eika123/ifrit/core/discovery"
	"github.com/eika123/ifrit/core/internal/testutil"
	"github.com/eika123/ifrit/digestmaps"
	pb "github.com/eika123/ifrit/protobuf"
	"github.com/eika123/ifrit/reconcile"
	reconpb "github.com/eika123/ifrit/reconcile/proto"
	"github.com/eika123/ifrit/reconcile/ratelessIBLT"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestNode_PiggybacksAccusationFingerprintOnPingServer(t *testing.T) {
	priv, err := testutil.GenKeys()
	require.NoError(t, err)

	cert := testutil.GenCert(priv)
	cs := &cryptoStub{priv: priv}

	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	require.NoError(t, err)

	n, err := NewNode(&commStub{}, nil, &cmStub{cert: cert}, cs, Options{UDPConn: conn})
	require.NoError(t, err)
	go n.fd.ps.Start()
	defer n.fd.ps.Stop()

	// View fingerprint reflects initial view
	pong1, err := n.fd.ps.Ping(conn.LocalAddr().String(), &pb.Ping{Nonce: []byte("n1")})
	require.NoError(t, err)
	require.Len(t, pong1.GetFingerprintView(), 8)
	assert.Equal(t, uint64(n.view.Fingerprint()), binary.BigEndian.Uint64(pong1.GetFingerprintView()))

	// Initial empty accusation set -> accusation fingerprint 0
	require.Len(t, pong1.GetFingerprintAccusations(), 8)
	assert.Equal(t, uint64(0), binary.BigEndian.Uint64(pong1.GetFingerprintAccusations()))

	// Add an accusation to the view
	err = n.view.AddAccusation("accusedNode", "accuserNode", 1, 1, []byte("r"), []byte("s"))
	require.NoError(t, err)

	// Accusation fingerprint in Pong must now reflect the new accusation
	pong2, err := n.fd.ps.Ping(conn.LocalAddr().String(), &pb.Ping{Nonce: []byte("n2")})
	require.NoError(t, err)
	require.Len(t, pong2.GetFingerprintAccusations(), 8)
	assert.NotEqual(t, pong1.GetFingerprintAccusations(), pong2.GetFingerprintAccusations())
	assert.Equal(t, uint64(n.view.AccusationFingerprint()), binary.BigEndian.Uint64(pong2.GetFingerprintAccusations()))
}

func TestNode_PiggybacksDataFingerprintOnPingServer(t *testing.T) {
	priv, err := testutil.GenKeys()
	require.NoError(t, err)

	cert := testutil.GenCert(priv)
	cs := &cryptoStub{priv: priv}

	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	require.NoError(t, err)

	n, err := NewNode(&commStub{}, nil, &cmStub{cert: cert}, cs, Options{UDPConn: conn})
	require.NoError(t, err)
	go n.fd.ps.Start()
	defer n.fd.ps.Stop()

	// Initially, no data reconciler registered -> canonical 8-byte zero fingerprint
	pong1, err := n.fd.ps.Ping(conn.LocalAddr().String(), &pb.Ping{Nonce: []byte("n1")})
	require.NoError(t, err)
	assert.Equal(t, make([]byte, 8), pong1.GetFingerprintData(), "data fingerprint should be canonical 8-byte zero when no data reconciler is registered")

	// Register a typed reconcilable data store with items
	hasher := digestmaps.MustDefaultHasher[string]()
	store, err := ratelessIBLT.NewReconcilableStore(hasher)
	require.NoError(t, err)

	store.Insert("item-alpha")
	store.Insert("item-beta")

	RegisterDataStore(n, store)

	// Data fingerprint in Pong must now reflect the store's fingerprint
	pong2, err := n.fd.ps.Ping(conn.LocalAddr().String(), &pb.Ping{Nonce: []byte("n2")})
	require.NoError(t, err)
	require.Len(t, pong2.GetFingerprintData(), 8)
	assert.Equal(t, uint64(store.Fingerprint()), binary.BigEndian.Uint64(pong2.GetFingerprintData()))
}

func TestNode_AdversarySuppressesRebuttal(t *testing.T) {
	priv, err := testutil.GenKeys()
	require.NoError(t, err)
	cert := testutil.GenCert(priv)

	comm := &recordingComm{}
	cs := &cryptoStub{priv: priv}

	n, err := NewNode(comm, &pingStub{}, &cmStub{cert: cert}, cs)
	require.NoError(t, err)
	setTestAnnounceFn(n, comm.Announce)

	// Add a live neighbor
	p, _, err := createTestPeer()
	require.NoError(t, err)
	p.Addr = "neighbor-1-addr"
	n.view.AddLive(p)

	// Honest node: rebuttal sends Gossip message
	n.rebuttal()
	comm.mu.Lock()
	assert.NotEmpty(t, comm.gossipedAddrs, "honest node should send rebuttal to neighbor")
	comm.gossipedAddrs = nil
	comm.mu.Unlock()

	// Adversary: SuppressRebuttalBps = 10000 (100% suppression)
	n.SetAdversarialPolicy(&AdversarialPolicy{
		SuppressRebuttalBps: 10000,
	})
	n.rebuttal()
	comm.mu.Lock()
	assert.Empty(t, comm.gossipedAddrs, "adversary with 100% suppression should not send rebuttal")
	comm.mu.Unlock()

	// Adversary: OnRebuttal hook returning nil suppresses
	n.SetAdversarialPolicy(&AdversarialPolicy{
		OnRebuttal: func(target *discovery.Peer, msg *pb.AnnounceRequest) *pb.AnnounceRequest {
			return nil
		},
	})
	n.rebuttal()
	comm.mu.Lock()
	assert.Empty(t, comm.gossipedAddrs, "OnRebuttal hook returning nil should suppress rebuttal")
	comm.mu.Unlock()
}

func TestNode_AdversarySuppressesAccusation(t *testing.T) {
	priv, err := testutil.GenKeys()
	require.NoError(t, err)
	cert := testutil.GenCert(priv)

	cs := &cryptoStub{priv: priv}
	ps := &mockPingService{
		customPong: func(p *pb.Ping) (*pb.Pong, error) {
			return nil, errors.New("timeout")
		},
	}

	n, err := NewNode(&commStub{}, ps, &cmStub{cert: cert}, cs)
	require.NoError(t, err)

	// Add a successor peer with an active note
	p, peerCs, err := createTestPeer()
	require.NoError(t, err)
	p.Addr = "dead-neighbor-addr"
	parsedCert, err := x509.ParseCertificate(p.Certificate())
	require.NoError(t, err)
	err = n.view.AddFull(p.Id, parsedCert)
	require.NoError(t, err)
	n.view.AddLive(p)

	// Register peer's active note
	note := testutil.NewNote(p.Id, 1, 0xFFFFFFFF, peerCs.priv)
	require.NoError(t, n.evalNote(note))

	// Verify predecessor/successor ring relationship
	succ, _ := n.view.MyRingNeighbours(1)
	if succ == nil || succ.Id != p.Id {
		t.Skip("peer is not ring 1 successor in this 2-node topology; monitorTarget will select him")
	}

	// Adversary with 100% accusation suppression
	n.SetAdversarialPolicy(&AdversarialPolicy{
		SuppressAccusationBps: 10000,
	})

	// Fail 3 probes to exceed maxFailedPings threshold
	for i := 0; i < 3; i++ {
		n.monitor()
	}

	// Accusation must NOT have been created due to adversarial suppression
	accs := n.view.Accusations()
	assert.Empty(t, accs, "adversary with 100% suppression must not emit accusation")
}

type stubStoreReconciler struct {
	mu    sync.Mutex
	addrs []string
	fp    []byte
	fn    func(ctx context.Context, addr string) (reconcile.Summary, error)
}

func (s *stubStoreReconciler) Fingerprint() []byte {
	return s.fp
}

func (s *stubStoreReconciler) ReconcileWithPeer(ctx context.Context, addr string) (reconcile.Summary, error) {
	s.mu.Lock()
	s.addrs = append(s.addrs, addr)
	fn := s.fn
	s.mu.Unlock()
	if fn != nil {
		return fn(ctx, addr)
	}
	return reconcile.Summary{}, nil
}

func (s *stubStoreReconciler) HandleReconcile(reconpb.ReconcileService_ReconcileServer) error {
	return nil
}

func (s *stubStoreReconciler) takeAddrs() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := append([]string(nil), s.addrs...)
	s.addrs = nil
	return out
}

func installStubReconcilers(n *Node, cert, note, acc, data reconcile.StoreReconciler) {
	n.certReconciler = cert
	n.noteReconciler = note
	n.accReconciler = acc
	n.dataReconcilerMutex.Lock()
	n.dataStoreReconciler = data
	n.dataReconcilerMutex.Unlock()
}

func TestNode_AdversaryMutatesOutboundGossip(t *testing.T) {
	priv, err := testutil.GenKeys()
	require.NoError(t, err)
	cert := testutil.GenCert(priv)

	comm := &recordingComm{}
	cs := &cryptoStub{priv: priv}

	n, err := NewNode(comm, &pingStub{}, &cmStub{cert: cert}, cs)
	require.NoError(t, err)
	setTestAnnounceFn(n, comm.Announce)
	defer n.Stop()

	p, _, err := createTestPeer()
	require.NoError(t, err)
	p.Addr = "neighbor-gossip-addr"
	// Set divergent fingerprint so gossip triggers
	p.SetFingerprintData([]byte("different-data"))
	n.view.AddLive(p)

	// Force PermissionDenied on first ReconcileWithPeer so gossip() falls back to Announce admission.
	var attempts sync.Mutex
	calls := 0
	installStubReconcilers(n,
		&stubStoreReconciler{
			fn: func(context.Context, string) (reconcile.Summary, error) {
				attempts.Lock()
				calls++
				c := calls
				attempts.Unlock()
				if c == 1 {
					return reconcile.Summary{}, status.Error(codes.PermissionDenied, "unrecognized caller")
				}
				return reconcile.Summary{}, nil
			},
		},
		&stubStoreReconciler{},
		&stubStoreReconciler{},
		&stubStoreReconciler{},
	)

	n.SetAdversarialPolicy(&AdversarialPolicy{
		OnAnnounceOut: func(target *discovery.Peer, msg *pb.AnnounceRequest) {
			msg.IsRebuttal = true
		},
	})

	n.gossip()

	comm.mu.Lock()
	defer comm.mu.Unlock()
	require.NotEmpty(t, comm.sentStates, "gossip fallback must send an AnnounceRequest message")
	assert.True(t, comm.sentStates[0].GetIsRebuttal(), "outbound AnnounceRequest should carry OnAnnounceOut mutation")
}

func TestNode_CanonicalFingerprintDataQuiescence(t *testing.T) {
	caCert, caPriv := genTestCA(t)
	nUnreg, comm1, _, _ := createTestNodeWithComm(t, caCert, caPriv)
	defer nUnreg.Stop()
	defer comm1.Stop()

	nEmpty, comm2, _, _ := createTestNodeWithComm(t, caCert, caPriv)
	defer nEmpty.Stop()
	defer comm2.Stop()

	emptyStore, err := ratelessIBLT.NewReconcilableStore(digestmaps.MustDefaultHasher[string]())
	require.NoError(t, err)
	RegisterDataStore(nEmpty, emptyStore)

	assert.Equal(t, make([]byte, 8), nUnreg.FingerprintData())
	assert.Equal(t, nUnreg.FingerprintData(), nEmpty.FingerprintData())
}

type recordingComm struct {
	commStub
	mu            sync.Mutex
	gossipedAddrs []string
	sentStates    []*pb.AnnounceRequest
	response      *pb.AnnounceResponse
	err           error
}

func (c *recordingComm) Announce(_ context.Context, addr string, msg *pb.AnnounceRequest) (*pb.AnnounceResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gossipedAddrs = append(c.gossipedAddrs, addr)
	c.sentStates = append(c.sentStates, msg)
	if c.err != nil {
		return nil, c.err
	}
	if c.response != nil {
		return c.response, nil
	}
	return &pb.AnnounceResponse{}, nil
}

func TestNode_GossipStateDivergenceCheck(t *testing.T) {
	priv, err := testutil.GenKeys()
	require.NoError(t, err)
	cert := testutil.GenCert(priv)

	n, err := NewNode(&commStub{}, &pingStub{}, &cmStub{cert: cert}, &cryptoStub{priv: priv})
	require.NoError(t, err)
	defer n.Stop()

	rec := &stubStoreReconciler{
		fn: func(_ context.Context, _ string) (reconcile.Summary, error) {
			return reconcile.Summary{}, nil
		},
	}
	dataRec := &stubStoreReconciler{}
	installStubReconcilers(n, rec, &stubStoreReconciler{}, &stubStoreReconciler{}, dataRec)

	p1, _, err := createTestPeer()
	require.NoError(t, err)
	p1.Addr = "peer1-addr"
	p1.SetFingerprintData(n.FingerprintData())
	p1.SetFingerprintAccusations(n.accusationFingerprintBytes())
	p1.SetFingerprintView(n.viewFingerprintBytes())
	p1.SetFingerprintServices(n.serviceFingerprintBytes())

	p2, _, err := createTestPeer()
	require.NoError(t, err)
	p2.Addr = "peer2-addr"
	p2.SetFingerprintData(n.FingerprintData())
	p2.SetFingerprintAccusations(n.accusationFingerprintBytes())
	p2.SetFingerprintView(n.viewFingerprintBytes())
	p2.SetFingerprintServices(n.serviceFingerprintBytes())

	n.view.AddLive(p1)
	n.view.AddLive(p2)

	// Initially, peers have matching fingerprints -> isDivergent returns false
	n.gossip()
	assert.Empty(t, rec.takeAddrs(), "In-sync peers should not be reconciled")
	assert.Empty(t, dataRec.takeAddrs(), "In-sync peers should not reconcile data")

	// Make p1 divergent in Data only -> reconciles data without triggering host control stores
	p1.SetFingerprintData([]byte("different-data"))
	n.gossip()
	assert.Equal(t, []string{"peer1-addr"}, dataRec.takeAddrs(), "Only divergent peer p1 should reconcile data")
	assert.Empty(t, rec.takeAddrs(), "Data-only divergence should not trigger host control reconcilers")

	// Bring p1 back into sync with local node
	p1.SetFingerprintData(n.FingerprintData())

	// Make p2 divergent in Accusations
	p2.SetFingerprintAccusations([]byte("different-acc"))
	n.gossip()
	assert.Equal(t, []string{"peer2-addr"}, rec.takeAddrs(), "Only divergent peer p2 should be reconciled")

	// Bring p2 back into sync with local node
	p2.SetFingerprintAccusations(n.accusationFingerprintBytes())

	// Make p2 divergent in View
	p2.SetFingerprintView([]byte("different-view"))
	n.gossip()
	assert.Equal(t, []string{"peer2-addr"}, rec.takeAddrs(), "Only divergent peer p2 should be reconciled")
}

func TestNode_GossipConvergenceClearsDivergence(t *testing.T) {
	priv, err := testutil.GenKeys()
	require.NoError(t, err)
	cert := testutil.GenCert(priv)

	n, err := NewNode(&commStub{}, &pingStub{}, &cmStub{cert: cert}, &cryptoStub{priv: priv})
	require.NoError(t, err)
	defer n.Stop()

	store, err := ratelessIBLT.NewReconcilableStore(digestmaps.MustDefaultHasher[string]())
	require.NoError(t, err)
	store.Insert("converged-item")
	RegisterDataStore(n, store)

	// Seed view fingerprints matching n's local cert ^ note.
	localCertFP := digestmaps.EncodeDigestSymbol(n.view.CertFingerprint())
	localNoteFP := make([]byte, 8)
	binary.BigEndian.PutUint64(localNoteFP, uint64(n.view.NoteStore().Fingerprint()))
	localAccFP := n.accusationFingerprintBytes()
	localDataFP := n.FingerprintData()

	certRec := &stubStoreReconciler{
		fn: func(context.Context, string) (reconcile.Summary, error) {
			return reconcile.Summary{RemoteFingerprint: localCertFP}, nil
		},
	}
	noteRec := &stubStoreReconciler{
		fn: func(context.Context, string) (reconcile.Summary, error) {
			return reconcile.Summary{RemoteFingerprint: localNoteFP}, nil
		},
	}
	accRec := &stubStoreReconciler{
		fn: func(context.Context, string) (reconcile.Summary, error) {
			return reconcile.Summary{RemoteFingerprint: localAccFP}, nil
		},
	}
	dataRec := &stubStoreReconciler{
		fp: localDataFP,
		fn: func(context.Context, string) (reconcile.Summary, error) {
			return reconcile.Summary{RemoteFingerprint: localDataFP}, nil
		},
	}
	installStubReconcilers(n, certRec, noteRec, accRec, dataRec)

	p, _, err := createTestPeer()
	require.NoError(t, err)
	p.Addr = "peer-addr"
	p.SetFingerprintData([]byte("initial-diff"))
	p.SetFingerprintAccusations(localAccFP)
	p.SetFingerprintView(n.viewFingerprintBytes())
	p.SetFingerprintServices(n.serviceFingerprintBytes())
	n.view.AddLive(p)

	n.gossip()
	assert.Equal(t, []string{"peer-addr"}, dataRec.takeAddrs())

	// Fingerprint on peer should now be updated to local
	assert.False(t, n.isDivergent(p), "Peer should no longer be divergent after summary fingerprints are stored")

	// Next gossip tick should NOT trigger reconciliation
	n.gossip()
	assert.Empty(t, dataRec.takeAddrs(), "Converged peer should not be reconciled again")
}

func TestNode_GossipPeerReconcileSessionFlow(t *testing.T) {
	priv, err := testutil.GenKeys()
	require.NoError(t, err)
	cert := testutil.GenCert(priv)

	n, err := NewNode(&commStub{}, &pingStub{}, &cmStub{cert: cert}, &cryptoStub{priv: priv})
	require.NoError(t, err)
	defer n.Stop()

	p, _, err := createTestPeer()
	require.NoError(t, err)
	p.Addr = "peer-divergent-addr"
	p.SetFingerprintData([]byte("diff-data"))
	n.view.AddLive(p)

	var recErr error
	certRec := &stubStoreReconciler{
		fn: func(context.Context, string) (reconcile.Summary, error) {
			if recErr != nil {
				return reconcile.Summary{}, recErr
			}
			return reconcile.Summary{}, nil
		},
	}
	installStubReconcilers(n, certRec, &stubStoreReconciler{}, &stubStoreReconciler{}, &stubStoreReconciler{})

	// 1. Concurrency guard: while outbound gate is held, gossip tick skips peer.
	require.True(t, n.peerGate.TryAquireOutbound(p.Id))

	n.gossip()
	assert.Empty(t, certRec.takeAddrs(), "Peer must be skipped while session is busy")
	n.peerGate.ReleaseOutbound(p.Id)

	// 2. Normal gossip completes and returns gate to idle (and prunes map entry).
	n.gossip()
	assert.Equal(t, []string{"peer-divergent-addr"}, certRec.takeAddrs())
	assert.True(t, n.peerGate.IsIdle(p.Id))
	assert.Equal(t, 0, n.peerGate.Len())

	// 3. Reconciler error also releases gate cleanly back to idle.
	p.SetFingerprintData([]byte("diverged-again"))
	recErr = errors.New("network dial failure")
	n.gossip()
	assert.True(t, n.peerGate.IsIdle(p.Id))
	assert.Equal(t, 0, n.peerGate.Len())
}

// -----------------------------------------------------------------------------
// Failure detector unit tests
// -----------------------------------------------------------------------------

type mockPingService struct {
	customPong func(p *pb.Ping) (*pb.Pong, error)
}

func (s *mockPingService) Pause(time.Duration) {}
func (s *mockPingService) Start()              {}
func (s *mockPingService) Stop()               {}

func (s *mockPingService) Ping(addr string, p *pb.Ping) (*pb.Pong, error) {
	if s.customPong != nil {
		return s.customPong(p)
	}
	return nil, errors.New("connection timeout")
}

func createTestPeer() (*discovery.Peer, *cryptoStub, error) {
	priv, err := testutil.GenKeys()
	if err != nil {
		return nil, nil, err
	}
	cert := testutil.GenCert(priv)
	cs := &cryptoStub{priv: priv}
	vs, err := newControlViewStores(Options{ReconciliationStrategy: "naive"})
	if err != nil {
		return nil, nil, err
	}
	v, err := discovery.NewView(1, cert, nil, cs, vs)
	if err != nil {
		return nil, nil, err
	}
	return v.Self(), cs, nil
}

func setupFDTest(t *testing.T) (*failureDetector, *mockPingService, *cryptoStub, *discovery.Peer) {
	destPeer, cs, err := createTestPeer()
	require.NoError(t, err)

	ps := &mockPingService{}
	fd := newFd(ps, 3)
	return fd, ps, cs, destPeer
}

func TestFailureDetector_ProbeSuccess(t *testing.T) {
	fd, ps, cs, destPeer := setupFDTest(t)

	expectedFPData := []byte{0x12, 0x34, 0x56, 0x78}
	expectedFPAcc := []byte{0x9A, 0xBC, 0xDE, 0xF0}
	expectedFPView := []byte{0x11, 0x22, 0x33, 0x44}
	expectedFPServices := []byte{0x55, 0x66, 0x77, 0x88}
	ps.customPong = func(p *pb.Ping) (*pb.Pong, error) {
		r, s, err := cs.Sign(PongContent(p.GetNonce(), expectedFPData, expectedFPAcc, expectedFPView, expectedFPServices))
		if err != nil {
			return nil, err
		}
		return &pb.Pong{
			Nonce: p.GetNonce(),
			Signature: &pb.Signature{
				R: r,
				S: s,
			},
			FingerprintData:        expectedFPData,
			FingerprintAccusations: expectedFPAcc,
			FingerprintView:        expectedFPView,
			FingerprintServices:    expectedFPServices,
		}, nil
	}

	destPeer.IncrementPingCount()
	assert.Equal(t, uint32(1), destPeer.NumPing())

	err := fd.probe(destPeer)
	require.NoError(t, err)
	assert.Equal(t, uint32(0), destPeer.NumPing(), "successful pong should reset ping count")
	assert.Equal(t, expectedFPData, destPeer.FingerprintData(), "peer should store piggybacked data fingerprint")
	assert.Equal(t, expectedFPAcc, destPeer.FingerprintAccusations(), "peer should store piggybacked accusation fingerprint")
	assert.Equal(t, expectedFPView, destPeer.FingerprintView(), "peer should store piggybacked view fingerprint")
	assert.Equal(t, expectedFPServices, destPeer.FingerprintServices(), "peer should store piggybacked services fingerprint")
}

func TestFailureDetector_ProbeTransportFailuresAndThreshold(t *testing.T) {
	fd, ps, _, destPeer := setupFDTest(t)

	networkErr := errors.New("network unreachable")
	ps.customPong = func(p *pb.Ping) (*pb.Pong, error) {
		return nil, networkErr
	}

	// 1st failure: returns underlying error, ping count becomes 1
	err := fd.probe(destPeer)
	assert.Equal(t, networkErr, err)
	assert.Equal(t, uint32(1), destPeer.NumPing())

	// 2nd failure: returns underlying error, ping count becomes 2
	err = fd.probe(destPeer)
	assert.Equal(t, networkErr, err)
	assert.Equal(t, uint32(2), destPeer.NumPing())

	// 3rd failure: reaches maxFailedPings (3), returns errDead
	err = fd.probe(destPeer)
	assert.Equal(t, errDead, err)
	assert.Equal(t, uint32(3), destPeer.NumPing())
}

func TestFailureDetector_ProbeRecoveryResetsCount(t *testing.T) {
	fd, ps, cs, destPeer := setupFDTest(t)

	// Simulate one failed probe
	ps.customPong = func(p *pb.Ping) (*pb.Pong, error) {
		return nil, errors.New("temporary packet drop")
	}
	err := fd.probe(destPeer)
	require.Error(t, err)
	assert.Equal(t, uint32(1), destPeer.NumPing())

	// Followed by a successful probe
	ps.customPong = func(p *pb.Ping) (*pb.Pong, error) {
		r, s, err := cs.Sign(PongContent(p.GetNonce(), nil, nil, nil, nil))
		require.NoError(t, err)
		return &pb.Pong{
			Nonce: p.GetNonce(),
			Signature: &pb.Signature{
				R: r,
				S: s,
			},
		}, nil
	}
	err = fd.probe(destPeer)
	require.NoError(t, err)
	assert.Equal(t, uint32(0), destPeer.NumPing(), "recovery must reset consecutive failed pings")
}

func TestFailureDetector_ProbeInvalidSignature(t *testing.T) {
	fd, ps, _, destPeer := setupFDTest(t)

	ps.customPong = func(p *pb.Ping) (*pb.Pong, error) {
		return &pb.Pong{
			Nonce: p.GetNonce(),
			Signature: &pb.Signature{
				R: []byte("corrupted-r"),
				S: []byte("corrupted-s"),
			},
		}, nil
	}

	err := fd.probe(destPeer)
	assert.Equal(t, errInvalidPongSignature, err)
	assert.Equal(t, uint32(1), destPeer.NumPing())
}

func TestFailureDetector_ProbeTamperedFingerprint(t *testing.T) {
	fd, ps, cs, destPeer := setupFDTest(t)

	originalDataFP := []byte("sha256-hash-original-fp-32bytes")
	originalAccFP := []byte("sha256-hash-original-acc-32byte")
	tamperedAccFP := []byte("sha256-hash-tampered-acc-32byte")

	// Legitimate responder signed original fingerprints with the nonce
	ps.customPong = func(p *pb.Ping) (*pb.Pong, error) {
		r, s, err := cs.Sign(PongContent(p.GetNonce(), originalDataFP, originalAccFP, nil, nil))
		require.NoError(t, err)
		return &pb.Pong{
			Nonce: p.GetNonce(),
			Signature: &pb.Signature{
				R: r,
				S: s,
			},
			// MITM attacker alters accusation fingerprint in transit
			FingerprintData:        originalDataFP,
			FingerprintAccusations: tamperedAccFP,
		}, nil
	}

	err := fd.probe(destPeer)
	assert.Equal(t, errInvalidPongSignature, err, "tampered fingerprint must fail signature verification")
	assert.Equal(t, uint32(1), destPeer.NumPing())
}

func TestFailureDetector_ProbeMismatchedNonce(t *testing.T) {
	fd, ps, cs, destPeer := setupFDTest(t)

	wrongNonce := []byte("different-nonce-bytes-1234567890")
	ps.customPong = func(p *pb.Ping) (*pb.Pong, error) {
		r, s, err := cs.Sign(PongContent(wrongNonce, nil, nil, nil, nil))
		require.NoError(t, err)
		return &pb.Pong{
			Nonce: wrongNonce,
			Signature: &pb.Signature{
				R: r,
				S: s,
			},
		}, nil
	}

	err := fd.probe(destPeer)
	assert.Equal(t, errInvalidPongSignature, err)
	assert.Equal(t, uint32(1), destPeer.NumPing())
}

func TestFailureDetector_ProbeNilSignature(t *testing.T) {
	fd, ps, _, destPeer := setupFDTest(t)

	ps.customPong = func(p *pb.Ping) (*pb.Pong, error) {
		return &pb.Pong{
			Nonce:     p.GetNonce(),
			Signature: nil,
		}, nil
	}

	err := fd.probe(destPeer)
	assert.Equal(t, errInvalidPongSignature, err)
	assert.Equal(t, uint32(1), destPeer.NumPing())
}

func TestFailureDetector_ProbeInvalidSignatureThreshold(t *testing.T) {
	fd, ps, _, destPeer := setupFDTest(t)

	ps.customPong = func(p *pb.Ping) (*pb.Pong, error) {
		return &pb.Pong{
			Nonce:     p.GetNonce(),
			Signature: nil,
		}, nil
	}

	for i := 0; i < 2; i++ {
		err := fd.probe(destPeer)
		assert.Equal(t, errInvalidPongSignature, err)
	}

	// 3rd consecutive invalid pong reaches maxFailedPings (3)
	err := fd.probe(destPeer)
	assert.Equal(t, errDead, err)
	assert.Equal(t, uint32(3), destPeer.NumPing())
}

type recordingSigner struct {
	mu         sync.Mutex
	lastSigned []byte
}

func (d *recordingSigner) Sign(data []byte) ([]byte, []byte, error) {
	d.mu.Lock()
	d.lastSigned = append([]byte(nil), data...)
	d.mu.Unlock()
	return []byte("dummy-r"), []byte("dummy-s"), nil
}

func (d *recordingSigner) last() []byte {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]byte(nil), d.lastSigned...)
}

func TestUDPServer_PongCarriesFingerprint(t *testing.T) {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	require.NoError(t, err)

	expectedFPData := []byte{0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0x12, 0x34}
	expectedFPAcc := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
	expectedFPView := []byte{0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10}
	expectedFPServices := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}

	var fpMu sync.RWMutex
	dynamicFP := fingerprints{
		Data:        expectedFPData,
		Accusations: expectedFPAcc,
		View:        expectedFPView,
		Services:    expectedFPServices,
	}

	signer := &recordingSigner{}
	server, err := newPingServer(signer, conn, time.Second*2, func() fingerprints {
		fpMu.RLock()
		defer fpMu.RUnlock()
		return dynamicFP
	})
	require.NoError(t, err)

	go server.Start()
	defer server.Stop()

	nonce := make([]byte, 32)
	_, err = rand.Read(nonce)
	require.NoError(t, err)

	ping := &pb.Ping{Nonce: nonce}
	pong, err := server.Ping(conn.LocalAddr().String(), ping)
	require.NoError(t, err)

	assert.Equal(t, nonce, pong.GetNonce())
	assert.Equal(t, []byte("dummy-r"), pong.GetSignature().GetR())
	assert.Equal(t, []byte("dummy-s"), pong.GetSignature().GetS())
	assert.Equal(t, expectedFPData, pong.GetFingerprintData())
	assert.Equal(t, expectedFPAcc, pong.GetFingerprintAccusations())
	assert.Equal(t, expectedFPView, pong.GetFingerprintView())
	assert.Equal(t, expectedFPServices, pong.GetFingerprintServices())
	assert.Equal(t, PongContent(nonce, expectedFPData, expectedFPAcc, expectedFPView, expectedFPServices), signer.last(), "signature must cover PongContent(nonce, fpData, fpAcc, fpView, fpServices)")

	// Verify dynamic provider updates are reflected on subsequent pings without races.
	fpMu.Lock()
	dynamicFP = fingerprints{
		Data:        []byte{1, 2, 3, 4, 5, 6, 7, 8},
		Accusations: []byte{8, 7, 6, 5, 4, 3, 2, 1},
		View:        []byte{9, 9, 9, 9, 9, 9, 9, 9},
	}
	fpMu.Unlock()
	pong2, err := server.Ping(conn.LocalAddr().String(), ping)
	require.NoError(t, err)
	assert.Equal(t, []byte{1, 2, 3, 4, 5, 6, 7, 8}, pong2.GetFingerprintData())

	fpMu.Lock()
	dynamicFP.Data = []byte{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x11}
	fpMu.Unlock()
	pong3, err := server.Ping(conn.LocalAddr().String(), ping)
	require.NoError(t, err)
	assert.Equal(t, []byte{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x11}, pong3.GetFingerprintData())
}

func TestPongContent_FieldBoundaryShifting(t *testing.T) {
	nonce := []byte("test-nonce-12345678901234567890")
	val := []byte("boundary-test")

	// Shift bytes between fpData, fpAcc, fpView, and fpServices:
	c1 := PongContent(nonce, val, nil, nil, nil)
	c2 := PongContent(nonce, nil, val, nil, nil)
	c3 := PongContent(nonce, nil, nil, val, nil)
	c4 := PongContent(nonce, nil, nil, nil, val)

	assert.NotEqual(t, c1, c2, "framed PongContent must prevent field-boundary shifting between fpData and fpAcc")
	assert.NotEqual(t, c1, c3, "framed PongContent must prevent field-boundary shifting between fpData and fpView")
	assert.NotEqual(t, c2, c3, "framed PongContent must prevent field-boundary shifting between fpAcc and fpView")
	assert.NotEqual(t, c3, c4, "framed PongContent must prevent field-boundary shifting between fpView and fpServices")
}
