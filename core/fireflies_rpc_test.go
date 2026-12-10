package core

import (
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"math"
	"testing"

	"github.com/eika123/ifrit/core/discovery"
	"github.com/eika123/ifrit/core/internal/testutil"
	proto "github.com/eika123/ifrit/protobuf"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/credentials"
	grpcPeer "google.golang.org/grpc/peer"
)

func newRPCTestNode(t *testing.T, numPeers int) (*Node, *ecdsa.PrivateKey, map[string]*ecdsa.PrivateKey) {
	t.Helper()

	priv, err := testutil.GenKeys()
	require.NoError(t, err, "Failed to generate keys")

	ownCert := testutil.GenCert(priv)
	n, err := NewNode(&testutil.CommStub{}, &testutil.PingStub{}, testutil.NewCmStub(ownCert, nil), testutil.NewCryptoStub(priv))
	require.NoError(t, err, "Failed to create node.")

	privMap := make(map[string]*ecdsa.PrivateKey, numPeers)
	for i := 0; i < numPeers; i++ {
		p, peerPriv, err := only_tst__addPeer(n)
		require.NoError(t, err, "Could not add peer.")
		privMap[p.Id] = peerPriv
	}

	return n, priv, privMap
}

func TestAnnounce(t *testing.T) {
	var ringNum uint32 = 1

	node, priv, privMap := newRPCTestNode(t, 100)
	defer node.Stop()

	testPeers := nonNeighbouringPeers(node, 5)

	for i, p := range testPeers {
		require.False(t, node.view.ShouldBeNeighbour(p.Id),
			"Peer should not be neighbour.")

		if i != 0 {
			require.False(t, node.view.IsAlive(p), "Peer should be dead.")
		} else {
			require.True(t, node.view.IsAlive(p), "Peer should be alive.")
		}
	}

	notNeighbour := testPeers[0]

	accusedNonNeighbour := testPeers[1]
	acc := testutil.NewAccusation(1, accusedNonNeighbour.Id, node.self.Id, 1, priv)
	testutil.AddTestAccusation(t, node.view, acc)

	rebuttalPeer := testPeers[2]
	acc2 := testutil.NewAccusation(1, rebuttalPeer.Id, node.self.Id, 1, priv)
	testutil.AddTestAccusation(t, node.view, acc2)

	accusedNote, _ := node.view.ActiveNote(accusedNonNeighbour.Id)

	nonExistingPeer := testPeers[3]
	nonExistingNote, _ := node.view.ActiveNote(nonExistingPeer.Id)
	node.view.RemoveTestFull(nonExistingPeer.Id)

	invalidNonExisting := testPeers[4]
	node.view.RemoveTestFull(invalidNonExisting.Id)

	succ, _ := node.view.MyRingNeighbours(ringNum)

	tests := []struct {
		ctx  context.Context
		args *proto.AnnounceRequest

		peer *discovery.Peer

		specificErr error
		err         bool

		isAccused bool
		exists    bool
		live      bool

		accs []string
	}{
		{
			ctx:    noCertPeerContext(succ),
			err:    true,
			exists: true,
			live:   true,
			peer:   succ,
		},

		{
			ctx:    invalidCertPeerContext(succ),
			err:    true,
			exists: true,
			live:   true,
			peer:   succ,
		},

		{
			ctx:    peerContext(succ),
			err:    false,
			exists: true,
			live:   true,
			peer:   succ,
		},

		{
			ctx:       peerContext(accusedNonNeighbour),
			err:       false,
			isAccused: true,
			accs:      []string{accusedNonNeighbour.Id},
			args: &proto.AnnounceRequest{
				OwnNote: accusedNote.ToPbMsg(),
			},
			exists: true,
			live:   false,
			peer:   accusedNonNeighbour,
		},

		{
			ctx:       peerContext(rebuttalPeer),
			err:       false,
			isAccused: false,
			args: &proto.AnnounceRequest{
				OwnNote: testutil.NewNote(rebuttalPeer.Id, 2, math.MaxUint32,
					privMap[rebuttalPeer.Id]),
			},
			exists: true,
			live:   true,
			peer:   rebuttalPeer,
		},

		{
			ctx:         peerContext(notNeighbour),
			err:         false,
			specificErr: errNotMyNeighbour,
			exists:      true,
			live:        true,
			peer:        notNeighbour,
		},

		{
			ctx:    invalidCertPeerContext(invalidNonExisting),
			err:    true,
			exists: false,
			live:   false,
			peer:   invalidNonExisting,
		},

		{
			ctx:    peerContext(nonExistingPeer),
			err:    false,
			exists: true,
			live:   true,
			peer:   nonExistingPeer,
			args: &proto.AnnounceRequest{
				OwnNote: nonExistingNote.ToPbMsg(),
			},
		},
	}

	for i, tc := range tests {
		reply, err := node.handleAnnounce(tc.ctx, tc.args)

		if !tc.err {
			if tc.specificErr != nil {
				require.EqualErrorf(t, err, tc.specificErr.Error(),
					"Returned wrong  error in test %d.", i)
			}
		} else {
			require.Errorf(t, err, "Should return error in test %d.", i)
		}

		if !tc.err && tc.specificErr == nil {
			require.NotNil(t, reply, "Invalid response for test %d.", i)
		} else {
			require.Nil(t, reply, "Invalid response for test %d.", i)
		}

		require.Equalf(t, tc.isAccused, node.view.IsAccused(tc.peer),
			"Invalid accused state for test %d.", i)
		require.Equalf(t, tc.exists, node.view.Exists(tc.peer.Id),
			"Invalid exists state for test %d.", i)
		require.Equalf(t, tc.live, node.view.IsAlive(tc.peer),
			"Invalid live state for test %d.", i)

		var accs []string
		for _, a := range reply.GetAccusations() {
			accs = append(accs, string(a.GetAccused()))
		}

		require.ElementsMatchf(t, tc.accs, accs,
			"Invalid accusation output for test %d.", i)
	}
}

func TestAnnounce_InvalidNoteSignatureRejectedFromStore(t *testing.T) {
	node, _, privMap := newRPCTestNode(t, 100)
	defer node.Stop()

	testPeers := nonNeighbouringPeers(node, 2)
	notNeighbour := testPeers[0]
	ctx := peerContext(notNeighbour)

	badSigPb := testutil.NewNote(notNeighbour.Id, 50, math.MaxUint32, privMap[notNeighbour.Id])
	badSigPb.Signature = &proto.Signature{R: []byte("bogus_r"), S: []byte("bogus_s")}

	args := &proto.AnnounceRequest{
		OwnNote: badSigPb,
	}

	_, err := node.handleAnnounce(ctx, args)
	require.Error(t, err)

	rawNote := discovery.NoteFromPb(badSigPb)
	stored, found, err := node.view.NoteStore().Contains(rawNote)
	require.NoError(t, err)
	require.False(t, found, "Announce must reject notes with invalid signatures from entering NoteStore")
	require.Nil(t, stored)
}

func peerContext(p *discovery.Peer) context.Context {
	cert, err := x509.ParseCertificate(p.Certificate())
	if err != nil {
		panic(err)
	}

	authInfo := &grpcPeer.Peer{
		AuthInfo: credentials.TLSInfo{
			State: tls.ConnectionState{
				PeerCertificates: []*x509.Certificate{cert},
			},
		},
	}

	return grpcPeer.NewContext(context.Background(), authInfo)
}

func noCertPeerContext(p *discovery.Peer) context.Context {
	authInfo := &grpcPeer.Peer{
		AuthInfo: credentials.TLSInfo{
			State: tls.ConnectionState{},
		},
	}

	return grpcPeer.NewContext(context.Background(), authInfo)
}

func invalidCertPeerContext(p *discovery.Peer) context.Context {
	cert, err := x509.ParseCertificate(p.Certificate())
	if err != nil {
		panic(err)
	}

	cert.Signature = []byte("Invalid signature")

	authInfo := &grpcPeer.Peer{
		AuthInfo: credentials.TLSInfo{
			State: tls.ConnectionState{
				PeerCertificates: []*x509.Certificate{cert},
			},
		},
	}

	return grpcPeer.NewContext(context.Background(), authInfo)
}

func nonNeighbouringPeers(n *Node, amount int) []*discovery.Peer {
	var fetched []*discovery.Peer

	for i := 0; i < amount; i++ {
		for _, p := range n.view.Full() {
			if !n.view.ShouldBeNeighbour(p.Id) {
				counter := 0
				for _, p2 := range fetched {
					if p.Id == p2.Id {
						break
					}
					counter++
				}

				if counter == len(fetched) {
					if i != 0 {
						n.view.RemoveLive(p)
					}
					fetched = append(fetched, p)
					break
				}
			}
		}
	}

	invalid := checkPeerPlacement(n, fetched)
	if invalid != nil {
		for _, p := range invalid {
			n.view.AddLive(p)
		}

		return nonNeighbouringPeers(n, amount)
	}

	return fetched
}

func checkPeerPlacement(n *Node, peers []*discovery.Peer) []*discovery.Peer {
	var invalid []*discovery.Peer

	for _, p := range peers {
		if n.view.ShouldBeNeighbour(p.Id) {
			invalid = append(invalid, p)
		}
	}

	return invalid
}
