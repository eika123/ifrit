package core

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"net"
	"testing"
	"time"

	"github.com/eika123/ifrit/comm"
	"github.com/eika123/ifrit/core/internal/testutil"
	"github.com/eika123/ifrit/digestmaps"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func openPersistentTestNode(
	t *testing.T,
	cert *x509.Certificate,
	priv *ecdsa.PrivateKey,
	caCert *x509.Certificate,
	opts Options,
) (*Node, *comm.Comm) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	c, err := comm.NewComm(cert, caCert, priv, l)
	require.NoError(t, err)

	n, err := NewNode(c, &testutil.PingStub{}, testutil.NewCmStub(cert, caCert), testutil.NewCryptoStub(priv), opts)
	require.NoError(t, err)

	go c.Start()
	return n, c
}

func TestControlStorePersistence_RestartHydration_SelfEpochAndServices(t *testing.T) {
	for _, tc := range []struct {
		name     string
		strategy string
		syncMode string
	}{
		{name: "riblt_sync_always", strategy: "riblt", syncMode: "always"},
		{name: "naive_sync_never", strategy: "naive", syncMode: "never"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			caCert, caPriv := genTestCA(t)

			privA, err := genTLSKeys()
			require.NoError(t, err)
			certA := genNodeCertSignedByCA(t, privA, caCert, caPriv)

			ctrlDirA := t.TempDir()
			optsA := Options{
				ReconciliationStrategy: tc.strategy,
				ControlStoreDir:        ctrlDirA,
				ControlStoreSyncMode:   tc.syncMode,
			}

			nodeA, commA := openPersistentTestNode(t, certA, privA, caCert, optsA)
			nodeB, commB, certB, privB := createTestNodeWithComm(t, caCert, caPriv, Options{
				ReconciliationStrategy: tc.strategy,
			})
			defer nodeB.Stop()
			nodeC, commC, certC, privC := createTestNodeWithComm(t, caCert, caPriv, Options{
				ReconciliationStrategy: tc.strategy,
			})
			defer nodeC.Stop()

			// Pair A<->B and A<->C so they know each other's certs and addresses.
			peerAOnB, peerBOnA := pairNodes(t, nodeA, certA, privA, commA, nodeB, certB, privB, commB)
			_, peerCOnA := pairNodes(t, nodeA, certA, privA, commA, nodeC, certC, privC, commC)
			require.NotNil(t, peerAOnB)
			require.NotNil(t, peerBOnA)
			require.NotNil(t, peerCOnA)

			// Register services on A and B.
			_, err = nodeA.RegisterService("storage-svc", 1, nil)
			require.NoError(t, err)
			_, err = nodeB.RegisterService("compute-svc", 1, nil)
			require.NoError(t, err)

			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()

			// Reconcile A with B and C so A persists B's & C's certs, notes, and B's service note.
			require.NoError(t, nodeA.reconcilePeerStores(ctx, peerBOnA))
			require.NoError(t, nodeA.reconcilePeerStores(ctx, peerCOnA))

			// Verify A has learned B's "compute-svc".
			require.Len(t, nodeA.ServiceMembers("compute-svc"), 1)
			assert.Equal(t, nodeB.Id(), nodeA.ServiceMembers("compute-svc")[0].ID)

			// Trigger a self-note rebuttal to advance A's self-note epoch to >= 2!
			selfEpochBefore := nodeA.view.SelfNote().Epoch()
			require.Equal(t, uint64(1), selfEpochBefore)

			rebutted := nodeA.view.ShouldRebuttal(selfEpochBefore, 1)
			require.True(t, rebutted, "ShouldRebuttal must advance self-note epoch")
			selfEpochAdvanced := nodeA.view.SelfNote().Epoch()
			require.GreaterOrEqual(t, selfEpochAdvanced, uint64(2), "self-note epoch must advance on rebuttal")

			// Also reconcile B -> A so B gets A's epoch-2 note and A persists any new state.
			require.NoError(t, nodeA.reconcilePeerStores(ctx, peerBOnA))

			// Snapshot all 5 control store fingerprints and counts BEFORE shutdown.
			certFPBefore := nodeA.view.CertStore().Fingerprint()
			noteFPBefore := nodeA.view.NoteStore().Fingerprint()
			accFPBefore := nodeA.view.AccusationStore().Fingerprint()
			svcFPBefore := nodeA.view.ServiceStore().Fingerprint()
			svcAccFPBefore := nodeA.view.ServiceAccusationStore().Fingerprint()

			certCountBefore := nodeA.view.CertStore().Size()
			noteCountBefore := nodeA.view.NoteStore().Size()
			svcCountBefore := nodeA.view.ServiceStore().Size()

			// Cleanly stop nodeA (closes shared Pebble v2 control store via View.Close()).
			nodeA.Stop()

			// Restart nodeA with the exact same identity + ControlStoreDir and ZERO contact list!
			restartedA, restartedCommA := openPersistentTestNode(t, certA, privA, caCert, optsA)
			defer restartedA.Stop()
			_ = restartedCommA

			// IMMEDIATELY after NewNode (before any network gossip!):
			// 1. Self-note epoch MUST be preserved (NOT reset to 1!).
			assert.Equal(t, selfEpochAdvanced, restartedA.view.SelfNote().Epoch(),
				"restarted node must preserve highest persisted self-note epoch")

			// 2. All 5 Tier-1 control stores must match exact pre-shutdown sizes and fingerprints!
			assert.Equal(t, certCountBefore, restartedA.view.CertStore().Size())
			assert.Equal(t, noteCountBefore, restartedA.view.NoteStore().Size())
			assert.Equal(t, svcCountBefore, restartedA.view.ServiceStore().Size())
			assert.Equal(t, certFPBefore, restartedA.view.CertStore().Fingerprint())
			assert.Equal(t, noteFPBefore, restartedA.view.NoteStore().Fingerprint())
			assert.Equal(t, accFPBefore, restartedA.view.AccusationStore().Fingerprint())
			assert.Equal(t, svcFPBefore, restartedA.view.ServiceStore().Fingerprint())
			assert.Equal(t, svcAccFPBefore, restartedA.view.ServiceAccusationStore().Fingerprint())

			// 3. Tier-2 viewStore & liveStore must be causally hydrated with peers B and C!
			assert.NotNil(t, restartedA.view.Peer(nodeB.Id()), "peer B must be hydrated into view")
			assert.NotNil(t, restartedA.view.Peer(nodeC.Id()), "peer C must be hydrated into view")
			liveIDs := make(map[string]bool)
			for _, p := range restartedA.view.Live() {
				liveIDs[p.Id] = true
			}
			assert.True(t, liveIDs[nodeB.Id()], "peer B must be hydrated into liveStore")
			assert.True(t, liveIDs[nodeC.Id()], "peer C must be hydrated into liveStore")

			// 4. Tier-2 ServiceDirectory must be hydrated with both remote and self services!
			computeMembers := restartedA.ServiceMembers("compute-svc")
			require.Len(t, computeMembers, 1, "remote compute-svc member must be hydrated on restart")
			assert.Equal(t, nodeB.Id(), computeMembers[0].ID)

			selfSvcNote, ok := restartedA.view.ServiceDirectory().SelfServiceNote()
			require.True(t, ok, "self ServiceNote must be hydrated on restart")
			_, hasStorage := selfSvcNote.ServiceVersion("storage-svc")
			assert.True(t, hasStorage, "self ServiceNote must retain persisted storage-svc")
			prevSvcEpoch := selfSvcNote.Epoch()

			// 5. Re-registering a service after restart must advance the ServiceNote epoch monotonically!
			_, err = restartedA.RegisterService("analytics-svc", 1, nil)
			require.NoError(t, err)
			updatedSvcNote, ok := restartedA.view.ServiceDirectory().SelfServiceNote()
			require.True(t, ok)
			assert.Greater(t, updatedSvcNote.Epoch(), prevSvcEpoch)
		})
	}
}

func TestControlStorePersistence_InvalidSyncModeFailsClosed(t *testing.T) {
	caCert, caPriv := genTestCA(t)
	priv, err := genTLSKeys()
	require.NoError(t, err)
	cert := genNodeCertSignedByCA(t, priv, caCert, caPriv)

	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	c, err := comm.NewComm(cert, caCert, priv, l)
	require.NoError(t, err)
	defer c.Stop()

	_, err = NewNode(c, &testutil.PingStub{}, testutil.NewCmStub(cert, caCert), testutil.NewCryptoStub(priv), Options{
		ControlStoreDir:      t.TempDir(),
		ControlStoreSyncMode: "bogus_mode",
	})
	require.Error(t, err)
	assert.ErrorIs(t, err, digestmaps.ErrInvalidSyncMode)
}
