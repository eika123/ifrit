package core

import (
	"os"
	"testing"
	"time"

	"github.com/eika123/ifrit/comm"
	"github.com/eika123/ifrit/core/internal/testutil"
	log "github.com/inconshreveable/log15"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/stretchr/testify/suite"
)

// Define the suite, and absorb the built-in basic suite
// functionality from testify - including a T() method which
// returns the current testing context
type NodeTestSuite struct {
	suite.Suite
	nodes []*Node
}

func TestNodeTestSuite(t *testing.T) {
	r := log.Root()

	r.SetHandler(log.CallerFileHandler(log.StreamHandler(os.Stdout, log.TerminalFormat())))

	suite.Run(t, new(NodeTestSuite))
}

func (suite *NodeTestSuite) SetupTest() {
	for i := 0; i < 30; i++ {

		priv, err := testutil.GenKeys()
		require.NoError(suite.T(), err, "Failed to generate keys")

		ownCert := testutil.GenCert(priv)
		n, err := NewNode(&testutil.CommStub{}, &testutil.PingStub{}, testutil.NewCmStub(ownCert, nil), testutil.NewCryptoStub(priv))
		require.NoError(suite.T(), err, "Failed to create node.")

		suite.nodes = append(suite.nodes, n)
	}
}

func (suite *NodeTestSuite) TestGossip() {
	// Six real Comm-backed nodes admit each other via Announce and converge control views
	// via StoreReconciler bootstrap control reconciliation, then assert identical views.
	caCert, caPriv := genTestCA(suite.T())
	const numNodes = 6

	nodes := make([]*Node, numNodes)
	comms := make([]*comm.Comm, numNodes)
	for i := 0; i < numNodes; i++ {
		n, c, _, _ := createTestNodeWithComm(suite.T(), caCert, caPriv)
		nodes[i] = n
		comms[i] = c
		defer n.Stop()
		defer c.Stop()
		go c.Start()
	}

	for _, n := range nodes {
		for _, n2 := range nodes {
			if n == n2 {
				continue
			}
			require.NoError(suite.T(), n.announceToPeer(n2.comm.Addr()))
			require.NoError(suite.T(), n.reconcileBootstrapControl(n2.comm.Addr()))
		}
	}

	// Second pass ensures nodes joined earlier pick up notes/certs from later joiners.
	for _, n := range nodes {
		for _, n2 := range nodes {
			if n == n2 {
				continue
			}
			require.NoError(suite.T(), n.reconcileBootstrapControl(n2.comm.Addr()))
		}
	}

	for _, n := range nodes {
		for _, n2 := range nodes {
			require.NoError(suite.T(), testutil.CompareViews(n.view, n2.view), "Views are not equal.")
		}
	}
}

func (suite *NodeTestSuite) TestStopStopsComm() {
	cs := &testutil.CommStub{}
	priv, err := testutil.GenKeys()
	require.NoError(suite.T(), err)
	cert := testutil.GenCert(priv)

	n, err := NewNode(cs, &testutil.PingStub{}, testutil.NewCmStub(cert, nil), testutil.NewCryptoStub(priv))
	require.NoError(suite.T(), err)

	require.False(suite.T(), cs.IsStopped(), "Comm should not be stopped yet")
	n.Stop()
	require.True(suite.T(), cs.IsStopped(), "Node.Stop() must call comm.Stop()")
}

func TestNewNode_ParallelDistinctOptions(t *testing.T) {
	priv1, err := testutil.GenKeys()
	require.NoError(t, err)
	cert1 := testutil.GenCert(priv1)

	priv2, err := testutil.GenKeys()
	require.NoError(t, err)
	cert2 := testutil.GenCert(priv2)

	opts1 := Options{
		GossipInterval:         2 * time.Second,
		ReconciliationStrategy: "naive",
		SyncConfig:             SyncConfig{MaxItemBytes: 1024, Timeout: 5 * time.Second},
	}
	opts2 := Options{
		GossipInterval:         15 * time.Second,
		ReconciliationStrategy: "riblt",
		SyncConfig:             SyncConfig{MaxItemBytes: 4096, Timeout: 12 * time.Second},
	}

	n1, err := NewNode(&testutil.CommStub{}, &testutil.PingStub{}, testutil.NewCmStub(cert1, nil), testutil.NewCryptoStub(priv1), opts1)
	require.NoError(t, err)
	defer n1.Stop()

	n2, err := NewNode(&testutil.CommStub{}, &testutil.PingStub{}, testutil.NewCmStub(cert2, nil), testutil.NewCryptoStub(priv2), opts2)
	require.NoError(t, err)
	defer n2.Stop()

	assert.Equal(t, 2*time.Second, n1.getGossipTimeout())
	assert.Equal(t, "naive", n1.reconciliationStrategy)
	assert.Equal(t, int64(1024), n1.SyncConfig().MaxItemBytes)

	assert.Equal(t, 15*time.Second, n2.getGossipTimeout())
	assert.Equal(t, "riblt", n2.reconciliationStrategy)
	assert.Equal(t, int64(4096), n2.SyncConfig().MaxItemBytes)
}
