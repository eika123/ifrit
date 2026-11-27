package services_test

import (
	"fmt"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/eika123/ifrit"
	"github.com/eika123/ifrit/core/discovery"
	"github.com/eika123/ifrit/crypto/cauth"
	"github.com/eika123/ifrit/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func startTestCA(t *testing.T) string {
	t.Helper()
	caDir := t.TempDir()
	ca, err := cauth.NewCa(caDir)
	require.NoError(t, err)
	require.NoError(t, ca.NewGroup(3, 5))
	require.NoError(t, ca.SavePrivateKey())
	require.NoError(t, ca.SaveCertificate())

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := lis.Addr().(*net.TCPAddr).Port
	require.NoError(t, lis.Close())

	go ca.Start("127.0.0.1", strconv.Itoa(port))
	t.Cleanup(ca.Shutdown)

	caAddr := fmt.Sprintf("127.0.0.1:%d", port)
	require.Eventually(t, func() bool {
		conn, dialErr := net.DialTimeout("tcp", caAddr, 100*time.Millisecond)
		if dialErr != nil {
			return false
		}
		_ = conn.Close()
		return true
	}, 3*time.Second, 25*time.Millisecond)
	return caAddr
}

func newTestClient(t *testing.T, caAddr string) *ifrit.Client {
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
	})
	require.NoError(t, err)
	return c
}

func waitForListener(t *testing.T, addr string) {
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

func TestEndpoint_ClientMembershipIntegration(t *testing.T) {
	caAddr := startTestCA(t)

	// clientA and clientB host "dht"; clientC is a live cluster peer hosting only "other".
	clientA := newTestClient(t, caAddr)
	defer clientA.Stop()
	clientB := newTestClient(t, caAddr)
	bStopped := false
	defer func() {
		if !bStopped {
			clientB.Stop()
		}
	}()
	clientC := newTestClient(t, caAddr)
	defer clientC.Stop()

	epA, err := services.NewEndpoint(clientA, "dht")
	require.NoError(t, err)
	epB, err := services.NewEndpoint(clientB, "dht")
	require.NoError(t, err)
	defer func() { _ = epB.Close() }()
	epC, err := services.NewEndpoint(clientC, "other")
	require.NoError(t, err)
	defer func() { _ = epC.Close() }()

	go clientA.Start()
	go clientB.Start()
	go clientC.Start()

	waitForListener(t, clientA.Addr())
	waitForListener(t, clientB.Addr())
	waitForListener(t, clientC.Addr())

	peerA := clientA.Self()
	peerB := clientB.Self()
	peerC := clientC.Self()

	assert.Equal(t, peerA, epA.Self())

	// Wait until Fireflies discovery + ServiceDirectory gossip converge on clientA.
	require.Eventually(t, func() bool {
		return len(epA.LivePeers()) >= 2 && len(epA.LiveMembers()) == 1
	}, 8*time.Second, 100*time.Millisecond, "clientA must discover both cluster peers and dht member clientB")

	// LivePeers contains cluster-wide live peers (including clientC, which does not host "dht").
	livePeerIDs := make([]string, 0, len(epA.LivePeers()))
	for _, p := range epA.LivePeers() {
		livePeerIDs = append(livePeerIDs, p.ID)
	}
	assert.Contains(t, livePeerIDs, peerB.ID)
	assert.Contains(t, livePeerIDs, peerC.ID)

	// LiveMembers / LiveMemberAddrs contain ONLY live "dht" members (clientB, not clientC).
	assert.Equal(t, []discovery.PeerInfo{peerB}, epA.LiveMembers())
	assert.Equal(t, []string{peerB.Addr}, epA.LiveMemberAddrs())

	// Members / MemberAddrs also contain clientB (and not clientC).
	assert.Equal(t, []discovery.PeerInfo{peerB}, epA.Members())
	assert.Equal(t, []string{peerB.Addr}, epA.MemberAddrs())

	// Neighbours / NeighbourAddrs reflect the "dht" super-overlay.
	assert.Equal(t, []discovery.PeerInfo{peerB}, epA.Neighbours())
	assert.Equal(t, []string{peerB.Addr}, epA.NeighbourAddrs())

	// IsLiveMember is true for self and clientB, false for non-"dht" peer clientC.
	assert.True(t, epA.IsLiveMember(peerA.ID))
	assert.True(t, epA.IsLiveMember(peerB.ID))
	assert.False(t, epA.IsLiveMember(peerC.ID))

	// Stop clientB -> Fireflies failure detector + RemovalTimeout evicts clientB from live membership,
	// while Members() / MemberAddrs() retain dead members and LivePeers() retains clientC.
	clientB.Stop()
	bStopped = true

	require.Eventually(t, func() bool {
		return len(epA.LiveMembers()) == 0 && !epA.IsLiveMember(peerB.ID)
	}, 10*time.Second, 100*time.Millisecond, "clientB must be evicted from LiveMembers after stopping")

	assert.Empty(t, epA.LiveMembers())
	assert.Empty(t, epA.LiveMemberAddrs())
	assert.False(t, epA.IsLiveMember(peerB.ID))

	// Dead "dht" member clientB still appears in Members() / MemberAddrs().
	assert.Equal(t, []discovery.PeerInfo{peerB}, epA.Members())
	assert.Equal(t, []string{peerB.Addr}, epA.MemberAddrs())

	// Unrelated live peer clientC remains in LivePeers().
	livePeerIDsAfter := make([]string, 0, len(epA.LivePeers()))
	for _, p := range epA.LivePeers() {
		livePeerIDsAfter = append(livePeerIDsAfter, p.ID)
	}
	assert.Contains(t, livePeerIDsAfter, peerC.ID)
	assert.NotContains(t, livePeerIDsAfter, peerB.ID)
}
