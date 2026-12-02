package blobdht_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/eika123/ifrit"
	"github.com/eika123/ifrit/comm"
	"github.com/eika123/ifrit/crypto/cauth"
	"github.com/eika123/ifrit/services"
	"github.com/eika123/ifrit/services/blobdht"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func startTestCA(t *testing.T) string {
	t.Helper()
	ca, err := cauth.NewCa(t.TempDir())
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
		conn, dialErr := net.DialTimeout("tcp", caAddr, 50*time.Millisecond)
		if dialErr != nil {
			return false
		}
		_ = conn.Close()
		return true
	}, 3*time.Second, 25*time.Millisecond)
	return caAddr
}

func newFastClient(t *testing.T, caAddr string, commOpts ...comm.Option) *ifrit.Client {
	t.Helper()
	c, err := ifrit.NewClient(&ifrit.Config{
		New:                true,
		Hostname:           "127.0.0.1",
		CertPath:           t.TempDir(),
		CAAddr:             caAddr,
		GossipInterval:     120 * time.Millisecond,
		MonitorInterval:    150 * time.Millisecond,
		ViewUpdateInterval: 150 * time.Millisecond,
		PingTimeout:        100 * time.Millisecond,
		PingLimit:          2,
		RemovalTimeout:     600 * time.Millisecond,
		CommOptions:        commOpts,
	})
	require.NoError(t, err)
	t.Cleanup(c.Stop)
	return c
}

func TestQuorum_ByzantineMajorityProbAndComputeMinSampleK(t *testing.T) {
	// Exact sanity values at f = 0.20:
	// K=1: P(>=1) = 0.2
	assert.InDelta(t, 0.20, blobdht.ByzantineMajorityProb(1, 0.20), 1e-12)
	// K=3: 3*(0.2^2)*(0.8) + 0.2^3 = 0.096 + 0.008 = 0.104
	assert.InDelta(t, 0.104, blobdht.ByzantineMajorityProb(3, 0.20), 1e-12)
	// K=9: ~0.0195814
	assert.InDelta(t, 0.0195814, blobdht.ByzantineMajorityProb(9, 0.20), 1e-5)
	// K=11: ~0.0116542
	assert.InDelta(t, 0.0116542, blobdht.ByzantineMajorityProb(11, 0.20), 1e-5)
	// K=21: ~0.0009697
	assert.InDelta(t, 0.0009697, blobdht.ByzantineMajorityProb(21, 0.20), 1e-5)

	// Sweep ComputeMinSampleK across tighter failure tolerances: K must increase monotonically.
	k5, p5, err := blobdht.ComputeMinSampleK(0.20, 0.05)
	require.NoError(t, err)
	assert.Equal(t, 7, k5)
	assert.LessOrEqual(t, p5, 0.05)

	k2, p2, err := blobdht.ComputeMinSampleK(0.20, 0.02)
	require.NoError(t, err)
	assert.Equal(t, 9, k2)
	assert.LessOrEqual(t, p2, 0.02)

	k15, p15, err := blobdht.ComputeMinSampleK(0.20, 0.015)
	require.NoError(t, err)
	assert.Equal(t, 11, k15)
	assert.LessOrEqual(t, p15, 0.015)

	k1e3, p1e3, err := blobdht.ComputeMinSampleK(0.20, 1e-3)
	require.NoError(t, err)
	assert.Greater(t, k1e3, k15)
	assert.Equal(t, 1, k1e3%2, "derived K must be odd")
	assert.LessOrEqual(t, p1e3, 1e-3)

	// Invalid parameters rejected.
	_, _, err = blobdht.ComputeMinSampleK(0, 0.01)
	assert.ErrorIs(t, err, blobdht.ErrInvalidBFTPolicy)
	_, _, err = blobdht.ComputeMinSampleK(0.5, 0.01)
	assert.ErrorIs(t, err, blobdht.ErrInvalidBFTPolicy)
	_, _, err = blobdht.ComputeMinSampleK(0.2, 0)
	assert.ErrorIs(t, err, blobdht.ErrInvalidBFTPolicy)
	_, _, err = blobdht.ComputeMinSampleK(0.2, 1)
	assert.ErrorIs(t, err, blobdht.ErrInvalidBFTPolicy)
	_, _, err = blobdht.ComputeMinSampleK(math.NaN(), 0.01)
	assert.ErrorIs(t, err, blobdht.ErrInvalidBFTPolicy)
}

func TestQuorum_ComputeMinClusterSizeBinomialThinning(t *testing.T) {
	// Without partition loss bound: N_min == SampleK (at f=0.20, eps=0.02 -> K=9; eps=0.015 -> K=11).
	minN, k, err := blobdht.ComputeMinClusterSize(4, 0.20, 0.015, 0)
	require.NoError(t, err)
	assert.Equal(t, 11, k)
	assert.Equal(t, 11, minN)

	// With partition loss bound eps_part = 0.01 across P = 4 partitions at f = 0.20:
	// 4 * (1 - 0.8/4)^N = 4 * 0.8^N <= 0.01 -> N >= ceil(ln(0.0025)/ln(0.8)) = 27.
	minNPart, kPart, err := blobdht.ComputeMinClusterSize(4, 0.20, 0.015, 0.01)
	require.NoError(t, err)
	assert.Equal(t, 11, kPart)
	assert.Equal(t, 27, minNPart)
	assert.LessOrEqual(t, blobdht.PartitionAllFaultyUnionBound(4, minNPart, 0.20), 0.01)
	assert.Greater(t, blobdht.PartitionAllFaultyUnionBound(4, minNPart-1, 0.20), 0.01)
}

func TestBootstrapReadinessGate_FailsClosedUntilMinClusterSizeReached(t *testing.T) {
	caAddr := startTestCA(t)

	// At f=0.20 and maxSampleFailureProb=0.12 -> K=3 (P_maj=0.104 <= 0.12), minN=3.
	bftOpts := []blobdht.Option{
		blobdht.WithPartitions(1),
		blobdht.WithChunkSize(16 * 1024),
		blobdht.WithFaultTolerance(blobdht.FaultToleranceBFT),
		blobdht.WithBFTPolicy(blobdht.BFTPolicy{
			ByzantineProb:        0.20,
			MaxSampleFailureProb: 0.12,
		}),
		blobdht.WithDataPlane(services.DataPlaneConfig{GRPCServers: 1, ConnsPerServer: 1}),
	}

	c1 := newFastClient(t, caAddr)
	s1, err := blobdht.Open(c1, "boot-bft", bftOpts...)
	require.NoError(t, err)
	defer func() { _ = s1.Close() }()
	assert.Equal(t, 3, s1.SampleK())
	assert.Equal(t, 3, s1.MinClusterSize())

	go c1.Start()

	// With only 1 node: Ready() is false, Put/ResolveManifest fail closed, HTTP returns 503.
	assert.False(t, s1.Ready())
	st := s1.Readiness()
	assert.Equal(t, 1, st.LiveMembers)
	assert.Equal(t, 3, st.MinMembers)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, _, err = s1.Put(ctx, "b", "k", "text/plain", bytes.NewReader([]byte("hello")))
	assert.ErrorIs(t, err, blobdht.ErrServiceBootstrapping)

	_, _, err = s1.ResolveManifest(ctx, "b", "k")
	assert.ErrorIs(t, err, blobdht.ErrServiceBootstrapping)

	// HTTP /_health and PUT both return 503 Service Unavailable while bootstrapping.
	ts := httptest.NewServer(s1.Handler())
	defer ts.Close()

	healthResp, err := http.Get(ts.URL + "/_health")
	require.NoError(t, err)
	assert.Equal(t, http.StatusServiceUnavailable, healthResp.StatusCode)
	var healthBody blobdht.ReadinessStatus
	require.NoError(t, json.NewDecoder(healthResp.Body).Decode(&healthBody))
	_ = healthResp.Body.Close()
	assert.False(t, healthBody.Ready)

	putReq, err := http.NewRequest(http.MethodPut, ts.URL+"/b/k", bytes.NewReader([]byte("hello")))
	require.NoError(t, err)
	putResp, err := http.DefaultClient.Do(putReq)
	require.NoError(t, err)
	_ = putResp.Body.Close()
	assert.Equal(t, http.StatusServiceUnavailable, putResp.StatusCode)

	// Now bring up nodes 2 and 3 so Fireflies membership reaches N_min = 3!
	c2 := newFastClient(t, caAddr)
	s2, err := blobdht.Open(c2, "boot-bft", bftOpts...)
	require.NoError(t, err)
	defer func() { _ = s2.Close() }()

	c3 := newFastClient(t, caAddr)
	s3, err := blobdht.Open(c3, "boot-bft", bftOpts...)
	require.NoError(t, err)
	defer func() { _ = s3.Close() }()

	go c2.Start()
	go c3.Start()

	// WaitReady unblocks cleanly once all 3 nodes discover each other.
	waitCtx, waitCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer waitCancel()
	require.NoError(t, s1.WaitReady(waitCtx))
	require.NoError(t, s2.WaitReady(waitCtx))
	require.NoError(t, s3.WaitReady(waitCtx))

	// HTTP /_health flips to 200 OK and BFT Put + ResolveManifest succeed!
	healthResp2, err := http.Get(ts.URL + "/_health")
	require.NoError(t, err)
	_ = healthResp2.Body.Close()
	assert.Equal(t, http.StatusOK, healthResp2.StatusCode)

	receipt, created, err := s1.Put(waitCtx, "b", "ready.txt", "text/plain", bytes.NewReader([]byte("cluster-ready")))
	require.NoError(t, err)
	assert.True(t, created)
	require.NotNil(t, receipt)

	require.Eventually(t, func() bool {
		m, _, rErr := s3.ResolveManifest(waitCtx, "b", "ready.txt")
		return rErr == nil && m.GetTotalSize() == uint64(len("cluster-ready"))
	}, 8*time.Second, 100*time.Millisecond)
}
