package dht_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/eika123/ifrit"
	"github.com/eika123/ifrit/crypto/cauth"
	"github.com/eika123/ifrit/services/dht"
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

func TestDHT_PartitionedRedirect(t *testing.T) {
	caAddr := startTestCA(t)

	// Pick a free HTTP port shared across distinct loopback IPs (127.0.0.1, 127.0.0.2, ...),
	// matching the production/Docker model where every node exposes the same HTTP port.
	probeLis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	sharedHTTPPort := probeLis.Addr().(*net.TCPAddr).Port
	require.NoError(t, probeLis.Close())

	type nodeBundle struct {
		client  *ifrit.Client
		svc     *dht.Service
		baseURL string
		host    string
	}

	const numPartitions uint64 = 2
	var nodes []*nodeBundle
	byPartition := make(map[uint64]*nodeBundle)

	// Start nodes on distinct loopback IPs until both partition 0 and partition 1 have an owner.
	for i := 1; len(byPartition) < int(numPartitions) && i <= 16; i++ {
		host := fmt.Sprintf("127.0.0.%d", i)
		c, err := ifrit.NewClient(&ifrit.Config{
			New:                true,
			Hostname:           host,
			CertPath:           t.TempDir(),
			CAAddr:             caAddr,
			GossipInterval:     150 * time.Millisecond,
			MonitorInterval:    300 * time.Millisecond,
			ViewUpdateInterval: 200 * time.Millisecond,
		})
		require.NoError(t, err)
		t.Cleanup(c.Stop)

		svc, err := dht.Open(c, "dht", numPartitions)
		require.NoError(t, err)
		t.Cleanup(func() { _ = svc.Close() })

		go c.Start()
		require.Eventually(t, func() bool {
			conn, dialErr := net.DialTimeout("tcp", c.Addr(), 100*time.Millisecond)
			if dialErr != nil {
				return false
			}
			_ = conn.Close()
			return true
		}, 3*time.Second, 15*time.Millisecond)

		lis, err := net.Listen("tcp", fmt.Sprintf("%s:%d", host, sharedHTTPPort))
		require.NoError(t, err)
		t.Cleanup(func() { _ = lis.Close() })
		go func() { _ = svc.ServeListener(lis) }()

		nb := &nodeBundle{
			client:  c,
			svc:     svc,
			baseURL: fmt.Sprintf("http://%s:%d", host, sharedHTTPPort),
			host:    host,
		}
		nodes = append(nodes, nb)
		if _, exists := byPartition[svc.Partition()]; !exists {
			byPartition[svc.Partition()] = nb
		}
	}
	require.Len(t, byPartition, int(numPartitions), "must have at least one node in each partition")

	nodeP0 := byPartition[0]
	nodeP1 := byPartition[1]

	// Wait until nodeP0 discovers all other DHT members (including nodeP1).
	require.Eventually(t, func() bool {
		return len(nodeP0.svc.LiveMembers()) == len(nodes)-1
	}, 8*time.Second, 100*time.Millisecond, "nodeP0 must discover all live DHT members")

	// Use an HTTP client that does NOT auto-follow redirects so we can assert 307 + Location header.
	noRedirectClient := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// Find an item that hashes to partition 1 (so sending PUT to nodeP0 must redirect to a partition-1 node).
	var targetItem dht.Item
	var putRedirectURL string
	for k := 0; k < 64; k++ {
		cand := dht.Item{Key: fmt.Sprintf("part-key-%d", k), Value: []byte("partitioned-value")}
		body, err := json.Marshal(cand)
		require.NoError(t, err)
		req, err := http.NewRequest(http.MethodPut, nodeP0.baseURL+"/dht/items", bytes.NewReader(body))
		require.NoError(t, err)
		resp, err := noRedirectClient.Do(req)
		require.NoError(t, err)
		loc := resp.Header.Get("Location")
		code := resp.StatusCode
		resp.Body.Close()

		if code == http.StatusTemporaryRedirect {
			targetItem = cand
			putRedirectURL = loc
			break
		}
	}
	require.NotEmpty(t, putRedirectURL, "must find an item that redirects from partition 0 to partition 1")

	// Verify the redirect target belongs to a partition-1 node.
	p1Hosts := make(map[string]bool)
	for _, nb := range nodes {
		if nb.svc.Partition() == 1 {
			p1Hosts[fmt.Sprintf("http://%s:%d/dht/items", nb.host, sharedHTTPPort)] = true
		}
	}
	assert.True(t, p1Hosts[putRedirectURL], "PUT redirect Location %q must point to a partition-1 node (valid: %v)", putRedirectURL, p1Hosts)

	// Follow the PUT redirect -> owning partition-1 node stores the item and returns 201 Created.
	body, err := json.Marshal(targetItem)
	require.NoError(t, err)
	putReq, err := http.NewRequest(http.MethodPut, putRedirectURL, bytes.NewReader(body))
	require.NoError(t, err)
	putResp, err := noRedirectClient.Do(putReq)
	require.NoError(t, err)
	putResp.Body.Close()
	assert.Equal(t, http.StatusCreated, putResp.StatusCode)

	// Direct GET on the exact partition-1 replica that received the PUT must return 200 OK immediately.
	directPutTargetResp, err := noRedirectClient.Get(fmt.Sprintf("%s?q=%s", putRedirectURL, targetItem.Key))
	require.NoError(t, err)
	directPutTargetResp.Body.Close()
	assert.Equal(t, http.StatusOK, directPutTargetResp.StatusCode)

	// Wait until all partition-1 replicas (including nodeP1 if there were >1 partition-1 nodes)
	// converge via background service store reconciliation.
	require.Eventually(t, func() bool {
		r, err := noRedirectClient.Get(fmt.Sprintf("%s/dht/items?q=%s", nodeP1.baseURL, targetItem.Key))
		if err != nil {
			return false
		}
		defer r.Body.Close()
		return r.StatusCode == http.StatusOK
	}, 8*time.Second, 100*time.Millisecond, "all partition-1 replicas must converge to serve targetItem with 200 OK")

	// GET on nodeP0 (wrong partition) must return 307 Temporary Redirect pointing to a partition-1 node.
	getReq, err := http.NewRequest(http.MethodGet, fmt.Sprintf("%s/dht/items?q=%s", nodeP0.baseURL, targetItem.Key), nil)
	require.NoError(t, err)
	getResp, err := noRedirectClient.Do(getReq)
	require.NoError(t, err)
	getRedirectURL := getResp.Header.Get("Location")
	getCode := getResp.StatusCode
	getResp.Body.Close()

	assert.Equal(t, http.StatusTemporaryRedirect, getCode)
	expectedGetTargets := make(map[string]bool)
	for _, nb := range nodes {
		if nb.svc.Partition() == 1 {
			expectedGetTargets[fmt.Sprintf("http://%s:%d/dht/items?q=%s", nb.host, sharedHTTPPort, targetItem.Key)] = true
		}
	}
	assert.True(t, expectedGetTargets[getRedirectURL], "GET redirect Location %q must point to a partition-1 node", getRedirectURL)

	// Follow the GET redirect (using default client) -> returns 200 OK with the stored item.
	require.Eventually(t, func() bool {
		resp, err := http.Get(fmt.Sprintf("%s/dht/items?q=%s", nodeP0.baseURL, targetItem.Key))
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return false
		}
		var got []dht.Item
		if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
			return false
		}
		return len(got) == 1 && got[0].Key == targetItem.Key && bytes.Equal(got[0].Value, targetItem.Value)
	}, 8*time.Second, 100*time.Millisecond, "following GET redirect from nodeP0 must return the stored item")
}
