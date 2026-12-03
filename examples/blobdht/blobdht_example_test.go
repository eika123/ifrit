package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/eika123/ifrit"
	"github.com/eika123/ifrit/crypto/cauth"
	"github.com/eika123/ifrit/services"
	"github.com/eika123/ifrit/services/blobdht"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBlobDHTExample_UploadVerifyAndRangeStreamAcrossNodes(t *testing.T) {
	ca, err := cauth.NewCa(t.TempDir())
	require.NoError(t, err)
	require.NoError(t, ca.NewGroup(3, 5))
	require.NoError(t, ca.SavePrivateKey())
	require.NoError(t, ca.SaveCertificate())

	caLis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	caPort := caLis.Addr().(*net.TCPAddr).Port
	require.NoError(t, caLis.Close())
	go ca.Start("127.0.0.1", strconv.Itoa(caPort))
	t.Cleanup(ca.Shutdown)
	caAddr := fmt.Sprintf("127.0.0.1:%d", caPort)

	require.Eventually(t, func() bool {
		conn, dialErr := net.DialTimeout("tcp", caAddr, 50*time.Millisecond)
		if dialErr != nil {
			return false
		}
		_ = conn.Close()
		return true
	}, 3*time.Second, 25*time.Millisecond)

	const minNodes = 4
	var clients []*ifrit.Client
	var svcs []*blobdht.Service
	var gwURLs []string
	partCounts := map[uint64]int{}

	for (len(svcs) < minNodes || partCounts[0] == 0 || partCounts[1] == 0) && len(svcs) < 12 {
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
		t.Cleanup(c.Stop)
		clients = append(clients, c)

		svc, err := blobdht.Open(c, "media",
			blobdht.WithPartitions(2),
			blobdht.WithRequireAllPartitionsPopulated(true),
			blobdht.WithChunkSize(64*1024), // 64 KiB chunks for fast multi-chunk test
			blobdht.WithDataPlane(services.DataPlaneConfig{
				GRPCServers:    2,
				ConnsPerServer: 2,
			}),
		)
		require.NoError(t, err)
		t.Cleanup(func() { _ = svc.Close() })
		svcs = append(svcs, svc)
		partCounts[svc.Partition()]++

		lis, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { _ = lis.Close() })
		gwURLs = append(gwURLs, "http://"+lis.Addr().String())
		go func(l net.Listener, s *blobdht.Service) {
			_ = s.ServeListener(l)
		}(lis, svc)
	}
	require.Greater(t, partCounts[0], 0)
	require.Greater(t, partCounts[1], 0)
	for _, c := range clients {
		go c.Start()
	}

	// Wait until all nodes see each other and both partitions are populated.
	require.Eventually(t, func() bool {
		for _, s := range svcs {
			st := s.Readiness()
			if !st.Ready || st.LiveMembers < len(svcs) {
				return false
			}
		}
		return true
	}, 8*time.Second, 100*time.Millisecond)

	// Upload a 300 KiB payload (5 chunks across 2 partitions) via node 0 and verify across the other 3 gateways!
	payload := make([]byte, 300*1024)
	for i := range payload {
		payload[i] = byte((i*31 + 17) % 251)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	httpCli := blobdht.NewHTTPClient(gwURLs, 2)
	receipt, err := httpCli.PutAndVerify(
		ctx, 0, "user1-bucket", "movies/demo.mp4", "video/mp4",
		bytes.NewReader(payload), 3,
	)
	require.NoError(t, err)
	assert.Equal(t, uint64(len(payload)), receipt.TotalSize)
	assert.Len(t, receipt.Chunks, 5)

	// Stream an RFC 9110 Range spanning chunks 1..3 from node 3's gateway (VLC seek simulation).
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, gwURLs[3]+"/user1-bucket/movies/demo.mp4", nil)
	require.NoError(t, err)
	req.Header.Set("Range", "bytes=65500-200000")
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusPartialContent, resp.StatusCode)
	assert.Equal(t, fmt.Sprintf("bytes 65500-200000/%d", len(payload)), resp.Header.Get("Content-Range"))
	gotRange, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, payload[65500:200001], gotRange)
}

func TestParseByteSize(t *testing.T) {
	cases := []struct {
		in   string
		want int64
	}{
		{"1048576", 1048576},
		{"1MiB", 1 << 20},
		{"128MiB", 128 << 20},
		{"4GiB", 4 << 30},
		{"4G", 4 << 30},
		{"500MB", 500_000_000},
		{"512KiB", 512 << 10},
	}
	for _, tc := range cases {
		got, err := parseByteSize(tc.in)
		require.NoError(t, err, "input %q", tc.in)
		assert.Equal(t, tc.want, got, "input %q", tc.in)
	}
	for _, bad := range []string{"", "0", "-10", "4*1024", "abc"} {
		_, err := parseByteSize(bad)
		assert.Error(t, err, "expected error for %q", bad)
	}
}
