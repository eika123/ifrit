package blobdht_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/eika123/ifrit/services/blobdht"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHTTPGateway_S3EndpointsRange206AndVerifyingHTTPClient(t *testing.T) {
	caAddr := startTestCA(t)

	_, svcs := launchPartitionedCluster(t, caAddr, "s3gw", 2, 1, nil, nil)
	gwURLs := make([]string, len(svcs))
	for i, s := range svcs {
		lis, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { _ = lis.Close() })
		gwURLs[i] = "http://" + lis.Addr().String()
		go func(l net.Listener, svc *blobdht.Service) {
			_ = svc.ServeListener(l)
		}(lis, s)
	}

	// 210 KiB payload (4 chunks of 64 KiB across 2 partitions).
	payload := make([]byte, 210*1024)
	for i := range payload {
		payload[i] = byte((i*73 + 19) % 251)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	// 1. Out-of-cluster HTTPClient: PUT to gateway 0, verify receipt locally, and verify K other gateways!
	verifyK := min(3, len(gwURLs)-1)
	if verifyK%2 == 0 && verifyK > 1 {
		verifyK--
	}
	httpCli := blobdht.NewHTTPClient(gwURLs, 2)
	receipt, err := httpCli.PutAndVerify(ctx, 0, "user1-bucket", "movies/james-bond.mp4", "", bytes.NewReader(payload), verifyK)
	require.NoError(t, err)
	assert.Equal(t, uint64(len(payload)), receipt.TotalSize)
	assert.Len(t, receipt.Chunks, 4)
	assert.Contains(t, receipt.ContentType, "video/mp4")

	// 2. Write-once conflict (409) when uploading different content to same bucket/key.
	conflictReq, err := http.NewRequestWithContext(ctx, http.MethodPut, gwURLs[0]+"/user1-bucket/movies/james-bond.mp4", bytes.NewReader([]byte("other")))
	require.NoError(t, err)
	conflictResp, err := http.DefaultClient.Do(conflictReq)
	require.NoError(t, err)
	_ = conflictResp.Body.Close()
	assert.Equal(t, http.StatusConflict, conflictResp.StatusCode)

	// 3. HEAD returns ETag, Accept-Ranges, Content-Length, Content-Type.
	headResp, err := http.Head(gwURLs[len(gwURLs)-1] + "/user1-bucket/movies/james-bond.mp4")
	require.NoError(t, err)
	_ = headResp.Body.Close()
	assert.Equal(t, http.StatusOK, headResp.StatusCode)
	assert.Equal(t, "bytes", headResp.Header.Get("Accept-Ranges"))
	assert.Equal(t, fmt.Sprintf(`"%s"`, receipt.ManifestDigest), headResp.Header.Get("ETag"))
	assert.Equal(t, fmt.Sprintf("%d", len(payload)), headResp.Header.Get("Content-Length"))

	// 4. GET ?manifest=1 returns full UploadReceipt JSON.
	manResp, err := http.Get(gwURLs[len(gwURLs)-1] + "/user1-bucket/movies/james-bond.mp4?manifest=1")
	require.NoError(t, err)
	var fetchedReceipt blobdht.UploadReceipt
	require.NoError(t, json.NewDecoder(manResp.Body).Decode(&fetchedReceipt))
	_ = manResp.Body.Close()
	assert.Equal(t, receipt.ManifestDigest, fetchedReceipt.ManifestDigest)
	assert.Len(t, fetchedReceipt.Chunks, 4)

	// 5. Full GET returns 200 OK and exact bytes.
	fullResp, err := http.Get(gwURLs[len(gwURLs)-1] + "/user1-bucket/movies/james-bond.mp4")
	require.NoError(t, err)
	fullGot, err := io.ReadAll(fullResp.Body)
	_ = fullResp.Body.Close()
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, fullResp.StatusCode)
	assert.Equal(t, payload, fullGot)

	// 6. MP4 moov-atom tail probe: Range: bytes=-4096 -> 206 Partial Content.
	tailReq, err := http.NewRequestWithContext(ctx, http.MethodGet, gwURLs[len(gwURLs)-1]+"/user1-bucket/movies/james-bond.mp4", nil)
	require.NoError(t, err)
	tailReq.Header.Set("Range", "bytes=-4096")
	tailResp, err := http.DefaultClient.Do(tailReq)
	require.NoError(t, err)
	tailGot, err := io.ReadAll(tailResp.Body)
	_ = tailResp.Body.Close()
	require.NoError(t, err)
	assert.Equal(t, http.StatusPartialContent, tailResp.StatusCode)
	assert.Equal(t, fmt.Sprintf("bytes %d-%d/%d", len(payload)-4096, len(payload)-1, len(payload)), tailResp.Header.Get("Content-Range"))
	assert.Equal(t, payload[len(payload)-4096:], tailGot)

	// 7. Cross-chunk mid-file seek: Range: bytes=65500-140000 -> 206 Partial Content.
	midReq, err := http.NewRequestWithContext(ctx, http.MethodGet, gwURLs[len(gwURLs)-1]+"/user1-bucket/movies/james-bond.mp4", nil)
	require.NoError(t, err)
	midReq.Header.Set("Range", "bytes=65500-140000")
	midResp, err := http.DefaultClient.Do(midReq)
	require.NoError(t, err)
	midGot, err := io.ReadAll(midResp.Body)
	_ = midResp.Body.Close()
	require.NoError(t, err)
	assert.Equal(t, http.StatusPartialContent, midResp.StatusCode)
	assert.Equal(t, payload[65500:140001], midGot)

	// 8. Open-ended suffix range: Range: bytes=200000- -> 206 Partial Content.
	openReq, err := http.NewRequestWithContext(ctx, http.MethodGet, gwURLs[len(gwURLs)-1]+"/user1-bucket/movies/james-bond.mp4", nil)
	require.NoError(t, err)
	openReq.Header.Set("Range", "bytes=200000-")
	openResp, err := http.DefaultClient.Do(openReq)
	require.NoError(t, err)
	openGot, err := io.ReadAll(openResp.Body)
	_ = openResp.Body.Close()
	require.NoError(t, err)
	assert.Equal(t, http.StatusPartialContent, openResp.StatusCode)
	assert.Equal(t, payload[200000:], openGot)

	// 9. Out-of-bounds range -> 416 Range Not Satisfiable.
	badRangeReq, err := http.NewRequestWithContext(ctx, http.MethodGet, gwURLs[len(gwURLs)-1]+"/user1-bucket/movies/james-bond.mp4", nil)
	require.NoError(t, err)
	badRangeReq.Header.Set("Range", "bytes=9999999-")
	badRangeResp, err := http.DefaultClient.Do(badRangeReq)
	require.NoError(t, err)
	_ = badRangeResp.Body.Close()
	assert.Equal(t, http.StatusRequestedRangeNotSatisfiable, badRangeResp.StatusCode)

	// 10. Bucket & prefix listing (JSON + HTML media view).
	_, _, err = svcs[0].Put(ctx, "user1-bucket", "backups/all-my-files.tar", "application/x-tar", bytes.NewReader([]byte("tar-data")))
	require.NoError(t, err)

	listResp, err := http.Get(gwURLs[0] + "/user1-bucket?prefix=movies/")
	require.NoError(t, err)
	var listBody struct {
		Bucket  string                  `json:"bucket"`
		Prefix  string                  `json:"prefix"`
		Objects []blobdht.ObjectSummary `json:"objects"`
	}
	require.NoError(t, json.NewDecoder(listResp.Body).Decode(&listBody))
	_ = listResp.Body.Close()
	assert.Equal(t, "user1-bucket", listBody.Bucket)
	require.Len(t, listBody.Objects, 1)
	assert.Equal(t, "movies/james-bond.mp4", listBody.Objects[0].Key)

	htmlReq, err := http.NewRequestWithContext(ctx, http.MethodGet, gwURLs[0]+"/user1-bucket", nil)
	require.NoError(t, err)
	htmlReq.Header.Set("Accept", "text/html")
	htmlResp, err := http.DefaultClient.Do(htmlReq)
	require.NoError(t, err)
	htmlBytes, err := io.ReadAll(htmlResp.Body)
	_ = htmlResp.Body.Close()
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, htmlResp.StatusCode)
	assert.Contains(t, string(htmlBytes), "<video")
}
