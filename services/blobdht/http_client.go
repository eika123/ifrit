package blobdht

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"strings"
	"time"
)

// HTTPClient is an out-of-cluster verifying client that uploads streams to a BlobDHT
// HTTP gateway, verifies the returned UploadReceipt locally against the source bytes
// (byte ranges + SHA-256 hashes + canonical manifest digest), and samples K OTHER
// gateway URLs via HEAD /{bucket}/{key}?local=1 to confirm cluster propagation without
// gateway blackholing or manifest equivocation.
type HTTPClient struct {
	Client       *http.Client
	Gateways     []string      // base URLs e.g. "http://127.0.0.1:8080"
	Partitions   uint64        // optional: if > 0, also validates chunk partition assignments
	PollInterval time.Duration // defaults to DefaultVerifyPollInterval
}

// NewHTTPClient creates an HTTPClient pointing at one or more BlobDHT HTTP gateway URLs.
func NewHTTPClient(gateways []string, partitions uint64) *HTTPClient {
	clean := make([]string, 0, len(gateways))
	for _, g := range gateways {
		g = strings.TrimRight(strings.TrimSpace(g), "/")
		if g != "" {
			clean = append(clean, g)
		}
	}
	return &HTTPClient{
		Client:       &http.Client{Timeout: 30 * time.Second},
		Gateways:     clean,
		Partitions:   partitions,
		PollInterval: DefaultVerifyPollInterval,
	}
}

func (c *HTTPClient) httpClient() *http.Client {
	if c.Client != nil {
		return c.Client
	}
	return http.DefaultClient
}

// PutAndVerify uploads r (an io.ReadSeeker so it can be re-read locally to verify the
// returned UploadReceipt byte-for-byte) to gatewayIdx (or 0), validates the UploadReceipt
// locally, and when verifyK > 0 samples verifyK OTHER gateway URLs via
// HEAD /{bucket}/{key}?local=1 until a majority confirms ETag == receipt.ManifestDigest
// (or detects equivocation / blackhole).
func (c *HTTPClient) PutAndVerify(
	ctx context.Context,
	gatewayIdx int,
	bucket string,
	key string,
	contentType string,
	r io.ReadSeeker,
	verifyK int,
) (*UploadReceipt, error) {
	if len(c.Gateways) == 0 {
		return nil, errors.New("blobdht: HTTPClient has no configured gateway URLs")
	}
	if gatewayIdx < 0 || gatewayIdx >= len(c.Gateways) {
		gatewayIdx = 0
	}
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return nil, fmt.Errorf("blobdht: seek source to start: %w", err)
	}

	ingestURL := c.Gateways[gatewayIdx]
	target := fmt.Sprintf("%s/%s/%s", ingestURL, bucket, key)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, target, r)
	if err != nil {
		return nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if resp.StatusCode == http.StatusConflict {
			return nil, fmt.Errorf("%w: %s", ErrObjectExists, strings.TrimSpace(string(body)))
		}
		if resp.StatusCode == http.StatusServiceUnavailable {
			return nil, fmt.Errorf("%w: %s", ErrServiceBootstrapping, strings.TrimSpace(string(body)))
		}
		return nil, fmt.Errorf("blobdht: PUT %s failed with HTTP %d: %s", target, resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var receipt UploadReceipt
	if err := json.NewDecoder(resp.Body).Decode(&receipt); err != nil {
		return nil, fmt.Errorf("blobdht: decode upload receipt: %w", err)
	}

	// Step 1: Locally verify that the ingest gateway chunked our source stream honestly.
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return nil, fmt.Errorf("blobdht: rewind source for local verification: %w", err)
	}
	if err := VerifyUploadReceipt(r, &receipt, c.Partitions); err != nil {
		return nil, err
	}

	// Step 2: Optionally sample verifyK OTHER gateway URLs to detect blackholing or equivocation.
	if verifyK > 0 {
		if err := c.VerifyCommitAcrossGateways(ctx, ingestURL, &receipt, verifyK); err != nil {
			return nil, err
		}
	}
	return &receipt, nil
}

// VerifyCommitAcrossGateways samples verifyK distinct gateway URLs excluding excludeGatewayURL
// via HEAD /{bucket}/{key}?local=1 until >= floor(verifyK/2)+1 confirm ETag == receipt.ManifestDigest.
func (c *HTTPClient) VerifyCommitAcrossGateways(
	ctx context.Context,
	excludeGatewayURL string,
	receipt *UploadReceipt,
	verifyK int,
) error {
	if receipt == nil {
		return fmt.Errorf("%w: nil receipt", ErrReceiptMismatch)
	}
	exclude := strings.TrimRight(strings.TrimSpace(excludeGatewayURL), "/")
	others := make([]string, 0, len(c.Gateways))
	for _, g := range c.Gateways {
		if g != exclude {
			others = append(others, g)
		}
	}
	if len(others) < verifyK {
		return fmt.Errorf("%w: need %d non-ingest gateways, have %d", ErrInsufficientClusterSize, verifyK, len(others))
	}
	rand.Shuffle(len(others), func(i, j int) {
		others[i], others[j] = others[j], others[i]
	})
	sampled := others[:verifyK]
	quorum := verifyK/2 + 1

	pollInterval := c.PollInterval
	if pollInterval <= 0 {
		pollInterval = DefaultVerifyPollInterval
	}
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for {
		matched, topConflict, conflictCount := c.pollHeadETags(ctx, sampled, receipt.Bucket, receipt.Key, receipt.ManifestDigest)
		if conflictCount >= quorum {
			return fmt.Errorf("%w: %d/%d gateways report ETag %s != receipt %s",
				ErrManifestEquivocation, conflictCount, verifyK, topConflict, receipt.ManifestDigest)
		}
		if matched >= quorum {
			return nil
		}
		select {
		case <-ctx.Done():
			if conflictCount > 0 {
				return fmt.Errorf("%w: %d/%d gateways reported conflicting ETag %s (matched=%d)",
					ErrManifestEquivocation, conflictCount, verifyK, topConflict, matched)
			}
			return fmt.Errorf("%w: only %d/%d non-ingest gateways confirmed %s (need %d)",
				ErrManifestNotPropagated, matched, verifyK, receipt.ManifestDigest, quorum)
		case <-ticker.C:
		}
	}
}

func (c *HTTPClient) pollHeadETags(
	ctx context.Context,
	gateways []string,
	bucket, key, expectedDigest string,
) (matched int, topConflict string, topConflictCount int) {
	type res struct {
		found bool
		etag  string
	}
	ch := make(chan res, len(gateways))
	for _, gw := range gateways {
		go func(baseURL string) {
			url := fmt.Sprintf("%s/%s/%s?local=1", baseURL, bucket, key)
			req, err := http.NewRequestWithContext(ctx, http.MethodHead, url, nil)
			if err != nil {
				ch <- res{}
				return
			}
			resp, err := c.httpClient().Do(req)
			if err != nil {
				ch <- res{}
				return
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				ch <- res{}
				return
			}
			ch <- res{found: true, etag: stripETag(resp.Header.Get("ETag"))}
		}(gw)
	}

	conflicts := make(map[string]int)
	for range len(gateways) {
		r := <-ch
		if !r.found || r.etag == "" {
			continue
		}
		if r.etag == expectedDigest {
			matched++
		} else {
			conflicts[r.etag]++
			if conflicts[r.etag] > topConflictCount {
				topConflictCount = conflicts[r.etag]
				topConflict = r.etag
			}
		}
	}
	return matched, topConflict, topConflictCount
}
