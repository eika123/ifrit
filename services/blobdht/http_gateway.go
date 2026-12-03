package blobdht

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
)

const (
	HeaderIngestPeer = "X-Ifrit-Ingest-Peer"
)

// ServeHTTP starts the S3-style HTTP streaming gateway on 0.0.0.0:port.
func (s *Service) ServeHTTP(port int) error {
	lis, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", port))
	if err != nil {
		return fmt.Errorf("blobdht: listen HTTP on %d: %w", port, err)
	}
	return http.Serve(lis, s.Handler())
}

// ServeListener serves the S3-style HTTP streaming gateway on an already-bound listener.
func (s *Service) ServeListener(lis net.Listener) error {
	return http.Serve(lis, s.Handler())
}

// Handler returns the S3-style HTTP handler supporting:
//   - GET /_health                                -> 200 Ready / 503 Bootstrapping + ReadinessStatus JSON
//   - GET /                                       -> list buckets (JSON or simple HTML index)
//   - GET /{bucket}[?prefix=...]                  -> list objects in bucket (JSON or HTML media player index)
//   - PUT /{bucket}/{key...}                      -> streaming upload returning UploadReceipt JSON + ETag
//   - HEAD /{bucket}/{key...}[?fault_mode=&local=1] -> ETag, Content-Length, Content-Type, Accept-Ranges
//   - GET /{bucket}/{key...}[?manifest=1&local=1] -> UploadReceipt JSON or streamed blob with RFC 9110 Range 206
func (s *Service) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawPath := strings.TrimPrefix(r.URL.Path, "/")

		if rawPath == "_health" {
			s.handleHealth(w, r)
			return
		}
		if rawPath == "" {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			s.handleListBuckets(w, r)
			return
		}

		bucket, key, hasSlash := strings.Cut(rawPath, "/")
		if !hasSlash || key == "" {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			s.handleListBucket(w, r, bucket)
			return
		}

		switch r.Method {
		case http.MethodPut:
			s.handlePutObject(w, r, bucket, key)
		case http.MethodHead:
			s.handleGetOrHeadObject(w, r, bucket, key, true)
		case http.MethodGet:
			s.handleGetOrHeadObject(w, r, bucket, key, false)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})
}

func (s *Service) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	st := s.Readiness()
	w.Header().Set("Content-Type", "application/json")
	if !st.Ready {
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(http.StatusServiceUnavailable)
	} else {
		w.WriteHeader(http.StatusOK)
	}
	if r.Method == http.MethodGet {
		_ = json.NewEncoder(w).Encode(st)
	}
}

func (s *Service) handleListBuckets(w http.ResponseWriter, r *http.Request) {
	buckets, err := s.ListBuckets()
	if err != nil {
		http.Error(w, fmt.Sprintf("list buckets failed: %v", err), http.StatusInternalServerError)
		return
	}
	if wantsHTML(r) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodHead {
			return
		}
		_, _ = fmt.Fprintf(w, "<!doctype html><html><body><h1>BlobDHT (%s) — Buckets</h1><ul>", html.EscapeString(s.serviceID))
		for _, b := range buckets {
			esc := html.EscapeString(b)
			_, _ = fmt.Fprintf(w, `<li><a href="/%s/">%s</a></li>`, esc, esc)
		}
		_, _ = io.WriteString(w, "</ul></body></html>")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_ = json.NewEncoder(w).Encode(map[string]any{"buckets": buckets})
	}
}

func (s *Service) handleListBucket(w http.ResponseWriter, r *http.Request, bucket string) {
	if err := ValidateBucket(bucket); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	prefix := r.URL.Query().Get("prefix")
	objects, err := s.ListPrefix(bucket, prefix)
	if err != nil {
		http.Error(w, fmt.Sprintf("list prefix failed: %v", err), http.StatusInternalServerError)
		return
	}
	if wantsHTML(r) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodHead {
			return
		}
		_, _ = fmt.Fprintf(w, "<!doctype html><html><body><h1>Bucket: %s</h1><ul>", html.EscapeString(bucket))
		for _, obj := range objects {
			urlPath := "/" + html.EscapeString(obj.Bucket) + "/" + html.EscapeString(obj.Key)
			_, _ = fmt.Fprintf(w, `<li><a href="%s">%s</a> (%d bytes, %s)`,
				urlPath, html.EscapeString(obj.Key), obj.TotalSize, html.EscapeString(obj.ContentType))
			if strings.HasPrefix(obj.ContentType, "video/") {
				_, _ = fmt.Fprintf(w, `<br><video controls preload="metadata" width="480" src="%s"></video>`, urlPath)
			} else if strings.HasPrefix(obj.ContentType, "audio/") {
				_, _ = fmt.Fprintf(w, `<br><audio controls preload="metadata" src="%s"></audio>`, urlPath)
			}
			_, _ = io.WriteString(w, "</li>")
		}
		_, _ = io.WriteString(w, "</ul></body></html>")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"bucket":  bucket,
			"prefix":  prefix,
			"objects": objects,
		})
	}
}

func (s *Service) handlePutObject(w http.ResponseWriter, r *http.Request, bucket, key string) {
	receipt, created, err := s.Put(r.Context(), bucket, key, r.Header.Get("Content-Type"), r.Body)
	if err != nil {
		writeBlobHTTPError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("ETag", formatETag(receipt.ManifestDigest))
	w.Header().Set(HeaderIngestPeer, receipt.IngestPeerID)
	if created {
		w.WriteHeader(http.StatusCreated)
	} else {
		w.WriteHeader(http.StatusOK)
	}
	_ = json.NewEncoder(w).Encode(receipt)
}

func (s *Service) handleGetOrHeadObject(w http.ResponseWriter, r *http.Request, bucket, key string, headOnly bool) {
	q := r.URL.Query()
	var readOpt ReadOptions
	if q.Get("local") == "1" || q.Get("local") == "true" {
		readOpt.LocalOnly = true
	}
	if fm := q.Get("fault_mode"); fm != "" {
		mode, err := ParseFaultToleranceMode(fm)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		readOpt.FaultTolerance = &mode
	}

	manifest, digest, err := s.ResolveManifest(r.Context(), bucket, key, readOpt)
	if err != nil {
		writeBlobHTTPError(w, err)
		return
	}

	digestHex := hex.EncodeToString(digest[:])
	w.Header().Set("ETag", formatETag(digestHex))
	w.Header().Set("Accept-Ranges", "bytes")

	if q.Get("manifest") == "1" || q.Get("manifest") == "true" {
		receipt := BuildUploadReceipt(manifest, digest, hex.EncodeToString(manifest.GetPublisherId()), s.cfg.Partitions)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if !headOnly {
			_ = json.NewEncoder(w).Encode(receipt)
		}
		return
	}

	totalSize := manifest.GetTotalSize()
	ct := manifest.GetContentType()
	if ct == "" {
		ct = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ct)

	rangeHeader := r.Header.Get("Range")
	if rangeHeader == "" {
		w.Header().Set("Content-Length", strconv.FormatUint(totalSize, 10))
		w.WriteHeader(http.StatusOK)
		if headOnly || totalSize == 0 {
			return
		}
		rc, err := s.OpenRangeReader(r.Context(), manifest, 0, totalSize-1)
		if err != nil {
			return
		}
		defer func() { _ = rc.Close() }()
		_, _ = io.Copy(w, rc)
		return
	}

	start, end, ok := parseSingleByteRange(rangeHeader, totalSize)
	if !ok {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", totalSize))
		http.Error(w, "range not satisfiable", http.StatusRequestedRangeNotSatisfiable)
		return
	}

	contentLen := end - start + 1
	w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, totalSize))
	w.Header().Set("Content-Length", strconv.FormatUint(contentLen, 10))
	w.WriteHeader(http.StatusPartialContent)
	if headOnly {
		return
	}
	rc, err := s.OpenRangeReader(r.Context(), manifest, start, end)
	if err != nil {
		return
	}
	defer func() { _ = rc.Close() }()
	_, _ = io.Copy(w, rc)
}

// parseSingleByteRange parses RFC 9110 single byte ranges:
//   - "bytes=start-end"
//   - "bytes=start-"
//   - "bytes=-suffixLen"
func parseSingleByteRange(header string, totalSize uint64) (start, end uint64, ok bool) {
	if totalSize == 0 {
		return 0, 0, false
	}
	const prefix = "bytes="
	if !strings.HasPrefix(header, prefix) {
		return 0, 0, false
	}
	spec := strings.TrimSpace(strings.TrimPrefix(header, prefix))
	// Reject multi-range requests cleanly in Phase 1 (VLC and browsers use single ranges).
	if strings.Contains(spec, ",") {
		return 0, 0, false
	}
	loStr, hiStr, found := strings.Cut(spec, "-")
	if !found {
		return 0, 0, false
	}
	loStr = strings.TrimSpace(loStr)
	hiStr = strings.TrimSpace(hiStr)

	if loStr == "" {
		// Suffix byte range: "-N" -> last N bytes.
		suffix, err := strconv.ParseUint(hiStr, 10, 64)
		if err != nil || suffix == 0 {
			return 0, 0, false
		}
		if suffix >= totalSize {
			return 0, totalSize - 1, true
		}
		return totalSize - suffix, totalSize - 1, true
	}

	s, err := strconv.ParseUint(loStr, 10, 64)
	if err != nil || s >= totalSize {
		return 0, 0, false
	}
	if hiStr == "" {
		return s, totalSize - 1, true
	}
	e, err := strconv.ParseUint(hiStr, 10, 64)
	if err != nil || e < s {
		return 0, 0, false
	}
	if e >= totalSize {
		e = totalSize - 1
	}
	return s, e, true
}

func writeBlobHTTPError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrInvalidBucket), errors.Is(err, ErrInvalidKey), errors.Is(err, ErrInvalidManifest):
		http.Error(w, err.Error(), http.StatusBadRequest)
	case errors.Is(err, ErrObjectNotFound):
		http.Error(w, err.Error(), http.StatusNotFound)
	case errors.Is(err, ErrObjectExists):
		http.Error(w, err.Error(), http.StatusConflict)
	case errors.Is(err, ErrServiceBootstrapping), errors.Is(err, ErrInsufficientClusterSize):
		w.Header().Set("Retry-After", "1")
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
	case errors.Is(err, ErrPartitionUnavailable), errors.Is(err, ErrChunkUnavailable), errors.Is(err, ErrManifestQuorumFailed):
		http.Error(w, err.Error(), http.StatusBadGateway)
	case errors.Is(err, ErrStagingFull):
		http.Error(w, err.Error(), http.StatusInsufficientStorage)
	default:
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func formatETag(hexDigest string) string {
	return `"` + hexDigest + `"`
}

func stripETag(etag string) string {
	return strings.Trim(strings.TrimSpace(etag), `"`)
}

func wantsHTML(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}
