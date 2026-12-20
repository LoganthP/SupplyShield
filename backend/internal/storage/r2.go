package storage

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	r2Region  = "auto"
	r2Service = "s3"
)

// R2Config configures an S3-compatible Cloudflare R2 private bucket.
type R2Config struct {
	AccountID       string
	AccessKeyID     string
	SecretAccessKey string
	Bucket          string
	Endpoint        string // e.g. https://<account_id>.r2.cloudflarestorage.com
	PublicBaseURL   string // optional; never required for private buckets
	Prefix          string // optional object key prefix, e.g. "supplyshield/"
	Timeout         time.Duration
}

// R2Client is a minimal, zero-dependency AWS SigV4 client for Cloudflare R2.
type R2Client struct {
	cfg        R2Config
	endpoint   *url.URL
	httpClient *http.Client
}

func NewR2Client(cfg R2Config) (*R2Client, error) {
	if strings.TrimSpace(cfg.AccessKeyID) == "" {
		return nil, fmt.Errorf("R2_ACCESS_KEY_ID is required")
	}
	if strings.TrimSpace(cfg.SecretAccessKey) == "" {
		return nil, fmt.Errorf("R2_SECRET_ACCESS_KEY is required")
	}
	if strings.TrimSpace(cfg.Bucket) == "" {
		return nil, fmt.Errorf("R2_BUCKET is required")
	}
	rawEndpoint := strings.TrimSpace(cfg.Endpoint)
	if rawEndpoint == "" && strings.TrimSpace(cfg.AccountID) != "" {
		rawEndpoint = fmt.Sprintf("https://%s.r2.cloudflarestorage.com", strings.TrimSpace(cfg.AccountID))
	}
	if rawEndpoint == "" {
		return nil, fmt.Errorf("R2_ENDPOINT or R2_ACCOUNT_ID is required")
	}
	ep, err := url.Parse(strings.TrimRight(rawEndpoint, "/"))
	if err != nil || ep.Host == "" || (ep.Scheme != "https" && ep.Scheme != "http") {
		return nil, fmt.Errorf("invalid R2_ENDPOINT")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 45 * time.Second
	}
	cfg.Prefix = strings.Trim(strings.TrimSpace(cfg.Prefix), "/")
	return &R2Client{
		cfg:        cfg,
		endpoint:   ep,
		httpClient: &http.Client{Timeout: cfg.Timeout},
	}, nil
}

func (c *R2Client) objectKey(rel string) (string, error) {
	cleaned := strings.TrimLeft(path.Clean("/"+strings.ReplaceAll(rel, `\`, "/")), "/")
	if cleaned == "" || cleaned == "." || strings.HasPrefix(cleaned, "..") {
		return "", fmt.Errorf("invalid object key")
	}
	if c.cfg.Prefix != "" {
		return c.cfg.Prefix + "/" + cleaned, nil
	}
	return cleaned, nil
}

func (c *R2Client) objectURL(key string) string {
	escaped := encodeS3Path(c.cfg.Bucket + "/" + key)
	return fmt.Sprintf("%s://%s/%s", c.endpoint.Scheme, c.endpoint.Host, escaped)
}

func (c *R2Client) bucketURL() string {
	return fmt.Sprintf("%s://%s/%s", c.endpoint.Scheme, c.endpoint.Host, encodeS3Path(c.cfg.Bucket))
}

func (c *R2Client) PutObject(ctx context.Context, rel string, data []byte, contentType string, metadata map[string]string) (string, error) {
	key, err := c.objectKey(rel)
	if err != nil {
		return "", err
	}
	if contentType == "" {
		contentType = inferContentType(rel)
	}
	if err := validateContentType(contentType); err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	payloadHash := hex.EncodeToString(sum[:])

	var lastErr error
	for attempt := 1; attempt <= 3; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.objectURL(key), bytes.NewReader(data))
		if err != nil {
			return "", err
		}
		req.ContentLength = int64(len(data))
		req.Header.Set("Content-Type", contentType)
		req.Header.Set("X-Amz-Content-Sha256", payloadHash)
		for k, v := range metadata {
			cleanKey := strings.ToLower(strings.TrimSpace(k))
			if cleanKey != "" {
				req.Header.Set("X-Amz-Meta-"+cleanKey, strings.TrimSpace(v))
			}
		}
		c.signRequest(req, payloadHash, time.Now().UTC())

		resp, err := c.httpClient.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("R2 upload request failed: %w", err)
		} else {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				return payloadHash, nil
			}
			lastErr = fmt.Errorf("R2 upload failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
			if resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests {
				return "", lastErr
			}
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(time.Duration(attempt) * 250 * time.Millisecond):
		}
	}
	return "", lastErr
}

func (c *R2Client) GetObject(ctx context.Context, rel string) ([]byte, error) {
	key, err := c.objectKey(rel)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for attempt := 1; attempt <= 3; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.objectURL(key), nil)
		if err != nil {
			return nil, err
		}
		const emptyHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
		req.Header.Set("X-Amz-Content-Sha256", emptyHash)
		c.signRequest(req, emptyHash, time.Now().UTC())

		resp, err := c.httpClient.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("R2 download request failed: %w", err)
		} else {
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				data, rerr := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				return data, rerr
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusNotFound {
				return nil, fmt.Errorf("object not found in R2")
			}
			lastErr = fmt.Errorf("R2 download failed (HTTP %d)", resp.StatusCode)
			if resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests {
				return nil, lastErr
			}
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Duration(attempt) * 250 * time.Millisecond):
		}
	}
	return nil, lastErr
}

func (c *R2Client) GetObjectStream(ctx context.Context, rel string) (io.ReadCloser, error) {
	key, err := c.objectKey(rel)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.objectURL(key), nil)
	if err != nil {
		return nil, err
	}
	const emptyHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	req.Header.Set("X-Amz-Content-Sha256", emptyHash)
	c.signRequest(req, emptyHash, time.Now().UTC())

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("R2 stream request failed: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("R2 stream failed (HTTP %d)", resp.StatusCode)
	}
	return resp.Body, nil
}

func (c *R2Client) DeleteObject(ctx context.Context, rel string) error {
	key, err := c.objectKey(rel)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, c.objectURL(key), nil)
	if err != nil {
		return err
	}
	const emptyHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	req.Header.Set("X-Amz-Content-Sha256", emptyHash)
	c.signRequest(req, emptyHash, time.Now().UTC())

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("R2 delete failed: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 || resp.StatusCode == http.StatusNotFound {
		return nil
	}
	return fmt.Errorf("R2 delete failed (HTTP %d)", resp.StatusCode)
}

// CheckBucket issues a lightweight HEAD request against the configured bucket.
func (c *R2Client) CheckBucket(ctx context.Context) error {
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodHead, c.bucketURL(), nil)
	if err != nil {
		return err
	}
	const emptyHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	req.Header.Set("X-Amz-Content-Sha256", emptyHash)
	c.signRequest(req, emptyHash, time.Now().UTC())

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("R2 connectivity check failed: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNoContent {
		return nil
	}
	return fmt.Errorf("R2 bucket check returned HTTP %d", resp.StatusCode)
}

// PresignGet generates a time-limited AWS SigV4 presigned GET URL for private bucket downloads.
func (c *R2Client) PresignGet(rel string, ttl time.Duration) (string, error) {
	key, err := c.objectKey(rel)
	if err != nil {
		return "", err
	}
	if ttl <= 0 || ttl > 7*24*time.Hour {
		ttl = 5 * time.Minute
	}
	now := time.Now().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	scope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, r2Region, r2Service)

	u, err := url.Parse(c.objectURL(key))
	if err != nil {
		return "", err
	}
	q := url.Values{}
	q.Set("X-Amz-Algorithm", "AWS4-HMAC-SHA256")
	q.Set("X-Amz-Credential", c.cfg.AccessKeyID+"/"+scope)
	q.Set("X-Amz-Date", amzDate)
	q.Set("X-Amz-Expires", strconv.Itoa(int(ttl.Seconds())))
	q.Set("X-Amz-SignedHeaders", "host")
	canonicalQuery := encodeCanonicalQuery(q)

	canonicalReq := strings.Join([]string{
		http.MethodGet,
		u.EscapedPath(),
		canonicalQuery,
		"host:" + u.Host + "\n",
		"host",
		"UNSIGNED-PAYLOAD",
	}, "\n")

	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		sha256HexBytes([]byte(canonicalReq)),
	}, "\n")

	sig := hex.EncodeToString(hmacSHA256(c.signingKey(dateStamp), stringToSign))
	return u.String() + "?" + canonicalQuery + "&X-Amz-Signature=" + sig, nil
}

func (c *R2Client) signRequest(req *http.Request, payloadHash string, now time.Time) {
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	scope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, r2Region, r2Service)

	req.Header.Set("Host", req.URL.Host)
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)

	headerNames := []string{"host"}
	headerMap := map[string]string{"host": req.URL.Host}
	for k, vals := range req.Header {
		lk := strings.ToLower(k)
		if lk == "content-type" || strings.HasPrefix(lk, "x-amz-") {
			headerNames = append(headerNames, lk)
			headerMap[lk] = strings.TrimSpace(strings.Join(vals, ","))
		}
	}
	sort.Strings(headerNames)

	var canonHeaders strings.Builder
	for _, k := range headerNames {
		canonHeaders.WriteString(k)
		canonHeaders.WriteByte(':')
		canonHeaders.WriteString(headerMap[k])
		canonHeaders.WriteByte('\n')
	}
	signedHeaders := strings.Join(headerNames, ";")

	canonicalReq := strings.Join([]string{
		req.Method,
		req.URL.EscapedPath(),
		encodeCanonicalQuery(req.URL.Query()),
		canonHeaders.String(),
		signedHeaders,
		payloadHash,
	}, "\n")

	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		sha256HexBytes([]byte(canonicalReq)),
	}, "\n")

	sig := hex.EncodeToString(hmacSHA256(c.signingKey(dateStamp), stringToSign))
	req.Header.Set("Authorization", fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		c.cfg.AccessKeyID, scope, signedHeaders, sig))
}

func (c *R2Client) signingKey(dateStamp string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+c.cfg.SecretAccessKey), dateStamp)
	kRegion := hmacSHA256(kDate, r2Region)
	kService := hmacSHA256(kRegion, r2Service)
	return hmacSHA256(kService, "aws4_request")
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}

func sha256HexBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func encodeS3Path(p string) string {
	parts := strings.Split(strings.TrimLeft(p, "/"), "/")
	for i, part := range parts {
		parts[i] = strings.ReplaceAll(url.PathEscape(part), "+", "%20")
	}
	return strings.Join(parts, "/")
}

func encodeCanonicalQuery(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		vals := append([]string(nil), q[k]...)
		sort.Strings(vals)
		for _, v := range vals {
			parts = append(parts, awsQueryEscape(k)+"="+awsQueryEscape(v))
		}
	}
	return strings.Join(parts, "&")
}

func awsQueryEscape(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

var allowedArtifactContentTypes = map[string]bool{
	"application/zip":          true,
	"application/json":         true,
	"text/csv":                 true,
	"text/html":                true,
	"application/octet-stream": true,
	"text/plain":               true,
}

func validateContentType(ct string) error {
	base := strings.ToLower(strings.TrimSpace(strings.Split(ct, ";")[0]))
	if !allowedArtifactContentTypes[base] {
		return fmt.Errorf("disallowed artifact content type: %s", base)
	}
	return nil
}

func inferContentType(rel string) string {
	lower := strings.ToLower(rel)
	switch {
	case strings.HasSuffix(lower, ".zip"):
		return "application/zip"
	case strings.HasSuffix(lower, ".json"):
		return "application/json"
	case strings.HasSuffix(lower, ".csv"):
		return "text/csv"
	case strings.HasSuffix(lower, ".html"):
		return "text/html"
	default:
		return "application/octet-stream"
	}
}
