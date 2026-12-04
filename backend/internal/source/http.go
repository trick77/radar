package source

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	kitversion "github.com/trick77/ship/kit/version"
)

const defaultTimeout = 30 * time.Second

// Client fetches source documents. The zero value is not usable; use NewClient.
type Client struct {
	hc        *http.Client
	userAgent string
}

// NewClient returns a client with a 30s timeout and the User-Agent "radar/<version> (+https://github.com/trick77/radar)".
// hc nil = a fresh http.Client; a given client is copied and gets the 30s timeout when it has none.
func NewClient(hc *http.Client) *Client {
	var c http.Client
	if hc != nil {
		c = *hc
	}
	if c.Timeout == 0 {
		c.Timeout = defaultTimeout
	}
	return &Client{
		hc:        &c,
		userAgent: "radar/" + kitversion.String() + " (+https://github.com/trick77/radar)",
	}
}

// Get fetches rawURL and returns the body, capped at maxBytes (larger body = error). Extra header pairs are name,
// value, …. A status other than 200 is a *StatusError.
func (c *Client) Get(ctx context.Context, rawURL string, maxBytes int64, header ...string) ([]byte, error) {
	body, _, err := c.GetWithHeader(ctx, rawURL, maxBytes, header...)
	return body, err
}

// GetWithHeader is Get that also returns the response headers (a Link header for cursor paging); they are nil on
// error.
func (c *Client) GetWithHeader(ctx context.Context, rawURL string, maxBytes int64, header ...string) ([]byte, http.Header, error) {
	return c.do(ctx, http.MethodGet, rawURL, nil, maxBytes, header)
}

// PostJSON sends body as JSON to rawURL and returns the response body under the same rules as Get.
func (c *Client) PostJSON(ctx context.Context, rawURL string, body any, maxBytes int64, header ...string) ([]byte, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("source: encode body for %s: %w", redact(rawURL), err)
	}
	header = append([]string{"Content-Type", "application/json"}, header...)
	data, _, err := c.do(ctx, http.MethodPost, rawURL, b, maxBytes, header)
	return data, err
}

func (c *Client) do(ctx context.Context, method, rawURL string, body []byte, maxBytes int64, header []string) ([]byte, http.Header, error) {
	safe := redact(rawURL)
	if len(header)%2 != 0 {
		return nil, nil, fmt.Errorf("source: %s %s: odd number of header values", method, safe)
	}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, rd)
	if err != nil {
		return nil, nil, fmt.Errorf("source: %s %s: bad request", method, safe)
	}
	req.Header.Set("User-Agent", c.userAgent)
	for i := 0; i < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, nil, fmt.Errorf("source: %s %s: %w", method, safe, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return nil, nil, &StatusError{URL: safe, Code: resp.StatusCode,
			RetryAfter: retryAfter(resp.Header.Get("Retry-After"))}
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, nil, fmt.Errorf("source: %s %s: read body: %w", method, safe, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, nil, fmt.Errorf("source: %s %s: body larger than %d bytes", method, safe, maxBytes)
	}
	return data, resp.Header, nil
}

// StatusError is a non-200 answer; RetryAfter is the parsed Retry-After header (seconds form), zero when absent.
// URL holds scheme, host and path only: tokens travel in query strings and headers.
type StatusError struct {
	URL        string
	Code       int
	RetryAfter time.Duration
}

// Error names the URL without query string and the status code.
func (e *StatusError) Error() string {
	return fmt.Sprintf("source: %s: status %d", redact(e.URL), e.Code)
}

// RateLimited reports whether err is a StatusError with 403, 429 or 503.
func RateLimited(err error) bool {
	var se *StatusError
	if !errors.As(err, &se) {
		return false
	}
	switch se.Code {
	case http.StatusForbidden, http.StatusTooManyRequests, http.StatusServiceUnavailable:
		return true
	}
	return false
}

// redact keeps scheme, host and path of a URL; user info, query and fragment are dropped.
func redact(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		if i := strings.IndexAny(raw, "?#"); i >= 0 {
			raw = raw[:i]
		}
		if i := strings.Index(raw, "@"); i >= 0 {
			raw = raw[i+1:]
		}
		return raw
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String()
}

// retryAfter parses the seconds form of a Retry-After header; anything else is zero.
func retryAfter(h string) time.Duration {
	n, err := strconv.Atoi(strings.TrimSpace(h))
	if err != nil || n < 0 {
		return 0
	}
	return time.Duration(n) * time.Second
}
