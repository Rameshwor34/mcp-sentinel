// Package sentinel provides a local MCP Sentinel control plane client.
package sentinel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultURL  = "http://127.0.0.1:8420"
	maxResponse = 4 << 20
	timeout     = 10 * time.Second
)

var (
	tokenPattern = regexp.MustCompile("^[A-Za-z0-9_-]{32,256}$")
	errInvalid   = errors.New("sentinel: invalid JSON response")
)

// Object retains open-ended API fields. JSON numbers decode as json.Number.
type Object map[string]any

// HTTPError contains only the status code. No response text is included.
type HTTPError struct{ StatusCode int }

func (e *HTTPError) Error() string { return fmt.Sprintf("sentinel: HTTP %d", e.StatusCode) }

// Client is safe for concurrent use. Construct a client with NewClient.
type Client struct {
	base  string
	token string
	http  *http.Client
}

func (c Client) String() string { return "sentinel.Client(" + c.base + ")" }

// Format keeps credentials out of debug output for every formatting verb.
func (c Client) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, c.String()) }

// NewClient accepts a local HTTP origin and an optional operator token.
// An empty base uses DefaultURL. Localhost is pinned to IPv4 without DNS.
func NewClient(base, token string) (*Client, error) {
	if base == "" {
		base = DefaultURL
	}
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "http" || u.User != nil || u.Opaque != "" ||
		(u.EscapedPath() != "" && u.EscapedPath() != "/") || strings.ContainsAny(base, "?#") ||
		strings.HasSuffix(u.Host, ":") {
		return nil, errors.New("sentinel: expected a local HTTP origin")
	}
	host := strings.ToLower(u.Hostname())
	switch host {
	case "localhost", "127.0.0.1":
		host = "127.0.0.1"
	case "::1":
		host = "[::1]"
	default:
		return nil, errors.New("sentinel: loopback only")
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return nil, errors.New("sentinel: invalid port")
		}
		host += ":" + strconv.Itoa(int(n))
	}
	if token != "" && !tokenPattern.MatchString(token) {
		return nil, errors.New("sentinel: invalid operator token")
	}
	// Never consult proxy environment variables or follow a redirect.
	transport := &http.Transport{
		DisableCompression:     true,
		MaxResponseHeaderBytes: 64 << 10,
		IdleConnTimeout:        30 * time.Second,
	}
	return &Client{
		base: "http://" + host, token: token,
		http: &http.Client{
			Transport:     transport,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// Close releases idle HTTP connections.
func (c *Client) Close() { c.http.CloseIdleConnections() }

func (c *Client) request(ctx context.Context, path string, body []byte, target any) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	method := http.MethodGet
	if body != nil {
		method = http.MethodPost
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(body))
	if err != nil {
		return errors.New("sentinel: invalid request")
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("sentinel: request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return &HTTPError{resp.StatusCode}
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return errors.New("sentinel: response read failed")
	}
	if len(data) > maxResponse {
		return errors.New("sentinel: response exceeds 4 MiB")
	}
	data = bytes.TrimSpace(data)
	if len(data) == 0 || data[0] != '{' {
		return errInvalid
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if decoder.Decode(target) != nil || decoder.Decode(new(any)) != io.EOF {
		return errInvalid
	}
	return nil
}

func (c *Client) get(ctx context.Context, path string) (Object, error) {
	var out Object
	if err := c.request(ctx, path, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *Client) Health(ctx context.Context) (Object, error) {
	return c.get(ctx, "/healthz")
}

func (c *Client) EnterpriseStatus(ctx context.Context) (Object, error) {
	return c.get(ctx, "/api/enterprise/status")
}

func (c *Client) VerifyAudit(ctx context.Context) (Object, error) {
	return c.get(ctx, "/api/audit/verify")
}

func (c *Client) CISOKPI(ctx context.Context) (Object, error) {
	return c.get(ctx, "/api/ciso/kpi")
}

func (c *Client) ComplianceCrosswalk(ctx context.Context) (Object, error) {
	return c.get(ctx, "/api/compliance/crosswalk")
}

// Events visits descending audit pages. Return an error from visit to stop.
func (c *Client) Events(ctx context.Context, limit int, visit func(Object) error) error {
	if limit < 1 || limit > 500 || visit == nil {
		return errors.New("sentinel: expected a page size of 1 to 500 and a visitor")
	}
	var before int64
	for {
		path := "/api/events?limit=" + strconv.Itoa(limit)
		if before > 0 {
			path += "&before=" + strconv.FormatInt(before, 10)
		}
		var page struct {
			Events []Object `json:"events"`
			Next   *int64   `json:"next_before"`
		}
		if err := c.request(ctx, path, nil, &page); err != nil {
			return err
		}
		if page.Events == nil || len(page.Events) > limit {
			return errInvalid
		}
		if page.Next != nil && (*page.Next <= 0 || len(page.Events) == 0 || (before != 0 && *page.Next >= before)) {
			return errors.New("sentinel: invalid event cursor")
		}
		for _, event := range page.Events {
			if event == nil {
				return errInvalid
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := visit(event); err != nil {
				return err
			}
		}
		if page.Next == nil {
			return nil
		}
		before = *page.Next
	}
}
