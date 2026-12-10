// Package redisrest is a hardened client for the Upstash Redis REST API.
// It only dials public addresses on port 443, never follows redirects, and
// keeps every request short so an OAuth endpoint never waits on a slow store.
package redisrest

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// Timeouts are well inside Claude's 10 second limit for OAuth endpoints, even
// though one token exchange makes several sequential commands.
const (
	dialTimeout     = 2 * time.Second
	headerTimeout   = 3 * time.Second
	commandTimeout  = 4 * time.Second
	maxRequestBytes = 256 << 10
	maxResultBytes  = 1 << 20
)

var ErrUnavailable = errors.New("redis unavailable")

type Client struct {
	endpoint, token string
	http            *http.Client
}

func New(endpoint, token string) (*Client, error) {
	u, e := url.Parse(endpoint)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" || u.RawPath != "" || strings.Contains(u.Hostname(), "%") || (u.Port() != "" && u.Port() != "443") || (u.Path != "" && u.Path != "/") || len(token) < 8 || len(token) > 8192 {
		return nil, errors.New("invalid Redis REST configuration")
	}
	d := &net.Dialer{Timeout: dialTimeout}
	tr := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, TLSHandshakeTimeout: dialTimeout, ResponseHeaderTimeout: headerTimeout, MaxResponseHeaderBytes: 16 << 10, MaxIdleConns: 8, MaxIdleConnsPerHost: 8, MaxConnsPerHost: 8, IdleConnTimeout: time.Minute, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, e := net.SplitHostPort(addr)
		if e != nil || port != "443" {
			return nil, errors.New("invalid Redis destination")
		}
		ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if e != nil {
			return nil, e
		}
		if len(ips) == 0 || len(ips) > 32 {
			return nil, errors.New("no Redis addresses")
		}
		for _, ip := range ips {
			if !public(ip) {
				return nil, errors.New("nonpublic Redis destination denied")
			}
		}
		var last error
		for _, ip := range ips {
			c, e := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if e == nil {
				return c, nil
			}
			last = e
		}
		return nil, last
	}}
	return &Client{endpoint: strings.TrimRight(endpoint, "/"), token: token, http: &http.Client{Transport: tr, Timeout: commandTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("Redis redirects denied") }}}, nil
}

func public(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	if ip.Is6() && !netip.MustParsePrefix("2000::/3").Contains(ip) {
		return false
	}
	for _, s := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001::/23", "2001:db8::/32", "2002::/16"} {
		if netip.MustParsePrefix(s).Contains(ip) {
			return false
		}
	}
	return true
}

// Command runs one Redis command. Commands are never retried: a lost response
// to a mutating command must not be replayed with the same secret.
func (c *Client) Command(ctx context.Context, args ...any) (json.RawMessage, error) {
	if c == nil || c.http == nil {
		return nil, ErrUnavailable
	}
	body, err := json.Marshal(args)
	if err != nil || len(body) > maxRequestBytes {
		return nil, errors.New("invalid or oversized Redis command")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	res, err := c.http.Do(req)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, ErrUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxResultBytes))
	if err != nil || len(raw) >= maxResultBytes {
		return nil, ErrUnavailable
	}
	var out struct {
		Result json.RawMessage `json:"result"`
		Error  string          `json:"error"`
	}
	if json.Unmarshal(raw, &out) != nil || out.Error != "" {
		return nil, ErrUnavailable
	}
	return out.Result, nil
}
