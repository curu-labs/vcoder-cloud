package ecosystem

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

var ErrSSRFBlocked = errors.New("blocked unsafe or private network endpoint (SSRF protection)")

var reservedHeaders = map[string]bool{
	"host":              true,
	"content-length":    true,
	"transfer-encoding": true,
	"connection":        true,
}

// IsReservedHeader reports whether a caller-supplied HTTP header name must not
// be forwarded onto outbound requests.
func IsReservedHeader(name string) bool {
	return reservedHeaders[strings.ToLower(strings.TrimSpace(name))]
}

var blockedCIDRs = func() []netip.Prefix {
	raw := []string{
		"0.0.0.0/8",
		"10.0.0.0/8",
		"100.64.0.0/10", // Carrier-grade NAT / Tailscale / internal mesh
		"127.0.0.0/8",
		"169.254.0.0/16", // Cloud metadata (169.254.169.254)
		"172.16.0.0/12",
		"192.0.0.0/24",
		"192.168.0.0/16",
		"198.18.0.0/15",
		"224.0.0.0/4",
		"240.0.0.0/4",
		"::/128",
		"::1/128",
		"fc00::/7",  // IPv6 Unique Local
		"fe80::/10", // IPv6 Link-Local
		"ff00::/8",
	}
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p)
		}
	}
	return out
}()

// IsBlockedIP returns true if `addr` belongs to loopback, link-local, cloud metadata,
// RFC1918 private, multicast, or unspecified address ranges.
func IsBlockedIP(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return true
	}
	for _, p := range blockedCIDRs {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// ValidateExternalEndpoint validates scheme (`http` or `https`), rejects embedded userinfo,
// and resolves/checks host IPs unless `allowPrivate` is explicitly enabled (e.g. trusted internal deploy or unit tests).
func ValidateExternalEndpoint(rawURL string, allowPrivate bool) (string, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return "", errors.New("endpoint URL is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid endpoint URL: %w", err)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return "", errors.New("endpoint URL must use https:// or http://")
	}
	if u.User != nil {
		return "", errors.New("endpoint URL must not embed credentials in userinfo")
	}
	host := u.Hostname()
	if host == "" {
		return "", errors.New("endpoint URL missing host")
	}
	if !allowPrivate {
		lower := strings.ToLower(host)
		if lower == "localhost" || strings.HasSuffix(lower, ".localhost") || strings.HasSuffix(lower, ".internal") {
			return "", fmt.Errorf("%w: host %q is not permitted", ErrSSRFBlocked, host)
		}
		if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
			if IsBlockedIP(ip) {
				return "", fmt.Errorf("%w: IP %s is restricted", ErrSSRFBlocked, ip.String())
			}
		}
	}
	return u.String(), nil
}

// NewSafeHTTPClient builds an `*http.Client` that re-verifies resolved socket IPs at `DialContext` time
// (preventing DNS-rebinding TOCTOU attacks against cloud metadata or internal K8s services)
// and blocks cross-host redirects to private IPs.
func NewSafeHTTPClient(timeout time.Duration, allowPrivate bool) *http.Client {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          64,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if allowPrivate {
				return dialer.DialContext(ctx, network, address)
			}
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("no IP addresses resolved for %q", host)
			}
			for _, ip := range ips {
				if IsBlockedIP(ip) {
					return nil, fmt.Errorf("%w: %s resolved to restricted IP %s", ErrSSRFBlocked, host, ip.String())
				}
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].String(), port))
		},
	}

	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("stopped after 5 redirects")
			}
			_, err := ValidateExternalEndpoint(req.URL.String(), allowPrivate)
			return err
		},
	}
}
