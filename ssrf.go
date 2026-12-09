package wag

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// SafeURLOptions controls SSRF URL and IP validation behavior.
type SafeURLOptions struct {
	// AllowInsecureLocalhost permits http://localhost / http://127.0.0.1 / http://[::1]
	// for local development and automated testing. NEVER enable in production.
	AllowInsecureLocalhost bool
}

var reservedPrefixes = mustParsePrefixes(
	"0.0.0.0/8",       // RFC 1122 "This network"
	"10.0.0.0/8",      // RFC 1918 private
	"100.64.0.0/10",   // RFC 6598 CGNAT
	"127.0.0.0/8",     // RFC 1122 loopback
	"169.254.0.0/16",  // RFC 3927 link-local / cloud metadata (169.254.169.254)
	"172.16.0.0/12",   // RFC 1918 private
	"192.0.0.0/24",    // RFC 6890 IETF protocol assignments
	"192.0.2.0/24",    // RFC 5737 TEST-NET-1
	"192.88.99.0/24",  // RFC 7526 6to4 relay anycast
	"192.168.0.0/16",  // RFC 1918 private
	"198.18.0.0/15",   // RFC 2544 benchmarking
	"198.51.100.0/24", // RFC 5737 TEST-NET-2
	"203.0.113.0/24",  // RFC 5737 TEST-NET-3
	"224.0.0.0/4",     // Multicast
	"240.0.0.0/4",     // Reserved / broadcast
	"::/128",          // Unspecified
	"::1/128",         // Loopback
	"64:ff9b::/96",    // RFC 6052 NAT64 well-known prefix
	"64:ff9b:1::/48",  // RFC 8215 NAT64 local-use
	"100::/64",        // RFC 6666 discard-only
	"2001::/32",       // RFC 4380 Teredo
	"2001:db8::/32",   // RFC 3849 documentation
	"2002::/16",       // RFC 3056 6to4
	"fc00::/7",        // RFC 4193 Unique Local Addresses
	"fe80::/10",       // RFC 4291 Link-local
	"ff00::/8",        // Multicast
)

func mustParsePrefixes(raw ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// IsPrivateOrReservedIP reports whether addr is a loopback, private, link-local,
// cloud-metadata, CGNAT, 6to4, NAT64, Teredo, multicast, or reserved address.
// IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1) are unmapped and evaluated as IPv4.
func IsPrivateOrReservedIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() ||
		addr.IsInterfaceLocalMulticast() {
		return true
	}
	for _, p := range reservedPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// isObfuscatedIPv4Host catches legacy dotted-octal, hex, or integer IPv4 notations
// (such as "0177.0.0.1", "0x7f000001", "2130706433", "127.1") that some resolvers interpret as IPs.
func isObfuscatedIPv4Host(host string) bool {
	if host == "" {
		return false
	}
	labels := strings.Split(host, ".")
	if len(labels) == 0 || len(labels) > 4 {
		return false
	}
	allNumeric := true
	for _, l := range labels {
		if l == "" {
			return false
		}
		if _, err := strconv.ParseUint(l, 0, 64); err != nil {
			allNumeric = false
			break
		}
	}
	return allNumeric
}

func isLocalhostName(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	return h == "localhost" || strings.HasSuffix(h, ".localhost")
}

func isLoopbackLiteral(host string) bool {
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap().IsLoopback()
	}
	return false
}

// ValidateSafeURL checks that raw is a valid HTTPS URL (or allowed localhost URL
// when opts.AllowInsecureLocalhost is true) with no userinfo, fragment, or private/reserved IP literal.
func ValidateSafeURL(raw string, opts SafeURLOptions) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, NewError(ErrSSRFBlocked, "URL must not be empty")
	}

	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, WrapError(ErrSSRFBlocked, "malformed URL", err)
	}
	if u.User != nil {
		return nil, NewError(ErrSSRFBlocked, "URL must not contain userinfo")
	}
	if u.Fragment != "" {
		return nil, NewError(ErrSSRFBlocked, "URL must not contain a fragment")
	}

	host := strings.ToLower(u.Hostname())
	if host == "" {
		return nil, NewError(ErrSSRFBlocked, "URL missing hostname")
	}

	scheme := strings.ToLower(u.Scheme)
	isLocal := isLocalhostName(host) || isLoopbackLiteral(host)

	switch scheme {
	case "https":
		// Allowed; non-local private/reserved IPs are still blocked below.
	case "http":
		if !opts.AllowInsecureLocalhost || !isLocal {
			return nil, NewError(ErrSSRFBlocked, fmt.Sprintf("insecure HTTP scheme blocked for host %q", host))
		}
	default:
		return nil, NewError(ErrSSRFBlocked, fmt.Sprintf("unsupported URL scheme %q", u.Scheme))
	}

	if addr, err := netip.ParseAddr(host); err == nil {
		if IsPrivateOrReservedIP(addr) {
			if !opts.AllowInsecureLocalhost || !addr.Unmap().IsLoopback() {
				return nil, NewError(ErrSSRFBlocked, fmt.Sprintf("private or reserved IP %q is blocked", host))
			}
		}
		return u, nil
	}

	if isObfuscatedIPv4Host(host) {
		return nil, NewError(ErrSSRFBlocked, fmt.Sprintf("obfuscated numeric IP host %q is blocked", host))
	}

	if isLocalhostName(host) && !opts.AllowInsecureLocalhost {
		return nil, NewError(ErrSSRFBlocked, fmt.Sprintf("localhost target %q is blocked", host))
	}

	return u, nil
}

// ValidateIssuerIdentifier verifies that issuer conforms to RFC 8414 §2 and WAG §5.1:
// HTTPS URL (or allowed localhost in dev), no query, no fragment, no userinfo, and SSRF-safe.
func ValidateIssuerIdentifier(issuer string, opts SafeURLOptions) (*url.URL, error) {
	if issuer != strings.TrimSpace(issuer) {
		return nil, NewError(ErrInvalidRequest, "issuer identifier must not contain surrounding whitespace")
	}
	u, err := ValidateSafeURL(issuer, opts)
	if err != nil {
		return nil, err
	}
	if strings.ContainsRune(issuer, '#') {
		return nil, NewError(ErrSSRFBlocked, "issuer identifier must not contain a fragment")
	}
	if u.RawQuery != "" || strings.ContainsRune(issuer, '?') {
		return nil, NewError(ErrInvalidRequest, "issuer identifier must not contain query parameters")
	}
	return u, nil
}

// NormalizeIssuerURL validates an issuer identifier and strips any trailing slashes
// from the path while preserving canonical scheme and lowercase host.
// For issuer identity comparisons, use the original identifier after validation.
func NormalizeIssuerURL(issuer string, opts SafeURLOptions) (string, error) {
	u, err := ValidateIssuerIdentifier(issuer, opts)
	if err != nil {
		return "", err
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = ""
	return u.String(), nil
}

// SafeHTTPClientOptions configures the DNS-pinning, SSRF-hardened HTTP client.
type SafeHTTPClientOptions struct {
	SafeURLOptions
	// Timeout caps end-to-end HTTP requests (default: DefaultFetchTimeout = 5s).
	Timeout time.Duration
	// Resolver overrides net.DefaultResolver for DNS resolution (useful in tests).
	Resolver *net.Resolver
}

// NewSafeHTTPClient builds an *http.Client that defends against SSRF and DNS rebinding:
//   - Validates every resolved IP address before opening a TCP socket and dials the
//     validated IP literal directly (DNS-pinning).
//   - Disables HTTP redirects completely (returns ErrSSRFBlocked).
//   - Enforces TLS 1.2+ (Go 1.27 negotiates TLS 1.3 + X25519MLKEM768 by default).
func NewSafeHTTPClient(opts SafeHTTPClientOptions) *http.Client {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultFetchTimeout
	}
	resolver := opts.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}

	dialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
	}

	transport := &http.Transport{
		Proxy: nil, // Never route outbound discovery/JWKS traffic through ambient untrusted proxies.
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, WrapError(ErrSSRFBlocked, "invalid dial address", err)
			}

			// If host is already an IP literal, validate and dial directly.
			if ipAddr, err := netip.ParseAddr(host); err == nil {
				if IsPrivateOrReservedIP(ipAddr) && (!opts.AllowInsecureLocalhost || !ipAddr.Unmap().IsLoopback()) {
					return nil, NewError(ErrSSRFBlocked, fmt.Sprintf("dial to private/reserved IP %s blocked", ipAddr))
				}
				return dialer.DialContext(ctx, network, net.JoinHostPort(ipAddr.String(), port))
			}

			// Resolve host once, reject if ANY resolved address is private/reserved (anti-DNS-rebinding),
			// then dial the validated literal IP directly.
			ips, err := resolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			if len(ips) == 0 {
				return nil, NewError(ErrDiscoveryFailed, fmt.Sprintf("DNS lookup returned no addresses for %q", host))
			}

			allowed := make([]netip.Addr, 0, len(ips))
			for _, ip := range ips {
				parsed, ok := netip.AddrFromSlice(ip.IP)
				if !ok {
					continue
				}
				parsed = parsed.Unmap()
				if IsPrivateOrReservedIP(parsed) {
					if !opts.AllowInsecureLocalhost || !parsed.IsLoopback() {
						return nil, NewError(ErrSSRFBlocked, fmt.Sprintf("host %q resolved to blocked private/reserved IP %s", host, parsed))
					}
				}
				allowed = append(allowed, parsed)
			}
			if len(allowed) == 0 {
				return nil, NewError(ErrSSRFBlocked, fmt.Sprintf("no allowed IP addresses resolved for %q", host))
			}

			var lastErr error
			for _, targetIP := range allowed {
				conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(targetIP.String(), port))
				if dialErr == nil {
					return conn, nil
				}
				lastErr = dialErr
			}
			return nil, lastErr
		},
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		ExpectContinueTimeout: 1 * time.Second,
	}

	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return NewError(ErrSSRFBlocked, "HTTP redirects are disabled for WAG discovery and JWKS fetches")
		},
	}
}

// readBoundedBody reads at most maxBytes from r, returning ErrResponseTooLarge if exceeded.
func readBoundedBody(r io.Reader, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxResponseBytes
	}
	limited := io.LimitReader(r, maxBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, NewError(ErrResponseTooLarge, fmt.Sprintf("response body exceeded %d byte limit", maxBytes))
	}
	return data, nil
}

// readBoundedJSON reads and unmarshals a bounded HTTP JSON response.
func readBoundedJSON(resp *http.Response, maxBytes int64, dst any, invalidCode ErrorCode) error {
	if resp.ContentLength > maxBytes && maxBytes > 0 {
		return NewError(ErrResponseTooLarge, fmt.Sprintf("response Content-Length %d exceeds %d byte limit", resp.ContentLength, maxBytes))
	}
	data, err := readBoundedBody(resp.Body, maxBytes)
	if err != nil {
		if ve, ok := AsVerificationError(err); ok {
			return ve
		}
		return WrapError(invalidCode, "failed to read HTTP response body", err)
	}
	if err := json.Unmarshal(data, dst); err != nil {
		return WrapError(invalidCode, "failed to decode JSON response body", err)
	}
	return nil
}

func isSSRFError(err error) bool {
	var ve *VerificationError
	return errors.As(err, &ve) && ve.Code == ErrSSRFBlocked
}
