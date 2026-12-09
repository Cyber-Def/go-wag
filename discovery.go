package wag

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// ASMetadata represents OAuth 2.0 Authorization Server Metadata (RFC 8414)
// advertising Workload Authorization Grant support (WAG §8).
type ASMetadata struct {
	Issuer                              string      `json:"issuer"`
	TokenEndpoint                       string      `json:"token_endpoint,omitempty"`
	JWKSURI                             string      `json:"jwks_uri,omitempty"`
	GrantTypesSupported                 []string    `json:"grant_types_supported,omitempty"`
	AuthorizationGrantProfilesSupported []string    `json:"authorization_grant_profiles_supported,omitempty"`
	ResponseTypesSupported              []string    `json:"response_types_supported"`
	TokenEndpointAuthMethodsSupported   []string    `json:"token_endpoint_auth_methods_supported,omitempty"`
	TokenEndpointAuthSigningAlgValues   []Algorithm `json:"token_endpoint_auth_signing_alg_values_supported,omitempty"`
	ScopesSupported                     []string    `json:"scopes_supported,omitempty"`
	ResourceIndicatorsSupported         bool        `json:"resource_indicators_supported,omitempty"`
}

// BuildASMetadata constructs a WAG-compliant RFC 8414 Authorization Server Metadata document.
// Per WAG §8, authorization_grant_profiles_supported includes "urn:ietf:params:oauth:grant-profile:wag"
// and grant_types_supported includes "urn:ietf:params:oauth:grant-type:jwt-bearer".
func BuildASMetadata(issuer, tokenEndpoint, jwksURI string, scopes []string, algs []Algorithm) ASMetadata {
	if len(algs) == 0 {
		algs = SupportedAlgorithms()
	}
	return ASMetadata{
		Issuer:                              issuer,
		TokenEndpoint:                       tokenEndpoint,
		JWKSURI:                             jwksURI,
		GrantTypesSupported:                 []string{GrantTypeJWTBearer},
		AuthorizationGrantProfilesSupported: []string{GrantProfileWAG},
		ResponseTypesSupported:              []string{},
		TokenEndpointAuthMethodsSupported:   []string{"none"},
		TokenEndpointAuthSigningAlgValues:   algs,
		ScopesSupported:                     scopes,
		ResourceIndicatorsSupported:         true,
	}
}

// ProtectedResourceMetadata represents RFC 9728 OAuth 2.0 Protected Resource Metadata.
type ProtectedResourceMetadata struct {
	Resource                            string   `json:"resource"`
	AuthorizationServers                []string `json:"authorization_servers,omitempty"`
	JWKSURI                             string   `json:"jwks_uri,omitempty"`
	ScopesSupported                     []string `json:"scopes_supported,omitempty"`
	BearerMethodsSupported              []string `json:"bearer_methods_supported,omitempty"`
	ResourceSigningAlgValuesSupported   []string `json:"resource_signing_alg_values_supported,omitempty"`
	ResourceDocumentation               string   `json:"resource_documentation,omitempty"`
	AuthorizationGrantProfilesSupported []string `json:"authorization_grant_profiles_supported,omitempty"`
}

// BuildProtectedResourceMetadata builds a conformant RFC 9728 metadata document
// for /.well-known/oauth-protected-resource.
func BuildProtectedResourceMetadata(resource string, authorizationServers []string, scopes []string) ProtectedResourceMetadata {
	return ProtectedResourceMetadata{
		Resource:                            resource,
		AuthorizationServers:                authorizationServers,
		ScopesSupported:                     scopes,
		BearerMethodsSupported:              []string{"header"},
		AuthorizationGrantProfilesSupported: []string{GrantProfileWAG},
	}
}

// DiscoveryOptions configures RFC 8414 / OIDC / RFC 9728 metadata discovery calls.
type DiscoveryOptions struct {
	SafeURLOptions
	HTTPClient *http.Client
	Timeout    time.Duration
	MaxBytes   int64
}

// DiscoverIssuerResult contains verified metadata discovered for a WAG issuer.
type DiscoverIssuerResult struct {
	Issuer        string
	JWKSURI       string
	TokenEndpoint string
	DiscoveryURL  string
	Metadata      ASMetadata
}

// DiscoverProtectedResourceResult contains verified RFC 9728 metadata for a protected resource.
type DiscoverProtectedResourceResult struct {
	Resource    string
	MetadataURL string
	Metadata    ProtectedResourceMetadata
}

// BuildDiscoveryURLs returns the ordered, deduplicated metadata URLs for issuerURL:
//  1. RFC 8414 path-insertion: {origin}/.well-known/oauth-authorization-server{path}
//  2. RFC 8414 path-appended:  {issuer}/.well-known/oauth-authorization-server
//  3. OIDC Discovery:          {issuer}/.well-known/openid-configuration
func BuildDiscoveryURLs(issuerURL string, opts SafeURLOptions) ([]string, error) {
	u, err := ValidateIssuerIdentifier(issuerURL, opts)
	if err != nil {
		return nil, err
	}
	origin := u.Scheme + "://" + u.Host
	p := strings.TrimSuffix(u.EscapedPath(), "/")

	candidates := []string{
		origin + "/.well-known/oauth-authorization-server" + p,
		origin + p + "/.well-known/oauth-authorization-server",
		origin + p + "/.well-known/openid-configuration",
	}

	seen := make(map[string]struct{}, len(candidates))
	out := make([]string, 0, len(candidates))
	for _, c := range candidates {
		if _, dup := seen[c]; !dup {
			seen[c] = struct{}{}
			out = append(out, c)
		}
	}
	return out, nil
}

// DiscoverIssuer fetches and validates RFC 8414 / OIDC issuer metadata.
// Enforces SSRF protection, exact RFC 8414 §3.3 metadata.issuer match, and bounded response size.
func DiscoverIssuer(ctx context.Context, issuerURL string, opts DiscoveryOptions) (*DiscoverIssuerResult, error) {
	candidates, err := BuildDiscoveryURLs(issuerURL, opts.SafeURLOptions)
	if err != nil {
		return nil, err
	}

	client := opts.HTTPClient
	if client == nil {
		client = NewSafeHTTPClient(SafeHTTPClientOptions{
			SafeURLOptions: opts.SafeURLOptions,
			Timeout:        opts.Timeout,
		})
	}
	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxResponseBytes
	}

	lastErr := "no discovery endpoint returned valid metadata"
	for _, discURL := range candidates {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, discURL, nil)
		if err != nil {
			lastErr = err.Error()
			continue
		}
		req.Header.Set("Accept", "application/json")

		resp, err := client.Do(req)
		if err != nil {
			if isSSRFError(err) {
				return nil, err
			}
			lastErr = err.Error()
			continue
		}

		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			_ = resp.Body.Close()
			lastErr = fmt.Sprintf("HTTP %d from %s", resp.StatusCode, discURL)
			continue
		}

		var meta ASMetadata
		decErr := readBoundedJSON(resp, maxBytes, &meta, ErrDiscoveryFailed)
		_ = resp.Body.Close()
		if decErr != nil {
			if ve, ok := AsVerificationError(decErr); ok && ve.Code == ErrResponseTooLarge {
				return nil, ve
			}
			lastErr = decErr.Error()
			continue
		}

		if meta.Issuer == "" {
			lastErr = fmt.Sprintf("discovery metadata at %s missing issuer", discURL)
			continue
		}
		// RFC 8414 §3.3 & WAG §6.1: metadata issuer MUST match the registered issuer identifier identically.
		if meta.Issuer != issuerURL {
			return nil, NewError(ErrIssuerMetadataMismatch, fmt.Sprintf("discovered issuer %q does not match expected %q", meta.Issuer, issuerURL))
		}

		if meta.JWKSURI != "" {
			if _, err := ValidateSafeURL(meta.JWKSURI, opts.SafeURLOptions); err != nil {
				return nil, err
			}
		}
		if meta.TokenEndpoint != "" {
			if _, err := ValidateSafeURL(meta.TokenEndpoint, opts.SafeURLOptions); err != nil {
				return nil, err
			}
		}

		return &DiscoverIssuerResult{
			Issuer:        issuerURL,
			JWKSURI:       meta.JWKSURI,
			TokenEndpoint: meta.TokenEndpoint,
			DiscoveryURL:  discURL,
			Metadata:      meta,
		}, nil
	}

	return nil, NewError(ErrDiscoveryFailed, fmt.Sprintf("failed to discover issuer %q: %s", issuerURL, lastErr))
}

// DiscoverProtectedResource fetches and validates RFC 9728 Protected Resource Metadata.
func DiscoverProtectedResource(ctx context.Context, resourceURL string, opts DiscoveryOptions) (*DiscoverProtectedResourceResult, error) {
	u, err := ValidateSafeURL(resourceURL, opts.SafeURLOptions)
	if err != nil {
		return nil, err
	}
	origin := strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
	p := strings.TrimRight(u.Path, "/")
	if p == "/" {
		p = ""
	}
	canonicalResource := origin + p

	candidates := []string{
		origin + "/.well-known/oauth-protected-resource" + p,
	}
	if p != "" {
		candidates = append(candidates, origin+"/.well-known/oauth-protected-resource")
	}

	client := opts.HTTPClient
	if client == nil {
		client = NewSafeHTTPClient(SafeHTTPClientOptions{
			SafeURLOptions: opts.SafeURLOptions,
			Timeout:        opts.Timeout,
		})
	}
	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxResponseBytes
	}

	lastErr := "no protected resource metadata endpoint responded"
	for _, metaURL := range candidates {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, metaURL, nil)
		if err != nil {
			lastErr = err.Error()
			continue
		}
		req.Header.Set("Accept", "application/json")

		resp, err := client.Do(req)
		if err != nil {
			if isSSRFError(err) {
				return nil, err
			}
			lastErr = err.Error()
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			_ = resp.Body.Close()
			lastErr = fmt.Sprintf("HTTP %d from %s", resp.StatusCode, metaURL)
			continue
		}

		var meta ProtectedResourceMetadata
		decErr := readBoundedJSON(resp, maxBytes, &meta, ErrDiscoveryFailed)
		_ = resp.Body.Close()
		if decErr != nil {
			if ve, ok := AsVerificationError(decErr); ok && ve.Code == ErrResponseTooLarge {
				return nil, ve
			}
			lastErr = decErr.Error()
			continue
		}

		if meta.Resource == "" {
			lastErr = fmt.Sprintf("protected resource metadata at %s missing resource field", metaURL)
			continue
		}
		if strings.TrimRight(meta.Resource, "/") != canonicalResource {
			return nil, NewError(ErrIssuerMetadataMismatch, fmt.Sprintf("protected resource metadata %q does not match %q", meta.Resource, resourceURL))
		}
		for _, as := range meta.AuthorizationServers {
			if _, err := ValidateIssuerIdentifier(as, opts.SafeURLOptions); err != nil {
				return nil, err
			}
		}

		return &DiscoverProtectedResourceResult{
			Resource:    meta.Resource,
			MetadataURL: metaURL,
			Metadata:    meta,
		}, nil
	}

	return nil, NewError(ErrDiscoveryFailed, fmt.Sprintf("failed to discover protected resource %q: %s", resourceURL, lastErr))
}

// JWKSCacheOptions configures a thread-safe, single-flight JWKS cache.
type JWKSCacheOptions struct {
	SafeURLOptions
	HTTPClient      *http.Client
	Timeout         time.Duration
	TTL             time.Duration
	KidMissCooldown time.Duration
	MaxBytes        int64
	MaxEntries      int
	Now             func() time.Time
}

type jwksCacheEntry struct {
	jwks               JWKS
	jwksURI            string
	fetchedAt          time.Time
	expiresAt          time.Time
	lastForceRefreshAt time.Time
}

type jwksInFlight struct {
	done chan struct{}
	jwks JWKS
	err  error
}

// JWKSCache caches discovered and fetched JWKS documents with TTL expiry,
// single-flight request coalescing, SSRF protection, and kid-miss refresh cooldown.
type JWKSCache struct {
	opts       JWKSCacheOptions
	httpClient *http.Client
	now        func() time.Time

	mu       sync.Mutex
	entries  map[string]*jwksCacheEntry
	inFlight map[string]*jwksInFlight
}

// NewJWKSCache creates a JWKSCache with hardened defaults.
func NewJWKSCache(opts JWKSCacheOptions) *JWKSCache {
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultFetchTimeout
	}
	if opts.TTL <= 0 {
		opts.TTL = DefaultJWKSTTL
	}
	if opts.KidMissCooldown <= 0 {
		opts.KidMissCooldown = DefaultJWKSKidMissCooldown
	}
	if opts.MaxBytes <= 0 {
		opts.MaxBytes = DefaultMaxResponseBytes
	}
	if opts.MaxEntries <= 0 {
		opts.MaxEntries = 256
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	client := opts.HTTPClient
	if client == nil {
		client = NewSafeHTTPClient(SafeHTTPClientOptions{
			SafeURLOptions: opts.SafeURLOptions,
			Timeout:        opts.Timeout,
		})
	}
	return &JWKSCache{
		opts:       opts,
		httpClient: client,
		now:        nowFn,
		entries:    make(map[string]*jwksCacheEntry),
		inFlight:   make(map[string]*jwksInFlight),
	}
}

// GetJWKS returns the cached or freshly fetched JWKS for issuer / explicitJWKSURI.
// When forceRefresh is true (e.g. on an unknown kid), a refresh is performed only if
// KidMissCooldown has elapsed since the previous forced refresh attempt.
func (c *JWKSCache) GetJWKS(ctx context.Context, issuer, explicitJWKSURI string, forceRefresh bool) (JWKS, error) {
	cacheKey := issuer + "\x00" + explicitJWKSURI
	now := c.now()

	c.mu.Lock()
	entry := c.entries[cacheKey]
	if !forceRefresh && entry != nil && now.Before(entry.expiresAt) {
		jwks := entry.jwks
		c.mu.Unlock()
		return jwks, nil
	}

	if call, ok := c.inFlight[cacheKey]; ok {
		c.mu.Unlock()
		select {
		case <-call.done:
			return call.jwks, call.err
		case <-ctx.Done():
			return JWKS{}, WrapError(ErrJWKSUnavailable, "context cancelled while waiting for JWKS fetch", ctx.Err())
		}
	}

	if forceRefresh && entry != nil && !entry.lastForceRefreshAt.IsZero() && now.Sub(entry.lastForceRefreshAt) < c.opts.KidMissCooldown {
		jwks, expiresAt := entry.jwks, entry.expiresAt
		c.mu.Unlock()
		if now.Before(expiresAt) {
			return jwks, nil
		}
		return JWKS{}, NewError(ErrJWKSUnavailable, "forced JWKS refresh is in cooldown")
	}

	if entry == nil {
		entry = &jwksCacheEntry{}
	}
	if forceRefresh {
		entry.lastForceRefreshAt = now
	}
	call := &jwksInFlight{done: make(chan struct{})}
	c.inFlight[cacheKey] = call
	c.mu.Unlock()

	jwks, resolvedURI, err := c.fetchJWKS(ctx, issuer, explicitJWKSURI)

	c.mu.Lock()
	delete(c.inFlight, cacheKey)
	if err == nil {
		entry.jwks = jwks
		entry.jwksURI = resolvedURI
		entry.fetchedAt = now
		entry.expiresAt = now.Add(c.opts.TTL)
	}
	if err == nil || forceRefresh {
		// Bound cache growth by evicting expired or oldest entry if at capacity.
		if _, exists := c.entries[cacheKey]; !exists && len(c.entries) >= c.opts.MaxEntries {
			c.evictOneLocked(now)
		}
		c.entries[cacheKey] = entry
	}
	call.jwks = jwks
	call.err = err
	close(call.done)
	c.mu.Unlock()

	return jwks, err
}

func (c *JWKSCache) evictOneLocked(now time.Time) {
	var oldestKey string
	var oldestTime time.Time
	for k, e := range c.entries {
		if !now.Before(e.expiresAt) {
			delete(c.entries, k)
			return
		}
		if oldestKey == "" || e.fetchedAt.Before(oldestTime) {
			oldestKey = k
			oldestTime = e.fetchedAt
		}
	}
	if oldestKey != "" {
		delete(c.entries, oldestKey)
	}
}

func (c *JWKSCache) fetchJWKS(ctx context.Context, issuer, explicitJWKSURI string) (JWKS, string, error) {
	jwksURI := strings.TrimSpace(explicitJWKSURI)
	if jwksURI == "" {
		disc, err := DiscoverIssuer(ctx, issuer, DiscoveryOptions{
			SafeURLOptions: c.opts.SafeURLOptions,
			HTTPClient:     c.httpClient,
			Timeout:        c.opts.Timeout,
			MaxBytes:       c.opts.MaxBytes,
		})
		if err != nil {
			return JWKS{}, "", err
		}
		if disc.JWKSURI == "" {
			return JWKS{}, "", NewError(ErrJWKSUnavailable, fmt.Sprintf("issuer %q discovery metadata missing jwks_uri", issuer))
		}
		jwksURI = disc.JWKSURI
	} else {
		if _, err := ValidateSafeURL(jwksURI, c.opts.SafeURLOptions); err != nil {
			return JWKS{}, "", err
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return JWKS{}, "", WrapError(ErrJWKSUnavailable, "failed to construct JWKS request", err)
	}
	req.Header.Set("Accept", "application/jwk-set+json, application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		if isSSRFError(err) {
			return JWKS{}, "", err
		}
		return JWKS{}, "", WrapError(ErrJWKSUnavailable, fmt.Sprintf("failed to fetch JWKS from %q", jwksURI), err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return JWKS{}, "", NewError(ErrJWKSUnavailable, fmt.Sprintf("JWKS endpoint %q returned HTTP %d", jwksURI, resp.StatusCode))
	}

	if resp.ContentLength > c.opts.MaxBytes {
		return JWKS{}, "", NewError(ErrResponseTooLarge, fmt.Sprintf("JWKS response Content-Length %d exceeds %d byte limit", resp.ContentLength, c.opts.MaxBytes))
	}
	data, err := readBoundedBody(resp.Body, c.opts.MaxBytes)
	if err != nil {
		if ve, ok := AsVerificationError(err); ok {
			return JWKS{}, "", ve
		}
		return JWKS{}, "", WrapError(ErrJWKSUnavailable, "failed to read JWKS response body", err)
	}

	parsed, err := ParseJWKS(data)
	if err != nil {
		return JWKS{}, "", err
	}
	return parsed, jwksURI, nil
}
