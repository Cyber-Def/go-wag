package wag

import (
	"context"
	"crypto"
	"encoding/json"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// ParsedTokenRequest holds a validated RFC 7523 jwt-bearer token request.
type ParsedTokenRequest struct {
	GrantType       string
	Assertion       string
	Resources       []string
	Resource        string
	RequestedScopes []string
	RawParams       url.Values
}

// ParseTokenRequest parses and validates an application/x-www-form-urlencoded
// RFC 7523 / WAG POST /oauth/token request with bounded body size.
func ParseTokenRequest(r *http.Request, maxBytes int64) (*ParsedTokenRequest, error) {
	if r.Method != http.MethodPost {
		return nil, NewError(ErrInvalidRequest, "token endpoint requires HTTP POST")
	}

	ct := r.Header.Get("Content-Type")
	if ct == "" {
		return nil, NewError(ErrInvalidRequest, "missing Content-Type header (expected application/x-www-form-urlencoded)")
	}
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil || !strings.EqualFold(mediaType, "application/x-www-form-urlencoded") {
		return nil, NewError(ErrInvalidRequest, "Content-Type must be application/x-www-form-urlencoded")
	}

	if maxBytes <= 0 {
		maxBytes = DefaultMaxTokenRequestBytes
	}
	if r.ContentLength > maxBytes {
		return nil, NewError(ErrInvalidRequest, fmt.Sprintf("token request body exceeds %d byte limit", maxBytes))
	}

	rawBody, err := readBoundedBody(r.Body, maxBytes)
	if err != nil {
		if ve, ok := AsVerificationError(err); ok && ve.Code == ErrResponseTooLarge {
			return nil, NewError(ErrInvalidRequest, fmt.Sprintf("token request body exceeds %d byte limit", maxBytes))
		}
		return nil, WrapError(ErrInvalidRequest, "failed to read token request body", err)
	}

	params, err := url.ParseQuery(string(rawBody))
	if err != nil {
		return nil, WrapError(ErrInvalidRequest, "malformed application/x-www-form-urlencoded body", err)
	}

	grantType := strings.TrimSpace(params.Get("grant_type"))
	if grantType == "" {
		return nil, NewError(ErrInvalidRequest, "missing required \"grant_type\" parameter")
	}
	if grantType != GrantTypeJWTBearer {
		return nil, NewError(ErrUnsupportedGrantType, fmt.Sprintf("unsupported grant_type %q (expected %q)", grantType, GrantTypeJWTBearer))
	}

	assertion := strings.TrimSpace(params.Get("assertion"))
	if assertion == "" {
		return nil, NewError(ErrInvalidRequest, "missing required \"assertion\" parameter")
	}

	var resources []string
	for _, res := range params["resource"] {
		trimmed := strings.TrimSpace(res)
		if trimmed == "" {
			continue
		}
		u, err := url.Parse(trimmed)
		if err != nil || !u.IsAbs() || u.Fragment != "" {
			return nil, NewError(ErrInvalidTarget, fmt.Sprintf("invalid RFC 8707 resource URI %q", trimmed))
		}
		resources = append(resources, trimmed)
	}

	var primaryResource string
	if len(resources) > 0 {
		primaryResource = resources[0]
	}

	return &ParsedTokenRequest{
		GrantType:       grantType,
		Assertion:       assertion,
		Resources:       resources,
		Resource:        primaryResource,
		RequestedScopes: parseScopes(params.Get("scope")),
		RawParams:       params,
	}, nil
}

// TokenIssuanceContext carries verified inputs into the Authorization Server's
// policy hook (`Authorize`) and token minting step.
type TokenIssuanceContext struct {
	Assertion      *VerifiedAssertion
	Request        *ParsedTokenRequest
	GrantedScopes  []string
	TargetResource string
}

// AuthorizationDecision allows a policy hook to narrow scopes/audience or stamp
// extra claims onto the minted RFC 9068 access token.
type AuthorizationDecision struct {
	Scopes      []string
	Audience    []string
	ExtraClaims map[string]any
}

// IssuedAccessToken is the OAuth 2.0 JSON token response returned by POST /oauth/token.
// Per WAG §5, refresh_token is intentionally omitted and strictly forbidden.
type IssuedAccessToken struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int64  `json:"expires_in,omitempty"`
	Scope       string `json:"scope,omitempty"`
}

// AccessTokenSignerConfig configures the built-in RFC 9068 `at+jwt` signer
// used by TokenEndpoint (supporting classical and RFC 9964 ML-DSA keys).
type AccessTokenSignerConfig struct {
	Issuer          string
	Signer          crypto.Signer
	PrivateJWK      *JWK
	Algorithm       Algorithm
	KID             string
	Typ             string
	TTL             time.Duration
	DefaultAudience string
	// ClientID defaults to the verified agent's PrincipalKey for client-free WAG exchanges.
	ClientID string

	// IncludeWAGClaims stamps wag_iss, wag_sub, and wag_principal on minted tokens (default: true).
	// Set DisableWAGClaims to true to omit them.
	DisableWAGClaims bool

	// ResolveSubject optionally overrides the minted token's `sub` claim.
	// Defaults to ctx.Assertion.PrincipalKey (WAG §4).
	ResolveSubject func(ctx context.Context, ic *TokenIssuanceContext) (string, error)

	// ResolveActor optionally attaches an RFC 8693 §4.1 `act` delegation claim.
	ResolveActor func(ctx context.Context, ic *TokenIssuanceContext) (*ActorClaim, error)

	// ExtraClaims optionally computes additional claims for the minted token.
	ExtraClaims func(ctx context.Context, ic *TokenIssuanceContext) (map[string]any, error)
}

// TokenEndpointConfig configures an RFC 7523 / WAG Authorization Server token endpoint.
type TokenEndpointConfig struct {
	VerifyWAGOptions

	// JWKSCacheOptions configures the default JWKSCache when VerifyWAGOptions.JWKSCache is nil.
	JWKSCacheOptions JWKSCacheOptions

	// DisableDefaultReplayStore disables automatic MemoryReplayStore installation when ReplayStore is nil.
	// Keep false in production (WAG §6.1 replay defense).
	DisableDefaultReplayStore bool

	// MaxBodyBytes caps POST /oauth/token body size (default 64 KiB).
	MaxBodyBytes int64

	// AllowedResources restricts acceptable RFC 8707 `resource` URIs.
	AllowedResources []string

	// RequireResource rejects token requests omitting the RFC 8707 `resource` parameter with invalid_target.
	RequireResource bool

	// AllowMultipleResources permits multiple `resource` form parameters.
	AllowMultipleResources bool

	// AllowedScopes restricts scopes that this Authorization Server may grant.
	AllowedScopes []string

	// DefaultScopes applies when neither the WAG assertion nor the token request specifies scopes.
	DefaultScopes []string

	// Authorize is an optional local policy hook evaluated after WAG verification.
	// Return a *VerificationError (e.g. ErrInvalidScope / ErrInvalidTarget / ErrInvalidGrant) to deny access.
	Authorize func(ctx context.Context, ic *TokenIssuanceContext) (*AuthorizationDecision, error)

	// AccessTokenSigner configures built-in RFC 9068 `at+jwt` minting.
	AccessTokenSigner *AccessTokenSignerConfig

	// IssueToken overrides built-in signing with custom token issuance logic.
	IssueToken func(ctx context.Context, ic *TokenIssuanceContext) (*IssuedAccessToken, error)
}

// TokenEndpoint handles RFC 7523 Workload Authorization Grant exchanges at POST /oauth/token.
type TokenEndpoint struct {
	cfg         TokenEndpointConfig
	jwksCache   *JWKSCache
	replayStore ReplayStore
}

// NewTokenEndpoint creates a reusable WAG Authorization Server token endpoint
// with shared JWKSCache and bounded default MemoryReplayStore.
func NewTokenEndpoint(cfg TokenEndpointConfig) (*TokenEndpoint, error) {
	if cfg.AccessTokenSigner == nil && cfg.IssueToken == nil {
		return nil, NewError(ErrInvalidRequest, "TokenEndpoint requires either AccessTokenSigner or IssueToken")
	}
	if _, err := normalizeProviders(cfg.VerifyWAGOptions); err != nil {
		return nil, err
	}

	cache := cfg.JWKSCache
	if cache == nil {
		cacheOpts := cfg.JWKSCacheOptions
		if !cacheOpts.AllowInsecureLocalhost {
			cacheOpts.AllowInsecureLocalhost = cfg.AllowInsecureLocalhost
		}
		if cacheOpts.HTTPClient == nil {
			cacheOpts.HTTPClient = cfg.HTTPClient
		}
		if cacheOpts.Now == nil {
			cacheOpts.Now = cfg.Now
		}
		cache = NewJWKSCache(cacheOpts)
	}

	replay := cfg.ReplayStore
	if replay == nil && !cfg.DisableDefaultReplayStore {
		replay = NewMemoryReplayStore(DefaultMaxReplayEntries)
	}

	cfg.JWKSCache = cache
	cfg.ReplayStore = replay

	return &TokenEndpoint{
		cfg:         cfg,
		jwksCache:   cache,
		replayStore: replay,
	}, nil
}

// JWKSCache returns the endpoint's shared JWKS cache.
func (e *TokenEndpoint) JWKSCache() *JWKSCache { return e.jwksCache }

// ReplayStore returns the endpoint's active JTI replay store (may be nil if explicitly disabled).
func (e *TokenEndpoint) ReplayStore() ReplayStore { return e.replayStore }

// ServeHTTP implements http.Handler for POST /oauth/token.
func (e *TokenEndpoint) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	issued, err := e.Exchange(r.Context(), r)
	if err != nil {
		if ve, ok := AsVerificationError(err); ok {
			ve.WriteTokenEndpointError(w)
			return
		}
		WrapError(ErrServerError, "internal authorization server error", err).WriteTokenEndpointError(w)
		return
	}

	if issued.TokenType == "" {
		issued.TokenType = "Bearer"
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(issued)
}

// Exchange processes an RFC 7523 WAG HTTP token request and returns the minted access token response.
func (e *TokenEndpoint) Exchange(ctx context.Context, r *http.Request) (*IssuedAccessToken, error) {
	parsed, err := ParseTokenRequest(r, e.cfg.MaxBodyBytes)
	if err != nil {
		return nil, err
	}

	// Validate RFC 8707 resource parameter constraints before minting.
	if len(parsed.Resources) == 0 && e.cfg.RequireResource {
		return nil, NewError(ErrInvalidTarget, "missing required RFC 8707 \"resource\" parameter")
	}
	if len(parsed.Resources) > 1 && !e.cfg.AllowMultipleResources {
		return nil, NewError(ErrInvalidTarget, "multiple \"resource\" parameters are not permitted")
	}
	if len(e.cfg.AllowedResources) > 0 {
		for _, res := range parsed.Resources {
			if !slices.Contains(e.cfg.AllowedResources, res) {
				return nil, NewError(ErrInvalidTarget, fmt.Sprintf("requested resource %q is not allowed", res))
			}
		}
	}

	// Verify the incoming WAG assertion (signature, claims, tenant isolation, single-use JTI).
	assertion, err := VerifyWAGToken(ctx, parsed.Assertion, e.cfg.VerifyWAGOptions)
	if err != nil {
		return nil, err
	}

	// Compute granted scopes according to request, assertion, and server allowlist.
	grantedScopes, err := resolveGrantedScopes(parsed.RequestedScopes, assertion.Scopes, e.cfg.AllowedScopes, e.cfg.DefaultScopes)
	if err != nil {
		return nil, err
	}

	ic := &TokenIssuanceContext{
		Assertion:      assertion,
		Request:        parsed,
		GrantedScopes:  grantedScopes,
		TargetResource: parsed.Resource,
	}

	var decision *AuthorizationDecision
	if e.cfg.Authorize != nil {
		ic.GrantedScopes = slices.Clone(grantedScopes)
		decision, err = e.cfg.Authorize(ctx, ic)
		if err != nil {
			if _, ok := AsVerificationError(err); ok {
				return nil, err
			}
			return nil, WrapError(ErrInvalidGrant, err.Error(), err)
		}
		if decision != nil && decision.Scopes != nil {
			ic.GrantedScopes = decision.Scopes
		}
		if !HasAllScopes(grantedScopes, ic.GrantedScopes) {
			return nil, NewError(ErrInvalidScope, "Authorize may only narrow granted scopes")
		}
	}

	if e.cfg.IssueToken != nil {
		return e.cfg.IssueToken(ctx, ic)
	}

	return e.mintDefaultAccessToken(ctx, ic, decision)
}

func (e *TokenEndpoint) mintDefaultAccessToken(
	ctx context.Context,
	ic *TokenIssuanceContext,
	decision *AuthorizationDecision,
) (*IssuedAccessToken, error) {
	sc := e.cfg.AccessTokenSigner
	if sc == nil {
		return nil, NewError(ErrServerError, "AccessTokenSigner is not configured")
	}

	scopes := slices.Clone(ic.GrantedScopes)
	clientID := sc.ClientID
	if clientID == "" {
		clientID = ic.Assertion.PrincipalKey
	}

	// Default subject to compound PrincipalKey to uphold WAG §4 across multi-WIdP setups.
	sub := ic.Assertion.PrincipalKey
	if sc.ResolveSubject != nil {
		customSub, err := sc.ResolveSubject(ctx, ic)
		if err != nil {
			return nil, err
		}
		if customSub == "" {
			return nil, NewError(ErrServerError, "ResolveSubject returned empty subject")
		}
		sub = customSub
	}

	var aud []string
	switch {
	case decision != nil && len(decision.Audience) > 0:
		aud = decision.Audience
	case len(ic.Request.Resources) > 0:
		aud = ic.Request.Resources
	case sc.DefaultAudience != "":
		aud = []string{sc.DefaultAudience}
	default:
		return nil, NewError(ErrInvalidTarget, "no target resource or default audience configured for access token")
	}

	ttl := sc.TTL
	if ttl <= 0 {
		ttl = DefaultSignedAccessTokenTTL
	}

	extra := make(map[string]any)
	if !sc.DisableWAGClaims {
		extra["wag_iss"] = ic.Assertion.Issuer
		extra["wag_sub"] = ic.Assertion.Subject
		extra["wag_principal"] = ic.Assertion.PrincipalKey
	}
	if sc.ExtraClaims != nil {
		computed, err := sc.ExtraClaims(ctx, ic)
		if err != nil {
			return nil, err
		}
		for k, v := range computed {
			extra[k] = v
		}
	}
	if decision != nil {
		for k, v := range decision.ExtraClaims {
			extra[k] = v
		}
	}

	var actor *ActorClaim
	if sc.ResolveActor != nil {
		var err error
		actor, err = sc.ResolveActor(ctx, ic)
		if err != nil {
			return nil, err
		}
	}

	jwtStr, err := SignAccessToken(SignAccessTokenOptions{
		Issuer:      sc.Issuer,
		Subject:     sub,
		Audience:    aud,
		Signer:      sc.Signer,
		PrivateJWK:  sc.PrivateJWK,
		Algorithm:   sc.Algorithm,
		KID:         sc.KID,
		Typ:         sc.Typ,
		TTL:         ttl,
		Now:         e.cfg.Now,
		ClientID:    clientID,
		Scopes:      scopes,
		Actor:       actor,
		ExtraClaims: extra,
	})
	if err != nil {
		return nil, err
	}

	return &IssuedAccessToken{
		AccessToken: jwtStr,
		TokenType:   "Bearer",
		ExpiresIn:   int64(ttl.Seconds()),
		Scope:       strings.Join(scopes, " "),
	}, nil
}

func resolveGrantedScopes(requested, asserted, allowed, defaults []string) ([]string, error) {
	if len(requested) == 0 && len(asserted) == 0 {
		requested = defaults
	}
	if len(requested) > 0 {
		for _, s := range requested {
			if len(asserted) > 0 && !slices.Contains(asserted, s) {
				return nil, NewError(ErrInvalidScope, fmt.Sprintf("requested scope %q was not asserted by the Workload Identity Provider", s))
			}
			if len(allowed) > 0 && !slices.Contains(allowed, s) {
				return nil, NewError(ErrInvalidScope, fmt.Sprintf("requested scope %q is not permitted by this authorization server", s))
			}
		}
		return requested, nil
	}

	if len(asserted) > 0 {
		if len(allowed) == 0 {
			return asserted, nil
		}
		// WAG §5.1: AS decides which asserted scopes to grant and MAY grant a subset.
		var narrowed []string
		for _, s := range asserted {
			if slices.Contains(allowed, s) {
				narrowed = append(narrowed, s)
			}
		}
		if len(narrowed) == 0 {
			return nil, NewError(ErrInvalidScope, "none of the asserted scopes are permitted by this authorization server")
		}
		return narrowed, nil
	}

	return nil, nil
}
