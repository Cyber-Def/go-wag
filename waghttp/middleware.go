// Package waghttp provides zero-dependency net/http middleware and OAuth/WAG
// metadata handlers built on github.com/Cyber-Def/go-wag.
package waghttp

import (
	"context"
	"net/http"
	"strings"

	wag "github.com/Cyber-Def/go-wag"
)

type assertionCtxKey struct{}
type accessTokenCtxKey struct{}

// AssertionFromContext retrieves the verified WAG assertion injected by WAGVerifier middleware.
func AssertionFromContext(ctx context.Context) (*wag.VerifiedAssertion, bool) {
	a, ok := ctx.Value(assertionCtxKey{}).(*wag.VerifiedAssertion)
	return a, ok && a != nil
}

// AccessTokenFromContext retrieves the verified RFC 9068 access token injected by AccessTokenVerifier middleware.
func AccessTokenFromContext(ctx context.Context) (*wag.VerifiedAccessToken, bool) {
	t, ok := ctx.Value(accessTokenCtxKey{}).(*wag.VerifiedAccessToken)
	return t, ok && t != nil
}

// ExtractBearerToken extracts a Bearer token from the Authorization header (case-insensitive scheme).
func ExtractBearerToken(r *http.Request) (string, bool) {
	authz := r.Header.Get("Authorization")
	if authz == "" {
		return "", false
	}
	const prefix = "bearer "
	if len(authz) <= len(prefix) || !strings.EqualFold(authz[:len(prefix)], prefix) {
		return "", false
	}
	tok := strings.TrimSpace(authz[len(prefix):])
	if tok == "" {
		return "", false
	}
	return tok, true
}

// WAGVerifierConfig configures direct-bearer WAG verification middleware
// (e.g., Anthropic Claude Tag or direct-bearer API/MCP gateways).
type WAGVerifierConfig struct {
	wag.VerifyWAGOptions

	// JWKSCacheOptions configures the shared JWKSCache created when VerifyWAGOptions.JWKSCache is nil.
	JWKSCacheOptions wag.JWKSCacheOptions

	// DisableDefaultReplayStore disables automatic bounded MemoryReplayStore installation.
	// Only set true if an upstream gateway intentionally caches and replays bearer assertions.
	DisableDefaultReplayStore bool

	// ResourceMetadataURL is advertised in RFC 9728 WWW-Authenticate Bearer challenges on 401/403.
	ResourceMetadataURL string

	// PreserveAuthorizationHeader keeps the Authorization header when forwarding to next.
	// Defaults to false (strips Authorization header so edge assertions never leak upstream).
	PreserveAuthorizationHeader bool

	// OnError optionally intercepts authentication/authorization failures before writing the response.
	// Return true if the hook already wrote the HTTP response.
	OnError func(w http.ResponseWriter, r *http.Request, err *wag.VerificationError) bool
}

// WAGVerifier verifies incoming Authorization: Bearer <wag> requests.
type WAGVerifier struct {
	cfg         WAGVerifierConfig
	jwksCache   *wag.JWKSCache
	replayStore wag.ReplayStore
}

// NewWAGVerifier creates a reusable direct-bearer WAG verifier with shared JWKSCache
// and bounded MemoryReplayStore by default.
func NewWAGVerifier(cfg WAGVerifierConfig) (*WAGVerifier, error) {
	if len(cfg.ExpectedAudience) == 0 {
		return nil, wag.NewError(wag.ErrInvalidRequest, "ExpectedAudience is required for WAGVerifier")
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
		cache = wag.NewJWKSCache(cacheOpts)
	}

	replay := cfg.ReplayStore
	if replay == nil && !cfg.DisableDefaultReplayStore {
		replay = wag.NewMemoryReplayStore(wag.DefaultMaxReplayEntries)
	}

	cfg.JWKSCache = cache
	cfg.ReplayStore = replay

	return &WAGVerifier{
		cfg:         cfg,
		jwksCache:   cache,
		replayStore: replay,
	}, nil
}

// JWKSCache returns the verifier's shared JWKS cache.
func (v *WAGVerifier) JWKSCache() *wag.JWKSCache { return v.jwksCache }

// ReplayStore returns the verifier's active JTI replay store.
func (v *WAGVerifier) ReplayStore() wag.ReplayStore { return v.replayStore }

// VerifyRequest extracts and verifies the Bearer WAG assertion from r.
func (v *WAGVerifier) VerifyRequest(r *http.Request, extraRequiredScopes ...string) (*wag.VerifiedAssertion, error) {
	token, ok := ExtractBearerToken(r)
	if !ok {
		return nil, wag.NewError(wag.ErrInvalidToken, "missing or malformed Authorization Bearer token")
	}
	opts := v.cfg.VerifyWAGOptions
	if len(extraRequiredScopes) > 0 {
		combined := make([]string, 0, len(opts.RequiredScopes)+len(extraRequiredScopes))
		combined = append(combined, opts.RequiredScopes...)
		combined = append(combined, extraRequiredScopes...)
		opts.RequiredScopes = combined
	}
	return wag.VerifyWAGToken(r.Context(), token, opts)
}

// Middleware wraps next with direct-bearer WAG verification.
// On success, the verified *wag.VerifiedAssertion is stored in the request context
// (retrievable via AssertionFromContext) and Authorization is stripped unless
// PreserveAuthorizationHeader is true.
func (v *WAGVerifier) Middleware(next http.Handler, extraRequiredScopes ...string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assertion, err := v.VerifyRequest(r, extraRequiredScopes...)
		if err != nil {
			ve, ok := wag.AsVerificationError(err)
			if !ok {
				ve = wag.WrapError(wag.ErrInvalidToken, "WAG verification failed", err)
			}
			if v.cfg.OnError != nil && v.cfg.OnError(w, r, ve) {
				return
			}
			ve.WriteBearerError(w, v.cfg.ResourceMetadataURL)
			return
		}

		ctx := context.WithValue(r.Context(), assertionCtxKey{}, assertion)
		r2 := r.Clone(ctx)
		if !v.cfg.PreserveAuthorizationHeader {
			r2.Header.Del("Authorization")
		}
		next.ServeHTTP(w, r2)
	})
}

// AccessTokenVerifierConfig configures RFC 9068 `at+jwt` access token middleware
// for protected resources and MCP servers in two-step OAuth WAG deployments.
type AccessTokenVerifierConfig struct {
	wag.VerifyAccessTokenOptions

	// JWKSCacheOptions configures the shared JWKSCache created when VerifyAccessTokenOptions.JWKSCache is nil.
	JWKSCacheOptions wag.JWKSCacheOptions

	// ResourceMetadataURL is advertised in RFC 9728 WWW-Authenticate Bearer challenges on 401/403.
	ResourceMetadataURL string

	// PreserveAuthorizationHeader keeps the Authorization header when forwarding to next.
	// Defaults to false (strips Authorization header before forwarding upstream).
	PreserveAuthorizationHeader bool

	// OnError optionally intercepts verification failures before writing the response.
	// Return true if the hook already wrote the HTTP response.
	OnError func(w http.ResponseWriter, r *http.Request, err *wag.VerificationError) bool
}

// AccessTokenVerifier verifies incoming Authorization: Bearer <at+jwt> requests.
type AccessTokenVerifier struct {
	cfg       AccessTokenVerifierConfig
	jwksCache *wag.JWKSCache
}

// NewAccessTokenVerifier creates a reusable RFC 9068 `at+jwt` verifier with shared JWKSCache.
func NewAccessTokenVerifier(cfg AccessTokenVerifierConfig) (*AccessTokenVerifier, error) {
	if len(cfg.ExpectedIssuers) == 0 {
		return nil, wag.NewError(wag.ErrInvalidRequest, "ExpectedIssuers is required for AccessTokenVerifier")
	}
	if len(cfg.ExpectedAudience) == 0 {
		return nil, wag.NewError(wag.ErrInvalidRequest, "ExpectedAudience is required for AccessTokenVerifier")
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
		cache = wag.NewJWKSCache(cacheOpts)
	}
	cfg.JWKSCache = cache

	return &AccessTokenVerifier{
		cfg:       cfg,
		jwksCache: cache,
	}, nil
}

// JWKSCache returns the verifier's shared JWKS cache.
func (v *AccessTokenVerifier) JWKSCache() *wag.JWKSCache { return v.jwksCache }

// VerifyRequest extracts and verifies the Bearer RFC 9068 access token from r.
func (v *AccessTokenVerifier) VerifyRequest(r *http.Request, extraRequiredScopes ...string) (*wag.VerifiedAccessToken, error) {
	token, ok := ExtractBearerToken(r)
	if !ok {
		return nil, wag.NewError(wag.ErrInvalidToken, "missing or malformed Authorization Bearer token")
	}
	opts := v.cfg.VerifyAccessTokenOptions
	if len(extraRequiredScopes) > 0 {
		combined := make([]string, 0, len(opts.RequiredScopes)+len(extraRequiredScopes))
		combined = append(combined, opts.RequiredScopes...)
		combined = append(combined, extraRequiredScopes...)
		opts.RequiredScopes = combined
	}
	return wag.VerifyAccessToken(r.Context(), token, opts)
}

// Middleware wraps next with RFC 9068 `at+jwt` access token verification.
func (v *AccessTokenVerifier) Middleware(next http.Handler, extraRequiredScopes ...string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		at, err := v.VerifyRequest(r, extraRequiredScopes...)
		if err != nil {
			ve, ok := wag.AsVerificationError(err)
			if !ok {
				ve = wag.WrapError(wag.ErrInvalidToken, "access token verification failed", err)
			}
			if v.cfg.OnError != nil && v.cfg.OnError(w, r, ve) {
				return
			}
			ve.WriteBearerError(w, v.cfg.ResourceMetadataURL)
			return
		}

		ctx := context.WithValue(r.Context(), accessTokenCtxKey{}, at)
		r2 := r.Clone(ctx)
		if !v.cfg.PreserveAuthorizationHeader {
			r2.Header.Del("Authorization")
		}
		next.ServeHTTP(w, r2)
	})
}
