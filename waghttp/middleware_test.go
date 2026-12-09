package waghttp_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	wag "github.com/Cyber-Def/go-wag"
	"github.com/Cyber-Def/go-wag/waghttp"
)

func TestDirectBearerWAGMiddleware(t *testing.T) {
	kp, err := wag.GenerateKeyPair(wag.AlgMLDSA65)
	if err != nil {
		t.Fatal(err)
	}

	verifier, err := waghttp.NewWAGVerifier(waghttp.WAGVerifierConfig{
		VerifyWAGOptions: wag.VerifyWAGOptions{
			ExpectedIssuer:   "https://identity.anthropic.com/agents",
			ExpectedAudience: []string{"https://api.example.com"},
			TenantClaimName:  "tenant",
			TenantClaimValue: "org_01TEST",
			Profile:          wag.ProfileClaudeTag,
			JWKS:             &wag.JWKS{Keys: []wag.JWK{kp.PublicJWK}},
		},
		ResourceMetadataURL: "https://api.example.com/.well-known/oauth-protected-resource",
	})
	if err != nil {
		t.Fatal(err)
	}

	protected := verifier.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a, ok := waghttp.AssertionFromContext(r.Context())
		if !ok {
			t.Fatal("missing assertion in context")
		}
		if r.Header.Get("Authorization") != "" {
			t.Fatalf("Authorization header was not stripped before upstream")
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"principal": a.PrincipalKey,
			"pqc":       a.IsPQC,
		})
	}), "tools:read")

	// 1. Missing Bearer token -> 401 + RFC 9728 WWW-Authenticate
	rec := httptest.NewRecorder()
	protected.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/mcp", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
	if !strings.Contains(rec.Header().Get("WWW-Authenticate"), `resource_metadata="https://api.example.com/.well-known/oauth-protected-resource"`) {
		t.Fatalf("missing resource_metadata in WWW-Authenticate: %q", rec.Header().Get("WWW-Authenticate"))
	}

	// 2. Valid ML-DSA-65 token without required scope -> 403 insufficient_scope
	noScopeTok, _ := wag.SignWAGToken(wag.SignWAGOptions{
		Issuer:      "https://identity.anthropic.com/agents",
		Subject:     "agent/1",
		Audience:    "https://api.example.com",
		Signer:      kp.PrivateKey,
		Algorithm:   wag.AlgMLDSA65,
		KID:         kp.KID,
		Scopes:      []string{"other:scope"},
		ExtraClaims: map[string]any{"tenant": "org_01TEST"},
	})
	req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+noScopeTok)
	rec = httptest.NewRecorder()
	protected.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 insufficient_scope, got %d", rec.Code)
	}

	// 3. Valid ML-DSA-65 token with required scope -> 200 OK
	validTok, _ := wag.SignWAGToken(wag.SignWAGOptions{
		Issuer:      "https://identity.anthropic.com/agents",
		Subject:     "agent/1",
		Audience:    "https://api.example.com",
		Signer:      kp.PrivateKey,
		Algorithm:   wag.AlgMLDSA65,
		KID:         kp.KID,
		Scopes:      []string{"tools:read"},
		ExtraClaims: map[string]any{"tenant": "org_01TEST"},
	})
	req = httptest.NewRequest(http.MethodGet, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+validTok)
	rec = httptest.NewRecorder()
	protected.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d: %s", rec.Code, rec.Body.String())
	}

	// 4. Replaying same assertion -> 401 invalid_token (default MemoryReplayStore active!)
	req = httptest.NewRequest(http.MethodGet, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+validTok)
	rec = httptest.NewRecorder()
	protected.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on replayed WAG assertion, got %d", rec.Code)
	}
}

func TestFullTwoStepOAuthDiscoveryAndPQCResourceE2E(t *testing.T) {
	ctx := context.Background()
	widpKP, err := wag.GenerateKeyPair(wag.AlgES256)
	if err != nil {
		t.Fatal(err)
	}
	asKP, err := wag.GenerateKeyPair(wag.AlgMLDSA87)
	if err != nil {
		t.Fatal(err)
	}

	var rootMux http.ServeMux
	ts := httptest.NewServer(&rootMux)
	defer ts.Close()

	resourceURL := ts.URL + "/mcp"

	asMux, _, err := waghttp.NewAuthorizationServerMux(waghttp.AuthorizationServerMuxConfig{
		TokenConfig: wag.TokenEndpointConfig{
			VerifyWAGOptions: wag.VerifyWAGOptions{
				SafeURLOptions:   wag.SafeURLOptions{AllowInsecureLocalhost: true},
				ExpectedAudience: []string{ts.URL},
				Providers: []wag.ProviderRegistration{
					{
						ID:     "widp-1",
						Issuer: "https://widp.example.com",
						JWKS:   &wag.JWKS{Keys: []wag.JWK{widpKP.PublicJWK}},
					},
				},
			},
			RequireResource:  true,
			AllowedResources: []string{resourceURL},
			AllowedScopes:    []string{"mcp:tools"},
			AccessTokenSigner: &wag.AccessTokenSignerConfig{
				Issuer:    ts.URL,
				Signer:    asKP.PrivateKey,
				Algorithm: wag.AlgMLDSA87,
				KID:       asKP.KID,
				TTL:       2 * time.Minute,
			},
		},
		Metadata: wag.BuildASMetadata(ts.URL, ts.URL+"/oauth/token", ts.URL+"/.well-known/jwks.json",
			[]string{"mcp:tools"}, wag.SupportedAlgorithms()),
		PublicJWKS: wag.JWKS{Keys: []wag.JWK{asKP.PublicJWK}},
	})
	if err != nil {
		t.Fatal(err)
	}

	atVerifier, err := waghttp.NewAccessTokenVerifier(waghttp.AccessTokenVerifierConfig{
		VerifyAccessTokenOptions: wag.VerifyAccessTokenOptions{
			SafeURLOptions:   wag.SafeURLOptions{AllowInsecureLocalhost: true},
			ExpectedIssuers:  []string{ts.URL},
			ExpectedAudience: []string{resourceURL},
			PQCOnly:          true, // Discover AS JWKS over HTTP and verify ML-DSA-87!
			RequiredScopes:   []string{"mcp:tools"},
		},
		ResourceMetadataURL: ts.URL + "/.well-known/oauth-protected-resource",
	})
	if err != nil {
		t.Fatal(err)
	}

	rootMux.Handle("/.well-known/oauth-protected-resource", waghttp.ProtectedResourceHandler(
		wag.BuildProtectedResourceMetadata(resourceURL, []string{ts.URL}, []string{"mcp:tools"}),
	))
	rootMux.Handle("/.well-known/oauth-authorization-server", asMux)
	rootMux.Handle("/.well-known/jwks.json", asMux)
	rootMux.Handle("/oauth/token", asMux)
	rootMux.Handle("/mcp", atVerifier.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		at, ok := waghttp.AccessTokenFromContext(r.Context())
		if !ok {
			t.Fatal("missing access token in context")
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"sub": at.Subject,
			"alg": at.Algorithm,
			"pqc": at.IsPQC,
		})
	})))

	// Agent flow: Discover PRM -> Discover AS -> Exchange WAG -> Call /mcp (verifier discovers AS ML-DSA-87 JWKS!)
	prm, err := wag.DiscoverProtectedResource(ctx, resourceURL, wag.DiscoveryOptions{
		SafeURLOptions: wag.SafeURLOptions{AllowInsecureLocalhost: true},
	})
	if err != nil {
		t.Fatalf("DiscoverProtectedResource failed: %v", err)
	}
	asMeta, err := wag.DiscoverIssuer(ctx, prm.Metadata.AuthorizationServers[0], wag.DiscoveryOptions{
		SafeURLOptions: wag.SafeURLOptions{AllowInsecureLocalhost: true},
	})
	if err != nil {
		t.Fatalf("DiscoverIssuer failed: %v", err)
	}

	assertion, err := wag.SignWAGToken(wag.SignWAGOptions{
		Issuer:    "https://widp.example.com",
		Subject:   "agent/ml-dsa-87",
		Audience:  asMeta.Issuer,
		Signer:    widpKP.PrivateKey,
		Algorithm: wag.AlgES256,
		KID:       widpKP.KID,
		Scopes:    []string{"mcp:tools"},
	})
	if err != nil {
		t.Fatal(err)
	}

	tokResp, err := wag.ExchangeWAGGrant(ctx, wag.ExchangeWAGGrantOptions{
		SafeURLOptions: wag.SafeURLOptions{AllowInsecureLocalhost: true},
		TokenEndpoint:  asMeta.TokenEndpoint,
		Assertion:      assertion,
		Resource:       prm.Resource,
		Scopes:         []string{"mcp:tools"},
	})
	if err != nil {
		t.Fatalf("ExchangeWAGGrant failed: %v", err)
	}

	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, resourceURL, nil)
	req.Header.Set("Authorization", "Bearer "+tokResp.AccessToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected HTTP 200 from /mcp, got %d", resp.StatusCode)
	}
	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body["alg"] != string(wag.AlgMLDSA87) || body["pqc"] != true {
		t.Fatalf("unexpected /mcp response body: %v", body)
	}
}

func TestJWKSHandlerRejectsPrivateKey(t *testing.T) {
	kp, err := wag.GenerateKeyPair(wag.AlgMLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := waghttp.JWKSHandler(wag.JWKS{Keys: []wag.JWK{kp.PrivateJWK}}); err == nil {
		t.Fatal("expected JWKSHandler to reject private JWK")
	}
}
