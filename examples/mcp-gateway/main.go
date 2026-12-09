// Command mcp-gateway demonstrates a self-contained PQC-ready WAG Authorization Server
// and MCP Protected Resource using classical (ES256) WIdP verification with post-quantum
// RFC 9964 ML-DSA-65 access token signing.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"time"

	wag "github.com/Cyber-Def/go-wag"
	"github.com/Cyber-Def/go-wag/waghttp"
)

func main() {
	ctx := context.Background()

	// 1. Workload Identity Provider (e.g. an external platform signing with ES256)
	widpKeys, err := wag.GenerateKeyPair(wag.AlgES256)
	if err != nil {
		log.Fatal(err)
	}

	// 2. Authorization Server + MCP Gateway signing RFC 9068 at+jwt tokens with Post-Quantum ML-DSA-65 (RFC 9964)!
	asPQCKeys, err := wag.GenerateKeyPair(wag.AlgMLDSA65)
	if err != nil {
		log.Fatal(err)
	}

	var serverURL string
	mux := http.NewServeMux()
	ts := httptest.NewServer(mux)
	defer ts.Close()
	serverURL = ts.URL

	resourceURL := serverURL + "/mcp"

	tokenEndpoint, err := wag.NewTokenEndpoint(wag.TokenEndpointConfig{
		VerifyWAGOptions: wag.VerifyWAGOptions{
			SafeURLOptions:   wag.SafeURLOptions{AllowInsecureLocalhost: true},
			ExpectedAudience: []string{serverURL},
			Providers: []wag.ProviderRegistration{
				{
					ID:               "anthropic-org-demo",
					Issuer:           "https://identity.anthropic.com/agents",
					TenantClaimName:  "tenant",
					TenantClaimValue: "org_01DEMO",
					JWKS:             &wag.JWKS{Keys: []wag.JWK{widpKeys.PublicJWK}},
				},
			},
		},
		RequireResource:  true,
		AllowedResources: []string{resourceURL},
		AllowedScopes:    []string{"tools:read", "tools:execute"},
		AccessTokenSigner: &wag.AccessTokenSignerConfig{
			Issuer:    serverURL,
			Signer:    asPQCKeys.PrivateKey,
			Algorithm: wag.AlgMLDSA65,
			KID:       asPQCKeys.KID,
			TTL:       5 * time.Minute,
		},
	})
	if err != nil {
		log.Fatal(err)
	}

	accessVerifier, err := waghttp.NewAccessTokenVerifier(waghttp.AccessTokenVerifierConfig{
		VerifyAccessTokenOptions: wag.VerifyAccessTokenOptions{
			SafeURLOptions:   wag.SafeURLOptions{AllowInsecureLocalhost: true},
			ExpectedIssuers:  []string{serverURL},
			ExpectedAudience: []string{resourceURL},
			PQCOnly:          true, // Enforce post-quantum ML-DSA signatures on minted access tokens!
			JWKS:             &wag.JWKS{Keys: []wag.JWK{asPQCKeys.PublicJWK}},
			RequiredScopes:   []string{"tools:read"},
		},
		ResourceMetadataURL: serverURL + "/.well-known/oauth-protected-resource",
	})
	if err != nil {
		log.Fatal(err)
	}

	jwksHandler, err := waghttp.JWKSHandler(wag.JWKS{Keys: []wag.JWK{asPQCKeys.PublicJWK}})
	if err != nil {
		log.Fatal(err)
	}

	mux.Handle("/.well-known/oauth-protected-resource", waghttp.ProtectedResourceHandler(
		wag.BuildProtectedResourceMetadata(resourceURL, []string{serverURL}, []string{"tools:read", "tools:execute"}),
	))
	mux.Handle("/.well-known/oauth-authorization-server", waghttp.ASMetadataHandler(
		wag.BuildASMetadata(serverURL, serverURL+"/oauth/token", serverURL+"/.well-known/jwks.json",
			[]string{"tools:read", "tools:execute"}, wag.SupportedAlgorithms()),
	))
	mux.Handle("/.well-known/jwks.json", jwksHandler)
	mux.Handle("/oauth/token", tokenEndpoint)
	mux.Handle("/mcp", accessVerifier.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		at, _ := waghttp.AccessTokenFromContext(r.Context())
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":      "authorized",
			"principal":   at.Subject,
			"scopes":      at.Scopes,
			"alg":         at.Algorithm,
			"pqc_signed":  at.IsPQC,
			"auth_header": r.Header.Get("Authorization"), // Stripped by middleware!
		})
	})))

	// 3. Agent discovers Protected Resource -> AS -> mints WAG -> exchanges for PQC at+jwt -> calls /mcp
	prm, err := wag.DiscoverProtectedResource(ctx, resourceURL, wag.DiscoveryOptions{
		SafeURLOptions: wag.SafeURLOptions{AllowInsecureLocalhost: true},
	})
	if err != nil {
		log.Fatal(err)
	}
	asMeta, err := wag.DiscoverIssuer(ctx, prm.Metadata.AuthorizationServers[0], wag.DiscoveryOptions{
		SafeURLOptions: wag.SafeURLOptions{AllowInsecureLocalhost: true},
	})
	if err != nil {
		log.Fatal(err)
	}

	assertion, err := wag.SignWAGToken(wag.SignWAGOptions{
		Issuer:      "https://identity.anthropic.com/agents",
		Subject:     "agent/7f3d9as3",
		Audience:    asMeta.Issuer,
		Signer:      widpKeys.PrivateKey,
		Algorithm:   wag.AlgES256,
		KID:         widpKeys.KID,
		Scopes:      []string{"tools:read"},
		Nickname:    "Database Migration Helper",
		ExtraClaims: map[string]any{"tenant": "org_01DEMO"},
	})
	if err != nil {
		log.Fatal(err)
	}

	tokResp, err := wag.ExchangeWAGGrant(ctx, wag.ExchangeWAGGrantOptions{
		SafeURLOptions: wag.SafeURLOptions{AllowInsecureLocalhost: true},
		TokenEndpoint:  asMeta.TokenEndpoint,
		Assertion:      assertion,
		Resource:       prm.Resource,
		Scopes:         []string{"tools:read"},
	})
	if err != nil {
		log.Fatal(err)
	}

	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, resourceURL, nil)
	req.Header.Set("Authorization", "Bearer "+tokResp.AccessToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()

	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	pretty, _ := json.MarshalIndent(out, "", "  ")
	fmt.Printf("HTTP %d from PQC-protected /mcp:\n%s\n", resp.StatusCode, pretty)
}
