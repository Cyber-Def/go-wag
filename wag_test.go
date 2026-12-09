package wag

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestVerifyWAGTokenClassicalAndPQC(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1_800_000_000, 0).UTC()
	nowFn := func() time.Time { return now }

	kpES, err := GenerateKeyPair(AlgES256)
	if err != nil {
		t.Fatal(err)
	}
	kpPQ, err := GenerateKeyPair(AlgMLDSA65)
	if err != nil {
		t.Fatal(err)
	}

	// Sign with post-quantum ML-DSA-65
	pqcToken, err := SignWAGToken(SignWAGOptions{
		Issuer:    "https://agents.acme.example",
		Subject:   "agent/pqc-42",
		Audience:  "https://as.example.com",
		Signer:    kpPQ.PrivateKey,
		Algorithm: AlgMLDSA65,
		KID:       kpPQ.KID,
		Now:       nowFn,
		Scopes:    []string{"tools:read", "tools:write"},
		Nickname:  "Quantum Agent\x00\nHelper",
		Roles:     []string{"platform-team"},
	})
	if err != nil {
		t.Fatalf("SignWAGToken(ML-DSA-65) failed: %v", err)
	}

	replay := NewMemoryReplayStore(1000)
	opts := VerifyWAGOptions{
		ExpectedIssuer:   "https://agents.acme.example",
		ExpectedAudience: []string{"https://as.example.com"},
		JWKS:             &JWKS{Keys: []JWK{kpES.PublicJWK, kpPQ.PublicJWK}},
		Now:              nowFn,
		ReplayStore:      replay,
		RequiredScopes:   []string{"tools:read"},
	}

	verified, err := VerifyWAGToken(ctx, pqcToken, opts)
	if err != nil {
		t.Fatalf("VerifyWAGToken(ML-DSA-65) failed: %v", err)
	}
	if !verified.IsPQC || verified.Algorithm != AlgMLDSA65 {
		t.Fatalf("expected PQC ML-DSA-65, got isPQC=%v alg=%s", verified.IsPQC, verified.Algorithm)
	}
	if verified.Subject != "agent/pqc-42" {
		t.Fatalf("unexpected subject: %q", verified.Subject)
	}
	if verified.DisplayNickname != "Quantum AgentHelper" {
		t.Fatalf("expected sanitized nickname, got %q", verified.DisplayNickname)
	}

	// Replay of the exact same single-use JTI MUST fail with ErrJTIReplayed.
	_, err = VerifyWAGToken(ctx, pqcToken, opts)
	if ve, ok := AsVerificationError(err); !ok || ve.Code != ErrJTIReplayed {
		t.Fatalf("expected ErrJTIReplayed on second use, got %v", err)
	}

	// Classical ES256 token rejected when PQCOnly: true, accepted when PQCOnly: false.
	esToken, err := SignWAGToken(SignWAGOptions{
		Issuer:    "https://agents.acme.example",
		Subject:   "agent/classic-1",
		Audience:  "https://as.example.com",
		Signer:    kpES.PrivateKey,
		Algorithm: AlgES256,
		KID:       kpES.KID,
		Now:       nowFn,
		Scopes:    []string{"tools:read"},
	})
	if err != nil {
		t.Fatal(err)
	}

	pqcOnlyOpts := opts
	pqcOnlyOpts.PQCOnly = true
	pqcOnlyOpts.AllowedAlgorithms = SupportedAlgorithms()
	_, err = VerifyWAGToken(ctx, esToken, pqcOnlyOpts)
	if ve, ok := AsVerificationError(err); !ok || ve.Code != ErrJWTAlgRejected {
		t.Fatalf("expected ErrJWTAlgRejected under PQCOnly, got %v", err)
	}

	// Verify classical token works in default hybrid-interop mode (and wasn't poisoned in replay store!).
	vClassic, err := VerifyWAGToken(ctx, esToken, opts)
	if err != nil {
		t.Fatalf("expected ES256 token to succeed in default mode, got %v", err)
	}
	if vClassic.IsPQC {
		t.Fatal("expected IsPQC=false for ES256 token")
	}

	emptyJWKS := opts
	emptyJWKS.JWKS = &JWKS{}
	emptyJWKS.JWKSCache = NewJWKSCache(JWKSCacheOptions{HTTPClient: &http.Client{
		Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
			return nil, NewError(ErrJWKSUnavailable, "unexpected network lookup")
		}},
	}})
	_, err = VerifyWAGToken(ctx, esToken, emptyJWKS)
	if ve, ok := AsVerificationError(err); !ok || ve.Code != ErrJWKSNoMatchingKey {
		t.Fatalf("expected the static JWKS result, got %v", err)
	}
}

func TestSharedIssuerTenantIsolationAndPrincipalKey(t *testing.T) {
	if got := PrincipalKey("provider:tenant", "agent:service"); got != "provider%3Atenant:agent%3Aservice" {
		t.Fatalf("principal components must escape the separator, got %q", got)
	}

	ctx := context.Background()
	now := time.Unix(1_800_000_000, 0).UTC()
	nowFn := func() time.Time { return now }

	kp, err := GenerateKeyPair(AlgEdDSA)
	if err != nil {
		t.Fatal(err)
	}
	jwks := &JWKS{Keys: []JWK{kp.PublicJWK}}

	tokOrgA, err := SignWAGToken(SignWAGOptions{
		Issuer:      "https://identity.anthropic.com/agents",
		Subject:     "agent-1",
		Audience:    "https://mcp.example.com",
		Signer:      kp.PrivateKey,
		Algorithm:   AlgEdDSA,
		KID:         kp.KID,
		Now:         nowFn,
		ExtraClaims: map[string]any{"tenant": "org_A"},
	})
	if err != nil {
		t.Fatal(err)
	}
	tokOrgB, err := SignWAGToken(SignWAGOptions{
		Issuer:      "https://identity.anthropic.com/agents",
		Subject:     "agent-1", // Same sub under different tenant!
		Audience:    "https://mcp.example.com",
		Signer:      kp.PrivateKey,
		Algorithm:   AlgEdDSA,
		KID:         kp.KID,
		Now:         nowFn,
		ExtraClaims: map[string]any{"tenant": "org_B"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Unscoped shared issuer MUST fail closed with ErrSharedIssuerUnscoped.
	_, err = VerifyWAGToken(ctx, tokOrgA, VerifyWAGOptions{
		ExpectedIssuer:   "https://identity.anthropic.com/agents",
		ExpectedAudience: []string{"https://mcp.example.com"},
		JWKS:             jwks,
		Now:              nowFn,
	})
	if ve, ok := AsVerificationError(err); !ok || ve.Code != ErrSharedIssuerUnscoped {
		t.Fatalf("expected ErrSharedIssuerUnscoped, got %v", err)
	}

	// 2. Scoped to org_A rejects org_B with ErrTenantClaimMismatch.
	scopedOpts := VerifyWAGOptions{
		ExpectedIssuer:   "https://identity.anthropic.com/agents",
		ExpectedAudience: []string{"https://mcp.example.com"},
		JWKS:             jwks,
		TenantClaimName:  "tenant",
		TenantClaimValue: "org_A",
		Now:              nowFn,
	}
	if _, err := VerifyWAGToken(ctx, tokOrgB, scopedOpts); err == nil {
		t.Fatal("expected org_B token to be rejected by org_A verifier")
	} else if ve, ok := AsVerificationError(err); !ok || ve.Code != ErrTenantClaimMismatch {
		t.Fatalf("expected ErrTenantClaimMismatch, got %v", err)
	}

	// 3. Multi-provider verifier isolates identical `sub` via distinct compound PrincipalKey (WAG §4).
	multiOpts := VerifyWAGOptions{
		ExpectedAudience: []string{"https://mcp.example.com"},
		Now:              nowFn,
		Providers: []ProviderRegistration{
			{
				ID:               "anthropic-org-a",
				Issuer:           "https://identity.anthropic.com/agents",
				TenantClaimName:  "tenant",
				TenantClaimValue: "org_A",
				JWKS:             jwks,
			},
			{
				ID:               "anthropic-org-b",
				Issuer:           "https://identity.anthropic.com/agents",
				TenantClaimName:  "tenant",
				TenantClaimValue: "org_B",
				JWKS:             jwks,
			},
		},
	}
	vA, err := VerifyWAGToken(ctx, tokOrgA, multiOpts)
	if err != nil {
		t.Fatalf("org_A verification failed: %v", err)
	}
	vB, err := VerifyWAGToken(ctx, tokOrgB, multiOpts)
	if err != nil {
		t.Fatalf("org_B verification failed: %v", err)
	}
	if vA.PrincipalKey == vB.PrincipalKey {
		t.Fatalf("WAG §4 violation: different tenants produced identical PrincipalKey %q", vA.PrincipalKey)
	}

	// 4. Ambiguous overlapping registrations MUST fail closed with ErrAmbiguousProviderReg.
	ambigOpts := VerifyWAGOptions{
		ExpectedAudience: []string{"https://mcp.example.com"},
		Now:              nowFn,
		Providers: []ProviderRegistration{
			{
				ID:               "reg-1",
				Issuer:           "https://identity.anthropic.com/agents",
				TenantClaimName:  "tenant",
				TenantClaimValue: "org_A",
				JWKS:             jwks,
			},
			{
				ID:            "reg-2",
				Issuer:        "https://identity.anthropic.com/agents",
				SubjectPrefix: "agent-",
				JWKS:          jwks,
			},
		},
	}
	_, err = VerifyWAGToken(ctx, tokOrgA, ambigOpts)
	if ve, ok := AsVerificationError(err); !ok || ve.Code != ErrAmbiguousProviderReg {
		t.Fatalf("expected ErrAmbiguousProviderReg, got %v", err)
	}
}

func TestClaudeTagProfileTypHandling(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1_800_000_000, 0).UTC()
	kp, err := GenerateKeyPair(AlgES256)
	if err != nil {
		t.Fatal(err)
	}

	// Mint token with typ="jwt" (accepted by claude_tag, rejected by strict wag).
	tok, err := SignWAGToken(SignWAGOptions{
		Issuer:    "https://widp.example.com",
		Subject:   "agent/tag-1",
		Audience:  "https://api.example.com",
		Signer:    kp.PrivateKey,
		Algorithm: AlgES256,
		KID:       kp.KID,
		Typ:       "jwt",
		Now:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	baseOpts := VerifyWAGOptions{
		ExpectedIssuer:   "https://widp.example.com",
		ExpectedAudience: []string{"https://api.example.com"},
		JWKS:             &JWKS{Keys: []JWK{kp.PublicJWK}},
		Now:              func() time.Time { return now },
	}

	if _, err := VerifyWAGToken(ctx, tok, baseOpts); err == nil {
		t.Fatal("strict wag profile must reject typ=jwt")
	}

	tagOpts := baseOpts
	tagOpts.Profile = ProfileClaudeTag
	if _, err := VerifyWAGToken(ctx, tok, tagOpts); err != nil {
		t.Fatalf("claude_tag profile should accept typ=jwt, got %v", err)
	}
}

func TestTokenEndpointAndExchangeE2EWithMLDSA(t *testing.T) {
	ctx := context.Background()
	widpKeys, err := GenerateKeyPair(AlgES256)
	if err != nil {
		t.Fatal(err)
	}
	asKeys, err := GenerateKeyPair(AlgMLDSA65)
	if err != nil {
		t.Fatal(err)
	}

	var ep *TokenEndpoint
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ep.ServeHTTP(w, r)
	}))
	defer ts.Close()
	tsURL := ts.URL
	asIssuer := tsURL + "/"
	widpIssuer := "https://agents.acme.example/team%2Fplatform/"

	resourceURI := "https://mcp.example.com/mcp"

	ep, err = NewTokenEndpoint(TokenEndpointConfig{
		VerifyWAGOptions: VerifyWAGOptions{
			SafeURLOptions:   SafeURLOptions{AllowInsecureLocalhost: true},
			ExpectedAudience: []string{tsURL},
			Providers: []ProviderRegistration{
				{
					ID:     "acme-widp",
					Issuer: widpIssuer,
					JWKS:   &JWKS{Keys: []JWK{widpKeys.PublicJWK}},
				},
			},
		},
		RequireResource:  true,
		AllowedResources: []string{resourceURI},
		AllowedScopes:    []string{"tools:read", "tools:execute"},
		Authorize: func(_ context.Context, ic *TokenIssuanceContext) (*AuthorizationDecision, error) {
			// Narrow out admin scopes if any and attach policy tier.
			return &AuthorizationDecision{
				Scopes:      ic.GrantedScopes,
				ExtraClaims: map[string]any{"policy_tier": "pqc-edge"},
			}, nil
		},
		AccessTokenSigner: &AccessTokenSignerConfig{
			Issuer:    asIssuer,
			Signer:    asKeys.PrivateKey,
			Algorithm: AlgMLDSA65,
			KID:       asKeys.KID,
			TTL:       5 * time.Minute,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	assertion, err := SignWAGToken(SignWAGOptions{
		Issuer:    widpIssuer,
		Subject:   "agent/7f3d9as3",
		Audience:  tsURL,
		Signer:    widpKeys.PrivateKey,
		Algorithm: AlgES256,
		KID:       widpKeys.KID,
		Scopes:    []string{"tools:read", "tools:execute"},
	})
	if err != nil {
		t.Fatal(err)
	}

	tokResp, err := ExchangeWAGGrant(ctx, ExchangeWAGGrantOptions{
		SafeURLOptions: SafeURLOptions{AllowInsecureLocalhost: true},
		TokenEndpoint:  tsURL + "/oauth/token",
		Assertion:      assertion,
		Resource:       resourceURI,
		Scopes:         []string{"tools:read"},
	})
	if err != nil {
		t.Fatalf("ExchangeWAGGrant failed: %v", err)
	}

	// WAG §5: Authorization Server MUST NOT issue refresh tokens.
	if _, hasRefresh := tokResp.Raw["refresh_token"]; hasRefresh {
		t.Fatal("WAG §5 violation: token endpoint issued refresh_token")
	}

	// Verify the minted RFC 9068 access token under PQCOnly!
	at, err := VerifyAccessToken(ctx, tokResp.AccessToken, VerifyAccessTokenOptions{
		SafeURLOptions:   SafeURLOptions{AllowInsecureLocalhost: true},
		ExpectedIssuers:  []string{asIssuer},
		ExpectedAudience: []string{resourceURI},
		PQCOnly:          true,
		JWKS:             &JWKS{Keys: []JWK{asKeys.PublicJWK}},
		RequiredScopes:   []string{"tools:read"},
	})
	if err != nil {
		t.Fatalf("VerifyAccessToken(ML-DSA-65) failed: %v", err)
	}
	if !at.IsPQC || at.Algorithm != AlgMLDSA65 {
		t.Fatalf("expected ML-DSA-65 access token, got isPQC=%v alg=%s", at.IsPQC, at.Algorithm)
	}
	if at.Subject != PrincipalKey("acme-widp", "agent/7f3d9as3") {
		t.Fatalf("expected compound PrincipalKey sub, got %q", at.Subject)
	}
	if at.ClientID != at.Subject || at.JTI == "" {
		t.Fatalf("expected a client ID derived from the principal and a unique JTI, got %q and %q", at.ClientID, at.JTI)
	}
	if at.Claims["policy_tier"] != "pqc-edge" {
		t.Fatalf("missing custom Authorize claim policy_tier: %v", at.Claims["policy_tier"])
	}

	// Reusing the same WAG assertion MUST fail (single-use JTI replay defense).
	_, err = ExchangeWAGGrant(ctx, ExchangeWAGGrantOptions{
		SafeURLOptions: SafeURLOptions{AllowInsecureLocalhost: true},
		TokenEndpoint:  tsURL + "/oauth/token",
		Assertion:      assertion,
		Resource:       resourceURI,
		Scopes:         []string{"tools:read"},
	})
	if ve, ok := AsVerificationError(err); !ok || ve.OAuthError != OAuthErrInvalidGrant {
		t.Fatalf("expected invalid_grant on replayed WAG, got %v", err)
	}

	// Disallowed resource MUST fail with invalid_target.
	assertion2, _ := SignWAGToken(SignWAGOptions{
		Issuer:    widpIssuer,
		Subject:   "agent/7f3d9as3",
		Audience:  tsURL,
		Signer:    widpKeys.PrivateKey,
		Algorithm: AlgES256,
		KID:       widpKeys.KID,
	})
	_, err = ExchangeWAGGrant(ctx, ExchangeWAGGrantOptions{
		SafeURLOptions: SafeURLOptions{AllowInsecureLocalhost: true},
		TokenEndpoint:  tsURL + "/oauth/token",
		Assertion:      assertion2,
		Resource:       "https://evil.example.com/mcp",
	})
	if ve, ok := AsVerificationError(err); !ok || ve.OAuthError != OAuthErrInvalidTarget {
		t.Fatalf("expected invalid_target for disallowed resource, got %v", err)
	}
}

func TestExchangeTokenForWAGRFC8693(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		if r.Form.Get("grant_type") != GrantTypeTokenExchange {
			t.Errorf("unexpected grant_type: %q", r.Form.Get("grant_type"))
		}
		if r.Form.Get("subject_token_type") != TokenTypeWAG {
			t.Errorf("unexpected subject_token_type: %q", r.Form.Get("subject_token_type"))
		}
		if r.Form.Get("requested_token_type") != TokenTypeWAG {
			t.Errorf("unexpected requested_token_type: %q", r.Form.Get("requested_token_type"))
		}
		if r.Form.Get("actor_token") != "orchestrator-wag" || r.Form.Get("actor_token_type") != TokenTypeWAG {
			t.Errorf("unexpected actor_token fields: %v", r.Form)
		}
		if r.Header.Get("Authorization") != "Bearer caller-secret" {
			t.Errorf("missing Authorization header")
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":      "outbound-wag-jwt",
			"token_type":        "N_A",
			"issued_token_type": TokenTypeWAG,
			"expires_in":        45,
			"scope":             "metrics:read",
		})
	}))
	defer ts.Close()

	res, err := ExchangeTokenForWAG(context.Background(), ExchangeTokenForWAGOptions{
		SafeURLOptions:   SafeURLOptions{AllowInsecureLocalhost: true},
		TokenEndpoint:    ts.URL + "/oauth/token",
		SubjectToken:     "inbound-wag-jwt",
		SubjectTokenType: TokenTypeWAG,
		ActorToken:       "orchestrator-wag",
		Audience:         "https://mcp.datadoghq.com",
		Resource:         "https://mcp.datadoghq.com/mcp",
		Scopes:           []string{"metrics:read"},
		Authorization:    "Bearer caller-secret",
	})
	if err != nil {
		t.Fatalf("ExchangeTokenForWAG failed: %v", err)
	}
	if res.AccessToken != "outbound-wag-jwt" || res.IssuedTokenType != TokenTypeWAG {
		t.Fatalf("unexpected token-exchange response: %+v", res)
	}
}

func TestTokenEndpointEnforcesGrantedScopes(t *testing.T) {
	const issuer, audience = "https://widp.example.com", "https://as.example.com"
	keys, err := GenerateKeyPair(AlgES256)
	if err != nil {
		t.Fatal(err)
	}
	assertion, err := SignWAGToken(SignWAGOptions{
		Issuer: issuer, Subject: "agent", Audience: audience, Signer: keys.PrivateKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"grant_type": {GrantTypeJWTBearer}, "assertion": {assertion}}.Encode()

	tests := []struct {
		name     string
		defaults []string
		decision []string
		want     string
	}{
		{name: "allowed defaults", defaults: []string{"read"}, want: "read"},
		{name: "disallowed defaults", defaults: []string{"write"}},
		{name: "expanded decision", defaults: []string{"read"}, decision: []string{"list"}},
		{name: "narrowed decision", defaults: []string{"read", "list"}, decision: []string{"list"}, want: "list"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			endpoint, err := NewTokenEndpoint(TokenEndpointConfig{
				VerifyWAGOptions: VerifyWAGOptions{
					ExpectedIssuer: issuer, ExpectedAudience: []string{audience},
					JWKS: &JWKS{Keys: []JWK{keys.PublicJWK}},
				},
				AllowedScopes: []string{"read", "list"},
				DefaultScopes: tt.defaults,
				Authorize: func(context.Context, *TokenIssuanceContext) (*AuthorizationDecision, error) {
					return &AuthorizationDecision{Scopes: tt.decision}, nil
				},
				IssueToken: func(_ context.Context, ic *TokenIssuanceContext) (*IssuedAccessToken, error) {
					return &IssuedAccessToken{Scope: strings.Join(ic.GrantedScopes, " ")}, nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			issued, err := endpoint.Exchange(r.Context(), r)
			if tt.want == "" {
				if ve, ok := AsVerificationError(err); !ok || ve.Code != ErrInvalidScope {
					t.Fatalf("expected invalid_scope, got %v", err)
				}
				return
			}
			if err != nil || issued.Scope != tt.want {
				t.Fatalf("expected scope %q, got %v, %v", tt.want, issued, err)
			}
		})
	}
}

func TestVerifyAccessTokenTypeAndRequiredClaims(t *testing.T) {
	const issuer, audience = "https://as.example.com", "https://resource.example.com"
	keys, err := GenerateKeyPair(AlgES256)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	opts := VerifyAccessTokenOptions{
		ExpectedIssuers: []string{issuer}, ExpectedAudience: []string{audience},
		JWKS: &JWKS{Keys: []JWK{keys.PublicJWK}}, Now: func() time.Time { return now },
	}
	tests := []struct {
		name         string
		typ          string
		allowUntyped bool
		omitClaim    string
		wantErr      ErrorCode
	}{
		{name: "standard", typ: TypAccessToken},
		{name: "untyped compatibility", allowUntyped: true},
		{name: "untyped strict", wantErr: ErrJWTTypInvalid},
		{name: "explicit type still checked", typ: "example+jwt", allowUntyped: true, wantErr: ErrJWTTypInvalid},
		{name: "client required", typ: TypAccessToken, omitClaim: "client_id", wantErr: ErrClaimsInvalid},
		{name: "jti required", typ: TypAccessToken, omitClaim: "jti", wantErr: ErrClaimsInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			claims := map[string]any{
				"iss": issuer, "aud": audience, "sub": "subject", "client_id": "client", "jti": "token-id",
				"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
			}
			delete(claims, tt.omitClaim)
			token, err := SignCompactJWS(keys.PrivateKey, keys.Algorithm, tt.typ, keys.KID, claims)
			if err != nil {
				t.Fatal(err)
			}
			verification := opts
			verification.AllowUntyped = tt.allowUntyped
			_, err = VerifyAccessToken(t.Context(), token, verification)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if ve, ok := AsVerificationError(err); !ok || ve.Code != tt.wantErr {
				t.Fatalf("expected %s, got %v", tt.wantErr, err)
			}
		})
	}
}

func TestMemoryReplayStoreCapacityAndExpiry(t *testing.T) {
	now := time.Unix(1_800_000_000, 0).UTC()
	store := NewMemoryReplayStore(2)
	store.now = func() time.Time { return now }

	ok, err := store.Consume(context.Background(), "reg1", "jti-1", now.Add(10*time.Second))
	if err != nil || !ok {
		t.Fatalf("first consume failed: ok=%v err=%v", ok, err)
	}
	// Duplicate fails
	ok, err = store.Consume(context.Background(), "reg1", "jti-1", now.Add(10*time.Second))
	if err != nil || ok {
		t.Fatalf("replay should fail: ok=%v err=%v", ok, err)
	}
	// Same JTI under different registration MUST succeed (WAG §6.1 registration-scoped jti)
	ok, err = store.Consume(context.Background(), "reg2", "jti-1", now.Add(20*time.Second))
	if err != nil || !ok {
		t.Fatalf("same jti under reg2 should succeed: ok=%v err=%v", ok, err)
	}

	ok, err = store.Consume(context.Background(), "reg1", "jti-3", now.Add(30*time.Second))
	if err == nil || ok {
		t.Fatalf("expected capacity error, got ok=%v err=%v", ok, err)
	}
	if store.Len() != 2 {
		t.Fatalf("expected both live entries to remain, got %d", store.Len())
	}

	now = now.Add(10 * time.Second)
	ok, err = store.Consume(context.Background(), "reg1", "jti-3", now.Add(10*time.Second))
	if err != nil || !ok {
		t.Fatalf("expected consumption after capacity freed up, got ok=%v err=%v", ok, err)
	}
}

func TestTemporalAndNicknameValidation(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1_800_000_000, 0).UTC()
	kp, err := GenerateKeyPair(AlgES256)
	if err != nil {
		t.Fatal(err)
	}

	// Expired assertion
	expiredTok, err := SignWAGToken(SignWAGOptions{
		Issuer:    "https://widp.example.com",
		Subject:   "agent/1",
		Audience:  "https://as.example.com",
		Signer:    kp.PrivateKey,
		Algorithm: AlgES256,
		KID:       kp.KID,
		TTL:       30 * time.Second,
		Now:       func() time.Time { return now.Add(-5 * time.Minute) },
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = VerifyWAGToken(ctx, expiredTok, VerifyWAGOptions{
		ExpectedIssuer:   "https://widp.example.com",
		ExpectedAudience: []string{"https://as.example.com"},
		JWKS:             &JWKS{Keys: []JWK{kp.PublicJWK}},
		Now:              func() time.Time { return now },
	})
	if ve, ok := AsVerificationError(err); !ok || ve.Code != ErrTokenExpired {
		t.Fatalf("expected ErrTokenExpired, got %v", err)
	}

	// Nickname > 64 runes rejected by SignWAGToken
	_, err = SignWAGToken(SignWAGOptions{
		Issuer:    "https://widp.example.com",
		Subject:   "agent/1",
		Audience:  "https://as.example.com",
		Signer:    kp.PrivateKey,
		Algorithm: AlgES256,
		Nickname:  strings.Repeat("a", MaxNicknameRunes+1),
	})
	if err == nil {
		t.Fatal("expected SignWAGToken to reject nickname > 64 runes")
	}
}
