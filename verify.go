package wag

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

// VerifyWAGOptions configures verification of incoming Workload Authorization Grants.
type VerifyWAGOptions struct {
	SafeURLOptions

	// ExpectedIssuer is a convenience single-provider shorthand when Providers is empty.
	ExpectedIssuer string

	// ExpectedIssuers is a convenience multi-issuer list when Providers is empty.
	ExpectedIssuers []string

	// Providers configures one or more trusted Workload Identity Provider registrations (WAG §6).
	// When non-empty, Providers takes precedence over ExpectedIssuer / ExpectedIssuers.
	Providers []ProviderRegistration

	// ExpectedAudience specifies one or more acceptable `aud` claim values (AS issuer identifier
	// and optionally token endpoint URL per WAG §5.1). Required.
	ExpectedAudience []string

	// JWKS supplies static public keys for shorthand single-issuer verification.
	// Set JWKSURI to allow remote fallback.
	JWKS *JWKS

	// JWKSURI supplies an explicit JWKS URL for shorthand single-issuer verification.
	JWKSURI string

	// JWKSCache is an optional shared JWKS cache. When nil and remote key fetching is needed,
	// a transient JWKSCache is created with HTTPClient / SafeURLOptions.
	JWKSCache *JWKSCache

	// HTTPClient optionally overrides the HTTP client used for discovery and JWKS fetching.
	HTTPClient *http.Client

	// Profile selects "wag" (default strict) or "claude_tag" (direct-bearer gateway compatibility).
	Profile Profile

	// AcceptedTyps overrides accepted normalized `typ` values under ProfileClaudeTag.
	AcceptedTyps []string

	// AllowedAlgorithms restricts permitted asymmetric JWS algorithms.
	// If empty, defaults to PQCAlgorithms() when PQCOnly is true, or SupportedAlgorithms() otherwise.
	AllowedAlgorithms []Algorithm

	// PQCOnly restricts verification to RFC 9964 post-quantum ML-DSA algorithms only.
	PQCOnly bool

	// ClockSkew tolerates minor clock drift (default 60s, max 5m).
	ClockSkew time.Duration

	// MaxTTL bounds the maximum allowed assertion lifetime exp - iat (default 15m, max 15m).
	MaxTTL time.Duration

	// Now overrides the current wall-clock time for deterministic tests.
	Now func() time.Time

	// ReplayStore enforces single-use JTI replay protection per registration (WAG §6.1).
	// Strongly recommended in production; nil disables replay checking.
	ReplayStore ReplayStore

	// Shorthand tenant isolation fields applied when using ExpectedIssuer / ExpectedIssuers:
	TenantClaimName           string
	TenantClaimValue          string
	SubjectPrefix             string
	ExpectedAudTenant         string
	AllowUnscopedSharedIssuer bool

	// RequiredScopes requires every listed scope to be present in the assertion's `scope` claim.
	RequiredScopes []string
}

// VerifyWAGToken cryptographically verifies a Workload Authorization Grant JWT
// according to draft-carleton-workload-authz-grant-02, RFC 7523, RFC 8725, and RFC 9964.
func VerifyWAGToken(ctx context.Context, token string, opts VerifyWAGOptions) (*VerifiedAssertion, error) {
	if len(opts.ExpectedAudience) == 0 {
		return nil, NewError(ErrInvalidRequest, "ExpectedAudience is required for WAG verification")
	}

	providers, err := normalizeProviders(opts)
	if err != nil {
		return nil, err
	}

	clockSkew, err := resolveClockSkew(opts.ClockSkew, DefaultWAGClockSkew)
	if err != nil {
		return nil, err
	}
	maxTTL, err := resolveMaxTTL(opts.MaxTTL, DefaultWAGMaxTTL, MaxAllowedWAGTTL)
	if err != nil {
		return nil, err
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()

	decoded, err := DecodeCompactJWS(token)
	if err != nil {
		return nil, err
	}

	// Extract required string claims before registration matching.
	iss, ok := getStringClaim(decoded.Claims, "iss")
	if !ok || iss == "" {
		return nil, NewError(ErrClaimsInvalid, "WAG assertion missing required \"iss\" string claim")
	}
	sub, ok := getStringClaim(decoded.Claims, "sub")
	if !ok || sub == "" {
		return nil, NewError(ErrClaimsInvalid, "WAG assertion missing required \"sub\" string claim")
	}
	jti, ok := getStringClaim(decoded.Claims, "jti")
	if !ok || jti == "" {
		return nil, NewError(ErrClaimsInvalid, "WAG assertion missing required \"jti\" string claim")
	}
	if len(jti) > MaxJTILength {
		return nil, NewError(ErrClaimsInvalid, fmt.Sprintf("WAG assertion \"jti\" exceeds %d byte maximum", MaxJTILength))
	}

	// Match issuer and tenant partition against registered WIdPs (WAG §6.1, §6.3).
	reg, err := matchProviderRegistration(providers, iss, sub, decoded.Claims)
	if err != nil {
		return nil, err
	}

	// Validate JWS `typ` header (WAG §5.1 / RFC 7515 §4.1.9).
	profile := reg.Profile
	if profile == "" {
		profile = opts.Profile
	}
	if profile == "" {
		profile = ProfileWAG
	}
	if err := validateWAGTyp(decoded.Header.Typ, profile, reg.AcceptedTyps, opts.AcceptedTyps); err != nil {
		return nil, err
	}

	// Validate JWS `alg` against effective allowlist.
	if !isAlgorithmAllowed(decoded.Header.Alg, reg.AllowedAlgorithms, opts.AllowedAlgorithms, opts.PQCOnly) {
		return nil, NewError(ErrJWTAlgRejected, fmt.Sprintf("JWS algorithm %q is not permitted by verifier policy", decoded.Header.Alg))
	}

	// Validate single-value `aud` claim (WAG §5.1).
	aud, err := extractSingleAudience(decoded.Claims)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(opts.ExpectedAudience, aud) {
		return nil, NewError(ErrAudienceMismatch, fmt.Sprintf("WAG assertion audience %q does not match expected audience", aud))
	}

	// Validate temporal claims: exp, iat, optional nbf, and max lifetime.
	expTime, iatTime, err := validateTemporalClaims(decoded.Claims, now, clockSkew, maxTTL)
	if err != nil {
		return nil, err
	}

	// Verify cryptographic signature strictly under the matched registration's keys.
	if err := verifySignatureWithRegistration(ctx, decoded, reg, opts.JWKSCache, opts.HTTPClient, opts.SafeURLOptions); err != nil {
		return nil, err
	}

	// Extract optional scopes and display-only nickname.
	var scopes []string
	if rawScope, hasScope := decoded.Claims["scope"]; hasScope && rawScope != nil {
		scopeStr, ok := rawScope.(string)
		if !ok {
			return nil, NewError(ErrClaimsInvalid, "WAG assertion \"scope\" claim must be a string")
		}
		scopes = parseScopes(scopeStr)
	}
	if len(opts.RequiredScopes) > 0 && !HasAllScopes(scopes, opts.RequiredScopes) {
		return nil, NewError(ErrInsufficientScope, "WAG assertion is missing required scope(s)")
	}

	var displayNickname string
	if rawNick, hasNick := decoded.Claims["nickname"]; hasNick && rawNick != nil {
		nickStr, ok := rawNick.(string)
		if !ok {
			return nil, NewError(ErrClaimsInvalid, "WAG assertion \"nickname\" claim must be a string")
		}
		displayNickname = sanitizeDisplayNickname(nickStr)
	}

	// Consume (registrationID, jti) ONLY AFTER cryptographic verification succeeds
	// so unauthenticated callers cannot poison the replay cache.
	if opts.ReplayStore != nil {
		fresh, replayErr := opts.ReplayStore.Consume(ctx, reg.ID, jti, expTime.Add(clockSkew))
		if replayErr != nil {
			return nil, WrapError(ErrServerError, "failed to record JTI in replay store", replayErr)
		}
		if !fresh {
			return nil, NewError(ErrJTIReplayed, fmt.Sprintf("WAG assertion jti %q has already been used", jti))
		}
	}

	return &VerifiedAssertion{
		RegistrationID:  reg.ID,
		Issuer:          iss,
		Subject:         sub,
		PrincipalKey:    PrincipalKey(reg.ID, sub),
		Audience:        aud,
		JTI:             jti,
		IssuedAt:        iatTime,
		ExpiresAt:       expTime,
		Scopes:          scopes,
		DisplayNickname: displayNickname,
		Algorithm:       decoded.Header.Alg,
		KID:             decoded.Header.KID,
		IsPQC:           decoded.Header.Alg.IsPQC(),
		Claims:          decoded.Claims,
	}, nil
}

// VerifyAccessTokenOptions configures verification of RFC 9068 `at+jwt` OAuth 2.0 access tokens.
type VerifyAccessTokenOptions struct {
	SafeURLOptions

	// ExpectedIssuers lists one or more trusted Authorization Server issuer identifiers.
	ExpectedIssuers []string

	// ExpectedAudience lists one or more accepted protected resource / audience URIs.
	ExpectedAudience []string

	// ExpectedTyp sets the required normalized JWS `typ` header (defaults to "at+jwt").
	ExpectedTyp string

	// AllowUntyped permits access tokens that omit the `typ` header.
	AllowUntyped bool

	// JWKS supplies static public keys of the Authorization Server.
	// Set JWKSURI to allow remote fallback.
	JWKS *JWKS

	// JWKSURI supplies an explicit JWKS URL for the Authorization Server.
	JWKSURI string

	// JWKSCache is an optional shared JWKS cache.
	JWKSCache *JWKSCache

	// HTTPClient optionally overrides the HTTP client for discovery/JWKS fetching.
	HTTPClient *http.Client

	// AllowedAlgorithms restricts permitted asymmetric JWS algorithms.
	AllowedAlgorithms []Algorithm

	// PQCOnly restricts verification to RFC 9964 post-quantum ML-DSA algorithms only.
	PQCOnly bool

	// ClockSkew tolerates minor clock drift (default 30s, max 5m).
	ClockSkew time.Duration

	// MaxTTL bounds exp - iat (default 1h, max 24h).
	MaxTTL time.Duration

	// Now overrides the current wall-clock time for deterministic tests.
	Now func() time.Time

	// ReplayStore optionally enforces single-use JTI replay protection if non-nil.
	ReplayStore ReplayStore

	// RequiredScopes requires every listed scope to be present in the access token.
	RequiredScopes []string
}

// VerifyAccessToken verifies an RFC 9068 `at+jwt` OAuth 2.0 access token.
func VerifyAccessToken(ctx context.Context, token string, opts VerifyAccessTokenOptions) (*VerifiedAccessToken, error) {
	if len(opts.ExpectedIssuers) == 0 {
		return nil, NewError(ErrInvalidRequest, "ExpectedIssuers is required for access token verification")
	}
	if len(opts.ExpectedAudience) == 0 {
		return nil, NewError(ErrInvalidRequest, "ExpectedAudience is required for access token verification")
	}

	for _, issuer := range opts.ExpectedIssuers {
		if _, err := ValidateIssuerIdentifier(issuer, opts.SafeURLOptions); err != nil {
			return nil, err
		}
	}

	clockSkew, err := resolveClockSkew(opts.ClockSkew, DefaultAccessTokenClockSkew)
	if err != nil {
		return nil, err
	}
	maxTTL, err := resolveMaxTTL(opts.MaxTTL, DefaultAccessTokenMaxTTL, MaxAllowedAccessTokenTTL)
	if err != nil {
		return nil, err
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()

	decoded, err := DecodeCompactJWS(token)
	if err != nil {
		return nil, err
	}

	// Validate typ (RFC 9068 §2.1: "at+jwt" or "application/at+jwt").
	expectedTyp := opts.ExpectedTyp
	if expectedTyp == "" {
		expectedTyp = TypAccessToken
	}
	_, hasTyp := decoded.Header.Raw["typ"]
	if normTyp := NormalizeTyp(decoded.Header.Typ); normTyp == "" || normTyp != NormalizeTyp(expectedTyp) {
		if hasTyp || !opts.AllowUntyped {
			return nil, NewError(ErrJWTTypInvalid, fmt.Sprintf("access token typ %q does not match required %q", decoded.Header.Typ, expectedTyp))
		}
	}

	if !isAlgorithmAllowed(decoded.Header.Alg, nil, opts.AllowedAlgorithms, opts.PQCOnly) {
		return nil, NewError(ErrJWTAlgRejected, fmt.Sprintf("JWS algorithm %q is not permitted by access token verifier", decoded.Header.Alg))
	}

	iss, ok := getStringClaim(decoded.Claims, "iss")
	if !ok || iss == "" {
		return nil, NewError(ErrClaimsInvalid, "access token missing required \"iss\" claim")
	}
	if !slices.Contains(opts.ExpectedIssuers, iss) {
		return nil, NewError(ErrIssuerMismatch, fmt.Sprintf("access token issuer %q is not trusted", iss))
	}

	sub, ok := getStringClaim(decoded.Claims, "sub")
	if !ok || sub == "" {
		return nil, NewError(ErrClaimsInvalid, "access token missing required \"sub\" claim")
	}

	auds, err := extractAudiences(decoded.Claims)
	if err != nil {
		return nil, err
	}
	audMatched := false
	for _, a := range auds {
		if slices.Contains(opts.ExpectedAudience, a) {
			audMatched = true
			break
		}
	}
	if !audMatched {
		return nil, NewError(ErrAudienceMismatch, "access token audience does not match protected resource")
	}

	expTime, iatTime, err := validateTemporalClaims(decoded.Claims, now, clockSkew, maxTTL)
	if err != nil {
		return nil, err
	}

	jti, ok := getStringClaim(decoded.Claims, "jti")
	if !ok || jti == "" {
		return nil, NewError(ErrClaimsInvalid, "access token missing required \"jti\" string claim")
	}
	if len(jti) > MaxJTILength {
		return nil, NewError(ErrClaimsInvalid, fmt.Sprintf("access token \"jti\" exceeds %d byte maximum", MaxJTILength))
	}
	clientID, ok := getStringClaim(decoded.Claims, "client_id")
	if !ok || strings.TrimSpace(clientID) == "" {
		return nil, NewError(ErrClaimsInvalid, "access token missing required \"client_id\" string claim")
	}

	reg := ProviderRegistration{
		ID:      iss,
		Issuer:  iss,
		JWKS:    opts.JWKS,
		JWKSURI: opts.JWKSURI,
	}
	if err := verifySignatureWithRegistration(ctx, decoded, reg, opts.JWKSCache, opts.HTTPClient, opts.SafeURLOptions); err != nil {
		return nil, err
	}

	var scopes []string
	if rawScope, hasScope := decoded.Claims["scope"]; hasScope && rawScope != nil {
		scopeStr, ok := rawScope.(string)
		if !ok {
			return nil, NewError(ErrClaimsInvalid, "access token \"scope\" claim must be a string")
		}
		scopes = parseScopes(scopeStr)
	}
	if len(opts.RequiredScopes) > 0 && !HasAllScopes(scopes, opts.RequiredScopes) {
		return nil, NewError(ErrInsufficientScope, "access token lacks required scope(s)")
	}

	if opts.ReplayStore != nil {
		fresh, replayErr := opts.ReplayStore.Consume(ctx, iss, jti, expTime.Add(clockSkew))
		if replayErr != nil {
			return nil, WrapError(ErrServerError, "failed to record access token JTI", replayErr)
		}
		if !fresh {
			return nil, NewError(ErrJTIReplayed, fmt.Sprintf("access token jti %q has already been used", jti))
		}
	}

	actor := parseActorClaim(decoded.Claims["act"])

	return &VerifiedAccessToken{
		Issuer:    iss,
		Subject:   sub,
		Audience:  auds,
		JTI:       jti,
		ClientID:  clientID,
		IssuedAt:  iatTime,
		ExpiresAt: expTime,
		Scopes:    scopes,
		Actor:     actor,
		Algorithm: decoded.Header.Alg,
		KID:       decoded.Header.KID,
		IsPQC:     decoded.Header.Alg.IsPQC(),
		Claims:    decoded.Claims,
	}, nil
}

func normalizeProviders(opts VerifyWAGOptions) ([]ProviderRegistration, error) {
	raw := opts.Providers
	if len(raw) == 0 {
		var issuers []string
		if opts.ExpectedIssuer != "" {
			issuers = append(issuers, opts.ExpectedIssuer)
		}
		issuers = append(issuers, opts.ExpectedIssuers...)
		if len(issuers) == 0 {
			return nil, NewError(ErrInvalidRequest, "at least one trusted WIdP provider or ExpectedIssuer is required")
		}
		for _, iss := range issuers {
			raw = append(raw, ProviderRegistration{
				Issuer:                    iss,
				JWKS:                      opts.JWKS,
				JWKSURI:                   opts.JWKSURI,
				TenantClaimName:           opts.TenantClaimName,
				TenantClaimValue:          opts.TenantClaimValue,
				SubjectPrefix:             opts.SubjectPrefix,
				ExpectedAudTenant:         opts.ExpectedAudTenant,
				AllowUnscopedSharedIssuer: opts.AllowUnscopedSharedIssuer,
			})
		}
	}

	out := make([]ProviderRegistration, 0, len(raw))
	seenIDs := make(map[string]struct{}, len(raw))

	for i, p := range raw {
		normIssuer, err := NormalizeIssuerURL(p.Issuer, opts.SafeURLOptions)
		if err != nil {
			return nil, err
		}

		if (p.TenantClaimName != "") != (p.TenantClaimValue != "") {
			return nil, NewError(ErrInvalidRequest, fmt.Sprintf("provider[%d] must configure both TenantClaimName and TenantClaimValue together", i))
		}

		// WAG §6.3 & §10: mandatory tenant isolation on known multi-tenant shared issuers.
		hasTenantScope := (p.TenantClaimName != "" && p.TenantClaimValue != "") || p.SubjectPrefix != ""
		if isKnownSharedIssuer(normIssuer) && !hasTenantScope && !p.AllowUnscopedSharedIssuer {
			return nil, NewError(ErrSharedIssuerUnscoped,
				fmt.Sprintf("shared multi-tenant issuer %q requires TenantClaimName+TenantClaimValue or SubjectPrefix (or explicit AllowUnscopedSharedIssuer)", p.Issuer))
		}

		if p.JWKSURI != "" {
			if _, err := ValidateSafeURL(p.JWKSURI, opts.SafeURLOptions); err != nil {
				return nil, err
			}
		}
		if p.JWKS != nil {
			if err := ValidatePublicJWKS(*p.JWKS); err != nil {
				return nil, err
			}
		}

		if p.ID == "" {
			p.ID = deriveRegistrationID(p)
		}
		if _, dup := seenIDs[p.ID]; dup {
			return nil, NewError(ErrAmbiguousProviderReg, fmt.Sprintf("duplicate provider registration ID %q", p.ID))
		}
		seenIDs[p.ID] = struct{}{}
		out = append(out, p)
	}

	return out, nil
}

func deriveRegistrationID(p ProviderRegistration) string {
	var parts []string
	parts = append(parts, p.Issuer)
	if p.TenantClaimName != "" {
		parts = append(parts, p.TenantClaimName+"="+p.TenantClaimValue)
	}
	if p.SubjectPrefix != "" {
		parts = append(parts, "sub_prefix="+p.SubjectPrefix)
	}
	if p.ExpectedAudTenant != "" {
		parts = append(parts, "aud_tenant="+p.ExpectedAudTenant)
	}
	return strings.Join(parts, "|")
}

func matchProviderRegistration(providers []ProviderRegistration, iss, sub string, claims map[string]any) (ProviderRegistration, error) {
	var issuerMatches []ProviderRegistration
	for _, p := range providers {
		if p.Issuer == iss {
			issuerMatches = append(issuerMatches, p)
		}
	}
	if len(issuerMatches) == 0 {
		return ProviderRegistration{}, NewError(ErrIssuerMismatch, fmt.Sprintf("issuer %q does not match any registered Workload Identity Provider", iss))
	}

	var matched []ProviderRegistration
	var lastMismatchErr error

	for _, p := range issuerMatches {
		if p.TenantClaimName != "" {
			val, ok := getStringClaim(claims, p.TenantClaimName)
			if !ok || val != p.TenantClaimValue {
				lastMismatchErr = NewError(ErrTenantClaimMismatch,
					fmt.Sprintf("assertion claim %q does not match registered tenant value", p.TenantClaimName))
				continue
			}
		}
		if p.SubjectPrefix != "" && !strings.HasPrefix(sub, p.SubjectPrefix) {
			lastMismatchErr = NewError(ErrSubjectPrefixMismatch,
				fmt.Sprintf("assertion subject does not have required prefix %q", p.SubjectPrefix))
			continue
		}
		if p.ExpectedAudTenant != "" {
			val, ok := getStringClaim(claims, "aud_tenant")
			if !ok || val != p.ExpectedAudTenant {
				lastMismatchErr = NewError(ErrAudTenantMismatch,
					fmt.Sprintf("assertion \"aud_tenant\" does not match expected %q", p.ExpectedAudTenant))
				continue
			}
		}
		matched = append(matched, p)
	}

	if len(matched) == 0 {
		if lastMismatchErr != nil {
			return ProviderRegistration{}, lastMismatchErr
		}
		return ProviderRegistration{}, NewError(ErrIssuerMismatch, "assertion did not match any provider registration")
	}
	if len(matched) > 1 {
		// WAG §6.1: An Authorization Server MUST ensure that an assertion can match at most one registration.
		return ProviderRegistration{}, NewError(ErrAmbiguousProviderReg,
			fmt.Sprintf("assertion matched %d provider registrations for issuer %q; registrations must be unambiguous", len(matched), iss))
	}
	return matched[0], nil
}

func validateWAGTyp(rawTyp string, profile Profile, regAccepted, optAccepted []string) error {
	norm := NormalizeTyp(rawTyp)
	switch profile {
	case ProfileWAG:
		if norm != TypWAG {
			return NewError(ErrJWTTypInvalid, fmt.Sprintf("WAG assertion typ %q must be %q", rawTyp, TypWAG))
		}
		return nil
	case ProfileClaudeTag:
		accepted := regAccepted
		if len(accepted) == 0 {
			accepted = optAccepted
		}
		if len(accepted) == 0 {
			accepted = claudeTagDefaultAcceptedTyps
		}
		for _, a := range accepted {
			if norm == NormalizeTyp(a) {
				return nil
			}
		}
		return NewError(ErrJWTTypInvalid, fmt.Sprintf("assertion typ %q is not accepted by claude_tag profile", rawTyp))
	default:
		return NewError(ErrInvalidRequest, fmt.Sprintf("unknown verification profile %q", profile))
	}
}

func isAlgorithmAllowed(alg Algorithm, regAlgs, optAlgs []Algorithm, pqcOnly bool) bool {
	if pqcOnly && !alg.IsPQC() {
		return false
	}
	if len(regAlgs) > 0 {
		return slices.Contains(regAlgs, alg)
	}
	if len(optAlgs) > 0 {
		return slices.Contains(optAlgs, alg)
	}
	return alg.IsSupported()
}

func verifySignatureWithRegistration(
	ctx context.Context,
	decoded *DecodedJWS,
	reg ProviderRegistration,
	cache *JWKSCache,
	httpClient *http.Client,
	safeOpts SafeURLOptions,
) error {
	// 1. Try static JWKS first if configured on the registration.
	if reg.JWKS != nil {
		err := verifyWithJWKS(decoded, *reg.JWKS)
		if err == nil || strings.TrimSpace(reg.JWKSURI) == "" {
			return err
		}
	}

	// 2. Fetch JWKS from cache / discovery / explicit jwks_uri.
	if cache == nil {
		cache = NewJWKSCache(JWKSCacheOptions{
			SafeURLOptions: safeOpts,
			HTTPClient:     httpClient,
		})
	}

	set, err := cache.GetJWKS(ctx, reg.Issuer, reg.JWKSURI, false)
	if err != nil {
		return err
	}

	verifyErr := verifyWithJWKS(decoded, set)
	if verifyErr == nil {
		return nil
	}

	// On unknown kid (key rotation), attempt one cooldown-guarded forced JWKS refresh.
	if ve, ok := AsVerificationError(verifyErr); ok && ve.Code == ErrJWKSNoMatchingKey && decoded.Header.KID != "" {
		refreshed, rErr := cache.GetJWKS(ctx, reg.Issuer, reg.JWKSURI, true)
		if rErr != nil {
			return rErr
		}
		return verifyWithJWKS(decoded, refreshed)
	}

	return verifyErr
}

func verifyWithJWKS(decoded *DecodedJWS, set JWKS) error {
	if err := ValidatePublicJWKS(set); err != nil {
		return err
	}

	var candidates []JWK
	for _, k := range set.Keys {
		if !isJWKCompatibleWithAlg(k, decoded.Header.Alg) {
			continue
		}
		if decoded.Header.KID != "" && k.KID != "" && k.KID != decoded.Header.KID {
			continue
		}
		if decoded.Header.KID != "" && k.KID == "" {
			continue
		}
		candidates = append(candidates, k)
	}

	if len(candidates) == 0 {
		return NewError(ErrJWKSNoMatchingKey,
			fmt.Sprintf("no compatible verification key found in JWKS for alg=%s kid=%q", decoded.Header.Alg, decoded.Header.KID))
	}

	var lastErr error
	for _, candidate := range candidates {
		pub, err := PublicKeyFromJWK(candidate)
		if err != nil {
			lastErr = err
			continue
		}
		if err := VerifyJWSSignature(pub, decoded.Header.Alg, decoded.SigningInput, decoded.Signature); err == nil {
			return nil
		} else {
			lastErr = err
		}
	}

	if lastErr != nil {
		return lastErr
	}
	return NewError(ErrSignatureInvalid, "JWS signature verification failed")
}

func extractSingleAudience(claims map[string]any) (string, error) {
	raw, exists := claims["aud"]
	if !exists || raw == nil {
		return "", NewError(ErrClaimsInvalid, "WAG assertion missing required \"aud\" claim")
	}
	switch v := raw.(type) {
	case string:
		if v == "" {
			return "", NewError(ErrClaimsInvalid, "WAG assertion \"aud\" must not be empty")
		}
		return v, nil
	case []any:
		// WAG §5.1 requires a single audience value; accept a 1-element array for RFC 7519 interop.
		if len(v) != 1 {
			return "", NewError(ErrAudienceMismatch, "WAG assertion \"aud\" must specify a single audience value")
		}
		s, ok := v[0].(string)
		if !ok || s == "" {
			return "", NewError(ErrClaimsInvalid, "WAG assertion \"aud\" element must be a non-empty string")
		}
		return s, nil
	default:
		return "", NewError(ErrClaimsInvalid, "WAG assertion \"aud\" must be a string")
	}
}

func extractAudiences(claims map[string]any) ([]string, error) {
	raw, exists := claims["aud"]
	if !exists || raw == nil {
		return nil, NewError(ErrClaimsInvalid, "token missing required \"aud\" claim")
	}
	switch v := raw.(type) {
	case string:
		if v == "" {
			return nil, NewError(ErrClaimsInvalid, "token \"aud\" must not be empty")
		}
		return []string{v}, nil
	case []any:
		if len(v) == 0 {
			return nil, NewError(ErrClaimsInvalid, "token \"aud\" array must not be empty")
		}
		out := make([]string, 0, len(v))
		for _, item := range v {
			s, ok := item.(string)
			if !ok || s == "" {
				return nil, NewError(ErrClaimsInvalid, "token \"aud\" array must contain non-empty strings")
			}
			out = append(out, s)
		}
		return out, nil
	default:
		return nil, NewError(ErrClaimsInvalid, "token \"aud\" must be a string or string array")
	}
}

func validateTemporalClaims(claims map[string]any, now time.Time, clockSkew, maxTTL time.Duration) (expTime, iatTime time.Time, err error) {
	expSec, ok := getNumericDateClaim(claims, "exp")
	if !ok {
		return time.Time{}, time.Time{}, NewError(ErrClaimsInvalid, "token missing valid numeric \"exp\" claim")
	}
	iatSec, ok := getNumericDateClaim(claims, "iat")
	if !ok {
		return time.Time{}, time.Time{}, NewError(ErrClaimsInvalid, "token missing valid numeric \"iat\" claim")
	}

	expTime = time.Unix(expSec, 0).UTC()
	iatTime = time.Unix(iatSec, 0).UTC()

	if !expTime.After(iatTime) {
		return time.Time{}, time.Time{}, NewError(ErrClaimsInvalid, "token \"exp\" must be greater than \"iat\"")
	}
	if expTime.Sub(iatTime) > maxTTL {
		return time.Time{}, time.Time{}, NewError(ErrTokenTTLExceeded,
			fmt.Sprintf("token lifetime (%s) exceeds maximum allowed TTL (%s)", expTime.Sub(iatTime), maxTTL))
	}
	if !now.Before(expTime.Add(clockSkew)) {
		return time.Time{}, time.Time{}, NewError(ErrTokenExpired, "token has expired")
	}
	if iatTime.After(now.Add(clockSkew)) {
		return time.Time{}, time.Time{}, NewError(ErrTokenNotYetValid, "token \"iat\" is in the future")
	}

	if _, hasNbf := claims["nbf"]; hasNbf {
		nbfSec, ok := getNumericDateClaim(claims, "nbf")
		if !ok {
			return time.Time{}, time.Time{}, NewError(ErrClaimsInvalid, "token \"nbf\" claim must be a valid numeric timestamp")
		}
		nbfTime := time.Unix(nbfSec, 0).UTC()
		if nbfTime.After(now.Add(clockSkew)) {
			return time.Time{}, time.Time{}, NewError(ErrTokenNotYetValid, "token is not yet valid (nbf)")
		}
	}

	return expTime, iatTime, nil
}

func getStringClaim(claims map[string]any, key string) (string, bool) {
	raw, exists := claims[key]
	if !exists || raw == nil {
		return "", false
	}
	s, ok := raw.(string)
	return s, ok
}

func getNumericDateClaim(claims map[string]any, key string) (int64, bool) {
	raw, exists := claims[key]
	if !exists || raw == nil {
		return 0, false
	}
	switch v := raw.(type) {
	case json.Number:
		if i, err := v.Int64(); err == nil {
			return i, true
		}
		f, err := v.Float64()
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || math.Trunc(f) != f {
			return 0, false
		}
		return int64(f), true
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) || math.Trunc(v) != v {
			return 0, false
		}
		return int64(v), true
	case int64:
		return v, true
	case int:
		return int64(v), true
	case string:
		// Strictly reject stringified numeric dates per RFC 7519 §2.
		_ = strconv.ErrSyntax
		return 0, false
	default:
		return 0, false
	}
}

func parseActorClaim(raw any) *ActorClaim {
	m, ok := raw.(map[string]any)
	if !ok {
		return nil
	}
	sub, _ := m["sub"].(string)
	iss, _ := m["iss"].(string)
	if sub == "" && iss == "" {
		return nil
	}
	return &ActorClaim{
		Sub: sub,
		Iss: iss,
		Act: parseActorClaim(m["act"]),
	}
}

func resolveClockSkew(requested, fallback time.Duration) (time.Duration, error) {
	if requested < 0 {
		return 0, NewError(ErrInvalidRequest, "ClockSkew must be non-negative")
	}
	if requested == 0 {
		return fallback, nil
	}
	if requested > MaxAllowedClockSkew {
		return 0, NewError(ErrInvalidRequest, fmt.Sprintf("ClockSkew (%s) exceeds maximum (%s)", requested, MaxAllowedClockSkew))
	}
	return requested, nil
}

func resolveMaxTTL(requested, fallback, hardCap time.Duration) (time.Duration, error) {
	if requested < 0 {
		return 0, NewError(ErrInvalidRequest, "MaxTTL must be positive")
	}
	if requested == 0 {
		return fallback, nil
	}
	if requested > hardCap {
		return 0, NewError(ErrInvalidRequest, fmt.Sprintf("MaxTTL (%s) exceeds maximum allowed (%s)", requested, hardCap))
	}
	return requested, nil
}
