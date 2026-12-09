package wag

import (
	"crypto"
	"crypto/rand"
	"fmt"
	"maps"
	"strings"
	"time"
)

// SignWAGOptions configures signing a Workload Authorization Grant JWT (`oauth-wag+jwt`).
type SignWAGOptions struct {
	// Issuer is the Workload Identity Provider issuer identifier (REQUIRED).
	Issuer string

	// Subject is the opaque, immutable Agent Identifier (REQUIRED).
	Subject string

	// Audience is the target Authorization Server issuer identifier (REQUIRED).
	Audience string

	// Signer is the asymmetric private key (ECDSA, RSA, Ed25519, or ML-DSA).
	// Provide either Signer or PrivateJWK.
	Signer crypto.Signer

	// PrivateJWK is an optional private JWK alternative to Signer.
	PrivateJWK *JWK

	// Algorithm selects the JWS signing algorithm (inferred from key if empty).
	Algorithm Algorithm

	// KID sets the JWS header key identifier (inferred from PrivateJWK.KID if empty).
	KID string

	// Typ overrides the JWS `typ` header (defaults to "oauth-wag+jwt").
	Typ string

	// TTL sets assertion lifetime (defaults to DefaultSignedWAGTTL = 60s).
	TTL time.Duration

	// Now overrides the current wall-clock time for deterministic tests.
	Now func() time.Time

	// JTI overrides the unique token identifier (auto-generated random UUIDv4 if empty).
	JTI string

	// Scopes specifies optional OAuth 2.0 scopes asserted by the WIdP.
	Scopes []string

	// Nickname sets the optional display-only human-readable nickname (<= 64 runes).
	Nickname string

	// Roles sets the optional `roles` claim array (WAG §6.2.1 example pattern).
	Roles []string

	// AudTenant sets the optional `aud_tenant` claim (WAG §6.3).
	AudTenant string

	// ExtraClaims attaches custom platform claims (e.g. "tenant": "org_123").
	// Reserved standard claims (iss, sub, aud, exp, iat, jti) cannot be overwritten via ExtraClaims.
	ExtraClaims map[string]any
}

// SignWAGToken mints and signs a compliant Workload Authorization Grant compact JWS.
// Supports both classical algorithms (ES256, ES384, RS256, PS256, EdDSA) and
// RFC 9964 post-quantum ML-DSA algorithms (ML-DSA-44, ML-DSA-65, ML-DSA-87).
func SignWAGToken(opts SignWAGOptions) (string, error) {
	if strings.TrimSpace(opts.Issuer) == "" {
		return "", NewError(ErrInvalidRequest, "Issuer is required to sign a WAG assertion")
	}
	if strings.TrimSpace(opts.Subject) == "" {
		return "", NewError(ErrInvalidRequest, "Subject is required to sign a WAG assertion")
	}
	if strings.TrimSpace(opts.Audience) == "" {
		return "", NewError(ErrInvalidRequest, "Audience is required to sign a WAG assertion")
	}

	signer, alg, kid, err := resolveSigningKey(opts.Signer, opts.PrivateJWK, opts.Algorithm, opts.KID)
	if err != nil {
		return "", err
	}

	ttl := opts.TTL
	if ttl <= 0 {
		ttl = DefaultSignedWAGTTL
	}
	if ttl > MaxAllowedWAGTTL {
		return "", NewError(ErrTokenTTLExceeded, fmt.Sprintf("WAG TTL (%s) exceeds maximum allowed (%s)", ttl, MaxAllowedWAGTTL))
	}

	if opts.Nickname != "" && !validateNicknameLength(opts.Nickname) {
		return "", NewError(ErrInvalidRequest, fmt.Sprintf("nickname exceeds %d Unicode code points", MaxNicknameRunes))
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()

	jti := opts.JTI
	if jti == "" {
		jti, err = generateUUIDv4()
		if err != nil {
			return "", err
		}
	}

	claims := make(map[string]any, len(opts.ExtraClaims)+10)
	maps.Copy(claims, opts.ExtraClaims)

	claims["iss"] = opts.Issuer
	claims["sub"] = opts.Subject
	claims["aud"] = opts.Audience
	claims["iat"] = now.Unix()
	claims["exp"] = now.Add(ttl).Unix()
	claims["jti"] = jti

	if len(opts.Scopes) > 0 {
		claims["scope"] = strings.Join(opts.Scopes, " ")
	}
	if opts.Nickname != "" {
		claims["nickname"] = opts.Nickname
	}
	if len(opts.Roles) > 0 {
		claims["roles"] = opts.Roles
	}
	if opts.AudTenant != "" {
		claims["aud_tenant"] = opts.AudTenant
	}

	typ := opts.Typ
	if typ == "" {
		typ = TypWAG
	}

	return SignCompactJWS(signer, alg, typ, kid, claims)
}

// SignAccessTokenOptions configures signing an RFC 9068 `at+jwt` OAuth 2.0 access token.
type SignAccessTokenOptions struct {
	// Issuer is the Authorization Server issuer identifier (REQUIRED).
	Issuer string

	// Subject is the principal identifier (defaults to compound PrincipalKey in TokenEndpoint) (REQUIRED).
	Subject string

	// Audience is the target protected resource URI(s) (REQUIRED).
	Audience []string

	// Signer is the Authorization Server asymmetric signing key (classical or ML-DSA).
	Signer crypto.Signer

	// PrivateJWK is an optional private JWK alternative to Signer.
	PrivateJWK *JWK

	// Algorithm selects the JWS signing algorithm (inferred from key if empty).
	Algorithm Algorithm

	// KID sets the JWS header key identifier.
	KID string

	// Typ overrides the JWS `typ` header (defaults to "at+jwt").
	Typ string

	// TTL sets access token lifetime (defaults to DefaultSignedAccessTokenTTL = 5m).
	TTL time.Duration

	// Now overrides the current wall-clock time for deterministic tests.
	Now func() time.Time

	// JTI overrides the unique token identifier (auto-generated random UUIDv4 if empty).
	JTI string

	// ClientID identifies the OAuth client that requested the token (REQUIRED).
	ClientID string

	// Scopes specifies granted OAuth 2.0 scopes.
	Scopes []string

	// Actor sets an optional RFC 8693 §4.1 `act` delegation claim.
	Actor *ActorClaim

	// ExtraClaims attaches custom claims without overwriting reserved standard claims.
	ExtraClaims map[string]any
}

// SignAccessToken mints and signs an RFC 9068 `at+jwt` OAuth 2.0 access token.
func SignAccessToken(opts SignAccessTokenOptions) (string, error) {
	if strings.TrimSpace(opts.Issuer) == "" {
		return "", NewError(ErrInvalidRequest, "Issuer is required to sign an access token")
	}
	if strings.TrimSpace(opts.Subject) == "" {
		return "", NewError(ErrInvalidRequest, "Subject is required to sign an access token")
	}
	if len(opts.Audience) == 0 {
		return "", NewError(ErrInvalidRequest, "Audience is required to sign an access token")
	}
	if strings.TrimSpace(opts.ClientID) == "" {
		return "", NewError(ErrInvalidRequest, "ClientID is required to sign an access token")
	}

	signer, alg, kid, err := resolveSigningKey(opts.Signer, opts.PrivateJWK, opts.Algorithm, opts.KID)
	if err != nil {
		return "", err
	}

	ttl := opts.TTL
	if ttl <= 0 {
		ttl = DefaultSignedAccessTokenTTL
	}
	if ttl > MaxAllowedAccessTokenTTL {
		return "", NewError(ErrTokenTTLExceeded, fmt.Sprintf("access token TTL (%s) exceeds maximum allowed (%s)", ttl, MaxAllowedAccessTokenTTL))
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()

	jti := opts.JTI
	if jti == "" {
		jti, err = generateUUIDv4()
		if err != nil {
			return "", err
		}
	}

	claims := make(map[string]any, len(opts.ExtraClaims)+10)
	maps.Copy(claims, opts.ExtraClaims)

	claims["iss"] = opts.Issuer
	claims["sub"] = opts.Subject
	if len(opts.Audience) == 1 {
		claims["aud"] = opts.Audience[0]
	} else {
		claims["aud"] = opts.Audience
	}
	claims["iat"] = now.Unix()
	claims["exp"] = now.Add(ttl).Unix()
	claims["jti"] = jti

	claims["client_id"] = opts.ClientID
	if len(opts.Scopes) > 0 {
		claims["scope"] = strings.Join(opts.Scopes, " ")
	} else {
		delete(claims, "scope")
	}
	if opts.Actor != nil {
		claims["act"] = opts.Actor
	}

	typ := opts.Typ
	if typ == "" {
		typ = TypAccessToken
	}

	return SignCompactJWS(signer, alg, typ, kid, claims)
}

func resolveSigningKey(signer crypto.Signer, privJWK *JWK, alg Algorithm, kid string) (crypto.Signer, Algorithm, string, error) {
	if signer == nil && privJWK != nil {
		parsed, err := PrivateKeyFromJWK(*privJWK)
		if err != nil {
			return nil, "", "", err
		}
		signer = parsed
		if alg == "" && privJWK.Alg != "" {
			alg = Algorithm(privJWK.Alg)
		}
		if kid == "" {
			kid = privJWK.KID
		}
	}
	if signer == nil {
		return nil, "", "", NewError(ErrInvalidRequest, "either Signer or PrivateJWK must be provided")
	}
	if alg == "" {
		inferred, err := inferAlgorithmFromSigner(signer)
		if err != nil {
			return nil, "", "", err
		}
		alg = inferred
	}
	return signer, alg, kid, nil
}

func generateUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate random JTI: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40 // Version 4
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 4122 variant
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
