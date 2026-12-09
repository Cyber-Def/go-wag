package wag

import "time"

// Standard Workload Authorization Grant (WAG) URNs, media types, algorithms,
// and security defaults implementing:
//   - IETF Workload Authorization Grant (draft-carleton-workload-authz-grant-02)
//   - RFC 7523 (JWT Profile for OAuth 2.0 Client Authentication and Authorization Grants)
//   - RFC 8414 (OAuth 2.0 Authorization Server Metadata)
//   - RFC 8693 (OAuth 2.0 Token Exchange)
//   - RFC 8707 (Resource Indicators for OAuth 2.0)
//   - RFC 8725 (JSON Web Token Best Current Practices)
//   - RFC 9068 (JSON Web Token Profile for OAuth 2.0 Access Tokens)
//   - RFC 9728 (OAuth 2.0 Protected Resource Metadata)
//   - RFC 9964 (ML-DSA for JOSE and COSE / FIPS 204)
const (
	// GrantTypeJWTBearer is the RFC 7523 JWT Bearer grant type URN.
	GrantTypeJWTBearer = "urn:ietf:params:oauth:grant-type:jwt-bearer"

	// GrantTypeTokenExchange is the RFC 8693 OAuth 2.0 Token Exchange grant type URN.
	GrantTypeTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange"

	// GrantProfileWAG is the RFC 8414 authorization_grant_profiles_supported URN for WAG.
	GrantProfileWAG = "urn:ietf:params:oauth:grant-profile:wag"

	// TokenTypeWAG is the RFC 8693 token type URN for Workload Authorization Grants.
	TokenTypeWAG = "urn:ietf:params:oauth:token-type:wag"

	// TokenTypeAccessToken is the RFC 8693 token type URN for standard OAuth 2.0 access tokens.
	TokenTypeAccessToken = "urn:ietf:params:oauth:token-type:access_token"

	// TypWAG is the JWS typ media subtype for Workload Authorization Grants.
	TypWAG = "oauth-wag+jwt"

	// TypAccessToken is the JWS typ media subtype for RFC 9068 JWT OAuth 2.0 access tokens.
	TypAccessToken = "at+jwt"
)

// Algorithm represents a supported asymmetric JWS signing algorithm.
// Symmetric algorithms (HS*) and "none" are strictly forbidden.
type Algorithm string

const (
	// Classical asymmetric JWS algorithms (for full interoperability with external WIdPs).
	AlgES256 Algorithm = "ES256"
	AlgES384 Algorithm = "ES384"
	AlgRS256 Algorithm = "RS256"
	AlgPS256 Algorithm = "PS256"
	AlgEdDSA Algorithm = "EdDSA"

	// Post-quantum ML-DSA algorithms standardized in RFC 9964 / NIST FIPS 204.
	AlgMLDSA44 Algorithm = "ML-DSA-44"
	AlgMLDSA65 Algorithm = "ML-DSA-65"
	AlgMLDSA87 Algorithm = "ML-DSA-87"
)

// IsPQC reports whether the algorithm is a post-quantum ML-DSA scheme (RFC 9964).
func (a Algorithm) IsPQC() bool {
	switch a {
	case AlgMLDSA44, AlgMLDSA65, AlgMLDSA87:
		return true
	default:
		return false
	}
}

// IsSupported reports whether the algorithm is supported by this package.
func (a Algorithm) IsSupported() bool {
	switch a {
	case AlgES256, AlgES384, AlgRS256, AlgPS256, AlgEdDSA,
		AlgMLDSA44, AlgMLDSA65, AlgMLDSA87:
		return true
	default:
		return false
	}
}

// ClassicalAlgorithms lists all supported classical asymmetric JWS algorithms.
func ClassicalAlgorithms() []Algorithm {
	return []Algorithm{AlgES256, AlgES384, AlgRS256, AlgPS256, AlgEdDSA}
}

// PQCAlgorithms lists all supported RFC 9964 post-quantum ML-DSA JWS algorithms.
func PQCAlgorithms() []Algorithm {
	return []Algorithm{AlgMLDSA44, AlgMLDSA65, AlgMLDSA87}
}

// SupportedAlgorithms lists all supported classical and post-quantum asymmetric JWS algorithms.
func SupportedAlgorithms() []Algorithm {
	return []Algorithm{
		AlgES256, AlgES384, AlgRS256, AlgPS256, AlgEdDSA,
		AlgMLDSA44, AlgMLDSA65, AlgMLDSA87,
	}
}

// Profile selects the WAG assertion verification profile.
type Profile string

const (
	// ProfileWAG enforces strict IETF WAG draft rules (typ MUST be "oauth-wag+jwt").
	ProfileWAG Profile = "wag"

	// ProfileClaudeTag enables compatibility with direct-bearer gateway assertions
	// (such as Anthropic Claude Tag) where typ may be "oauth-wag+jwt", "jwt", or omitted.
	ProfileClaudeTag Profile = "claude_tag"
)

// Security defaults and hard upper bounds.
const (
	// DefaultWAGMaxTTL is the default maximum allowed WAG lifetime (exp - iat): 15 minutes.
	DefaultWAGMaxTTL = 15 * time.Minute

	// MaxAllowedWAGTTL is the hard cap for WAG assertion max TTL validation (15 minutes).
	MaxAllowedWAGTTL = 15 * time.Minute

	// DefaultWAGClockSkew is the default clock skew tolerance for WAG verification.
	DefaultWAGClockSkew = 60 * time.Second

	// DefaultAccessTokenMaxTTL is the default maximum allowed RFC 9068 access token lifetime.
	DefaultAccessTokenMaxTTL = 1 * time.Hour

	// MaxAllowedAccessTokenTTL is the hard cap for access token max TTL validation (24 hours).
	MaxAllowedAccessTokenTTL = 24 * time.Hour

	// DefaultAccessTokenClockSkew is the default clock skew tolerance for access token verification.
	DefaultAccessTokenClockSkew = 30 * time.Second

	// MaxAllowedClockSkew caps user-supplied clock skew to 5 minutes.
	MaxAllowedClockSkew = 5 * time.Minute

	// DefaultSignedWAGTTL is the default lifetime when signing new WAG assertions.
	DefaultSignedWAGTTL = 60 * time.Second

	// DefaultSignedAccessTokenTTL is the default lifetime when minting RFC 9068 access tokens.
	DefaultSignedAccessTokenTTL = 5 * time.Minute

	// MaxNicknameRunes is the maximum display length for the WAG nickname claim (64 Unicode code points).
	MaxNicknameRunes = 64

	// MaxJTILength is the maximum accepted length for the jti claim in bytes.
	MaxJTILength = 512

	// MaxJWTBytes caps raw compact JWS token size (32 KiB: generous for ML-DSA-87 + rich claims, safe against DoS).
	MaxJWTBytes = 32 * 1024

	// DefaultMaxTokenRequestBytes caps POST /oauth/token form bodies (64 KiB).
	DefaultMaxTokenRequestBytes int64 = 64 * 1024

	// DefaultMaxResponseBytes caps discovery and JWKS HTTP responses (256 KiB).
	DefaultMaxResponseBytes int64 = 256 * 1024

	// DefaultFetchTimeout is the default HTTP timeout for discovery, JWKS, and token exchange calls.
	DefaultFetchTimeout = 5 * time.Second

	// DefaultJWKSTTL is the default cache TTL for fetched JWKS sets.
	DefaultJWKSTTL = 5 * time.Minute

	// DefaultJWKSKidMissCooldown is the minimum interval between forced JWKS refreshes on unknown kid.
	DefaultJWKSKidMissCooldown = 30 * time.Second

	// DefaultMaxReplayEntries bounds in-memory JTI replay store size against memory exhaustion.
	DefaultMaxReplayEntries = 100_000

	// MinRSABits enforces at least 2048-bit RSA keys for RS256 and PS256.
	MinRSABits = 2048
)

// KnownSharedIssuers lists multi-tenant shared Workload Identity Providers where
// iss alone does not uniquely identify a single customer tenant (WAG §6.3, §10).
// Registrations matching these issuers MUST configure tenant isolation
// (TenantClaimName + TenantClaimValue or SubjectPrefix) unless
// AllowUnscopedSharedIssuer is explicitly set to true.
var KnownSharedIssuers = []string{
	"https://identity.anthropic.com/agents",
}

// isKnownSharedIssuer reports whether issuer matches a known multi-tenant shared WIdP.
func isKnownSharedIssuer(issuer string) bool {
	for _, shared := range KnownSharedIssuers {
		if issuer == shared {
			return true
		}
	}
	return false
}

// forbiddenJWSHeaders are RFC 8725 header parameters strictly rejected to block
// key-injection and SSRF attacks.
var forbiddenJWSHeaders = []string{"jwk", "jku", "x5u", "x5c"}

// claudeTagDefaultAcceptedTyps defines normalized typ values accepted under ProfileClaudeTag.
// Empty string represents an omitted typ header.
var claudeTagDefaultAcceptedTyps = []string{TypWAG, "jwt", ""}
