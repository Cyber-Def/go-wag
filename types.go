package wag

import (
	"net/url"
	"strings"
	"time"
	"unicode/utf8"
)

// ProviderRegistration configures a trusted Workload Identity Provider (WIdP)
// registration per WAG §6.
type ProviderRegistration struct {
	// ID uniquely names this registration inside the verifier / Authorization Server.
	// When omitted, a deterministic identifier derived from Issuer (and tenant binding) is used.
	ID string

	// Issuer is the WIdP issuer identifier URL (RFC 8414 §2, exact string match against `iss`).
	Issuer string

	// JWKS supplies static public keys. Set JWKSURI to allow remote fallback.
	JWKS *JWKS

	// JWKSURI overrides RFC 8414 / OIDC discovery with an explicit JWKS URL (optional).
	JWKSURI string

	// TenantClaimName and TenantClaimValue bind a shared multi-tenant WIdP registration
	// to a single customer partition (WAG §6.3, e.g., TenantClaimName: "tenant", TenantClaimValue: "org_123").
	TenantClaimName  string
	TenantClaimValue string

	// SubjectPrefix optionally restricts matching assertions to `sub` values carrying this prefix.
	SubjectPrefix string

	// ExpectedAudTenant optionally requires an exact `aud_tenant` claim value (WAG §6.3).
	ExpectedAudTenant string

	// AllowUnscopedSharedIssuer explicitly opts out of mandatory tenant isolation
	// for issuers in KnownSharedIssuers. Leave false in production.
	AllowUnscopedSharedIssuer bool

	// Profile overrides the top-level verification profile for this provider ("wag" or "claude_tag").
	Profile Profile

	// AcceptedTyps overrides accepted normalized `typ` headers for ProfileClaudeTag.
	AcceptedTyps []string

	// AllowedAlgorithms restricts permitted asymmetric JWS algorithms for this provider.
	AllowedAlgorithms []Algorithm
}

// PrincipalKey builds the collision-free compound WAG §4 agent identifier
// combining registrationID and sub. Always key ACLs, quotas, and audit records
// on PrincipalKey — NEVER on Subject alone and NEVER on DisplayNickname.
func PrincipalKey(registrationID, subject string) string {
	id := strings.ReplaceAll(url.PathEscape(registrationID), ":", "%3A")
	sub := strings.ReplaceAll(url.PathEscape(subject), ":", "%3A")
	return id + ":" + sub
}

// VerifiedAssertion holds the cryptographically verified claims and metadata of a WAG assertion.
type VerifiedAssertion struct {
	// RegistrationID identifies which ProviderRegistration verified this assertion.
	RegistrationID string

	// Issuer is the verified `iss` claim.
	Issuer string

	// Subject is the verified opaque `sub` claim (scoped to RegistrationID).
	Subject string

	// PrincipalKey is the WAG §4 compound identifier (RegistrationID + Subject).
	// Always use PrincipalKey for ACLs, databases, and audit correlation.
	PrincipalKey string

	// Audience is the verified `aud` claim value.
	Audience string

	// JTI is the verified unique token identifier.
	JTI string

	// IssuedAt and ExpiresAt are the verified `iat` and `exp` timestamps.
	IssuedAt  time.Time
	ExpiresAt time.Time

	// Scopes holds parsed space-delimited `scope` entries asserted by the WIdP.
	Scopes []string

	// DisplayNickname holds the sanitized, display-only `nickname` claim (<= 64 runes).
	// SECURITY (WAG §5.1, §10): NEVER use DisplayNickname for authorization, routing,
	// identity matching, or untrusted LLM prompt injection.
	DisplayNickname string

	// Algorithm is the verified JWS signing algorithm (classical or ML-DSA).
	Algorithm Algorithm

	// KID is the JWS header key identifier (if present).
	KID string

	// IsPQC is true when the assertion was signed with a post-quantum ML-DSA algorithm (RFC 9964).
	IsPQC bool

	// Claims contains the complete decoded JWT claims map for policy inspection.
	Claims map[string]any
}

// ActorClaim represents an RFC 8693 §4.1 `act` delegation claim.
type ActorClaim struct {
	Sub string      `json:"sub"`
	Iss string      `json:"iss,omitempty"`
	Act *ActorClaim `json:"act,omitempty"`
}

// VerifiedAccessToken holds the verified claims of an RFC 9068 `at+jwt` access token.
type VerifiedAccessToken struct {
	Issuer    string
	Subject   string
	Audience  []string
	JTI       string
	ClientID  string
	IssuedAt  time.Time
	ExpiresAt time.Time
	Scopes    []string
	Actor     *ActorClaim
	Algorithm Algorithm
	KID       string
	IsPQC     bool
	Claims    map[string]any
}

// sanitizeDisplayNickname strips ASCII control characters and truncates nickname
// to at most MaxNicknameRunes (64 Unicode code points) per WAG §5.1.
func sanitizeDisplayNickname(raw string) string {
	if raw == "" {
		return ""
	}
	var b strings.Builder
	count := 0
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			continue
		}
		if count >= MaxNicknameRunes {
			break
		}
		b.WriteRune(r)
		count++
	}
	return strings.TrimSpace(b.String())
}

// parseScopes splits an OAuth 2.0 RFC 6749 §3.3 space-delimited scope string into deduplicated tokens.
func parseScopes(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	fields := strings.Fields(raw)
	seen := make(map[string]struct{}, len(fields))
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if _, dup := seen[f]; !dup {
			seen[f] = struct{}{}
			out = append(out, f)
		}
	}
	return out
}

// HasAllScopes reports whether granted contains every scope in required.
func HasAllScopes(granted, required []string) bool {
	if len(required) == 0 {
		return true
	}
	set := make(map[string]struct{}, len(granted))
	for _, s := range granted {
		set[s] = struct{}{}
	}
	for _, r := range required {
		if _, ok := set[r]; !ok {
			return false
		}
	}
	return true
}

func validateNicknameLength(s string) bool {
	return utf8.RuneCountInString(s) <= MaxNicknameRunes
}
