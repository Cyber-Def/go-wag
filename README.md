# `go-wag`: PQC-ready Go SDK for Workload Authorization Grant (WAG)

[![Go CI](https://github.com/Cyber-Def/go-wag/actions/workflows/ci.yml/badge.svg)](https://github.com/Cyber-Def/go-wag/actions/workflows/ci.yml)

`go-wag` implements the IETF Workload Authorization Grant (WAG) (`draft-carleton-workload-authz-grant-02`) in pure Go 1.27+ using only the standard library. There are no external runtime dependencies (`go.mod` has no `require` block) and no CGO, which keeps the binary and supply-chain footprint small. Classical signature algorithms work alongside native post-quantum ML-DSA digital signatures standardized in RFC 9964 and NIST FIPS 204 (`crypto/mldsa`).

The library covers all four WAG roles and is built for AI agent gateways, remote Model Context Protocol (MCP) servers, Claude Managed Agents, Claude Tag, and post-quantum infrastructure such as [PostQ-Tunnel](https://github.com/Cyber-Def/postq-tunnel).

## Cryptography

- Classical asymmetric algorithms (`ES256`, `ES384`, `RS256`, `PS256`, `EdDSA`) interoperate with external workload identity providers including Anthropic, OpenAI, Okta, Ping Identity, and Defakto.
- Post-quantum ML-DSA signatures (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`) follow RFC 9964 and NIST FIPS 204 via the standard library `crypto/mldsa`, `kty: "AKP"` JWKs, and RFC 9964 §6 thumbprints, with an optional `PQCOnly: true` enforcement mode.

## Supported WAG roles

`NewTokenEndpoint` and `waghttp.NewAuthorizationServerMux` implement the authorization server role. The token endpoint handles RFC 7523 `POST /oauth/token` requests, enforces the no-refresh-token rule, binds RFC 8707 `resource` indicators, runs `Authorize` policy hooks, and mints RFC 9068 `at+jwt` access tokens using classical or ML-DSA keys.

Resource servers, MCP servers, and direct-bearer gateways can verify tokens with `VerifyAccessToken` and `VerifyWAGToken`, publish RFC 9728 metadata via `BuildProtectedResourceMetadata`, and wrap handlers with `waghttp.NewAccessTokenVerifier` or `waghttp.NewWAGVerifier`. Both `net/http` middlewares return RFC 9728 `WWW-Authenticate` challenges and strip incoming `Authorization` headers automatically.

Workload and agent clients have `DiscoverProtectedResource` (RFC 9728) and `DiscoverIssuer` (RFC 8414 / OIDC) for discovery, `ExchangeWAGGrant` for client-free RFC 7523 exchanges, and `ExchangeTokenForWAG` for RFC 8693 exchanges with `actor_token` delegation and transitive WAG-to-WAG federation.

`GenerateKeyPair`, `SignWAGToken`, `SignAccessToken`, `ExportPublicJWK`, `Thumbprint`, and `BuildASMetadata` cover workload identity providers and test setups.

## Security defaults

- `NewSafeHTTPClient` guards against SSRF and DNS rebinding. It resolves DNS once, blocks loopback, RFC 1918, link-local, cloud metadata (`169.254.169.254`), CGNAT, IPv4-mapped IPv6, 6to4, NAT64, Teredo, and octal IPs, dials the validated literal IP directly (DNS pinning), disables redirects, and caps responses at 256 KiB.
- RFC 8725 JWS verification rejects `alg: "none"`, symmetric `HS*` algorithms, embedded key headers (`jwk`, `jku`, `x5u`, `x5c`), unsupported `crit` headers, private keys inside public JWKS documents, and RSA keys `< 2048` bits.
- Shared issuers such as `https://identity.anthropic.com/agents` require tenant isolation (WAG §6.3, §10) and fail closed unless bound via `TenantClaimName` and `TenantClaimValue`, or via `SubjectPrefix`.
- Single-use `jti` replay protection is scoped per provider registration. `NewTokenEndpoint` and `waghttp.NewWAGVerifier` install a bounded `MemoryReplayStore` by default, and the `ReplayStore` interface supports distributed Redis or Postgres backends.
- Compound `PrincipalKey` values (WAG §4) pair `(registrationID, sub)` unambiguously so overlapping `sub` values across WIdPs never collide. `VerifyWAGToken` also strips control characters from `DisplayNickname` and caps it at 64 runes.

## Requirements

`go-wag` requires Go 1.27 or later because it uses the standard library `crypto/mldsa` package for FIPS 204 post-quantum signatures.

## Install

```bash
go get github.com/Cyber-Def/go-wag
```

## Quickstarts

### 1. Self-contained MCP gateway / PQC authorization server (two-step WAG flow)

Accept classical `ES256` WAG assertions from an external workload identity provider (such as Anthropic Managed Agents) and mint post-quantum `ML-DSA-65` RFC 9068 `at+jwt` access tokens for your MCP server:

```go
asPQCKeys, _ := wag.GenerateKeyPair(wag.AlgMLDSA65)

asMux, _, err := waghttp.NewAuthorizationServerMux(waghttp.AuthorizationServerMuxConfig{
	TokenConfig: wag.TokenEndpointConfig{
		VerifyWAGOptions: wag.VerifyWAGOptions{
			ExpectedAudience: []string{"https://mcp.example.com"},
			Providers: []wag.ProviderRegistration{
				{
					ID:               "anthropic-org",
					Issuer:           "https://identity.anthropic.com/agents",
					TenantClaimName:  "tenant",
					TenantClaimValue: "org_01HXYZ",
				},
			},
		},
		RequireResource:  true,
		AllowedResources: []string{"https://mcp.example.com/mcp"},
		AllowedScopes:    []string{"tools:read", "tools:execute"},
		AccessTokenSigner: &wag.AccessTokenSignerConfig{
			Issuer:    "https://mcp.example.com",
			Signer:    asPQCKeys.PrivateKey,
			Algorithm: wag.AlgMLDSA65,
			KID:       asPQCKeys.KID,
			TTL:       5 * time.Minute,
		},
	},
	Metadata: wag.BuildASMetadata(
		"https://mcp.example.com",
		"https://mcp.example.com/oauth/token",
		"https://mcp.example.com/.well-known/jwks.json",
		[]string{"tools:read", "tools:execute"},
		wag.SupportedAlgorithms(),
	),
	PublicJWKS: wag.JWKS{Keys: []wag.JWK{asPQCKeys.PublicJWK}},
})

mcpAuth, err := waghttp.NewAccessTokenVerifier(waghttp.AccessTokenVerifierConfig{
	VerifyAccessTokenOptions: wag.VerifyAccessTokenOptions{
		ExpectedIssuers:  []string{"https://mcp.example.com"},
		ExpectedAudience: []string{"https://mcp.example.com/mcp"},
		PQCOnly:          true,
		JWKS:             &wag.JWKS{Keys: []wag.JWK{asPQCKeys.PublicJWK}},
		RequiredScopes:   []string{"tools:read"},
	},
	ResourceMetadataURL: "https://mcp.example.com/.well-known/oauth-protected-resource",
})
```

See the full runnable example in [`examples/mcp-gateway/main.go`](examples/mcp-gateway/main.go):

```bash
go run ./examples/mcp-gateway
```

### 2. Direct-bearer gateway mode (`ProfileClaudeTag`)

Verify `Authorization: Bearer <wag>` directly at an API or MCP gateway without a separate `/oauth/token` exchange:

```go
verifier, err := waghttp.NewWAGVerifier(waghttp.WAGVerifierConfig{
	VerifyWAGOptions: wag.VerifyWAGOptions{
		ExpectedIssuer:   "https://identity.anthropic.com/agents",
		ExpectedAudience: []string{"https://api.example.com"},
		Profile:          wag.ProfileClaudeTag,
		TenantClaimName:  "tenant",
		TenantClaimValue: "org_01HXYZ",
	},
	ResourceMetadataURL: "https://api.example.com/.well-known/oauth-protected-resource",
})

mux.Handle("/mcp", verifier.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	assertion, _ := waghttp.AssertionFromContext(r.Context())
	// Always key ACLs, rate limits, and audit logs on assertion.PrincipalKey (NEVER Subject alone or DisplayNickname).
	_ = assertion.PrincipalKey
})))
```

### 3. Production distributed replay store

For horizontal multi-instance deployments, implement `wag.ReplayStore` backed by Redis (`SET key 1 PX ttl NX`) or Postgres and pass it via `ReplayStore`:

```go
type ReplayStore interface {
	Consume(ctx context.Context, registrationID, jti string, expiresAt time.Time) (bool, error)
}
```

## Post-quantum token sizes (RFC 9964)

| Algorithm | NIST level | Public key | Signature | Typical compact JWT |
| :--- | :---: | :---: | :---: | :---: |
| `ES256` | Classical | 64 B | 64 B | ~0.5 KB |
| `EdDSA` (Ed25519) | Classical | 32 B | 64 B | ~0.5 KB |
| `ML-DSA-44` | Category 2 | 1,312 B | 2,420 B | ~3.7 KB |
| `ML-DSA-65` | Category 3 | 1,952 B | 3,309 B | ~4.9 KB |
| `ML-DSA-87` | Category 5 | 2,592 B | 4,627 B | ~6.7 KB |

When deploying `ML-DSA-65` or `ML-DSA-87` behind reverse proxies (nginx, Cloudflare, ALB), check that HTTP header buffer limits allow ~8 KB `Authorization` headers.

## Development and testing

```bash
make check   # go vet + go test -race
make fuzz    # run JWS, WAG verifier, and token request fuzzers
```

## Security

See [SECURITY.md](SECURITY.md) for the threat model, security invariants, and vulnerability disclosure policy.

## License

[Apache-2.0](LICENSE)
