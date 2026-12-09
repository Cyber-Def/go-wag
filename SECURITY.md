# Security policy and threat model (`go-wag`)

## Security invariants

### Compound agent principal (`PrincipalKey`, WAG §4)

Different workload identity providers or customer partitions may assign identical opaque `sub` strings. Always key ACLs, quotas, databases, and audit logs on `VerifiedAssertion.PrincipalKey` (`(registrationID, sub)`), never on `Subject` alone.

### Untrusted `nickname` (WAG §5.1, §10)

`VerifyWAGToken` sanitizes `DisplayNickname` by stripping control characters and capping it at 64 Unicode code points. Treat it as display text only, and never use `DisplayNickname` for authorization, routing, or LLM prompts.

### Mandatory shared-issuer tenant isolation (WAG §6.3, §10)

Multi-tenant shared issuers listed in `KnownSharedIssuers`, such as `https://identity.anthropic.com/agents`, fail closed with `ErrSharedIssuerUnscoped` unless bound via `TenantClaimName` and `TenantClaimValue` or via `SubjectPrefix`. You can explicitly override this check with `AllowUnscopedSharedIssuer: true`.

### Unambiguous provider registration matching (WAG §6.1)

An assertion matching more than one `ProviderRegistration` fails closed with `ErrAmbiguousProviderReg`. Signature verification uses only keys belonging to the single matched registration.

### RFC 8725 JWS hardening

- Token verification rejects `alg: "none"`, symmetric `HS*` algorithms, and unrecognized algorithms.
- Embedded key and key-reference headers (`jwk`, `jku`, `x5u`, `x5c`) and unsupported `crit` headers cause verification to fail.
- Public JWKS documents cannot contain private or symmetric key material (`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, `priv`, `k`, `kty: "oct"`).
- RSA keys must be `>= 2048` bits, and `ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87` require FIPS 204 parameter matching (RFC 9964 pure ML-DSA with an empty context string).

### SSRF and DNS rebinding protection

`NewSafeHTTPClient` validates URL syntax and blocks private and reserved IPv4 and IPv6 ranges, including cloud metadata (`169.254.169.254`), IPv4-mapped IPv6, 6to4, NAT64, Teredo, and obfuscated numeric IPv4 addresses. It resolves DNS once and dials the validated IP literal directly (DNS pinning), disables redirects, and bounds response bodies to 256 KiB.

### Post-verification replay consumption

`VerifyWAGToken` consumes `(registrationID, jti)` in `ReplayStore` only after cryptographic signature and claim validation succeed, so unauthenticated callers cannot poison the replay store.

### No refresh tokens (WAG §5)

`TokenEndpoint` never issues refresh tokens. Minted access tokens are short-lived and bound to an audience via RFC 8707 `resource`.

### Credential stripping at gateways

`waghttp.WAGVerifier` and `waghttp.AccessTokenVerifier` strip the incoming `Authorization` header by default before forwarding requests upstream.

## Reporting vulnerabilities

Please do not open public issues for security vulnerabilities. Report them privately to the maintainers via GitHub Security Advisories.
