package wag

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// TokenResponse represents an OAuth 2.0 token endpoint response from
// RFC 7523 jwt-bearer or RFC 8693 token-exchange.
type TokenResponse struct {
	AccessToken     string         `json:"access_token"`
	TokenType       string         `json:"token_type"`
	ExpiresIn       int64          `json:"expires_in,omitempty"`
	Scope           string         `json:"scope,omitempty"`
	IssuedTokenType string         `json:"issued_token_type,omitempty"`
	Raw             map[string]any `json:"-"`
}

// ExchangeWAGGrantOptions configures a client-free RFC 7523 jwt-bearer grant exchange.
type ExchangeWAGGrantOptions struct {
	SafeURLOptions

	// TokenEndpoint is the Authorization Server's OAuth 2.0 token endpoint URL (REQUIRED).
	TokenEndpoint string

	// Assertion is the signed Workload Authorization Grant JWT (`oauth-wag+jwt`) (REQUIRED).
	Assertion string

	// Resource is the optional RFC 8707 target protected resource URI.
	Resource string

	// Scopes specifies optional requested OAuth 2.0 scopes.
	Scopes []string

	// ExtraParams appends custom form parameters if needed.
	ExtraParams map[string]string

	// Headers adds custom HTTP request headers if needed.
	Headers map[string]string

	// HTTPClient optionally overrides the SSRF-hardened default client.
	HTTPClient *http.Client

	// Timeout sets the HTTP request timeout (default 5s).
	Timeout time.Duration

	// MaxBytes caps the JSON response body size (default 256 KiB).
	MaxBytes int64
}

// ExchangeWAGGrant performs a client-free RFC 7523 `jwt-bearer` token exchange
// presenting a WAG assertion to an Authorization Server's token endpoint.
func ExchangeWAGGrant(ctx context.Context, opts ExchangeWAGGrantOptions) (*TokenResponse, error) {
	if _, err := ValidateSafeURL(opts.TokenEndpoint, opts.SafeURLOptions); err != nil {
		return nil, err
	}
	if strings.TrimSpace(opts.Assertion) == "" {
		return nil, NewError(ErrInvalidRequest, "Assertion is required for ExchangeWAGGrant")
	}

	form := url.Values{}
	form.Set("grant_type", GrantTypeJWTBearer)
	form.Set("assertion", opts.Assertion)
	if opts.Resource != "" {
		form.Set("resource", opts.Resource)
	}
	if len(opts.Scopes) > 0 {
		form.Set("scope", strings.Join(opts.Scopes, " "))
	}
	for k, v := range opts.ExtraParams {
		if k != "grant_type" && k != "assertion" {
			form.Set(k, v)
		}
	}

	return postTokenForm(ctx, opts.TokenEndpoint, form, opts.Headers, opts.HTTPClient, opts.SafeURLOptions, opts.Timeout, opts.MaxBytes)
}

// ExchangeTokenForWAGOptions configures an RFC 8693 `token-exchange` call
// (access token -> WAG, 1-step transitive WAG -> WAG, and optional `actor_token` delegation).
type ExchangeTokenForWAGOptions struct {
	SafeURLOptions

	// TokenEndpoint is the WIdP / Authorization Server token endpoint URL (REQUIRED).
	TokenEndpoint string

	// SubjectToken is the input token being exchanged (access token or inbound WAG) (REQUIRED).
	SubjectToken string

	// SubjectTokenType sets RFC 8693 `subject_token_type` (defaults to TokenTypeAccessToken).
	// Use TokenTypeWAG for 1-step transitive WAG -> WAG federation.
	SubjectTokenType string

	// RequestedTokenType sets RFC 8693 `requested_token_type` (defaults to TokenTypeWAG).
	RequestedTokenType string

	// Audience specifies the target downstream Authorization Server or MCP audience.
	Audience string

	// Resource specifies an optional RFC 8707 target resource URI.
	Resource string

	// Scopes specifies optional requested OAuth 2.0 scopes.
	Scopes []string

	// ActorToken supplies an optional RFC 8693 `actor_token` for delegation composition.
	ActorToken string

	// ActorTokenType sets RFC 8693 `actor_token_type` (defaults to TokenTypeWAG when ActorToken is set).
	ActorTokenType string

	// Authorization sets an optional HTTP Authorization header (e.g. "Bearer ...").
	Authorization string

	// ExtraParams appends custom form parameters if needed.
	ExtraParams map[string]string

	// Headers adds custom HTTP request headers if needed.
	Headers map[string]string

	// HTTPClient optionally overrides the SSRF-hardened default client.
	HTTPClient *http.Client

	// Timeout sets the HTTP request timeout (default 5s).
	Timeout time.Duration

	// MaxBytes caps the JSON response body size (default 256 KiB).
	MaxBytes int64
}

// ExchangeTokenForWAG performs an RFC 8693 OAuth 2.0 Token Exchange to obtain a WAG assertion.
func ExchangeTokenForWAG(ctx context.Context, opts ExchangeTokenForWAGOptions) (*TokenResponse, error) {
	if _, err := ValidateSafeURL(opts.TokenEndpoint, opts.SafeURLOptions); err != nil {
		return nil, err
	}
	if strings.TrimSpace(opts.SubjectToken) == "" {
		return nil, NewError(ErrInvalidRequest, "SubjectToken is required for ExchangeTokenForWAG")
	}

	subType := opts.SubjectTokenType
	if subType == "" {
		subType = TokenTypeAccessToken
	}
	reqType := opts.RequestedTokenType
	if reqType == "" {
		reqType = TokenTypeWAG
	}

	form := url.Values{}
	form.Set("grant_type", GrantTypeTokenExchange)
	form.Set("subject_token", opts.SubjectToken)
	form.Set("subject_token_type", subType)
	form.Set("requested_token_type", reqType)

	if opts.Audience != "" {
		form.Set("audience", opts.Audience)
	}
	if opts.Resource != "" {
		form.Set("resource", opts.Resource)
	}
	if len(opts.Scopes) > 0 {
		form.Set("scope", strings.Join(opts.Scopes, " "))
	}
	if opts.ActorToken != "" {
		actorType := opts.ActorTokenType
		if actorType == "" {
			actorType = TokenTypeWAG
		}
		form.Set("actor_token", opts.ActorToken)
		form.Set("actor_token_type", actorType)
	}
	for k, v := range opts.ExtraParams {
		if k != "grant_type" && k != "subject_token" && k != "subject_token_type" {
			form.Set(k, v)
		}
	}

	headers := make(map[string]string, len(opts.Headers)+1)
	for k, v := range opts.Headers {
		headers[k] = v
	}
	if opts.Authorization != "" {
		headers["Authorization"] = opts.Authorization
	}

	return postTokenForm(ctx, opts.TokenEndpoint, form, headers, opts.HTTPClient, opts.SafeURLOptions, opts.Timeout, opts.MaxBytes)
}

func postTokenForm(
	ctx context.Context,
	endpoint string,
	form url.Values,
	headers map[string]string,
	client *http.Client,
	safeOpts SafeURLOptions,
	timeout time.Duration,
	maxBytes int64,
) (*TokenResponse, error) {
	if client == nil {
		client = NewSafeHTTPClient(SafeHTTPClientOptions{
			SafeURLOptions: safeOpts,
			Timeout:        timeout,
		})
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxResponseBytes
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, WrapError(ErrExchangeFailed, "failed to construct token exchange request", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := client.Do(req)
	if err != nil {
		if isSSRFError(err) {
			return nil, err
		}
		return nil, WrapError(ErrExchangeFailed, "token exchange HTTP request failed", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var errBody OAuthErrorBody
		_ = readBoundedJSON(resp, maxBytes, &errBody, ErrExchangeFailed)
		return nil, mapRemoteOAuthError(resp.StatusCode, errBody)
	}

	var raw map[string]any
	if err := readBoundedJSON(resp, maxBytes, &raw, ErrExchangeFailed); err != nil {
		return nil, err
	}

	accessToken, _ := raw["access_token"].(string)
	if accessToken == "" {
		return nil, NewError(ErrExchangeFailed, "token endpoint response missing access_token")
	}
	tokenType, _ := raw["token_type"].(string)
	scope, _ := raw["scope"].(string)
	issuedType, _ := raw["issued_token_type"].(string)

	var expiresIn int64
	if rawExp, ok := raw["expires_in"].(float64); ok && rawExp > 0 {
		expiresIn = int64(rawExp)
	}

	return &TokenResponse{
		AccessToken:     accessToken,
		TokenType:       tokenType,
		ExpiresIn:       expiresIn,
		Scope:           scope,
		IssuedTokenType: issuedType,
		Raw:             raw,
	}, nil
}

func mapRemoteOAuthError(status int, body OAuthErrorBody) *VerificationError {
	desc := strings.TrimSpace(body.ErrorDescription)
	if desc == "" {
		if body.Error != "" {
			desc = fmt.Sprintf("token endpoint rejected request with %q", body.Error)
		} else {
			desc = fmt.Sprintf("token endpoint returned HTTP %d", status)
		}
	}

	var code ErrorCode
	var oauthErr OAuthErrorCode

	switch body.Error {
	case OAuthErrInvalidGrant:
		code, oauthErr = ErrInvalidGrant, OAuthErrInvalidGrant
	case OAuthErrInvalidRequest:
		code, oauthErr = ErrInvalidRequest, OAuthErrInvalidRequest
	case OAuthErrInvalidScope:
		code, oauthErr = ErrInvalidScope, OAuthErrInvalidScope
	case OAuthErrInsufficientScope:
		code, oauthErr = ErrInsufficientScope, OAuthErrInsufficientScope
	case OAuthErrInvalidTarget:
		code, oauthErr = ErrInvalidTarget, OAuthErrInvalidTarget
	case OAuthErrInvalidToken:
		code, oauthErr = ErrInvalidToken, OAuthErrInvalidToken
	case OAuthErrUnsupportedGrantType:
		code, oauthErr = ErrUnsupportedGrantType, OAuthErrUnsupportedGrantType
	case OAuthErrTemporarilyUnavailable:
		code, oauthErr = ErrJWKSUnavailable, OAuthErrTemporarilyUnavailable
	case OAuthErrServerError:
		code, oauthErr = ErrExchangeFailed, OAuthErrServerError
	default:
		if status >= 500 {
			code, oauthErr = ErrExchangeFailed, OAuthErrServerError
		} else {
			code, oauthErr = ErrExchangeFailed, OAuthErrInvalidGrant
		}
	}

	return &VerificationError{
		Code:       code,
		OAuthError: oauthErr,
		Status:     status,
		Message:    desc,
		ErrorURI:   body.ErrorURI,
	}
}
