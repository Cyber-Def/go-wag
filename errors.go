package wag

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// OAuthErrorCode represents an RFC 6749 / RFC 6750 / RFC 8707 / WAG §7 OAuth 2.0 error code.
type OAuthErrorCode string

const (
	OAuthErrInvalidGrant           OAuthErrorCode = "invalid_grant"
	OAuthErrInvalidRequest         OAuthErrorCode = "invalid_request"
	OAuthErrInvalidScope           OAuthErrorCode = "invalid_scope"
	OAuthErrInsufficientScope      OAuthErrorCode = "insufficient_scope"
	OAuthErrInvalidTarget          OAuthErrorCode = "invalid_target"
	OAuthErrInvalidToken           OAuthErrorCode = "invalid_token"
	OAuthErrUnsupportedGrantType   OAuthErrorCode = "unsupported_grant_type"
	OAuthErrServerError            OAuthErrorCode = "server_error"
	OAuthErrTemporarilyUnavailable OAuthErrorCode = "temporarily_unavailable"
)

// ErrorCode is a granular machine-readable error code returned inside *VerificationError.
type ErrorCode string

const (
	ErrInvalidGrant           ErrorCode = "invalid_grant"
	ErrInvalidRequest         ErrorCode = "invalid_request"
	ErrInvalidScope           ErrorCode = "invalid_scope"
	ErrInsufficientScope      ErrorCode = "insufficient_scope"
	ErrInvalidTarget          ErrorCode = "invalid_target"
	ErrInvalidToken           ErrorCode = "invalid_token"
	ErrUnsupportedGrantType   ErrorCode = "unsupported_grant_type"
	ErrJWTMalformed           ErrorCode = "jwt_malformed"
	ErrJWTHeaderInvalid       ErrorCode = "jwt_header_invalid"
	ErrJWTAlgRejected         ErrorCode = "jwt_alg_rejected"
	ErrJWTHeaderForbidden     ErrorCode = "jwt_header_forbidden"
	ErrJWTTypInvalid          ErrorCode = "jwt_typ_invalid"
	ErrJWKSUnavailable        ErrorCode = "jwks_unavailable"
	ErrJWKSInvalid            ErrorCode = "jwks_invalid"
	ErrJWKSNoMatchingKey      ErrorCode = "jwks_no_matching_key"
	ErrSignatureInvalid       ErrorCode = "signature_invalid"
	ErrClaimsInvalid          ErrorCode = "claims_invalid"
	ErrIssuerMismatch         ErrorCode = "issuer_mismatch"
	ErrAudienceMismatch       ErrorCode = "audience_mismatch"
	ErrTokenExpired           ErrorCode = "token_expired"
	ErrTokenNotYetValid       ErrorCode = "token_not_yet_valid"
	ErrTokenTTLExceeded       ErrorCode = "token_ttl_exceeded"
	ErrJTIReplayed            ErrorCode = "jti_replayed"
	ErrTenantClaimMismatch    ErrorCode = "tenant_claim_mismatch"
	ErrSubjectPrefixMismatch  ErrorCode = "subject_prefix_mismatch"
	ErrAudTenantMismatch      ErrorCode = "aud_tenant_mismatch"
	ErrSharedIssuerUnscoped   ErrorCode = "shared_issuer_unscoped"
	ErrAmbiguousProviderReg   ErrorCode = "ambiguous_provider_registration"
	ErrDiscoveryFailed        ErrorCode = "discovery_failed"
	ErrIssuerMetadataMismatch ErrorCode = "issuer_metadata_mismatch"
	ErrSSRFBlocked            ErrorCode = "ssrf_blocked"
	ErrResponseTooLarge       ErrorCode = "response_too_large"
	ErrExchangeFailed         ErrorCode = "exchange_failed"
	ErrServerError            ErrorCode = "server_error"
)

// OAuthErrorBody is the standard RFC 6749 §5.2 / WAG §7 JSON error response payload.
type OAuthErrorBody struct {
	Error            OAuthErrorCode `json:"error"`
	ErrorDescription string         `json:"error_description"`
	ErrorURI         string         `json:"error_uri,omitempty"`
}

// VerificationError is a structured error carrying granular diagnostics,
// OAuth 2.0 error mapping, and HTTP status semantics.
type VerificationError struct {
	Code       ErrorCode
	OAuthError OAuthErrorCode
	Status     int
	Message    string
	ErrorURI   string
	Cause      error
}

// Error implements the error interface.
func (e *VerificationError) Error() string {
	if e == nil {
		return "<nil>"
	}
	return fmt.Sprintf("wag[%s]: %s", e.Code, e.Message)
}

// Unwrap exposes the underlying cause for errors.Is / errors.As.
func (e *VerificationError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// OAuthBody returns the RFC 6749 §5.2 / WAG §7 JSON body.
func (e *VerificationError) OAuthBody() OAuthErrorBody {
	return OAuthErrorBody{
		Error:            e.OAuthError,
		ErrorDescription: e.Message,
		ErrorURI:         e.ErrorURI,
	}
}

// TokenEndpointStatusAndError maps this error to RFC 6749 §5.2 / WAG §7
// token-endpoint HTTP status and OAuth error code.
func (e *VerificationError) TokenEndpointStatusAndError() (int, OAuthErrorCode) {
	var status int
	switch {
	case e.Code == ErrJWKSUnavailable || e.Code == ErrDiscoveryFailed || e.OAuthError == OAuthErrTemporarilyUnavailable:
		status = http.StatusServiceUnavailable
	case e.OAuthError == OAuthErrServerError:
		if e.Status >= 500 {
			status = e.Status
		} else {
			status = http.StatusInternalServerError
		}
	default:
		status = http.StatusBadRequest
	}

	oauthErr := e.OAuthError
	switch oauthErr {
	case OAuthErrInsufficientScope:
		oauthErr = OAuthErrInvalidScope
	case OAuthErrInvalidToken:
		oauthErr = OAuthErrInvalidGrant
	}
	return status, oauthErr
}

// WriteTokenEndpointError writes an RFC 6749 §5.2 / WAG §7 JSON error response
// with Cache-Control: no-store and Pragma: no-cache.
func (e *VerificationError) WriteTokenEndpointError(w http.ResponseWriter) {
	status, oauthErr := e.TokenEndpointStatusAndError()
	body := OAuthErrorBody{
		Error:            oauthErr,
		ErrorDescription: e.Message,
		ErrorURI:         e.ErrorURI,
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// WriteBearerError writes an RFC 6750 / RFC 9728 HTTP error response with a
// WWW-Authenticate Bearer challenge header and JSON body.
func (e *VerificationError) WriteBearerError(w http.ResponseWriter, resourceMetadataURL string) {
	status := e.Status
	if status == 0 {
		status = defaultHTTPStatus(e.Code)
	}

	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		bearerErr := e.OAuthError
		switch bearerErr {
		case OAuthErrInvalidGrant, OAuthErrInvalidTarget, OAuthErrInvalidRequest, OAuthErrUnsupportedGrantType:
			bearerErr = OAuthErrInvalidToken
		case OAuthErrInvalidScope:
			bearerErr = OAuthErrInsufficientScope
		}
		var parts []string
		if resourceMetadataURL != "" {
			parts = append(parts, fmt.Sprintf(`resource_metadata="%s"`, escapeHeaderParam(resourceMetadataURL)))
		}
		parts = append(parts, fmt.Sprintf(`error="%s"`, escapeHeaderParam(string(bearerErr))))
		parts = append(parts, fmt.Sprintf(`error_description="%s"`, escapeHeaderParam(e.Message)))
		w.Header().Set("WWW-Authenticate", "Bearer "+strings.Join(parts, ", "))
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(e.OAuthBody())
}

// NewError constructs a *VerificationError with default OAuth error and HTTP status mappings.
func NewError(code ErrorCode, message string) *VerificationError {
	return &VerificationError{
		Code:       code,
		OAuthError: defaultOAuthError(code),
		Status:     defaultHTTPStatus(code),
		Message:    message,
	}
}

// WrapError constructs a *VerificationError wrapping an underlying cause.
func WrapError(code ErrorCode, message string, cause error) *VerificationError {
	err := NewError(code, message)
	err.Cause = cause
	return err
}

// AsVerificationError extracts *VerificationError from err via errors.As.
func AsVerificationError(err error) (*VerificationError, bool) {
	var ve *VerificationError
	if errors.As(err, &ve) {
		return ve, true
	}
	return nil, false
}

func defaultOAuthError(code ErrorCode) OAuthErrorCode {
	switch code {
	case ErrInvalidRequest:
		return OAuthErrInvalidRequest
	case ErrInvalidScope:
		return OAuthErrInvalidScope
	case ErrInsufficientScope:
		return OAuthErrInsufficientScope
	case ErrInvalidTarget, ErrAudienceMismatch:
		return OAuthErrInvalidTarget
	case ErrInvalidToken:
		return OAuthErrInvalidToken
	case ErrUnsupportedGrantType:
		return OAuthErrUnsupportedGrantType
	case ErrJWKSUnavailable, ErrDiscoveryFailed:
		return OAuthErrTemporarilyUnavailable
	case ErrExchangeFailed, ErrServerError:
		return OAuthErrServerError
	default:
		return OAuthErrInvalidGrant
	}
}

func defaultHTTPStatus(code ErrorCode) int {
	switch code {
	case ErrJWKSUnavailable, ErrDiscoveryFailed:
		return http.StatusServiceUnavailable
	case ErrServerError:
		return http.StatusInternalServerError
	case ErrInvalidScope, ErrInsufficientScope:
		return http.StatusForbidden
	case ErrInvalidRequest, ErrInvalidTarget, ErrUnsupportedGrantType,
		ErrSSRFBlocked, ErrResponseTooLarge, ErrExchangeFailed:
		return http.StatusBadRequest
	default:
		return http.StatusUnauthorized
	}
}

func escapeHeaderParam(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f {
			b.WriteByte(' ')
			continue
		}
		if c == '"' || c == '\\' {
			b.WriteByte('\\')
		}
		b.WriteByte(c)
	}
	return b.String()
}
