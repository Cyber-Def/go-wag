package waghttp

import (
	"encoding/json"
	"net/http"

	wag "github.com/Cyber-Def/go-wag"
)

// ProtectedResourceHandler serves RFC 9728 OAuth 2.0 Protected Resource Metadata
// (typically mounted at /.well-known/oauth-protected-resource).
func ProtectedResourceHandler(meta wag.ProtectedResourceMetadata) http.Handler {
	payload, _ := json.Marshal(meta)
	return staticJSONHandler(payload, "application/json; charset=utf-8", "public, max-age=300")
}

// ASMetadataHandler serves RFC 8414 OAuth 2.0 Authorization Server Metadata
// (typically mounted at /.well-known/oauth-authorization-server).
func ASMetadataHandler(meta wag.ASMetadata) http.Handler {
	payload, _ := json.Marshal(meta)
	return staticJSONHandler(payload, "application/json; charset=utf-8", "public, max-age=300")
}

// JWKSHandler serves a validated public-only JWKS document
// (typically mounted at /.well-known/jwks.json).
// Returns an error if any JWK contains private or symmetric key material.
func JWKSHandler(set wag.JWKS) (http.Handler, error) {
	if err := wag.ValidatePublicJWKS(set); err != nil {
		return nil, err
	}
	payload, err := json.Marshal(set)
	if err != nil {
		return nil, err
	}
	return staticJSONHandler(payload, "application/jwk-set+json; charset=utf-8", "public, max-age=300"), nil
}

// AuthorizationServerMuxConfig configures a self-contained WAG Authorization Server HTTP mux.
type AuthorizationServerMuxConfig struct {
	TokenEndpointPath string // Defaults to "/oauth/token"
	JWKSPath          string // Defaults to "/.well-known/jwks.json"
	TokenConfig       wag.TokenEndpointConfig
	Metadata          wag.ASMetadata
	PublicJWKS        wag.JWKS
}

// NewAuthorizationServerMux mounts a complete RFC 7523 WAG Authorization Server:
//   - POST <TokenEndpointPath> (default /oauth/token)
//   - GET /.well-known/oauth-authorization-server
//   - GET <JWKSPath> (default /.well-known/jwks.json)
func NewAuthorizationServerMux(cfg AuthorizationServerMuxConfig) (*http.ServeMux, *wag.TokenEndpoint, error) {
	tokenPath := cfg.TokenEndpointPath
	if tokenPath == "" {
		tokenPath = "/oauth/token"
	}
	jwksPath := cfg.JWKSPath
	if jwksPath == "" {
		jwksPath = "/.well-known/jwks.json"
	}

	ep, err := wag.NewTokenEndpoint(cfg.TokenConfig)
	if err != nil {
		return nil, nil, err
	}
	jwksHandler, err := JWKSHandler(cfg.PublicJWKS)
	if err != nil {
		return nil, nil, err
	}

	mux := http.NewServeMux()
	mux.Handle(tokenPath, ep)
	mux.Handle("/.well-known/oauth-authorization-server", ASMetadataHandler(cfg.Metadata))
	mux.Handle(jwksPath, jwksHandler)

	return mux, ep, nil
}

func staticJSONHandler(payload []byte, contentType, cacheControl string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Cache-Control", cacheControl)
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(payload)
		}
	})
}
