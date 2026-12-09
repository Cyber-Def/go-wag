package wag

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func FuzzDecodeCompactJWS(f *testing.F) {
	f.Add("")
	f.Add("a.b.c")
	f.Add("eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.sig")
	f.Add("eyJhbGciOiJFUzI1NiIsImtpZCI6IjEiLCJ0eXAiOiJvYXV0aC13YWcrand0In0.eyJpc3MiOiJodHRwczovL2EuZXhhbXBsZSJ9.AAAA")

	f.Fuzz(func(_ *testing.T, input string) {
		_, _ = DecodeCompactJWS(input)
	})
}

func FuzzVerifyWAGToken(f *testing.F) {
	kp, err := GenerateKeyPair(AlgMLDSA44)
	if err != nil {
		f.Fatal(err)
	}
	valid, err := SignWAGToken(SignWAGOptions{
		Issuer:    "https://widp.example.com",
		Subject:   "agent/fuzz",
		Audience:  "https://as.example.com",
		Signer:    kp.PrivateKey,
		Algorithm: AlgMLDSA44,
		KID:       kp.KID,
	})
	if err != nil {
		f.Fatal(err)
	}

	f.Add(valid)
	f.Add("not-a-jwt")
	f.Add("eyJhbGciOiJNTC1EU0EtNDQiLCJ0eXAiOiJvYXV0aC13YWcrand0In0.e30.AAAA")

	opts := VerifyWAGOptions{
		ExpectedIssuer:   "https://widp.example.com",
		ExpectedAudience: []string{"https://as.example.com"},
		JWKS:             &JWKS{Keys: []JWK{kp.PublicJWK}},
	}

	f.Fuzz(func(_ *testing.T, token string) {
		_, _ = VerifyWAGToken(context.Background(), token, opts)
	})
}

func FuzzParseTokenRequest(f *testing.F) {
	f.Add("grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=a.b.c&resource=https://mcp.example.com/mcp")
	f.Add("grant_type=client_credentials")
	f.Add("%zz%invalid")

	f.Fuzz(func(_ *testing.T, body string) {
		req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		_, _ = ParseTokenRequest(req, DefaultMaxTokenRequestBytes)
	})
}
