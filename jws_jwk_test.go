package wag

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"io"
	"strings"
	"testing"
)

func TestGenerateSignVerifyAllAlgorithms(t *testing.T) {
	algs := SupportedAlgorithms()
	for _, alg := range algs {
		t.Run(string(alg), func(t *testing.T) {
			kp, err := GenerateKeyPair(alg)
			if err != nil {
				t.Fatalf("GenerateKeyPair(%s) error: %v", alg, err)
			}
			if kp.KID == "" {
				t.Fatalf("expected non-empty thumbprint KID for %s", alg)
			}
			if kp.PublicJWK.HasPrivateMaterial() {
				t.Fatalf("PublicJWK must not contain private material")
			}
			if !kp.PrivateJWK.HasPrivateMaterial() {
				t.Fatalf("PrivateJWK must contain private material")
			}

			// Verify RFC 9964 AKP JWK representation for ML-DSA keys.
			if alg.IsPQC() {
				if kp.PublicJWK.Kty != "AKP" {
					t.Fatalf("expected kty=AKP for %s, got %q", alg, kp.PublicJWK.Kty)
				}
				if kp.PublicJWK.Alg != string(alg) {
					t.Fatalf("expected alg=%s on AKP JWK, got %q", alg, kp.PublicJWK.Alg)
				}
				seed, err := b64uDecode(kp.PrivateJWK.Priv)
				if err != nil || len(seed) != mldsa.PrivateKeySize {
					t.Fatalf("RFC 9964 requires 32-byte priv seed for %s, got len=%d err=%v", alg, len(seed), err)
				}
				pubBytes, err := b64uDecode(kp.PublicJWK.Pub)
				params, _ := mldsaParamsForAlg(alg)
				if err != nil || len(pubBytes) != params.PublicKeySize() {
					t.Fatalf("unexpected ML-DSA pub size for %s: len=%d want=%d", alg, len(pubBytes), params.PublicKeySize())
				}
			}

			// Roundtrip PublicKeyFromJWK and ExportPublicJWK.
			pubFromJWK, err := PublicKeyFromJWK(kp.PublicJWK)
			if err != nil {
				t.Fatalf("PublicKeyFromJWK(%s) error: %v", alg, err)
			}
			exported, err := ExportPublicJWK(pubFromJWK, alg, "")
			if err != nil {
				t.Fatalf("ExportPublicJWK(%s) error: %v", alg, err)
			}
			if exported.KID != kp.KID {
				t.Fatalf("thumbprint mismatch: got %q want %q", exported.KID, kp.KID)
			}

			// Roundtrip PrivateKeyFromJWK and sign with reconstructed signer.
			reconstructedSigner, err := PrivateKeyFromJWK(kp.PrivateJWK)
			if err != nil {
				t.Fatalf("PrivateKeyFromJWK(%s) error: %v", alg, err)
			}

			claims := map[string]any{
				"iss": "https://widp.example.com",
				"sub": "agent/123",
				"aud": "https://as.example.com",
			}
			token, err := SignCompactJWS(reconstructedSigner, alg, TypWAG, kp.KID, claims)
			if err != nil {
				t.Fatalf("SignCompactJWS(%s) error: %v", alg, err)
			}

			decoded, err := DecodeCompactJWS(token)
			if err != nil {
				t.Fatalf("DecodeCompactJWS(%s) error: %v", alg, err)
			}
			if decoded.Header.Alg != alg {
				t.Fatalf("decoded alg=%s want=%s", decoded.Header.Alg, alg)
			}
			if err := VerifyJWSSignature(pubFromJWK, alg, decoded.SigningInput, decoded.Signature); err != nil {
				t.Fatalf("VerifyJWSSignature(%s) failed: %v", alg, err)
			}

			// Flip a byte in the signature and confirm verification fails.
			badSig := append([]byte(nil), decoded.Signature...)
			badSig[len(badSig)/2] ^= 0xff
			if err := VerifyJWSSignature(pubFromJWK, alg, decoded.SigningInput, badSig); err == nil {
				t.Fatalf("VerifyJWSSignature(%s) accepted corrupted signature", alg)
			}
		})
	}
}

// customECDSASigner simulates a KMS / HSM crypto.Signer returning ASN.1 DER ECDSA signatures.
type customECDSASigner struct {
	key *ecdsa.PrivateKey
}

func (c customECDSASigner) Public() crypto.PublicKey { return &c.key.PublicKey }
func (c customECDSASigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return c.key.Sign(rand, digest, opts)
}

func TestCustomECDSACryptoSignerASN1(t *testing.T) {
	sk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := SignCompactJWS(customECDSASigner{key: sk}, AlgES256, TypWAG, "kms-1", map[string]any{"sub": "a"})
	if err != nil {
		t.Fatalf("SignCompactJWS with custom crypto.Signer failed: %v", err)
	}
	decoded, err := DecodeCompactJWS(tok)
	if err != nil {
		t.Fatalf("DecodeCompactJWS failed: %v", err)
	}
	if err := VerifyJWSSignature(&sk.PublicKey, AlgES256, decoded.SigningInput, decoded.Signature); err != nil {
		t.Fatalf("VerifyJWSSignature failed for ASN.1-backed signer: %v", err)
	}
}

func TestJWSHeaderHardeningRFC8725(t *testing.T) {
	payload := b64uEncode([]byte(`{"iss":"https://a.example","sub":"s","aud":"b","exp":9999999999,"iat":1,"jti":"1"}`))
	sig := b64uEncode([]byte("fakesig"))

	cases := []struct {
		name     string
		header   string
		wantCode ErrorCode
	}{
		{"alg_none", `{"alg":"none","typ":"oauth-wag+jwt"}`, ErrJWTAlgRejected},
		{"alg_HS256", `{"alg":"HS256","typ":"oauth-wag+jwt"}`, ErrJWTAlgRejected},
		{"alg_unknown", `{"alg":"FOO256","typ":"oauth-wag+jwt"}`, ErrJWTAlgRejected},
		{"forbidden_jwk", `{"alg":"ES256","jwk":{"kty":"EC"}}`, ErrJWTHeaderForbidden},
		{"forbidden_jku", `{"alg":"ES256","jku":"https://evil.example/jwks"}`, ErrJWTHeaderForbidden},
		{"forbidden_x5u", `{"alg":"ES256","x5u":"https://evil.example/cert"}`, ErrJWTHeaderForbidden},
		{"forbidden_x5c", `{"alg":"ES256","x5c":["AAAA"]}`, ErrJWTHeaderForbidden},
		{"unsupported_crit", `{"alg":"ES256","crit":["exp"]}`, ErrJWTHeaderInvalid},
		{"missing_alg", `{"typ":"oauth-wag+jwt"}`, ErrJWTHeaderInvalid},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tok := b64uEncode([]byte(tc.header)) + "." + payload + "." + sig
			_, err := DecodeCompactJWS(tok)
			ve, ok := AsVerificationError(err)
			if !ok {
				t.Fatalf("expected VerificationError, got %v", err)
			}
			if ve.Code != tc.wantCode {
				t.Fatalf("got code %q want %q (err=%v)", ve.Code, tc.wantCode, ve)
			}
		})
	}
}

func TestParseJWKSRejectsPrivateAndSymmetricKeys(t *testing.T) {
	kp, err := GenerateKeyPair(AlgMLDSA65)
	if err != nil {
		t.Fatal(err)
	}

	// Private AKP JWK must be rejected in public JWKS.
	privData, _ := json.Marshal(JWKS{Keys: []JWK{kp.PrivateJWK}})
	if _, err := ParseJWKS(privData); err == nil {
		t.Fatal("expected ParseJWKS to reject private AKP JWK")
	}

	// Symmetric oct JWK must be rejected.
	octData := []byte(`{"keys":[{"kty":"oct","k":"c2VjcmV0"}]}`)
	if _, err := ParseJWKS(octData); err == nil {
		t.Fatal("expected ParseJWKS to reject symmetric oct JWK")
	}

	// Public AKP JWK must pass.
	pubData, _ := json.Marshal(JWKS{Keys: []JWK{kp.PublicJWK}})
	parsed, err := ParseJWKS(pubData)
	if err != nil || len(parsed.Keys) != 1 {
		t.Fatalf("expected valid public AKP JWKS, got err=%v", err)
	}
}

func TestWeakRSAKeyRejected(t *testing.T) {
	sk, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ExportPublicJWK(&sk.PublicKey, AlgRS256, "weak"); err == nil {
		t.Fatal("expected 1024-bit RSA key to be rejected")
	}
	if _, err := SignCompactJWS(sk, AlgRS256, TypWAG, "weak", map[string]any{"sub": "x"}); err == nil {
		t.Fatal("expected signing with 1024-bit RSA key to be rejected")
	}
}

func TestMLDSAParameterMismatchRejected(t *testing.T) {
	kp44, err := GenerateKeyPair(AlgMLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	kp65, err := GenerateKeyPair(AlgMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := SignCompactJWS(kp44.PrivateKey, AlgMLDSA44, TypWAG, kp44.KID, map[string]any{"sub": "a"})
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeCompactJWS(tok)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyJWSSignature(kp65.PublicKey, AlgMLDSA44, decoded.SigningInput, decoded.Signature); err == nil {
		t.Fatal("expected ML-DSA-65 public key to fail verifying ML-DSA-44 token")
	}
	if isJWKCompatibleWithAlg(kp44.PublicJWK, AlgMLDSA65) {
		t.Fatal("ML-DSA-44 JWK must not be compatible with ML-DSA-65")
	}
}

func TestNormalizeTyp(t *testing.T) {
	cases := map[string]string{
		"oauth-wag+jwt":             "oauth-wag+jwt",
		"OAUTH-WAG+JWT":             "oauth-wag+jwt",
		"application/oauth-wag+jwt": "oauth-wag+jwt",
		"APPLICATION/AT+JWT":        "at+jwt",
		"  application/jwt  ":       "jwt",
		"application/a/b":           "application/a/b",
		"":                          "",
	}
	for in, want := range cases {
		if got := NormalizeTyp(in); got != want {
			t.Errorf("NormalizeTyp(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestOversizedJWTRejected(t *testing.T) {
	big := strings.Repeat("a", MaxJWTBytes+10)
	if _, err := DecodeCompactJWS(big); err == nil {
		t.Fatal("expected oversized JWT to be rejected")
	}
}
