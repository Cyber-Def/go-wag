package wag

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
)

// JWSHeader contains the validated JOSE Protected Header fields of a compact JWS.
type JWSHeader struct {
	Alg Algorithm
	Typ string
	KID string
	Raw map[string]json.RawMessage
}

// DecodedJWS holds a parsed compact JWS before cryptographic signature verification.
type DecodedJWS struct {
	Header       JWSHeader
	Claims       map[string]any
	SigningInput []byte
	Signature    []byte
}

// NormalizeTyp normalizes a JWS typ header parameter per RFC 7515 §4.1.9:
// trims whitespace, lowercases, and strips an optional "application/" media-type prefix
// when the subtype contains no '/'.
func NormalizeTyp(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	if rest, ok := strings.CutPrefix(s, "application/"); ok && !strings.Contains(rest, "/") {
		return rest
	}
	return s
}

// DecodeCompactJWS parses a compact JWS token (header.payload.signature) and enforces
// RFC 8725 header safety rules (rejects "none", symmetric HS*, embedded key headers
// jwk/jku/x5u/x5c, and unsupported crit parameters).
func DecodeCompactJWS(token string) (*DecodedJWS, error) {
	if token == "" || len(token) > MaxJWTBytes {
		return nil, NewError(ErrJWTMalformed, "JWT is empty or exceeds maximum allowed size")
	}

	firstDot := strings.IndexByte(token, '.')
	if firstDot <= 0 {
		return nil, NewError(ErrJWTMalformed, "JWT must have three dot-separated segments")
	}
	rest := token[firstDot+1:]
	secondDot := strings.IndexByte(rest, '.')
	if secondDot <= 0 {
		return nil, NewError(ErrJWTMalformed, "JWT must have three dot-separated segments")
	}
	sigPart := rest[secondDot+1:]
	if sigPart == "" || strings.ContainsRune(sigPart, '.') {
		return nil, NewError(ErrJWTMalformed, "JWT must have exactly three dot-separated segments")
	}

	headerPart := token[:firstDot]
	payloadPart := rest[:secondDot]

	headerBytes, err := b64uDecode(headerPart)
	if err != nil {
		return nil, WrapError(ErrJWTMalformed, "invalid base64url in JWS header", err)
	}
	payloadBytes, err := b64uDecode(payloadPart)
	if err != nil {
		return nil, WrapError(ErrJWTMalformed, "invalid base64url in JWS payload", err)
	}
	sigBytes, err := b64uDecode(sigPart)
	if err != nil || len(sigBytes) == 0 {
		return nil, WrapError(ErrJWTMalformed, "invalid base64url in JWS signature", err)
	}

	var rawHeader map[string]json.RawMessage
	if err := json.Unmarshal(headerBytes, &rawHeader); err != nil || rawHeader == nil {
		return nil, WrapError(ErrJWTHeaderInvalid, "JWS header must be a valid JSON object", err)
	}

	// RFC 8725 §3.8 & §3.10: strictly forbid embedded keys and remote key references.
	for _, forbidden := range forbiddenJWSHeaders {
		if _, present := rawHeader[forbidden]; present {
			return nil, NewError(ErrJWTHeaderForbidden, fmt.Sprintf("JWS header contains forbidden parameter %q", forbidden))
		}
	}

	// RFC 7515 §4.1.11: reject any crit header because no critical extensions are supported.
	if _, hasCrit := rawHeader["crit"]; hasCrit {
		return nil, NewError(ErrJWTHeaderInvalid, "JWS header contains unsupported \"crit\" parameter")
	}

	algRaw, hasAlg := rawHeader["alg"]
	if !hasAlg {
		return nil, NewError(ErrJWTHeaderInvalid, "JWS header missing required \"alg\" parameter")
	}
	var algStr string
	if err := json.Unmarshal(algRaw, &algStr); err != nil || strings.TrimSpace(algStr) == "" {
		return nil, NewError(ErrJWTHeaderInvalid, "JWS \"alg\" header must be a non-empty string")
	}
	if strings.EqualFold(algStr, "none") || strings.HasPrefix(strings.ToUpper(algStr), "HS") {
		return nil, NewError(ErrJWTAlgRejected, fmt.Sprintf("JWS algorithm %q is strictly forbidden", algStr))
	}
	alg := Algorithm(algStr)
	if !alg.IsSupported() {
		return nil, NewError(ErrJWTAlgRejected, fmt.Sprintf("unsupported JWS algorithm %q", algStr))
	}

	var typStr string
	if typRaw, ok := rawHeader["typ"]; ok {
		if err := json.Unmarshal(typRaw, &typStr); err != nil {
			return nil, NewError(ErrJWTHeaderInvalid, "JWS \"typ\" header must be a string")
		}
	}

	var kidStr string
	if kidRaw, ok := rawHeader["kid"]; ok {
		if err := json.Unmarshal(kidRaw, &kidStr); err != nil {
			return nil, NewError(ErrJWTHeaderInvalid, "JWS \"kid\" header must be a string")
		}
	}

	dec := json.NewDecoder(strings.NewReader(string(payloadBytes)))
	dec.UseNumber()
	var claims map[string]any
	if err := dec.Decode(&claims); err != nil || claims == nil {
		return nil, WrapError(ErrClaimsInvalid, "JWT payload must be a valid JSON object", err)
	}

	signingInput := []byte(token[:firstDot+1+secondDot])

	return &DecodedJWS{
		Header: JWSHeader{
			Alg: alg,
			Typ: typStr,
			KID: kidStr,
			Raw: rawHeader,
		},
		Claims:       claims,
		SigningInput: signingInput,
		Signature:    sigBytes,
	}, nil
}

// SignCompactJWS signs claims as a compact JWS using signer and alg.
// Supports classical asymmetric algorithms (ES256, ES384, RS256, PS256, EdDSA)
// and post-quantum RFC 9964 ML-DSA algorithms (ML-DSA-44, ML-DSA-65, ML-DSA-87).
func SignCompactJWS(signer crypto.Signer, alg Algorithm, typ, kid string, claims map[string]any) (string, error) {
	if signer == nil {
		return "", NewError(ErrInvalidRequest, "signing key is required")
	}
	if alg == "" {
		inferred, err := inferAlgorithmFromSigner(signer)
		if err != nil {
			return "", err
		}
		alg = inferred
	}
	if !alg.IsSupported() {
		return "", NewError(ErrJWTAlgRejected, fmt.Sprintf("unsupported JWS signing algorithm %q", alg))
	}

	header := map[string]string{
		"alg": string(alg),
	}
	if typ != "" {
		header["typ"] = typ
	}
	if kid != "" {
		header["kid"] = kid
	}

	headerJSON, err := json.Marshal(header)
	if err != nil {
		return "", fmt.Errorf("marshal JWS header: %w", err)
	}
	payloadJSON, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("marshal JWS claims: %w", err)
	}

	signingInput := b64uEncode(headerJSON) + "." + b64uEncode(payloadJSON)
	sig, err := signJWSBytes(signer, alg, []byte(signingInput))
	if err != nil {
		return "", err
	}
	return signingInput + "." + b64uEncode(sig), nil
}

// VerifyJWSSignature verifies a JWS signature against pub for the specified algorithm.
func VerifyJWSSignature(pub crypto.PublicKey, alg Algorithm, signingInput, signature []byte) error {
	switch alg {
	case AlgES256:
		pk, ok := pub.(*ecdsa.PublicKey)
		if !ok || pk.Curve != elliptic.P256() {
			return NewError(ErrSignatureInvalid, "public key is not ECDSA P-256")
		}
		if len(signature) != 64 {
			return NewError(ErrSignatureInvalid, "invalid ES256 signature length")
		}
		r := new(big.Int).SetBytes(signature[:32])
		s := new(big.Int).SetBytes(signature[32:])
		digest := sha256.Sum256(signingInput)
		if !ecdsa.Verify(pk, digest[:], r, s) {
			return NewError(ErrSignatureInvalid, "ES256 signature verification failed")
		}
		return nil

	case AlgES384:
		pk, ok := pub.(*ecdsa.PublicKey)
		if !ok || pk.Curve != elliptic.P384() {
			return NewError(ErrSignatureInvalid, "public key is not ECDSA P-384")
		}
		if len(signature) != 96 {
			return NewError(ErrSignatureInvalid, "invalid ES384 signature length")
		}
		r := new(big.Int).SetBytes(signature[:48])
		s := new(big.Int).SetBytes(signature[48:])
		digest := sha512.Sum384(signingInput)
		if !ecdsa.Verify(pk, digest[:], r, s) {
			return NewError(ErrSignatureInvalid, "ES384 signature verification failed")
		}
		return nil

	case AlgRS256:
		pk, ok := pub.(*rsa.PublicKey)
		if !ok || pk.N == nil || pk.N.BitLen() < MinRSABits {
			return NewError(ErrSignatureInvalid, "public key is not a valid >=2048-bit RSA key")
		}
		digest := sha256.Sum256(signingInput)
		if err := rsa.VerifyPKCS1v15(pk, crypto.SHA256, digest[:], signature); err != nil {
			return WrapError(ErrSignatureInvalid, "RS256 signature verification failed", err)
		}
		return nil

	case AlgPS256:
		pk, ok := pub.(*rsa.PublicKey)
		if !ok || pk.N == nil || pk.N.BitLen() < MinRSABits {
			return NewError(ErrSignatureInvalid, "public key is not a valid >=2048-bit RSA key")
		}
		digest := sha256.Sum256(signingInput)
		opts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256}
		if err := rsa.VerifyPSS(pk, crypto.SHA256, digest[:], signature, opts); err != nil {
			return WrapError(ErrSignatureInvalid, "PS256 signature verification failed", err)
		}
		return nil

	case AlgEdDSA:
		pk, ok := pub.(ed25519.PublicKey)
		if !ok || len(pk) != ed25519.PublicKeySize {
			return NewError(ErrSignatureInvalid, "public key is not Ed25519")
		}
		if len(signature) != ed25519.SignatureSize || !ed25519.Verify(pk, signingInput, signature) {
			return NewError(ErrSignatureInvalid, "EdDSA signature verification failed")
		}
		return nil

	case AlgMLDSA44, AlgMLDSA65, AlgMLDSA87:
		pk, ok := pub.(*mldsa.PublicKey)
		if !ok {
			return NewError(ErrSignatureInvalid, "public key is not ML-DSA")
		}
		expectedParams, err := mldsaParamsForAlg(alg)
		if err != nil {
			return err
		}
		if pk.Parameters() != expectedParams {
			return NewError(ErrSignatureInvalid, fmt.Sprintf("ML-DSA public key parameters %s do not match header alg %s", pk.Parameters().String(), alg))
		}
		if len(signature) != expectedParams.SignatureSize() {
			return NewError(ErrSignatureInvalid, fmt.Sprintf("invalid %s signature length", alg))
		}
		// RFC 9964 mandates pure FIPS 204 ML-DSA with empty context string (opts == nil).
		if err := mldsa.Verify(pk, signingInput, signature, nil); err != nil {
			return WrapError(ErrSignatureInvalid, fmt.Sprintf("%s signature verification failed", alg), err)
		}
		return nil

	default:
		return NewError(ErrJWTAlgRejected, fmt.Sprintf("unsupported JWS algorithm %q", alg))
	}
}

func signJWSBytes(signer crypto.Signer, alg Algorithm, signingInput []byte) ([]byte, error) {
	switch alg {
	case AlgES256:
		return signECDSA(signer, elliptic.P256(), crypto.SHA256, 32, signingInput)

	case AlgES384:
		return signECDSA(signer, elliptic.P384(), crypto.SHA384, 48, signingInput)

	case AlgRS256:
		pub, ok := signer.Public().(*rsa.PublicKey)
		if !ok || pub.N == nil || pub.N.BitLen() < MinRSABits {
			return nil, NewError(ErrJWTAlgRejected, fmt.Sprintf("RS256 requires a >=%d-bit RSA signing key", MinRSABits))
		}
		digest := sha256.Sum256(signingInput)
		sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
		if err != nil {
			return nil, fmt.Errorf("sign RS256: %w", err)
		}
		return sig, nil

	case AlgPS256:
		pub, ok := signer.Public().(*rsa.PublicKey)
		if !ok || pub.N == nil || pub.N.BitLen() < MinRSABits {
			return nil, NewError(ErrJWTAlgRejected, fmt.Sprintf("PS256 requires a >=%d-bit RSA signing key", MinRSABits))
		}
		digest := sha256.Sum256(signingInput)
		opts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256}
		sig, err := signer.Sign(rand.Reader, digest[:], opts)
		if err != nil {
			return nil, fmt.Errorf("sign PS256: %w", err)
		}
		return sig, nil

	case AlgEdDSA:
		if _, ok := signer.Public().(ed25519.PublicKey); !ok {
			return nil, NewError(ErrJWTAlgRejected, "EdDSA requires an Ed25519 signing key")
		}
		sig, err := signer.Sign(rand.Reader, signingInput, crypto.Hash(0))
		if err != nil {
			return nil, fmt.Errorf("sign EdDSA: %w", err)
		}
		return sig, nil

	case AlgMLDSA44, AlgMLDSA65, AlgMLDSA87:
		pub, ok := signer.Public().(*mldsa.PublicKey)
		if !ok {
			return nil, NewError(ErrJWTAlgRejected, fmt.Sprintf("%s requires an ML-DSA signing key", alg))
		}
		expectedParams, err := mldsaParamsForAlg(alg)
		if err != nil {
			return nil, err
		}
		if pub.Parameters() != expectedParams {
			return nil, NewError(ErrJWTAlgRejected, fmt.Sprintf("ML-DSA key (%s) does not match requested alg %s", pub.Parameters().String(), alg))
		}
		// RFC 9964 mandates pure FIPS 204 ML-DSA with empty context string (opts == nil).
		sig, err := signer.Sign(rand.Reader, signingInput, nil)
		if err != nil {
			return nil, fmt.Errorf("sign %s: %w", alg, err)
		}
		return sig, nil

	default:
		return nil, NewError(ErrJWTAlgRejected, fmt.Sprintf("unsupported JWS signing algorithm %q", alg))
	}
}

func signECDSA(signer crypto.Signer, curve elliptic.Curve, hash crypto.Hash, coordLen int, signingInput []byte) ([]byte, error) {
	pub, ok := signer.Public().(*ecdsa.PublicKey)
	if !ok || pub.Curve != curve {
		return nil, NewError(ErrJWTAlgRejected, fmt.Sprintf("ECDSA signing key does not match curve %s", curve.Params().Name))
	}

	h := hash.New()
	_, _ = h.Write(signingInput)
	digest := h.Sum(nil)

	var r, s *big.Int
	if sk, ok := signer.(*ecdsa.PrivateKey); ok {
		var err error
		r, s, err = ecdsa.Sign(rand.Reader, sk, digest)
		if err != nil {
			return nil, fmt.Errorf("sign ECDSA: %w", err)
		}
	} else {
		// Support hardware/KMS crypto.Signer implementations returning ASN.1 DER signatures.
		derSig, err := signer.Sign(rand.Reader, digest, hash)
		if err != nil {
			return nil, fmt.Errorf("sign ECDSA via crypto.Signer: %w", err)
		}
		var parsed struct{ R, S *big.Int }
		rest, err := asn1.Unmarshal(derSig, &parsed)
		if err != nil || len(rest) > 0 || parsed.R == nil || parsed.S == nil {
			return nil, fmt.Errorf("parse ASN.1 ECDSA signature: %w", err)
		}
		r, s = parsed.R, parsed.S
	}

	if r.Sign() < 0 || s.Sign() < 0 || len(r.Bytes()) > coordLen || len(s.Bytes()) > coordLen {
		return nil, NewError(ErrServerError, "ECDSA signature scalar out of curve bounds")
	}

	sig := make([]byte, 2*coordLen)
	r.FillBytes(sig[:coordLen])
	s.FillBytes(sig[coordLen:])
	return sig, nil
}
