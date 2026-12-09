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
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"slices"
	"strings"
)

// JWK represents a JSON Web Key supporting classical (EC, RSA, OKP) and
// RFC 9964 post-quantum Algorithm Key Pair (kty: "AKP") keys for ML-DSA.
type JWK struct {
	Kty    string   `json:"kty"`
	Use    string   `json:"use,omitempty"`
	KeyOps []string `json:"key_ops,omitempty"`
	Alg    string   `json:"alg,omitempty"`
	KID    string   `json:"kid,omitempty"`

	// EC / OKP parameters
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`

	// RSA public parameters
	N string `json:"n,omitempty"`
	E string `json:"e,omitempty"`

	// RFC 9964 AKP (Algorithm Key Pair) public parameter (ML-DSA public key bytes)
	Pub string `json:"pub,omitempty"`

	// Private / symmetric key parameters (MUST NOT appear in public JWKS)
	D    string          `json:"d,omitempty"`
	P    string          `json:"p,omitempty"`
	Q    string          `json:"q,omitempty"`
	DP   string          `json:"dp,omitempty"`
	DQ   string          `json:"dq,omitempty"`
	QI   string          `json:"qi,omitempty"`
	Oth  json.RawMessage `json:"oth,omitempty"`
	Priv string          `json:"priv,omitempty"` // RFC 9964 AKP 32-byte ML-DSA seed
	K    string          `json:"k,omitempty"`    // Symmetric key (forbidden)
}

// JWKS represents a JSON Web Key Set (RFC 7517 §5).
type JWKS struct {
	Keys []JWK `json:"keys"`
}

// KeyPair holds a generated asymmetric signing key pair along with its public
// and private JWK representations and RFC 7638 / RFC 9964 thumbprint KID.
type KeyPair struct {
	Algorithm  Algorithm
	KID        string
	PrivateKey crypto.Signer
	PublicKey  crypto.PublicKey
	PublicJWK  JWK
	PrivateJWK JWK
}

// HasPrivateMaterial reports whether the JWK carries any private or symmetric key fields.
func (k JWK) HasPrivateMaterial() bool {
	return k.D != "" ||
		k.P != "" ||
		k.Q != "" ||
		k.DP != "" ||
		k.DQ != "" ||
		k.QI != "" ||
		len(k.Oth) > 0 ||
		k.Priv != "" ||
		k.K != ""
}

// PublicOnly returns a copy of k with all private/symmetric fields cleared.
func (k JWK) PublicOnly() JWK {
	pub := k
	pub.D = ""
	pub.P = ""
	pub.Q = ""
	pub.DP = ""
	pub.DQ = ""
	pub.QI = ""
	pub.Oth = nil
	pub.Priv = ""
	pub.K = ""
	return pub
}

// ParseJWKS parses a public JWKS JSON document and rejects any entry containing
// private or symmetric key material (RFC 8725 hardening).
func ParseJWKS(data []byte) (JWKS, error) {
	var set JWKS
	if err := json.Unmarshal(data, &set); err != nil {
		return JWKS{}, WrapError(ErrJWKSInvalid, "failed to parse JWKS JSON", err)
	}
	if set.Keys == nil {
		return JWKS{}, NewError(ErrJWKSInvalid, "JWKS document missing keys array")
	}
	for i, k := range set.Keys {
		if k.HasPrivateMaterial() {
			return JWKS{}, NewError(ErrJWKSInvalid, fmt.Sprintf("JWKS key[%d] contains forbidden private or symmetric key material", i))
		}
		if strings.EqualFold(k.Kty, "oct") {
			return JWKS{}, NewError(ErrJWKSInvalid, fmt.Sprintf("JWKS key[%d] uses forbidden symmetric kty \"oct\"", i))
		}
	}
	return set, nil
}

// ValidatePublicJWKS verifies that all keys in set are strictly public asymmetric keys.
func ValidatePublicJWKS(set JWKS) error {
	for i, k := range set.Keys {
		if k.HasPrivateMaterial() {
			return NewError(ErrJWKSInvalid, fmt.Sprintf("JWKS key[%d] contains forbidden private or symmetric key material", i))
		}
		if strings.EqualFold(k.Kty, "oct") {
			return NewError(ErrJWKSInvalid, fmt.Sprintf("JWKS key[%d] uses forbidden symmetric kty \"oct\"", i))
		}
	}
	return nil
}

// GenerateKeyPair generates a fresh asymmetric signing key pair for alg.
// Supports ES256, ES384, RS256, PS256, EdDSA, ML-DSA-44, ML-DSA-65, and ML-DSA-87.
func GenerateKeyPair(alg Algorithm) (*KeyPair, error) {
	if !alg.IsSupported() {
		return nil, NewError(ErrJWTAlgRejected, fmt.Sprintf("unsupported signing algorithm %q", alg))
	}

	var (
		signer crypto.Signer
		pub    crypto.PublicKey
		priv   JWK
		err    error
	)

	switch alg {
	case AlgES256:
		sk, genErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if genErr != nil {
			return nil, fmt.Errorf("generate ES256 key: %w", genErr)
		}
		signer, pub = sk, &sk.PublicKey
		priv, err = exportECPrivateJWK(sk, alg)
	case AlgES384:
		sk, genErr := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if genErr != nil {
			return nil, fmt.Errorf("generate ES384 key: %w", genErr)
		}
		signer, pub = sk, &sk.PublicKey
		priv, err = exportECPrivateJWK(sk, alg)
	case AlgRS256, AlgPS256:
		sk, genErr := rsa.GenerateKey(rand.Reader, MinRSABits)
		if genErr != nil {
			return nil, fmt.Errorf("generate %s key: %w", alg, genErr)
		}
		signer, pub = sk, &sk.PublicKey
		priv, err = exportRSAPrivateJWK(sk, alg)
	case AlgEdDSA:
		pk, sk, genErr := ed25519.GenerateKey(rand.Reader)
		if genErr != nil {
			return nil, fmt.Errorf("generate EdDSA key: %w", genErr)
		}
		signer, pub = sk, pk
		priv = JWK{
			Kty: "OKP",
			Use: "sig",
			Alg: string(AlgEdDSA),
			Crv: "Ed25519",
			X:   b64uEncode(pk),
			D:   b64uEncode(sk.Seed()),
		}
	case AlgMLDSA44, AlgMLDSA65, AlgMLDSA87:
		params, pErr := mldsaParamsForAlg(alg)
		if pErr != nil {
			return nil, pErr
		}
		sk, genErr := mldsa.GenerateKey(params)
		if genErr != nil {
			return nil, fmt.Errorf("generate %s key: %w", alg, genErr)
		}
		pk := sk.PublicKey()
		signer, pub = sk, pk
		priv = JWK{
			Kty:  "AKP",
			Use:  "sig",
			Alg:  string(alg),
			Pub:  b64uEncode(pk.Bytes()),
			Priv: b64uEncode(sk.Bytes()),
		}
	default:
		return nil, NewError(ErrJWTAlgRejected, fmt.Sprintf("unsupported signing algorithm %q", alg))
	}
	if err != nil {
		return nil, err
	}

	pubJWK := priv.PublicOnly()
	thumb, err := Thumbprint(pubJWK)
	if err != nil {
		return nil, err
	}
	pubJWK.KID = thumb
	priv.KID = thumb

	return &KeyPair{
		Algorithm:  alg,
		KID:        thumb,
		PrivateKey: signer,
		PublicKey:  pub,
		PublicJWK:  pubJWK,
		PrivateJWK: priv,
	}, nil
}

// ExportPublicJWK exports a Go crypto.PublicKey as a public JWK (never containing private material).
// If kid is empty, the RFC 7638 / RFC 9964 SHA-256 thumbprint is assigned automatically.
func ExportPublicJWK(pub crypto.PublicKey, alg Algorithm, kid string) (JWK, error) {
	var jwk JWK

	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		var crv string
		var coordLen int
		switch k.Curve {
		case elliptic.P256():
			crv = "P-256"
			coordLen = 32
			if alg == "" {
				alg = AlgES256
			} else if alg != AlgES256 {
				return JWK{}, NewError(ErrJWTAlgRejected, "P-256 public key requires ES256 algorithm")
			}
		case elliptic.P384():
			crv = "P-384"
			coordLen = 48
			if alg == "" {
				alg = AlgES384
			} else if alg != AlgES384 {
				return JWK{}, NewError(ErrJWTAlgRejected, "P-384 public key requires ES384 algorithm")
			}
		default:
			return JWK{}, NewError(ErrJWKSInvalid, "unsupported ECDSA curve (only P-256 and P-384 are supported)")
		}
		uncompressed, err := k.Bytes()
		if err != nil || len(uncompressed) != 1+2*coordLen || uncompressed[0] != 0x04 {
			return JWK{}, WrapError(ErrJWKSInvalid, "invalid ECDSA public key encoding", err)
		}
		jwk = JWK{
			Kty: "EC",
			Use: "sig",
			Alg: string(alg),
			Crv: crv,
			X:   b64uEncode(uncompressed[1 : 1+coordLen]),
			Y:   b64uEncode(uncompressed[1+coordLen:]),
		}
	case *rsa.PublicKey:
		if k.N == nil || k.N.BitLen() < MinRSABits {
			return JWK{}, NewError(ErrJWKSInvalid, fmt.Sprintf("RSA public key must be at least %d bits", MinRSABits))
		}
		if alg == "" {
			alg = AlgRS256
		} else if alg != AlgRS256 && alg != AlgPS256 {
			return JWK{}, NewError(ErrJWTAlgRejected, fmt.Sprintf("RSA public key incompatible with algorithm %q", alg))
		}
		jwk = JWK{
			Kty: "RSA",
			Use: "sig",
			Alg: string(alg),
			N:   b64uEncode(k.N.Bytes()),
			E:   b64uEncode(big.NewInt(int64(k.E)).Bytes()),
		}
	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize {
			return JWK{}, NewError(ErrJWKSInvalid, "invalid Ed25519 public key length")
		}
		if alg == "" {
			alg = AlgEdDSA
		} else if alg != AlgEdDSA {
			return JWK{}, NewError(ErrJWTAlgRejected, "Ed25519 public key requires EdDSA algorithm")
		}
		jwk = JWK{
			Kty: "OKP",
			Use: "sig",
			Alg: string(alg),
			Crv: "Ed25519",
			X:   b64uEncode(k),
		}
	case *mldsa.PublicKey:
		keyAlg, err := algForMLDSAParams(k.Parameters())
		if err != nil {
			return JWK{}, err
		}
		if alg != "" && alg != keyAlg {
			return JWK{}, NewError(ErrJWTAlgRejected, fmt.Sprintf("ML-DSA key (%s) incompatible with algorithm %q", keyAlg, alg))
		}
		jwk = JWK{
			Kty: "AKP",
			Use: "sig",
			Alg: string(keyAlg),
			Pub: b64uEncode(k.Bytes()),
		}
	default:
		return JWK{}, NewError(ErrJWKSInvalid, fmt.Sprintf("unsupported public key type %T", pub))
	}

	if kid == "" {
		thumb, err := Thumbprint(jwk)
		if err != nil {
			return JWK{}, err
		}
		jwk.KID = thumb
	} else {
		jwk.KID = kid
	}
	return jwk, nil
}

// Thumbprint computes the base64url-encoded SHA-256 JWK Thumbprint according to
// RFC 7638 (EC, RSA, OKP) and RFC 9964 §6 (AKP: {"alg","kty","pub"}).
func Thumbprint(k JWK) (string, error) {
	var canonical []byte
	var err error

	switch k.Kty {
	case "EC":
		if k.Crv == "" || k.X == "" || k.Y == "" {
			return "", NewError(ErrJWKSInvalid, "EC JWK missing required thumbprint fields (crv, x, y)")
		}
		canonical, err = json.Marshal(struct {
			Crv string `json:"crv"`
			Kty string `json:"kty"`
			X   string `json:"x"`
			Y   string `json:"y"`
		}{Crv: k.Crv, Kty: "EC", X: k.X, Y: k.Y})
	case "RSA":
		if k.E == "" || k.N == "" {
			return "", NewError(ErrJWKSInvalid, "RSA JWK missing required thumbprint fields (e, n)")
		}
		canonical, err = json.Marshal(struct {
			E   string `json:"e"`
			Kty string `json:"kty"`
			N   string `json:"n"`
		}{E: k.E, Kty: "RSA", N: k.N})
	case "OKP":
		if k.Crv == "" || k.X == "" {
			return "", NewError(ErrJWKSInvalid, "OKP JWK missing required thumbprint fields (crv, x)")
		}
		canonical, err = json.Marshal(struct {
			Crv string `json:"crv"`
			Kty string `json:"kty"`
			X   string `json:"x"`
		}{Crv: k.Crv, Kty: "OKP", X: k.X})
	case "AKP":
		// RFC 9964 Section 6: lexicographical order is "alg", "kty", "pub".
		if k.Alg == "" || k.Pub == "" {
			return "", NewError(ErrJWKSInvalid, "AKP JWK missing required thumbprint fields (alg, pub)")
		}
		canonical, err = json.Marshal(struct {
			Alg string `json:"alg"`
			Kty string `json:"kty"`
			Pub string `json:"pub"`
		}{Alg: k.Alg, Kty: "AKP", Pub: k.Pub})
	default:
		return "", NewError(ErrJWKSInvalid, fmt.Sprintf("unsupported JWK kty %q for thumbprint", k.Kty))
	}
	if err != nil {
		return "", WrapError(ErrJWKSInvalid, "failed to marshal JWK thumbprint payload", err)
	}

	sum := sha256.Sum256(canonical)
	return b64uEncode(sum[:]), nil
}

// PublicKeyFromJWK decodes a JWK into a Go crypto.PublicKey and validates its
// cryptographic parameters (curve membership, RSA key size >= 2048, FIPS 204 sizes).
func PublicKeyFromJWK(k JWK) (crypto.PublicKey, error) {
	if k.Use != "" && k.Use != "sig" {
		return nil, NewError(ErrJWKSInvalid, fmt.Sprintf("JWK use %q is not \"sig\"", k.Use))
	}
	if len(k.KeyOps) > 0 && !slices.Contains(k.KeyOps, "verify") {
		return nil, NewError(ErrJWKSInvalid, "JWK key_ops does not permit \"verify\"")
	}

	switch k.Kty {
	case "EC":
		var (
			curve    elliptic.Curve
			coordLen int
		)
		switch k.Crv {
		case "P-256":
			curve = elliptic.P256()
			coordLen = 32
		case "P-384":
			curve = elliptic.P384()
			coordLen = 48
		default:
			return nil, NewError(ErrJWKSInvalid, fmt.Sprintf("unsupported EC curve %q", k.Crv))
		}
		xb, err := b64uDecode(k.X)
		if err != nil || len(xb) != coordLen {
			return nil, NewError(ErrJWKSInvalid, "invalid EC JWK x coordinate")
		}
		yb, err := b64uDecode(k.Y)
		if err != nil || len(yb) != coordLen {
			return nil, NewError(ErrJWKSInvalid, "invalid EC JWK y coordinate")
		}
		uncompressed := make([]byte, 1+2*coordLen)
		uncompressed[0] = 0x04
		copy(uncompressed[1:1+coordLen], xb)
		copy(uncompressed[1+coordLen:], yb)
		pk, err := ecdsa.ParseUncompressedPublicKey(curve, uncompressed)
		if err != nil {
			return nil, WrapError(ErrJWKSInvalid, "EC JWK point is not valid on curve", err)
		}
		return pk, nil

	case "RSA":
		nb, err := b64uDecode(k.N)
		if err != nil || len(nb) == 0 {
			return nil, NewError(ErrJWKSInvalid, "invalid RSA JWK modulus n")
		}
		eb, err := b64uDecode(k.E)
		if err != nil || len(eb) == 0 || len(eb) > 8 {
			return nil, NewError(ErrJWKSInvalid, "invalid RSA JWK exponent e")
		}
		n := new(big.Int).SetBytes(nb)
		if n.BitLen() < MinRSABits {
			return nil, NewError(ErrJWKSInvalid, fmt.Sprintf("RSA JWK modulus is %d bits (minimum %d)", n.BitLen(), MinRSABits))
		}
		eBig := new(big.Int).SetBytes(eb)
		if !eBig.IsInt64() {
			return nil, NewError(ErrJWKSInvalid, "RSA JWK exponent e overflows int64")
		}
		e := int(eBig.Int64())
		if e < 3 || e%2 == 0 {
			return nil, NewError(ErrJWKSInvalid, "invalid RSA JWK exponent e")
		}
		return &rsa.PublicKey{N: n, E: e}, nil

	case "OKP":
		if k.Crv != "Ed25519" {
			return nil, NewError(ErrJWKSInvalid, fmt.Sprintf("unsupported OKP curve %q", k.Crv))
		}
		xb, err := b64uDecode(k.X)
		if err != nil || len(xb) != ed25519.PublicKeySize {
			return nil, NewError(ErrJWKSInvalid, "invalid Ed25519 JWK x parameter")
		}
		return ed25519.PublicKey(xb), nil

	case "AKP":
		alg := Algorithm(k.Alg)
		params, err := mldsaParamsForAlg(alg)
		if err != nil {
			return nil, NewError(ErrJWKSInvalid, fmt.Sprintf("unsupported AKP algorithm %q", k.Alg))
		}
		pubBytes, err := b64uDecode(k.Pub)
		if err != nil {
			return nil, WrapError(ErrJWKSInvalid, "invalid AKP JWK pub parameter", err)
		}
		pk, err := mldsa.NewPublicKey(params, pubBytes)
		if err != nil {
			return nil, WrapError(ErrJWKSInvalid, "invalid ML-DSA public key encoding", err)
		}
		return pk, nil

	default:
		return nil, NewError(ErrJWKSInvalid, fmt.Sprintf("unsupported JWK kty %q", k.Kty))
	}
}

// PrivateKeyFromJWK decodes a private JWK (EC, RSA, OKP/Ed25519, or RFC 9964 AKP/ML-DSA)
// into a Go crypto.Signer.
func PrivateKeyFromJWK(k JWK) (crypto.Signer, error) {
	switch k.Kty {
	case "EC":
		pubAny, err := PublicKeyFromJWK(k.PublicOnly())
		if err != nil {
			return nil, err
		}
		pub := pubAny.(*ecdsa.PublicKey)
		db, err := b64uDecode(k.D)
		if err != nil || len(db) == 0 {
			return nil, NewError(ErrJWKSInvalid, "invalid EC private JWK d parameter")
		}
		sk, err := ecdsa.ParseRawPrivateKey(pub.Curve, db)
		if err != nil {
			return nil, WrapError(ErrJWKSInvalid, "EC private key scalar invalid for curve", err)
		}
		if !sk.PublicKey.Equal(pub) {
			return nil, NewError(ErrJWKSInvalid, "EC private JWK d does not match public coordinates (x, y)")
		}
		return sk, nil

	case "RSA":
		pubAny, err := PublicKeyFromJWK(k.PublicOnly())
		if err != nil {
			return nil, err
		}
		pub := pubAny.(*rsa.PublicKey)
		db, err := b64uDecode(k.D)
		pb, errP := b64uDecode(k.P)
		qb, errQ := b64uDecode(k.Q)
		if err != nil || errP != nil || errQ != nil || len(db) == 0 || len(pb) == 0 || len(qb) == 0 {
			return nil, NewError(ErrJWKSInvalid, "invalid RSA private JWK parameters")
		}
		sk := &rsa.PrivateKey{
			PublicKey: *pub,
			D:         new(big.Int).SetBytes(db),
			Primes:    []*big.Int{new(big.Int).SetBytes(pb), new(big.Int).SetBytes(qb)},
		}
		sk.Precompute()
		if err := sk.Validate(); err != nil {
			return nil, WrapError(ErrJWKSInvalid, "RSA private key validation failed", err)
		}
		return sk, nil

	case "OKP":
		if k.Crv != "Ed25519" {
			return nil, NewError(ErrJWKSInvalid, fmt.Sprintf("unsupported OKP curve %q", k.Crv))
		}
		seed, err := b64uDecode(k.D)
		if err != nil || len(seed) != ed25519.SeedSize {
			return nil, NewError(ErrJWKSInvalid, "invalid Ed25519 private JWK seed d")
		}
		return ed25519.NewKeyFromSeed(seed), nil

	case "AKP":
		params, err := mldsaParamsForAlg(Algorithm(k.Alg))
		if err != nil {
			return nil, NewError(ErrJWKSInvalid, fmt.Sprintf("unsupported AKP algorithm %q", k.Alg))
		}
		seed, err := b64uDecode(k.Priv)
		if err != nil || len(seed) != mldsa.PrivateKeySize {
			return nil, NewError(ErrJWKSInvalid, "invalid AKP ML-DSA private JWK seed (expected 32 bytes)")
		}
		sk, err := mldsa.NewPrivateKey(params, seed)
		if err != nil {
			return nil, WrapError(ErrJWKSInvalid, "failed to construct ML-DSA private key from seed", err)
		}
		if k.Pub != "" {
			pubBytes, err := b64uDecode(k.Pub)
			if err != nil || !slices.Equal(pubBytes, sk.PublicKey().Bytes()) {
				return nil, NewError(ErrJWKSInvalid, "AKP JWK pub does not match derived ML-DSA public key")
			}
		}
		return sk, nil

	default:
		return nil, NewError(ErrJWKSInvalid, fmt.Sprintf("unsupported private JWK kty %q", k.Kty))
	}
}

// isJWKCompatibleWithAlg checks whether a JWK's kty, crv, alg, use, and key_ops
// are strictly compatible with the target JWS algorithm.
func isJWKCompatibleWithAlg(k JWK, alg Algorithm) bool {
	if k.HasPrivateMaterial() {
		return false
	}
	if k.Use != "" && k.Use != "sig" {
		return false
	}
	if len(k.KeyOps) > 0 && !slices.Contains(k.KeyOps, "verify") {
		return false
	}
	if k.Alg != "" && Algorithm(k.Alg) != alg {
		return false
	}

	switch alg {
	case AlgES256:
		return k.Kty == "EC" && k.Crv == "P-256"
	case AlgES384:
		return k.Kty == "EC" && k.Crv == "P-384"
	case AlgRS256, AlgPS256:
		return k.Kty == "RSA"
	case AlgEdDSA:
		return k.Kty == "OKP" && k.Crv == "Ed25519"
	case AlgMLDSA44, AlgMLDSA65, AlgMLDSA87:
		// RFC 9964 requires explicit alg on AKP keys.
		return k.Kty == "AKP" && Algorithm(k.Alg) == alg
	default:
		return false
	}
}

func mldsaParamsForAlg(alg Algorithm) (mldsa.Parameters, error) {
	switch alg {
	case AlgMLDSA44:
		return mldsa.MLDSA44(), nil
	case AlgMLDSA65:
		return mldsa.MLDSA65(), nil
	case AlgMLDSA87:
		return mldsa.MLDSA87(), nil
	default:
		return mldsa.Parameters{}, NewError(ErrJWTAlgRejected, fmt.Sprintf("%q is not an ML-DSA algorithm", alg))
	}
}

func algForMLDSAParams(p mldsa.Parameters) (Algorithm, error) {
	switch p {
	case mldsa.MLDSA44():
		return AlgMLDSA44, nil
	case mldsa.MLDSA65():
		return AlgMLDSA65, nil
	case mldsa.MLDSA87():
		return AlgMLDSA87, nil
	default:
		return "", NewError(ErrJWKSInvalid, fmt.Sprintf("unknown ML-DSA parameters %q", p.String()))
	}
}

func inferAlgorithmFromSigner(signer crypto.Signer) (Algorithm, error) {
	switch k := signer.Public().(type) {
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256():
			return AlgES256, nil
		case elliptic.P384():
			return AlgES384, nil
		default:
			return "", NewError(ErrJWTAlgRejected, "unsupported ECDSA curve")
		}
	case *rsa.PublicKey:
		return AlgRS256, nil
	case ed25519.PublicKey:
		return AlgEdDSA, nil
	case *mldsa.PublicKey:
		return algForMLDSAParams(k.Parameters())
	default:
		return "", NewError(ErrJWTAlgRejected, fmt.Sprintf("cannot infer JWS algorithm for signer public key %T", signer.Public()))
	}
}

func exportECPrivateJWK(sk *ecdsa.PrivateKey, alg Algorithm) (JWK, error) {
	var crv string
	var coordLen int
	switch sk.Curve {
	case elliptic.P256():
		crv, coordLen = "P-256", 32
	case elliptic.P384():
		crv, coordLen = "P-384", 48
	default:
		return JWK{}, NewError(ErrJWKSInvalid, "unsupported EC curve")
	}
	uncompressed, err := sk.PublicKey.Bytes()
	if err != nil || len(uncompressed) != 1+2*coordLen || uncompressed[0] != 0x04 {
		return JWK{}, WrapError(ErrJWKSInvalid, "encode EC public key", err)
	}
	privBytes, err := sk.Bytes()
	if err != nil || len(privBytes) != coordLen {
		return JWK{}, WrapError(ErrJWKSInvalid, "encode EC private key", err)
	}
	return JWK{
		Kty: "EC",
		Use: "sig",
		Alg: string(alg),
		Crv: crv,
		X:   b64uEncode(uncompressed[1 : 1+coordLen]),
		Y:   b64uEncode(uncompressed[1+coordLen:]),
		D:   b64uEncode(privBytes),
	}, nil
}

func exportRSAPrivateJWK(sk *rsa.PrivateKey, alg Algorithm) (JWK, error) {
	sk.Precompute()
	return JWK{
		Kty: "RSA",
		Use: "sig",
		Alg: string(alg),
		N:   b64uEncode(sk.N.Bytes()),
		E:   b64uEncode(big.NewInt(int64(sk.E)).Bytes()),
		D:   b64uEncode(sk.D.Bytes()),
		P:   b64uEncode(sk.Primes[0].Bytes()),
		Q:   b64uEncode(sk.Primes[1].Bytes()),
		DP:  b64uEncode(sk.Precomputed.Dp.Bytes()),
		DQ:  b64uEncode(sk.Precomputed.Dq.Bytes()),
		QI:  b64uEncode(sk.Precomputed.Qinv.Bytes()),
	}, nil
}

func b64uEncode(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

func b64uDecode(s string) ([]byte, error) {
	if strings.ContainsRune(s, '=') {
		return nil, fmt.Errorf("unexpected base64url padding")
	}
	return base64.RawURLEncoding.Strict().DecodeString(s)
}
