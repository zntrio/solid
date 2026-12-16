// Licensed to SolID under one or more contributor
// license agreements. See the NOTICE file distributed with
// this work for additional information regarding copyright
// ownership. SolID licenses this file to you under
// the Apache License, Version 2.0 (the "License"); you may
// not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.

package jwk

import (
	"bytes"
	"crypto"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	golangjwt "github.com/golang-jwt/jwt/v5"
	"github.com/lestrrat-go/jwx/v3/cert"
	"github.com/lestrrat-go/jwx/v3/jwa"
	jwxjwk "github.com/lestrrat-go/jwx/v3/jwk"

	"zntr.io/solid/sdk/compsig"
)

// PQ/T composite signature algorithms (draft-ietf-jose-pq-composite-sigs),
// re-exported from sdk/compsig: the jwk package is the consumers' JWK home.
//
// The JWK representation of composite keys (kty "AKP", members "pub" holding
// the serialized composite public key and "priv" holding the serialized
// composite private key, per RFC 9964 section 3 and the draft) is provided
// by CompositeKey, which implements the Key interface. jwx v3 does not
// support the AKP key type natively.
const (
	// MLDSA44ES256 is the ML-DSA-44-ES256 composite signature algorithm.
	MLDSA44ES256 = compsig.MLDSA44ES256
	// MLDSA65ES256 is the ML-DSA-65-ES256 composite signature algorithm.
	MLDSA65ES256 = compsig.MLDSA65ES256
	// MLDSA65ES384 is the ML-DSA-65-ES384 composite signature algorithm.
	MLDSA65ES384 = compsig.MLDSA65ES384
	// MLDSA87ES384 is the ML-DSA-87-ES384 composite signature algorithm.
	MLDSA87ES384 = compsig.MLDSA87ES384
	// MLDSA44Ed25519 is the ML-DSA-44-Ed25519 composite signature algorithm.
	MLDSA44Ed25519 = compsig.MLDSA44Ed25519
)

const (
	// akpKty is the RFC 9964 JWK key type of algorithm keys.
	akpKty = "AKP"
	// akpPub is the JWK member holding the serialized composite public key.
	akpPub = "pub"
)

var (
	// SigningMethodMLDSA44ES256 is the ML-DSA-44-ES256 signing method for
	// golang-jwt.
	SigningMethodMLDSA44ES256 golangjwt.SigningMethod = &signingMethodComposite{alg: MLDSA44ES256}
	// SigningMethodMLDSA65ES256 is the ML-DSA-65-ES256 signing method for
	// golang-jwt.
	SigningMethodMLDSA65ES256 golangjwt.SigningMethod = &signingMethodComposite{alg: MLDSA65ES256}
	// SigningMethodMLDSA65ES384 is the ML-DSA-65-ES384 signing method for
	// golang-jwt.
	SigningMethodMLDSA65ES384 golangjwt.SigningMethod = &signingMethodComposite{alg: MLDSA65ES384}
	// SigningMethodMLDSA87ES384 is the ML-DSA-87-ES384 signing method for
	// golang-jwt.
	SigningMethodMLDSA87ES384 golangjwt.SigningMethod = &signingMethodComposite{alg: MLDSA87ES384}
	// SigningMethodMLDSA44Ed25519 is the ML-DSA-44-Ed25519 signing method
	// for golang-jwt.
	SigningMethodMLDSA44Ed25519 golangjwt.SigningMethod = &signingMethodComposite{alg: MLDSA44Ed25519}
)

func init() {
	// Register the composite algorithm names with jwa so jwa.KeyAlgorithmFrom
	// resolves them (used by jwk.Key.Algorithm consumers).
	jwa.RegisterSignatureAlgorithm(
		jwa.NewSignatureAlgorithm(MLDSA44ES256),
		jwa.NewSignatureAlgorithm(MLDSA65ES256),
		jwa.NewSignatureAlgorithm(MLDSA65ES384),
		jwa.NewSignatureAlgorithm(MLDSA87ES384),
		jwa.NewSignatureAlgorithm(MLDSA44Ed25519),
	)
	golangjwt.RegisterSigningMethod(MLDSA44ES256, func() golangjwt.SigningMethod { return SigningMethodMLDSA44ES256 })
	golangjwt.RegisterSigningMethod(MLDSA65ES256, func() golangjwt.SigningMethod { return SigningMethodMLDSA65ES256 })
	golangjwt.RegisterSigningMethod(MLDSA65ES384, func() golangjwt.SigningMethod { return SigningMethodMLDSA65ES384 })
	golangjwt.RegisterSigningMethod(MLDSA87ES384, func() golangjwt.SigningMethod { return SigningMethodMLDSA87ES384 })
	golangjwt.RegisterSigningMethod(MLDSA44Ed25519, func() golangjwt.SigningMethod { return SigningMethodMLDSA44Ed25519 })
}

type signingMethodComposite struct {
	alg string
}

// Alg implements the golangjwt.SigningMethod interface.
func (m *signingMethodComposite) Alg() string {
	return m.alg
}

// Sign implements the golangjwt.SigningMethod interface. The key must be a
// *CompositeKey or a *compsig.Key, and must carry private material.
func (m *signingMethodComposite) Sign(signingString string, key any) ([]byte, error) {
	ck, err := compositePrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("%s signing requires a composite key with private material, got %T: %w", m.alg, key, err)
	}
	if ck.Algorithm().Name != m.alg {
		return nil, fmt.Errorf("key algorithm %q does not match signing algorithm %q", ck.Algorithm().Name, m.alg)
	}
	return ck.Sign([]byte(signingString))
}

// Verify implements the golangjwt.SigningMethod interface. The key must be
// a *CompositeKey or a *compsig.Key; only its public material is used.
func (m *signingMethodComposite) Verify(signingString string, signature []byte, key any) error {
	var ck *compsig.Key
	switch k := key.(type) {
	case *CompositeKey:
		ck = k.CompositePublicKey()
	case *compsig.Key:
		ck = k
	default:
		return fmt.Errorf("%s verification requires a composite key, got %T", m.alg, key)
	}
	if ck == nil {
		return errors.New("composite key has no public key material")
	}
	if ck.Algorithm().Name != m.alg {
		return fmt.Errorf("key algorithm %q does not match verification algorithm %q", ck.Algorithm().Name, m.alg)
	}
	return compsig.Verify(m.alg, ck, []byte(signingString), signature)
}

// compositePrivateKey resolves the composite private key from a signing key,
// refusing anything that is not a composite key or carries no private
// material.
func compositePrivateKey(key any) (*compsig.Key, error) {
	switch k := key.(type) {
	case *CompositeKey:
		priv := k.PrivateKey()
		if priv == nil {
			return nil, errors.New("key has no private material")
		}
		return priv, nil
	case *compsig.Key:
		if !k.HasPrivate() {
			return nil, errors.New("key has no private material")
		}
		return k, nil
	default:
		return nil, errors.New("not a composite key")
	}
}

// -----------------------------------------------------------------------------

var _ Key = (*CompositeKey)(nil)

// CompositeKey is a JWK representation of a PQ/T composite signature key
// pair (kty "AKP", draft-ietf-jose-pq-composite-sigs). The public key bytes
// are carried in the "pub" member and the private key in the "priv" member
// (RFC 9964 section 3); the private key is held as the raw composite key,
// never serialized.
type CompositeKey struct {
	mu   sync.RWMutex
	priv *compsig.Key // nil when the key only holds public material
	pub  *compsig.Key // public material, always set for a valid key
	kty  string
	kid  string
	alg  string
	use  string
}

// NewCompositeKey wraps a composite private key as a JWK-compatible key.
func NewCompositeKey(priv *compsig.Key) (*CompositeKey, error) {
	if priv == nil {
		return nil, errors.New("unable to wrap nil composite private key")
	}
	if !priv.HasPrivate() {
		return nil, errors.New("composite key has no private material")
	}
	return &CompositeKey{
		priv: priv,
		pub:  priv,
		kty:  akpKty,
		alg:  priv.Algorithm().Name,
	}, nil
}

// NewCompositeKeyFromPublic wraps a composite public key as a JWK-compatible
// key. A key carrying private material is stripped to its public half.
func NewCompositeKeyFromPublic(pub *compsig.Key) (*CompositeKey, error) {
	if pub == nil {
		return nil, errors.New("unable to wrap nil composite public key")
	}
	if pub.HasPrivate() {
		stripped, err := pub.PublicKey()
		if err != nil {
			return nil, err
		}
		pub = stripped
	}
	return &CompositeKey{
		pub: pub,
		kty: akpKty,
		alg: pub.Algorithm().Name,
	}, nil
}

// PrivateKey returns the wrapped composite private key, or nil when the key
// only holds public material.
func (k *CompositeKey) PrivateKey() *compsig.Key {
	return k.priv
}

// CompositePublicKey returns the public-only view of the key: a key that
// carries private material is stripped to its public half, so the returned
// key never exposes private material.
func (k *CompositeKey) CompositePublicKey() *compsig.Key {
	if k == nil || k.pub == nil {
		return nil
	}
	if k.priv == nil {
		return k.pub
	}
	stripped, err := k.priv.PublicKey()
	if err != nil {
		return nil
	}
	return stripped
}

// AlgorithmName returns the JOSE alg identifier of the key (one of the five
// composite algorithm names), or the empty string when unset.
func (k *CompositeKey) AlgorithmName() string {
	return k.alg
}

// KeyType implements the Key interface.
func (k *CompositeKey) KeyType() jwa.KeyType {
	return jwa.NewKeyType(akpKty)
}

// KeyUsage implements the Key interface.
func (k *CompositeKey) KeyUsage() (string, bool) { return k.use, k.use != "" }

// KeyOps implements the Key interface.
func (k *CompositeKey) KeyOps() (jwxjwk.KeyOperationList, bool) { return nil, false }

// Algorithm implements the Key interface.
func (k *CompositeKey) Algorithm() (jwa.KeyAlgorithm, bool) {
	alg, err := jwa.KeyAlgorithmFrom(k.alg)
	if err != nil {
		return nil, false
	}
	return alg, true
}

// KeyID implements the Key interface.
func (k *CompositeKey) KeyID() (string, bool) { return k.kid, k.kid != "" }

// X509URL implements the Key interface.
func (k *CompositeKey) X509URL() (string, bool) { return "", false }

// X509CertChain implements the Key interface.
func (k *CompositeKey) X509CertChain() (*cert.Chain, bool) { return nil, false }

// X509CertThumbprint implements the Key interface.
func (k *CompositeKey) X509CertThumbprint() (string, bool) { return "", false }

// X509CertThumbprintS256 implements the Key interface.
func (k *CompositeKey) X509CertThumbprintS256() (string, bool) { return "", false }

// Has implements the Key interface.
func (k *CompositeKey) Has(name string) bool {
	k.mu.RLock()
	defer k.mu.RUnlock()

	switch name {
	case jwxjwk.KeyTypeKey:
		return true
	case jwxjwk.AlgorithmKey:
		return k.alg != ""
	case jwxjwk.KeyIDKey:
		return k.kid != ""
	case jwxjwk.KeyUsageKey:
		return k.use != ""
	case akpPub:
		return k.pub != nil
	default:
		return false
	}
}

// Keys implements the Key interface.
func (k *CompositeKey) Keys() []string {
	k.mu.RLock()
	defer k.mu.RUnlock()
	keys := []string{jwxjwk.KeyTypeKey, akpPub}
	if k.alg != "" {
		keys = append(keys, jwxjwk.AlgorithmKey)
	}
	if k.kid != "" {
		keys = append(keys, jwxjwk.KeyIDKey)
	}
	if k.use != "" {
		keys = append(keys, jwxjwk.KeyUsageKey)
	}
	return keys
}

// Get implements the Key interface.
func (k *CompositeKey) Get(name string, dst any) error {
	k.mu.RLock()
	defer k.mu.RUnlock()

	switch name {
	case jwxjwk.KeyTypeKey:
		return assign(dst, jwa.NewKeyType(akpKty))
	case jwxjwk.AlgorithmKey:
		if k.alg == "" {
			return fmt.Errorf("field %q not found", name)
		}
		alg, err := jwa.KeyAlgorithmFrom(k.alg)
		if err != nil {
			return fmt.Errorf("field %q not found", name)
		}
		return assign(dst, alg)
	case jwxjwk.KeyIDKey:
		if k.kid == "" {
			return fmt.Errorf("field %q not found", name)
		}
		return assign(dst, k.kid)
	case jwxjwk.KeyUsageKey:
		if k.use == "" {
			return fmt.Errorf("field %q not found", name)
		}
		return assign(dst, k.use)
	case akpPub:
		if k.pub == nil {
			return fmt.Errorf("field %q not found", name)
		}
		pubBytes, err := compsig.SerializePublicKey(k.pub)
		if err != nil {
			return fmt.Errorf("field %q not found", name)
		}
		return assign(dst, pubBytes)
	default:
		return fmt.Errorf("field %q not found", name)
	}
}

// Set implements the Key interface. Supported fields: kid, use, alg.
func (k *CompositeKey) Set(name string, value any) error {
	k.mu.Lock()
	defer k.mu.Unlock()

	switch name {
	case jwxjwk.KeyIDKey:
		s, ok := value.(string)
		if !ok {
			return fmt.Errorf("invalid value type %T for field %q", value, name)
		}
		k.kid = s
		return nil
	case jwxjwk.KeyUsageKey:
		s, ok := value.(string)
		if !ok {
			return fmt.Errorf("invalid value type %T for field %q", value, name)
		}
		k.use = s
		return nil
	case jwxjwk.AlgorithmKey:
		s, ok := value.(string)
		if !ok {
			return fmt.Errorf("invalid value type %T for field %q", value, name)
		}
		k.alg = s
		return nil
	case jwxjwk.KeyTypeKey:
		// kty is immutable; ignore like jwx does.
		return nil
	default:
		return fmt.Errorf("field %q not found", name)
	}
}

// Remove implements the Key interface.
func (k *CompositeKey) Remove(name string) error {
	k.mu.Lock()
	defer k.mu.Unlock()

	switch name {
	case jwxjwk.KeyIDKey:
		k.kid = ""
		return nil
	case jwxjwk.KeyUsageKey:
		k.use = ""
		return nil
	case jwxjwk.AlgorithmKey:
		if k.pub != nil {
			k.alg = k.pub.Algorithm().Name
		}
		return nil
	default:
		return fmt.Errorf("field %q not found", name)
	}
}

// Validate implements the Key interface.
func (k *CompositeKey) Validate() error {
	if k.pub == nil {
		return errors.New("composite key has no public key material")
	}
	return nil
}

// Thumbprint implements the Key interface (RFC 7638). The canonical
// JSON for the AKP key type is `{"alg":"...","kty":"AKP","pub":"..."}`
// per RFC 9964 section 6, reused unchanged for the composite algorithms.
func (k *CompositeKey) Thumbprint(hash crypto.Hash) ([]byte, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()

	if k.pub == nil {
		return nil, errors.New("composite key has no public key material")
	}
	pubBytes, err := compsig.SerializePublicKey(k.pub)
	if err != nil {
		return nil, err
	}
	pub64 := base64.RawURLEncoding.EncodeToString(pubBytes)
	canonical := fmt.Sprintf(`{"alg":%q,"kty":"`+akpKty+`","pub":%q}`, k.alg, pub64)
	h := hash.New()
	if _, err := h.Write([]byte(canonical)); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

// PublicKey implements the Key interface: returns a public-only copy.
// The derived key keeps the private key's kid: a JWKS endpoint serving
// the public half must expose the same key identifier the signer stamps
// into JWT headers, so kid routing on the verifier side (RFC 7515
// section 4.1.4) resolves against the published set.
func (k *CompositeKey) PublicKey() (Key, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()

	pub := k.pub
	if k.priv != nil {
		stripped, err := k.priv.PublicKey()
		if err != nil {
			return nil, err
		}
		pub = stripped
	}
	return &CompositeKey{
		pub: pub,
		kty: k.kty,
		kid: k.kid,
		alg: k.alg,
		use: k.use,
	}, nil
}

// Clone implements the Key interface.
func (k *CompositeKey) Clone() (Key, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()

	return &CompositeKey{
		priv: k.priv,
		pub:  k.pub,
		kty:  k.kty,
		kid:  k.kid,
		alg:  k.alg,
		use:  k.use,
	}, nil
}

// MarshalJSON implements json.Marshaler: emits the AKP JWK form. Private
// material is never serialized.
func (k *CompositeKey) MarshalJSON() ([]byte, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()

	if k.pub == nil {
		return nil, errors.New("composite key has no public key material")
	}
	pubBytes, err := compsig.SerializePublicKey(k.pub)
	if err != nil {
		return nil, err
	}
	m := map[string]any{
		"kty":  akpKty,
		"alg":  k.alg,
		akpPub: base64.RawURLEncoding.EncodeToString(pubBytes),
	}
	if k.kid != "" {
		m["kid"] = k.kid
	}
	if k.use != "" {
		m["use"] = k.use
	}
	return json.Marshal(m)
}

// -----------------------------------------------------------------------------

// compositeAKPJWK is the wire form of a composite AKP JWK (the draft). The
// private member is "priv" (RFC 9964 section 3), not "d".
type compositeAKPJWK struct {
	Kty  string `json:"kty"`
	Alg  string `json:"alg"`
	Kid  string `json:"kid"`
	Use  string `json:"use"`
	Pub  string `json:"pub"`
	Priv string `json:"priv,omitempty"`
}

// ParseCompositeJWK parses a single composite AKP JWK (kty "AKP"). The "alg"
// member MUST be one of the five composite algorithms; "pub" is required and
// "priv" is optional. When "priv" is present it holds the serialized
// composite private key, and its components are cross-checked against "pub"
// (a mismatch is rejected). Pure ML-DSA algorithms and unknown algorithms
// are rejected.
func ParseCompositeJWK(data []byte) (*CompositeKey, error) {
	var raw compositeAKPJWK
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("unable to parse composite AKP JWK: %w", err)
	}
	if raw.Kty != akpKty {
		return nil, fmt.Errorf("unexpected key type %q, want AKP", raw.Kty)
	}
	if raw.Pub == "" {
		return nil, fmt.Errorf("AKP JWK has no public key material")
	}
	a, ok := compsig.Lookup(raw.Alg)
	if !ok {
		return nil, fmt.Errorf("unsupported composite algorithm %q", raw.Alg)
	}

	pubBytes, err := base64.RawURLEncoding.DecodeString(raw.Pub)
	if err != nil {
		return nil, fmt.Errorf("unable to decode composite public key: %w", err)
	}
	pub, err := compsig.DeserializePublicKey(a.Name, pubBytes)
	if err != nil {
		return nil, fmt.Errorf("unable to build composite public key: %w", err)
	}

	k := &CompositeKey{
		pub: pub,
		kty: akpKty,
		alg: a.Name,
		kid: raw.Kid,
		use: raw.Use,
	}

	// Derive the private key from the "priv" member when present, and
	// cross-check its components against the public key.
	if raw.Priv != "" {
		privBytes, err := base64.RawURLEncoding.DecodeString(raw.Priv)
		if err != nil {
			return nil, fmt.Errorf("unable to decode composite private key: %w", err)
		}
		priv, err := compsig.DeserializePrivateKey(a.Name, privBytes)
		if err != nil {
			return nil, fmt.Errorf("unable to build composite private key: %w", err)
		}
		privPub, err := compsig.SerializePublicKey(priv)
		if err != nil {
			return nil, fmt.Errorf("unable to cross-check composite private key: %w", err)
		}
		if !bytes.Equal(privPub, pubBytes) {
			return nil, errors.New("composite AKP JWK private key does not match its public key")
		}
		k.priv = priv
	}

	return k, nil
}

// assign copies value into dst when the types are compatible.
func assign(dst, value any) error {
	switch d := dst.(type) {
	case *string:
		s, ok := value.(string)
		if !ok {
			return fmt.Errorf("invalid value type %T for string destination", value)
		}
		*d = s
	case *jwa.KeyType:
		s, ok := value.(jwa.KeyType)
		if !ok {
			return fmt.Errorf("invalid value type %T for jwa.KeyType destination", value)
		}
		*d = s
	case *jwa.KeyAlgorithm:
		s, ok := value.(jwa.KeyAlgorithm)
		if !ok {
			return fmt.Errorf("invalid value type %T for jwa.KeyAlgorithm destination", value)
		}
		*d = s
	case *[]byte:
		s, ok := value.([]byte)
		if !ok {
			return fmt.Errorf("invalid value type %T for []byte destination", value)
		}
		*d = s
	case *any:
		*d = value
		return nil
	default:
		return fmt.Errorf("unsupported destination type %T", dst)
	}
	return nil
}
