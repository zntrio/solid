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
	"regexp"
	"sync"

	"github.com/lestrrat-go/jwx/v3/cert"
	"github.com/lestrrat-go/jwx/v3/jwa"
	jwxjwk "github.com/lestrrat-go/jwx/v3/jwk"
)

const (
	// akpPriv is the JWK member holding the serialized KEM private key.
	akpPriv = "priv"
)

// hpkeAlgPattern is the syntactic form of an HPKE ciphersuite identifier
// (draft-ietf-jose-hpke-pq-pqt section 5): "HPKE-" followed by the suite
// number, with an optional "-KE" suffix for the Key Encryption mode.
var hpkeAlgPattern = regexp.MustCompile(`^HPKE-\d+(-KE)?$`)

// isHPKEAlg reports whether alg is an HPKE ciphersuite identifier (the AKP
// HPKE key family). The check is syntactic only: suite-level validation
// happens at suite resolution in sdk/hpke, which this package must not
// import (import cycle: sdk/hpke imports sdk/jwk).
func isHPKEAlg(alg string) bool {
	return hpkeAlgPattern.MatchString(alg)
}

var _ Key = (*HPKEKey)(nil)

// HPKEKey is the JWK representation of an HPKE encryption key (kty "AKP",
// draft-ietf-jose-hpke-pq-pqt section 5): "alg" is the HPKE ciphersuite
// identifier, "pub" and "priv" carry the KEM SerializePublicKey /
// SerializePrivateKey output, base64url-unpadded (RFC 9964 section 3).
//
// The private key is not cross-checked against the public key at parse
// time: deriving the public key from a private KEM key requires the
// ciphersuite registry, which lives in sdk/hpke (import cycle). A mismatched
// pair fails closed at decapsulation instead — the KEM rejects foreign key
// material.
type HPKEKey struct {
	mu   sync.RWMutex
	pub  []byte // KEM public key serialization, always set for a valid key
	priv []byte // KEM private key serialization; nil when the key only holds public material
	kty  string
	kid  string
	alg  string
	use  string
}

// NewHPKEKey builds an HPKE JWK from raw KEM key material. "alg" is the HPKE
// ciphersuite identifier, "pub" and "priv" the KEM SerializePublicKey /
// SerializePrivateKey output; "priv" may be nil for a public-only key.
//
// Only a syntactic check is applied to "alg" (the HPKE label shape); suite
// resolution against the registry lives in sdk/hpke.
func NewHPKEKey(alg string, pub, priv []byte) (*HPKEKey, error) {
	if !isHPKEAlg(alg) {
		return nil, fmt.Errorf("invalid HPKE algorithm %q", alg)
	}
	if len(pub) == 0 {
		return nil, errors.New("HPKE key has no public key material")
	}
	k := &HPKEKey{
		pub: bytes.Clone(pub),
		kty: akpKty,
		alg: alg,
	}
	if priv != nil {
		k.priv = bytes.Clone(priv)
	}
	return k, nil
}

// AlgorithmName returns the HPKE ciphersuite identifier of the key, or the
// empty string when unset.
func (k *HPKEKey) AlgorithmName() string {
	return k.alg
}

// KeyType implements the Key interface.
func (k *HPKEKey) KeyType() jwa.KeyType {
	return jwa.NewKeyType(akpKty)
}

// KeyUsage implements the Key interface.
func (k *HPKEKey) KeyUsage() (string, bool) { return k.use, k.use != "" }

// KeyOps implements the Key interface.
func (k *HPKEKey) KeyOps() (jwxjwk.KeyOperationList, bool) { return nil, false }

// Algorithm implements the Key interface. HPKE ciphersuite labels have no
// jwa key-algorithm registry entry, so this always reports false for the
// HPKE family; jwx only nil-checks the result when adding a key to a set.
func (k *HPKEKey) Algorithm() (jwa.KeyAlgorithm, bool) {
	alg, err := jwa.KeyAlgorithmFrom(k.alg)
	if err != nil {
		return nil, false
	}
	return alg, true
}

// KeyID implements the Key interface.
func (k *HPKEKey) KeyID() (string, bool) { return k.kid, k.kid != "" }

// X509URL implements the Key interface.
func (k *HPKEKey) X509URL() (string, bool) { return "", false }

// X509CertChain implements the Key interface.
func (k *HPKEKey) X509CertChain() (*cert.Chain, bool) { return nil, false }

// X509CertThumbprint implements the Key interface.
func (k *HPKEKey) X509CertThumbprint() (string, bool) { return "", false }

// X509CertThumbprintS256 implements the Key interface.
func (k *HPKEKey) X509CertThumbprintS256() (string, bool) { return "", false }

// Has implements the Key interface.
func (k *HPKEKey) Has(name string) bool {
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
		return len(k.pub) > 0
	case akpPriv:
		return len(k.priv) > 0
	default:
		return false
	}
}

// Keys implements the Key interface.
func (k *HPKEKey) Keys() []string {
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
	if len(k.priv) > 0 {
		keys = append(keys, akpPriv)
	}
	return keys
}

// Get implements the Key interface. "pub" and "priv" return the raw KEM key
// serializations ([]byte destinations).
func (k *HPKEKey) Get(name string, dst any) error {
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
		if len(k.pub) == 0 {
			return fmt.Errorf("field %q not found", name)
		}
		return assign(dst, k.pub)
	case akpPriv:
		if len(k.priv) == 0 {
			return fmt.Errorf("field %q not found", name)
		}
		return assign(dst, k.priv)
	default:
		return fmt.Errorf("field %q not found", name)
	}
}

// Set implements the Key interface. Supported fields: kid, use, alg.
func (k *HPKEKey) Set(name string, value any) error {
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
func (k *HPKEKey) Remove(name string) error {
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
		k.alg = ""
		return nil
	default:
		return fmt.Errorf("field %q not found", name)
	}
}

// Validate implements the Key interface.
func (k *HPKEKey) Validate() error {
	if len(k.pub) == 0 {
		return errors.New("HPKE key has no public key material")
	}
	return nil
}

// Thumbprint implements the Key interface (RFC 7638). The canonical JSON
// for the AKP key type is `{"alg":"...","kty":"AKP","pub":"..."}` per
// RFC 9964 section 6, reused unchanged for the HPKE family.
func (k *HPKEKey) Thumbprint(hash crypto.Hash) ([]byte, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()

	if len(k.pub) == 0 {
		return nil, errors.New("HPKE key has no public key material")
	}
	pub64 := base64.RawURLEncoding.EncodeToString(k.pub)
	canonical := fmt.Sprintf(`{"alg":%q,"kty":"`+akpKty+`","pub":%q}`, k.alg, pub64)
	h := hash.New()
	if _, err := h.Write([]byte(canonical)); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

// PublicKey implements the Key interface: returns a public-only copy with
// the private material stripped, keeping kid, alg and use.
func (k *HPKEKey) PublicKey() (Key, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()

	return &HPKEKey{
		pub: bytes.Clone(k.pub),
		kty: k.kty,
		kid: k.kid,
		alg: k.alg,
		use: k.use,
	}, nil
}

// Clone implements the Key interface.
func (k *HPKEKey) Clone() (Key, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()

	return &HPKEKey{
		pub:  bytes.Clone(k.pub),
		priv: bytes.Clone(k.priv),
		kty:  k.kty,
		kid:  k.kid,
		alg:  k.alg,
		use:  k.use,
	}, nil
}

// MarshalJSON implements json.Marshaler: emits the AKP JWK form. Private
// material is never serialized.
func (k *HPKEKey) MarshalJSON() ([]byte, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()

	if len(k.pub) == 0 {
		return nil, errors.New("HPKE key has no public key material")
	}
	m := map[string]any{
		"kty":  akpKty,
		"alg":  k.alg,
		akpPub: base64.RawURLEncoding.EncodeToString(k.pub),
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

// hpkeAKPJWK is the wire form of an HPKE AKP JWK (draft-ietf-jose-hpke-pq-pqt
// section 5). The private member is "priv" (RFC 9964 section 3), not "d".
type hpkeAKPJWK struct {
	Kty  string `json:"kty"`
	Alg  string `json:"alg"`
	Kid  string `json:"kid"`
	Use  string `json:"use"`
	Pub  string `json:"pub"`
	Priv string `json:"priv,omitempty"`
}

// ParseHPKEJWK parses a single HPKE AKP JWK (kty "AKP",
// draft-ietf-jose-hpke-pq-pqt section 5). "alg" MUST be an HPKE
// ciphersuite identifier; "pub" is required and "priv" is optional. Both
// key members are decoded with the unpadded base64url encoding (padding is
// rejected).
//
// The private key is not cross-checked against the public key: deriving the
// public key from a private KEM key requires the ciphersuite registry, which
// lives in sdk/hpke (import cycle). A mismatched pair fails closed at
// decapsulation instead — the KEM rejects foreign key material.
func ParseHPKEJWK(data []byte) (*HPKEKey, error) {
	var raw hpkeAKPJWK
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("unable to parse HPKE AKP JWK: %w", err)
	}
	if raw.Kty != akpKty {
		return nil, fmt.Errorf("unexpected key type %q, want AKP", raw.Kty)
	}
	if !isHPKEAlg(raw.Alg) {
		return nil, fmt.Errorf("invalid HPKE algorithm %q", raw.Alg)
	}
	if raw.Pub == "" {
		return nil, errors.New("HPKE AKP JWK has no public key material")
	}
	pub, err := base64.RawURLEncoding.DecodeString(raw.Pub)
	if err != nil {
		return nil, fmt.Errorf("unable to decode HPKE public key: %w", err)
	}
	k := &HPKEKey{
		pub: pub,
		kty: akpKty,
		alg: raw.Alg,
		kid: raw.Kid,
		use: raw.Use,
	}
	if raw.Priv != "" {
		priv, err := base64.RawURLEncoding.DecodeString(raw.Priv)
		if err != nil {
			return nil, fmt.Errorf("unable to decode HPKE private key: %w", err)
		}
		k.priv = priv
	}
	return k, nil
}
