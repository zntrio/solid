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

package compsig

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"errors"
	"fmt"
	"math/big"
)

// This file implements the RFC 10073 Section 4 serialization routines
// (plain concatenation, no length prefixes) and the strict component
// encodings mandated by the draft:
//
//   - ML-DSA: the fixed FIPS 204 encodings; the private key is the 32-byte
//     seed.
//   - ECDSA public key: the X9.62 uncompressed point 0x04 || x || y.
//   - ECDSA private key: the RFC 5915 ECPrivateKey WITHOUT the publicKey
//     field, built from the fixed byte sequences of draft Table 3.
//   - ECDSA signature: the DER Ecdsa-Sig-Value (draft Section 4.2.1).
//   - Ed25519: the raw RFC 8032 encodings; the private key is the 32-byte
//     seed.
//
// Decoding is strict: any encoding other than the mandated form is rejected
// (draft Sections 4.2.1, 4.2.2), including an ECPrivateKey carrying a
// publicKey field and non-canonical Ecdsa-Sig-Value DER.

// Fixed byte sequences of the ECPrivateKey construction (draft Table 3).
var (
	ecPrivPrefixP256 = []byte{0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20}
	ecPrivSuffixP256 = []byte{0xA0, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07}
	ecPrivPrefixP384 = []byte{0x30, 0x3E, 0x02, 0x01, 0x01, 0x04, 0x30}
	ecPrivSuffixP384 = []byte{0xA0, 0x07, 0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22}
)

// Serialized component sizes (bytes).
const (
	ecPrivLenP256 = 51       // 7 + 32 + 12 (draft Table 3)
	ecPrivLenP384 = 64       // 7 + 48 + 9 (draft Table 3)
	ecPubLenP256  = 1 + 2*32 // 65
	ecPubLenP384  = 1 + 2*48 // 97
	edPrivLen     = 32
)

// SerializePublicKey returns the composite public key: mldsaPK || tradPK
// (RFC 10073 Section 4.1), split back apart at the fixed ML-DSA public key
// size on deserialization.
func SerializePublicKey(k *Key) ([]byte, error) {
	if k == nil || k.mldsaPK == nil || k.tradPK == nil {
		return nil, errors.New("compsig: key has no public material")
	}
	trad, err := serializeTradPublic(k.tradPK)
	if err != nil {
		return nil, err
	}
	return append(k.mldsaPK.Bytes(), trad...), nil
}

// DeserializePublicKey parses a composite public key into a public-only
// Key. The input MUST be exactly mldsaPK || tradPK at the fixed component
// sizes; anything else is rejected.
func DeserializePublicKey(name string, data []byte) (*Key, error) {
	a, ok := Lookup(name)
	if !ok {
		return nil, fmt.Errorf("compsig: unknown composite algorithm %q", name)
	}
	mldsaLen := a.Mldsa.PublicKeySize()
	tradLen := tradPublicLen(a.Trad)
	if tradLen == 0 {
		return nil, fmt.Errorf("compsig: unsupported traditional component %q", a.Trad)
	}
	if len(data) != mldsaLen+tradLen {
		return nil, fmt.Errorf("compsig: public key size %d, want %d", len(data), mldsaLen+tradLen)
	}
	mldsaPK, err := mldsa.NewPublicKey(a.Mldsa, data[:mldsaLen])
	if err != nil {
		return nil, fmt.Errorf("compsig: ML-DSA public key: %w", err)
	}
	tradPK, err := parseTradPublic(a.Trad, data[mldsaLen:])
	if err != nil {
		return nil, err
	}
	return &Key{alg: a, mldsaPK: mldsaPK, tradPK: tradPK}, nil
}

// SerializePrivateKey returns the composite private key: mldsaSeed ||
// tradSK (RFC 10073 Section 4.2), split back apart at the 32-byte seed on
// deserialization.
func SerializePrivateKey(k *Key) ([]byte, error) {
	if k == nil || k.seed == nil || k.tradSK == nil {
		return nil, errors.New("compsig: key has no private material")
	}
	trad, err := serializeTradPrivate(k.tradSK)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, mldsa.PrivateKeySize+len(trad))
	out = append(out, k.seed...)
	return append(out, trad...), nil
}

// DeserializePrivateKey parses a composite private key into a Key carrying
// private material. The input MUST be exactly mldsaSeed(32) || tradSK at
// the fixed component sizes; anything else is rejected.
func DeserializePrivateKey(name string, data []byte) (*Key, error) {
	a, ok := Lookup(name)
	if !ok {
		return nil, fmt.Errorf("compsig: unknown composite algorithm %q", name)
	}
	tradLen := tradPrivateLen(a.Trad)
	if tradLen == 0 {
		return nil, fmt.Errorf("compsig: unsupported traditional component %q", a.Trad)
	}
	if len(data) != mldsa.PrivateKeySize+tradLen {
		return nil, fmt.Errorf("compsig: private key size %d, want %d", len(data), mldsa.PrivateKeySize+tradLen)
	}
	// Copy the seed: the Key outlives the caller's buffer.
	seed := append([]byte(nil), data[:mldsa.PrivateKeySize]...)
	sk, err := mldsa.NewPrivateKey(a.Mldsa, seed)
	if err != nil {
		return nil, fmt.Errorf("compsig: ML-DSA private key: %w", err)
	}
	tradSK, err := parseTradPrivate(a.Trad, data[mldsa.PrivateKeySize:])
	if err != nil {
		return nil, err
	}
	tradPK, err := tradPublicFromPrivate(tradSK)
	if err != nil {
		return nil, err
	}
	return &Key{alg: a, seed: seed, mldsaPK: sk.PublicKey(), tradSK: tradSK, tradPK: tradPK}, nil
}

// -----------------------------------------------------------------------------
// Component encodings
// -----------------------------------------------------------------------------

func tradPublicLen(trad string) int {
	switch trad {
	case TradECDSAP256:
		return ecPubLenP256
	case TradECDSAP384:
		return ecPubLenP384
	case TradEd25519:
		return ed25519.PublicKeySize
	default:
		return 0
	}
}

func tradPrivateLen(trad string) int {
	switch trad {
	case TradECDSAP256:
		return ecPrivLenP256
	case TradECDSAP384:
		return ecPrivLenP384
	case TradEd25519:
		return edPrivLen
	default:
		return 0
	}
}

func serializeTradPublic(pk any) ([]byte, error) {
	switch k := pk.(type) {
	case *ecdsa.PublicKey:
		return k.Bytes()
	case ed25519.PublicKey:
		return []byte(k), nil
	default:
		return nil, fmt.Errorf("compsig: unsupported public key type %T", pk)
	}
}

func parseTradPublic(trad string, data []byte) (any, error) {
	switch trad {
	case TradECDSAP256, TradECDSAP384:
		return parseECDSAPublicKey(data)
	case TradEd25519:
		pub := make(ed25519.PublicKey, len(data))
		copy(pub, data)
		return pub, nil
	default:
		return nil, fmt.Errorf("compsig: unsupported traditional component %q", trad)
	}
}

func serializeTradPrivate(sk any) ([]byte, error) {
	switch k := sk.(type) {
	case *ecdsa.PrivateKey:
		return encodeECPrivateKey(k)
	case ed25519.PrivateKey:
		return k.Seed(), nil
	default:
		return nil, fmt.Errorf("compsig: unsupported private key type %T", sk)
	}
}

func parseTradPrivate(trad string, data []byte) (any, error) {
	switch trad {
	case TradECDSAP256, TradECDSAP384:
		return parseECPrivateKey(data)
	case TradEd25519:
		return ed25519.NewKeyFromSeed(data), nil
	default:
		return nil, fmt.Errorf("compsig: unsupported traditional component %q", trad)
	}
}

func tradPublicFromPrivate(sk any) (any, error) {
	switch k := sk.(type) {
	case *ecdsa.PrivateKey:
		return &k.PublicKey, nil
	case ed25519.PrivateKey:
		return k.Public().(ed25519.PublicKey), nil
	default:
		return nil, fmt.Errorf("compsig: unsupported private key type %T", sk)
	}
}

// parseECDSAPublicKey parses the X9.62 uncompressed point encoding of the
// ECDSA public key (draft Section 4.2.3): an explicit length check
// (65 bytes P-256, 97 bytes P-384), the 0x04 prefix, and the on-curve
// check of ecdsa.ParseUncompressedPublicKey.
func parseECDSAPublicKey(data []byte) (*ecdsa.PublicKey, error) {
	var curve elliptic.Curve
	switch len(data) {
	case ecPubLenP256:
		curve = elliptic.P256()
	case ecPubLenP384:
		curve = elliptic.P384()
	default:
		return nil, fmt.Errorf("compsig: ECDSA public key size %d, want %d (P-256) or %d (P-384)", len(data), ecPubLenP256, ecPubLenP384)
	}
	if data[0] != 0x04 {
		return nil, errors.New("compsig: ECDSA public key is not an uncompressed point")
	}
	return ecdsa.ParseUncompressedPublicKey(curve, data)
}

// encodeECPrivateKey builds the RFC 5915 ECPrivateKey of draft Table 3:
// the fixed prefix, the curve-sized d, the fixed suffix. The publicKey
// field is never included.
func encodeECPrivateKey(key *ecdsa.PrivateKey) ([]byte, error) {
	var prefix, suffix []byte
	var dLen int
	switch key.Params() {
	case elliptic.P256().Params():
		prefix, suffix, dLen = ecPrivPrefixP256, ecPrivSuffixP256, 32
	case elliptic.P384().Params():
		prefix, suffix, dLen = ecPrivPrefixP384, ecPrivSuffixP384, 48
	default:
		return nil, fmt.Errorf("compsig: unsupported ECDSA curve %v", key.Params())
	}
	d, err := key.Bytes()
	if err != nil {
		return nil, fmt.Errorf("compsig: ECDSA private key: %w", err)
	}
	if len(d) > dLen {
		return nil, errors.New("compsig: ECDSA private key too large for the curve")
	}
	padded := make([]byte, dLen)
	copy(padded[dLen-len(d):], d)
	out := make([]byte, 0, len(prefix)+dLen+len(suffix))
	out = append(out, prefix...)
	out = append(out, padded...)
	return append(out, suffix...), nil
}

// parseECPrivateKey parses the ECPrivateKey of draft Table 3: the exact
// length, the fixed bytes before and after d, and nothing else — an
// encoding carrying the optional publicKey field (or any other deviation)
// is rejected even when it is valid RFC 5915 (draft Section 4.2.2).
func parseECPrivateKey(data []byte) (*ecdsa.PrivateKey, error) {
	var curve elliptic.Curve
	var prefix, suffix []byte
	switch len(data) {
	case ecPrivLenP256:
		curve, prefix, suffix = elliptic.P256(), ecPrivPrefixP256, ecPrivSuffixP256
	case ecPrivLenP384:
		curve, prefix, suffix = elliptic.P384(), ecPrivPrefixP384, ecPrivSuffixP384
	default:
		return nil, fmt.Errorf("compsig: ECPrivateKey size %d, want %d (P-256) or %d (P-384)", len(data), ecPrivLenP256, ecPrivLenP384)
	}
	if !equalBytes(data[:len(prefix)], prefix) || !equalBytes(data[len(data)-len(suffix):], suffix) {
		return nil, errors.New("compsig: ECPrivateKey does not carry the mandated fixed encoding")
	}
	d := data[len(prefix) : len(data)-len(suffix)]
	zero := make([]byte, len(d))
	if equalBytes(d, zero) {
		return nil, errors.New("compsig: ECPrivateKey d is zero")
	}
	return ecdsa.ParseRawPrivateKey(curve, d)
}

// -----------------------------------------------------------------------------
// Ecdsa-Sig-Value (draft Section 4.2.1)
// -----------------------------------------------------------------------------

// parseEcdsaSignature strictly parses the DER Ecdsa-Sig-Value
//
//	Ecdsa-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }
//
// as mandated by the draft: 0x30 tag, single-byte sequence length, 0x02
// INTEGER tags with single-byte lengths, and the 0x00-prepend rule (the
// prepend byte is present exactly when the value's first byte is 0x80 or
// greater). Trailing data, long-form lengths, redundant leading zeros, and
// zero-length integers are rejected; r and s are returned as big integers.
func parseEcdsaSignature(data []byte) (r, s *big.Int, err error) {
	if len(data) < 2 || data[0] != 0x30 {
		return nil, nil, errors.New("compsig: Ecdsa-Sig-Value is not a SEQUENCE")
	}
	if data[1] >= 0x80 {
		return nil, nil, errors.New("compsig: Ecdsa-Sig-Value uses a long-form length")
	}
	if len(data) != 2+int(data[1]) {
		return nil, nil, errors.New("compsig: Ecdsa-Sig-Value length does not match its content")
	}
	r, pos, err := parseDerInteger(data, 2)
	if err != nil {
		return nil, nil, err
	}
	s, pos, err = parseDerInteger(data, pos)
	if err != nil {
		return nil, nil, err
	}
	if pos != len(data) {
		return nil, nil, errors.New("compsig: Ecdsa-Sig-Value has trailing content")
	}
	return r, s, nil
}

// parseDerInteger parses one DER INTEGER at data[pos:] and returns its
// value and the position just past the encoded integer. The integer MUST
// carry a single-byte length and MUST follow the draft's canonical form:
// a 0x00 prepend byte exactly when the value's first significant byte is
// 0x80 or greater.
func parseDerInteger(data []byte, pos int) (v *big.Int, next int, err error) {
	if pos >= len(data) || data[pos] != 0x02 {
		return nil, 0, errors.New("compsig: Ecdsa-Sig-Value member is not an INTEGER")
	}
	pos++
	if pos >= len(data) {
		return nil, 0, errors.New("compsig: Ecdsa-Sig-Value INTEGER is truncated")
	}
	vLen := int(data[pos])
	if vLen == 0 || vLen >= 0x80 {
		return nil, 0, errors.New("compsig: Ecdsa-Sig-Value INTEGER length is invalid")
	}
	pos++
	if pos+vLen > len(data) {
		return nil, 0, errors.New("compsig: Ecdsa-Sig-Value INTEGER is truncated")
	}
	val := data[pos : pos+vLen]
	body := val
	if body[0] == 0x00 {
		// The prepend byte is legitimate only when it disambiguates a
		// value whose next byte is 0x80 or greater; a double zero or a
		// lone zero is not the mandated encoding.
		if len(body) == 1 || body[1] < 0x80 {
			return nil, 0, errors.New("compsig: Ecdsa-Sig-Value INTEGER carries a redundant leading zero")
		}
		body = body[1:]
	} else if body[0] >= 0x80 {
		return nil, 0, errors.New("compsig: Ecdsa-Sig-Value INTEGER is missing its 0x00 prepend byte")
	}
	return new(big.Int).SetBytes(body), pos + vLen, nil
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
