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

// Package compsig implements the PQ/T hybrid composite signature schemes of
// draft-ietf-jose-pq-composite-sigs ("PQ/T Hybrid Composite Signatures for
// JOSE and COSE"), whose construction is defined by RFC 10073 ("Composite
// ML-DSA for Use in X.509 PKI").
//
// A composite signature pairs an ML-DSA signature with a traditional
// signature (ECDSA or Ed25519) over the same message representative
//
//	M' := Prefix || Label || len(ctx) || ctx || PH(M)
//
// where Prefix is the ASCII string "CompositeAlgorithmSignatures2025",
// Label is the per-algorithm composite label, ctx is the (empty for JOSE/COSE)
// application context string, and PH is the algorithm's pre-hash. Both
// component signatures MUST verify for the composite signature to verify, so
// a compromise of one component alone cannot forge: the traditional component
// keeps the scheme secure against CRQCs only while ML-DSA holds, and ML-DSA
// keeps it secure against classical adversaries only while the traditional
// component holds.
//
// The package is wire-agnostic: it exposes key generation, signing,
// verification, and the RFC 10073 serialization routines. JOSE/COSE
// integration lives in sdk/jwk and sdk/token/cwt.
package compsig

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
)

// JOSE algorithm names (draft Table 4).
const (
	// MLDSA44ES256 is the ML-DSA-44 + ECDSA P-256 composite algorithm.
	MLDSA44ES256 = "ML-DSA-44-ES256"
	// MLDSA65ES256 is the ML-DSA-65 + ECDSA P-256 composite algorithm.
	MLDSA65ES256 = "ML-DSA-65-ES256"
	// MLDSA65ES384 is the ML-DSA-65 + ECDSA P-384 composite algorithm.
	MLDSA65ES384 = "ML-DSA-65-ES384"
	// MLDSA87ES384 is the ML-DSA-87 + ECDSA P-384 composite algorithm.
	MLDSA87ES384 = "ML-DSA-87-ES384"
	// MLDSA44Ed25519 is the ML-DSA-44 + Ed25519 composite algorithm.
	MLDSA44Ed25519 = "ML-DSA-44-Ed25519"
)

// COSE algorithm values (draft Table 5; the draft requests these assignments
// from IANA — "TBD (request assignment -54)" … "-58").
const (
	// CoseMLDSA44ES256 is the COSE value of ML-DSA-44-ES256.
	CoseMLDSA44ES256 = -54
	// CoseMLDSA65ES256 is the COSE value of ML-DSA-65-ES256.
	CoseMLDSA65ES256 = -55
	// CoseMLDSA65ES384 is the COSE value of ML-DSA-65-ES384.
	CoseMLDSA65ES384 = -56
	// CoseMLDSA87ES384 is the COSE value of ML-DSA-87-ES384.
	CoseMLDSA87ES384 = -57
	// CoseMLDSA44Ed25519 is the COSE value of ML-DSA-44-Ed25519.
	CoseMLDSA44Ed25519 = -58
)

// Composite signature labels (draft Table 6). The label binds the signature
// to the composite algorithm: it is concatenated into the message
// representative and passed to the ML-DSA component as its context string.
const (
	// LabelMLDSA44ES256 is the label of ML-DSA-44-ES256.
	LabelMLDSA44ES256 = "COMPSIG-MLDSA44-ECDSA-P256-SHA256"
	// LabelMLDSA65ES256 is the label of ML-DSA-65-ES256.
	LabelMLDSA65ES256 = "COMPSIG-MLDSA65-ECDSA-P256-SHA512"
	// LabelMLDSA65ES384 is the label of ML-DSA-65-ES384.
	LabelMLDSA65ES384 = "COMPSIG-MLDSA65-ECDSA-P384-SHA512"
	// LabelMLDSA87ES384 is the label of ML-DSA-87-ES384.
	LabelMLDSA87ES384 = "COMPSIG-MLDSA87-ECDSA-P384-SHA512"
	// LabelMLDSA44Ed25519 is the label of ML-DSA-44-Ed25519.
	LabelMLDSA44Ed25519 = "COMPSIG-MLDSA44-Ed25519-SHA512"
)

// Traditional component identifiers (RFC 10073 Section 3.2).
const (
	// TradECDSAP256 is the ECDSA P-256 traditional component.
	TradECDSAP256 = "ECDSA-P256"
	// TradECDSAP384 is the ECDSA P-384 traditional component.
	TradECDSAP384 = "ECDSA-P384"
	// TradEd25519 is the Ed25519 traditional component.
	TradEd25519 = "Ed25519"
)

// prefix is the fixed octet string prepended to every message representative
// (RFC 10073 Section 2.1): the ASCII encoding of
// "CompositeAlgorithmSignatures2025".
const prefix = "CompositeAlgorithmSignatures2025"

// Algorithm describes one registered composite signature algorithm.
type Algorithm struct {
	// Name is the JOSE algorithm identifier (e.g. "ML-DSA-44-ES256").
	Name string
	// Cose is the COSE algorithm registry value.
	Cose int
	// Label is the composite signature label.
	Label string
	// PreHash is the pre-hash function PH of the message representative.
	// It is independent of the traditional component's own hash.
	PreHash crypto.Hash
	// Mldsa is the ML-DSA parameter set of the post-quantum component.
	Mldsa mldsa.Parameters
	// Trad identifies the traditional component (TradECDSAP256,
	// TradECDSAP384, or TradEd25519).
	Trad string
}

// algorithms is the registry of the five composite algorithms of the draft.
var algorithms = []Algorithm{
	{Name: MLDSA44ES256, Cose: CoseMLDSA44ES256, Label: LabelMLDSA44ES256, PreHash: crypto.SHA256, Mldsa: mldsa.MLDSA44(), Trad: TradECDSAP256},
	{Name: MLDSA65ES256, Cose: CoseMLDSA65ES256, Label: LabelMLDSA65ES256, PreHash: crypto.SHA512, Mldsa: mldsa.MLDSA65(), Trad: TradECDSAP256},
	{Name: MLDSA65ES384, Cose: CoseMLDSA65ES384, Label: LabelMLDSA65ES384, PreHash: crypto.SHA512, Mldsa: mldsa.MLDSA65(), Trad: TradECDSAP384},
	{Name: MLDSA87ES384, Cose: CoseMLDSA87ES384, Label: LabelMLDSA87ES384, PreHash: crypto.SHA512, Mldsa: mldsa.MLDSA87(), Trad: TradECDSAP384},
	{Name: MLDSA44Ed25519, Cose: CoseMLDSA44Ed25519, Label: LabelMLDSA44Ed25519, PreHash: crypto.SHA512, Mldsa: mldsa.MLDSA44(), Trad: TradEd25519},
}

// Lookup returns the composite algorithm registered under the given JOSE
// name. Pure ML-DSA names ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87") are not
// composite algorithms and are never found.
func Lookup(name string) (Algorithm, bool) {
	for _, a := range algorithms {
		if a.Name == name {
			return a, true
		}
	}
	return Algorithm{}, false
}

// LookupCose returns the composite algorithm registered under the given COSE
// algorithm value. Pure ML-DSA COSE values (-48, -49, -50) are never found.
func LookupCose(v int) (Algorithm, bool) {
	for _, a := range algorithms {
		if a.Cose == v {
			return a, true
		}
	}
	return Algorithm{}, false
}

// -----------------------------------------------------------------------------

// Key is a composite signature key pair. A key carries the public material
// of both components always, plus the private material (the 32-byte ML-DSA
// seed and the traditional private key) when it was generated or parsed as
// private. Keys are immutable after construction and safe for concurrent use.
type Key struct {
	alg     Algorithm
	seed    []byte // 32-byte ML-DSA seed; nil for public-only keys
	mldsaPK *mldsa.PublicKey
	tradSK  any // ed25519.PrivateKey or *ecdsa.PrivateKey; nil for public-only
	tradPK  any // ed25519.PublicKey or *ecdsa.PublicKey
}

// GenerateKey generates a fresh composite key pair: both component key
// generation functions are executed (draft Section 6.2 forbids reusing
// component keys elsewhere).
func GenerateKey(name string) (*Key, error) {
	a, ok := Lookup(name)
	if !ok {
		return nil, fmt.Errorf("compsig: unknown composite algorithm %q", name)
	}

	sk, err := mldsa.GenerateKey(a.Mldsa)
	if err != nil {
		return nil, fmt.Errorf("compsig: ML-DSA keygen: %w", err)
	}

	var tradSK any
	var tradPK any
	switch a.Trad {
	case TradECDSAP256:
		var key *ecdsa.PrivateKey
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tradSK, tradPK = key, &key.PublicKey
	case TradECDSAP384:
		var key *ecdsa.PrivateKey
		key, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		tradSK, tradPK = key, &key.PublicKey
	case TradEd25519:
		var pub ed25519.PublicKey
		var key ed25519.PrivateKey
		pub, key, err = ed25519.GenerateKey(rand.Reader)
		tradSK, tradPK = key, pub
	default:
		return nil, fmt.Errorf("compsig: unsupported traditional component %q", a.Trad)
	}
	if err != nil {
		return nil, fmt.Errorf("compsig: traditional keygen: %w", err)
	}

	return &Key{
		alg:     a,
		seed:    sk.Bytes(),
		mldsaPK: sk.PublicKey(),
		tradSK:  tradSK,
		tradPK:  tradPK,
	}, nil
}

// Algorithm returns the composite algorithm of the key.
func (k *Key) Algorithm() Algorithm {
	if k == nil {
		return Algorithm{}
	}
	return k.alg
}

// HasPrivate reports whether the key carries private material (the ML-DSA
// seed and the traditional private key).
func (k *Key) HasPrivate() bool {
	return k != nil && k.seed != nil && k.tradSK != nil
}

// PublicKey returns a public-only copy of the key. The copy shares the
// component public keys (immutable, safe for concurrent use) and carries no
// private material.
func (k *Key) PublicKey() (*Key, error) {
	if k == nil {
		return nil, errors.New("compsig: nil key")
	}
	if k.mldsaPK == nil || k.tradPK == nil {
		return nil, errors.New("compsig: key has no public material")
	}
	return &Key{alg: k.alg, mldsaPK: k.mldsaPK, tradPK: k.tradPK}, nil
}

// -----------------------------------------------------------------------------

// Sign produces the composite signature over message: the ML-DSA component
// signs the message representative M' with the label as its context string,
// the traditional component signs M' per its algorithm specification, and
// the two are serialized per RFC 10073 Section 4.3. The key must carry
// private material.
func (k *Key) Sign(message []byte) ([]byte, error) {
	if k == nil {
		return nil, errors.New("compsig: nil key")
	}
	return signWith(&k.alg, k, message)
}

// signWith signs message under the given algorithm with key material k.
func signWith(a *Algorithm, k *Key, message []byte) ([]byte, error) {
	if k.seed == nil || k.tradSK == nil {
		return nil, errors.New("compsig: key has no private material")
	}

	mprime := messageRepresentative(a, message)

	// RFC 10073 Section 3.2 step 3: the ML-DSA signing key is regenerated
	// from the seed. FIPS 204 ML-DSA signing is deterministic, so the
	// deterministic variant is used (it also reproduces the draft vectors).
	sk, err := mldsa.NewPrivateKey(a.Mldsa, k.seed)
	if err != nil {
		return nil, fmt.Errorf("compsig: ML-DSA private key: %w", err)
	}
	mldsaSig, err := sk.SignDeterministic(mprime, &mldsa.Options{Context: a.Label})
	if err != nil {
		return nil, fmt.Errorf("compsig: ML-DSA sign: %w", err)
	}

	var tradSig []byte
	switch tk := k.tradSK.(type) {
	case *ecdsa.PrivateKey:
		digest := componentDigest(a, mprime)
		tradSig, err = ecdsa.SignASN1(rand.Reader, tk, digest)
		if err != nil {
			return nil, fmt.Errorf("compsig: ECDSA sign: %w", err)
		}
	case ed25519.PrivateKey:
		tradSig = ed25519.Sign(tk, mprime)
	default:
		return nil, fmt.Errorf("compsig: unsupported traditional component %q", a.Trad)
	}

	return append(mldsaSig, tradSig...), nil
}

// Verify checks a composite signature: the message representative is
// recomputed and BOTH component signatures must verify (RFC 10073
// Section 3.3). The key's algorithm must match the named algorithm; any
// deserialization or component failure is an error (fail closed).
func Verify(name string, pub *Key, message, sig []byte) error {
	a, ok := Lookup(name)
	if !ok {
		return fmt.Errorf("compsig: unknown composite algorithm %q", name)
	}
	if pub == nil {
		return errors.New("compsig: nil public key")
	}
	if pub.alg.Name != a.Name {
		return fmt.Errorf("compsig: key algorithm %q does not match %q", pub.alg.Name, a.Name)
	}
	return verifyWith(&a, pub, message, sig)
}

// verifyWith verifies sig under the given algorithm without the name-match
// gate of Verify: it is the direct expression of the RFC 10073 Verify
// process and is what the wrong-label adversarial tests exercise.
func verifyWith(a *Algorithm, pub *Key, message, sig []byte) error {
	if pub == nil || pub.mldsaPK == nil || pub.tradPK == nil {
		return errors.New("compsig: key has no public material")
	}

	mldsaLen := a.Mldsa.SignatureSize()
	if len(sig) < mldsaLen {
		return fmt.Errorf("compsig: composite signature too short: %d bytes, want at least %d", len(sig), mldsaLen)
	}
	mldsaSig, tradSig := sig[:mldsaLen], sig[mldsaLen:]

	mprime := messageRepresentative(a, message)

	if err := mldsa.Verify(pub.mldsaPK, mprime, mldsaSig, &mldsa.Options{Context: a.Label}); err != nil {
		return fmt.Errorf("compsig: ML-DSA component invalid: %w", err)
	}

	switch pk := pub.tradPK.(type) {
	case *ecdsa.PublicKey:
		r, s, err := parseEcdsaSignature(tradSig)
		if err != nil {
			return fmt.Errorf("compsig: ECDSA component malformed: %w", err)
		}
		if !ecdsa.Verify(pk, componentDigest(a, mprime), r, s) {
			return errors.New("compsig: ECDSA component invalid")
		}
	case ed25519.PublicKey:
		if len(tradSig) != ed25519.SignatureSize {
			return fmt.Errorf("compsig: Ed25519 component size %d, want %d", len(tradSig), ed25519.SignatureSize)
		}
		if !ed25519.Verify(pk, mprime, tradSig) {
			return errors.New("compsig: Ed25519 component invalid")
		}
	default:
		return fmt.Errorf("compsig: unsupported traditional component %q", a.Trad)
	}

	return nil
}

// messageRepresentative computes M' = Prefix || Label || len(ctx) || ctx ||
// PH(M) (RFC 10073 Section 2.1). The JOSE/COSE application context is the
// empty string (draft Section 4.1), so len(ctx) is 0x00 and no context
// bytes follow.
func messageRepresentative(a *Algorithm, message []byte) []byte {
	ph := a.PreHash.New()
	if _, err := ph.Write(message); err != nil {
		// SHA-256/SHA-512 never fail on Write.
		panic(err)
	}
	mprime := make([]byte, 0, len(prefix)+len(a.Label)+1+a.PreHash.Size())
	mprime = append(mprime, prefix...)
	mprime = append(mprime, a.Label...)
	mprime = append(mprime, 0x00)
	return ph.Sum(mprime)
}

// componentDigest hashes the message representative with the traditional
// component's own hash: SHA-256 for the P-256 ECDSA component
// (ecdsa-with-SHA256), SHA-384 for the P-384 ECDSA component
// (ecdsa-with-SHA384). Ed25519 hashes internally (RFC 8032) and is signed
// over M' directly.
func componentDigest(a *Algorithm, mprime []byte) []byte {
	switch a.Trad {
	case TradECDSAP256:
		sum := sha256.Sum256(mprime)
		return sum[:]
	case TradECDSAP384:
		sum := sha512.Sum384(mprime)
		return sum[:]
	default:
		return nil
	}
}
