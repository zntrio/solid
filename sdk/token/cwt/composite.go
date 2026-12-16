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

package cwt

import (
	"errors"
	"fmt"
	"io"

	"github.com/veraison/go-cose"

	"zntr.io/solid/sdk/compsig"
	"zntr.io/solid/sdk/jwk"
)

// PQ/T composite signature signing support for COSE (draft-ietf-jose-pq-
// composite-sigs), mirroring the pure ML-DSA implementation above: signing
// requires a composite private key, verification a composite public key.
//
// go-cose does not know the composite algorithms (IANA COSE registry values
// -54 … -58, draft Section 5.2), so the signer and verifier below implement
// the public cose.Signer / cose.Verifier interfaces — the extension point
// documented by go-cose for algorithms the library does not support
// natively.
const (
	// AlgorithmMLDSA44ES256 is the ML-DSA-44-ES256 COSE signature algorithm.
	AlgorithmMLDSA44ES256 cose.Algorithm = -54
	// AlgorithmMLDSA65ES256 is the ML-DSA-65-ES256 COSE signature algorithm.
	AlgorithmMLDSA65ES256 cose.Algorithm = -55
	// AlgorithmMLDSA65ES384 is the ML-DSA-65-ES384 COSE signature algorithm.
	AlgorithmMLDSA65ES384 cose.Algorithm = -56
	// AlgorithmMLDSA87ES384 is the ML-DSA-87-ES384 COSE signature algorithm.
	AlgorithmMLDSA87ES384 cose.Algorithm = -57
	// AlgorithmMLDSA44Ed25519 is the ML-DSA-44-Ed25519 COSE signature
	// algorithm.
	AlgorithmMLDSA44Ed25519 cose.Algorithm = -58
)

// CoseSignerCompositeForKey returns the external composite go-cose signer
// for a solid composite key, mapping the key's algorithm to the composite
// COSE algorithm value.
func CoseSignerCompositeForKey(key *jwk.CompositeKey) (cose.Signer, error) {
	priv := key.PrivateKey()
	if priv == nil {
		return nil, errors.New("composite key has no private key material")
	}
	a, ok := compsig.Lookup(key.AlgorithmName())
	if !ok {
		return nil, fmt.Errorf("unsupported composite algorithm %q", key.AlgorithmName())
	}
	return &coseSignerComposite{alg: cose.Algorithm(a.Cose), key: priv}, nil
}

// CoseVerifierCompositeForKey returns the external composite go-cose
// verifier for a solid composite key, mapping the key's algorithm to the
// composite COSE algorithm value.
func CoseVerifierCompositeForKey(key *jwk.CompositeKey) (cose.Verifier, error) {
	pub := key.CompositePublicKey()
	if pub == nil {
		return nil, errors.New("composite key has no public key material")
	}
	a, ok := compsig.Lookup(key.AlgorithmName())
	if !ok {
		return nil, fmt.Errorf("unsupported composite algorithm %q", key.AlgorithmName())
	}
	return &coseVerifierComposite{alg: cose.Algorithm(a.Cose), key: pub}, nil
}

// -----------------------------------------------------------------------------

type coseSignerComposite struct {
	alg cose.Algorithm
	key *compsig.Key
}

// Algorithm implements the cose.Signer interface.
func (s *coseSignerComposite) Algorithm() cose.Algorithm { return s.alg }

// Sign implements the cose.Signer interface. The content is the complete
// Sig_structure bytes; the composite scheme signs the message representative
// M' = Prefix || Label || 0x00 || PH(content) with both components (RFC
// 10073 Section 3.2).
func (s *coseSignerComposite) Sign(rand io.Reader, content []byte) ([]byte, error) {
	return s.key.Sign(content)
}

type coseVerifierComposite struct {
	alg cose.Algorithm
	key *compsig.Key
}

// Algorithm implements the cose.Verifier interface.
func (v *coseVerifierComposite) Algorithm() cose.Algorithm { return v.alg }

// Verify implements the cose.Verifier interface. The content is the
// complete Sig_structure bytes; both component signatures must verify (RFC
// 10073 Section 3.3).
func (v *coseVerifierComposite) Verify(content, signature []byte) error {
	return compsig.Verify(v.key.Algorithm().Name, v.key, content, signature)
}
