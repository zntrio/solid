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

package sdcwt

import (
	"context"
	"testing"

	"github.com/veraison/go-cose"

	"zntr.io/solid/sdk/compsig"
	"zntr.io/solid/sdk/jwk"
	"zntr.io/solid/sdk/token/cwt"
)

// TestSDCWT_CompositeCoseSignerFor proves the SD-CWT issuer routing
// resolves a composite AKP key to the external composite COSE signer, and
// fails closed on a public-only key.
func TestSDCWT_CompositeCoseSignerFor(t *testing.T) {
	ck, err := compsig.GenerateKey(compsig.MLDSA44Ed25519)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	jk, err := jwk.NewCompositeKey(ck)
	if err != nil {
		t.Fatalf("NewCompositeKey: %v", err)
	}
	if err := jwk.AssignKeyID(jk); err != nil {
		t.Fatalf("AssignKeyID: %v", err)
	}

	signer, kid, err := coseSignerFor(context.Background(), cwt.AlgorithmMLDSA44Ed25519,
		func(context.Context) (jwk.Key, error) { return jk, nil })
	if err != nil {
		t.Fatalf("coseSignerFor: %v", err)
	}
	if signer.Algorithm() != cwt.AlgorithmMLDSA44Ed25519 {
		t.Errorf("signer alg = %v, want %v", signer.Algorithm(), cwt.AlgorithmMLDSA44Ed25519)
	}
	if kid == "" {
		t.Error("empty kid")
	}

	// Public-only key must be rejected.
	jkPub, err := jk.PublicKey()
	if err != nil {
		t.Fatalf("PublicKey: %v", err)
	}
	if _, _, err := coseSignerFor(context.Background(), cwt.AlgorithmMLDSA44Ed25519,
		func(context.Context) (jwk.Key, error) { return jkPub, nil }); err == nil {
		t.Error("coseSignerFor accepted a public-only key")
	}
}

// TestSDCWT_CompositeVerifySign1WithAnyKey proves the SD-CWT holder
// verification routes a composite AKP key to the external composite COSE
// verifier: a composite-signed COSE_Sign1 verifies with the public key, and
// not under another algorithm.
func TestSDCWT_CompositeVerifySign1WithAnyKey(t *testing.T) {
	ck, err := compsig.GenerateKey(compsig.MLDSA44ES256)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	jk, err := jwk.NewCompositeKey(ck)
	if err != nil {
		t.Fatalf("NewCompositeKey: %v", err)
	}
	if err := jwk.AssignKeyID(jk); err != nil {
		t.Fatalf("AssignKeyID: %v", err)
	}

	signer, _, err := coseSignerFor(context.Background(), cwt.AlgorithmMLDSA44ES256,
		func(context.Context) (jwk.Key, error) { return jk, nil })
	if err != nil {
		t.Fatalf("coseSignerFor: %v", err)
	}

	// Sign a COSE_Sign1 with the composite signer.
	msg := cose.Sign1Message{
		Headers: cose.Headers{
			Protected: cose.ProtectedHeader{
				cose.HeaderLabelAlgorithm: cwt.AlgorithmMLDSA44ES256,
				cose.HeaderLabelKeyID:     []byte("kid"),
			},
			Unprotected: cose.UnprotectedHeader{},
		},
		Payload: []byte("payload"),
	}
	if err := msg.Sign(nil, nil, signer); err != nil {
		t.Fatalf("Sign: %v", err)
	}

	jkPub, err := jk.PublicKey()
	if err != nil {
		t.Fatalf("PublicKey: %v", err)
	}
	if !verifySign1WithAnyKey(&msg, []jwk.Key{jkPub}, cwt.AlgorithmMLDSA44ES256) {
		t.Error("composite signature did not verify")
	}
	// A composite key of a different algorithm must not verify it.
	otherCk, err := compsig.GenerateKey(compsig.MLDSA44Ed25519)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	otherJk, err := jwk.NewCompositeKey(otherCk)
	if err != nil {
		t.Fatalf("NewCompositeKey: %v", err)
	}
	otherPub, err := otherJk.PublicKey()
	if err != nil {
		t.Fatalf("PublicKey: %v", err)
	}
	if verifySign1WithAnyKey(&msg, []jwk.Key{otherPub}, cwt.AlgorithmMLDSA44ES256) {
		t.Error("composite signature verified under a different composite algorithm")
	}

	// A tampered composite signature must be rejected.
	tampered := msg
	tampered.Signature = append([]byte(nil), msg.Signature...)
	tampered.Signature[0] ^= 0x01
	if verifySign1WithAnyKey(&tampered, []jwk.Key{jkPub}, cwt.AlgorithmMLDSA44ES256) {
		t.Error("tampered composite signature verified")
	}
}
