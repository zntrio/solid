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

package jwt

import (
	"context"
	"testing"

	"zntr.io/solid/sdk/compsig"
	"zntr.io/solid/sdk/jwk"
)

// -----------------------------------------------------------------------------
// Fuzz
// -----------------------------------------------------------------------------

// FuzzMaterializeSigningKey fuzzes composite key materialization with
// arbitrary JWK bytes: a key that parses must materialize to a composite
// key without panics.
func FuzzMaterializeSigningKey(f *testing.F) {
	f.Add([]byte(`{"kty":"AKP","alg":"ML-DSA-44-ES256","pub":""}`))
	f.Add([]byte(`not json`))

	f.Fuzz(func(t *testing.T, data []byte) {
		key, err := jwk.ParseCompositeJWK(data)
		if err != nil {
			return
		}
		raw, errM := MaterializeSigningKey(key)
		if errM != nil {
			t.Fatalf("materialize failed on a parsed key: %v", errM)
		}
		if _, ok := raw.(*compsig.Key); !ok {
			t.Fatalf("materialized %T, want *compsig.Key", raw)
		}
	})
}

// FuzzVerifierClaims fuzzes the composite JWT verifier Claims path with
// arbitrary token strings: it must never panic. The key set carries a
// composite key, so mutations near a valid composite token exercise the
// composite verification routing.
func FuzzVerifierClaims(f *testing.F) {
	ck, err := compsig.GenerateKey(compsig.MLDSA44Ed25519)
	if err != nil {
		f.Fatalf("GenerateKey: %v", err)
	}
	jk, err := jwk.NewCompositeKey(ck)
	if err != nil {
		f.Fatalf("NewCompositeKey: %v", err)
	}
	if err := jwk.AssignKeyID(jk); err != nil {
		f.Fatalf("AssignKeyID: %v", err)
	}
	jkPub, err := jk.PublicKey()
	if err != nil {
		f.Fatalf("PublicKey: %v", err)
	}
	set := jwk.NewSet()
	if err := set.Set("keys", []jwk.Key{jkPub}); err != nil {
		f.Fatalf("set.Set: %v", err)
	}
	provider := func(context.Context) (jwk.Set, error) { return set, nil }

	// Seed the corpus with a real composite-signed token.
	signer := AccessTokenSigner(jwk.MLDSA44Ed25519, func(context.Context) (jwk.Key, error) {
		return jk, nil
	})
	seed, err := signer.Sign(context.Background(), map[string]any{"sub": "alice"})
	if err != nil {
		f.Fatalf("seed sign: %v", err)
	}
	f.Add(seed)

	f.Fuzz(func(t *testing.T, raw string) {
		verifier := DefaultVerifier(provider, []string{jwk.MLDSA44Ed25519})
		var out map[string]any
		_ = verifier.Claims(context.Background(), raw, &out)
	})
}
