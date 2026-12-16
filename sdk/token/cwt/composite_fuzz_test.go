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
	"context"
	"encoding/hex"
	"testing"

	"github.com/veraison/go-cose"

	"zntr.io/solid/sdk/compsig"
	"zntr.io/solid/sdk/jwk"
)

// -----------------------------------------------------------------------------
// Fuzz
// -----------------------------------------------------------------------------

// FuzzDecodeSign1 fuzzes the COSE_Sign1 decode path with arbitrary bytes:
// it must never panic.
func FuzzDecodeSign1(f *testing.F) {
	f.Add("")
	f.Add("not-base64!!!")

	f.Fuzz(func(t *testing.T, raw string) {
		_, _ = decodeSign1(raw)
	})
}

// FuzzVerifierClaims fuzzes the composite CWT verifier Claims path with
// arbitrary token strings: it must never panic. The key set carries the
// draft Appendix A.2 vector composite key, so mutations near a valid
// composite token exercise the composite verification routing.
func FuzzVerifierClaims(f *testing.F) {
	privBytes, err := hex.DecodeString(vecCompositePriv54)
	if err != nil {
		f.Fatalf("vector key fixture: %v", err)
	}
	ck, err := compsig.DeserializePrivateKey(compsig.MLDSA44ES256, privBytes)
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
	signer := DefaultSigner("at", AlgorithmMLDSA44ES256, func(context.Context) (jwk.Key, error) {
		return jk, nil
	})
	seed, err := signer.Sign(context.Background(), map[string]any{"sub": "alice"})
	if err != nil {
		f.Fatalf("seed sign: %v", err)
	}
	f.Add(seed)

	f.Fuzz(func(t *testing.T, raw string) {
		verifier := DefaultVerifier(provider, []cose.Algorithm{
			AlgorithmMLDSA44ES256, AlgorithmMLDSA65ES256, AlgorithmMLDSA65ES384,
			AlgorithmMLDSA87ES384, AlgorithmMLDSA44Ed25519,
		})
		var out map[string]any
		_ = verifier.Claims(context.Background(), raw, &out)
	})
}
