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

package hpke

import (
	"context"
	chpke "crypto/hpke"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"zntr.io/solid/sdk/hpke"
	"zntr.io/solid/sdk/jwk"
)

//go:embed testdata/pq-jose-vectors.json
var pqVectorData []byte

// -----------------------------------------------------------------------------
// PQ/PQ-T draft test vectors (draft-ietf-jose-hpke-pq-pqt)
//
// The official companion vector file (examples/jose-vectors.json of the
// draft's repository) carries ten entries — one per PQ suite — each with
// the AKP JWK, the flattened JWE JSON serialization and the compact
// serialization. The vector file is committed verbatim as testdata.
// -----------------------------------------------------------------------------

func loadPQVectors(t *testing.T) []draftVector {
	t.Helper()
	var vectors []draftVector
	if err := json.Unmarshal(pqVectorData, &vectors); err != nil {
		t.Fatalf("unable to decode PQ test vectors: %v", err)
	}
	return vectors
}

// TestPQDraftVectorsCompact decrypts the official PQ companion vectors
// (compact serialization) for all ten PQ suites: a successful open proves
// KEM/KDF/AEAD selection, the protected-header aad binding (Integrated)
// and the ek header + Recipient_structure binding (Key Encryption) all
// match the draft.
func TestPQDraftVectorsCompact(t *testing.T) {
	vectors := loadPQVectors(t)
	if len(vectors) != 10 {
		t.Fatalf("expected 10 PQ vectors, got %d", len(vectors))
	}
	for _, v := range vectors {
		t.Run(v.Alg, func(t *testing.T) {
			// The vector JWK is an AKP HPKE JWK: jwk.Parse routes it to
			// the native HPKE parser. Unlike the classical file, the alg
			// member must stay — it carries the suite.
			set, err := jwk.Parse(v.JWK)
			if err != nil {
				t.Fatalf("unable to parse PQ vector JWK: %v", err)
			}

			verifier := Verifier(func(context.Context) (jwk.Set, error) {
				return set, nil
			}, noopVerifier{})

			if err := verifier.Verify(v.Compact); err != nil {
				t.Fatalf("unable to decrypt PQ draft vector: %v", err)
			}

			// Header-derived values match the vector alg.
			parsed, err := verifier.Parse(v.Compact)
			if err != nil {
				t.Fatalf("unable to parse PQ draft vector: %v", err)
			}
			alg, err := parsed.Algorithm()
			if err != nil {
				t.Fatalf("unable to read alg: %v", err)
			}
			if alg != v.Alg {
				t.Fatalf("alg mismatch: expected %q, got %q", v.Alg, alg)
			}
		})
	}
}

// TestPQDraftVectorsFlattened opens the five Integrated PQ vectors at the
// mechanism level: the flattened serialization's HPKE aad is
// ASCII(protected + "." + aad) (draft-ietf-jose-hpke-encrypt-22 section
// 7.1 step 15). The token strategy is compact-only, so the flattened
// serialization is proven here at the HPKE layer.
func TestPQDraftVectorsFlattened(t *testing.T) {
	vectors := loadPQVectors(t)
	integrated := 0
	for _, v := range vectors {
		if strings.HasSuffix(v.Alg, "-KE") {
			continue // Key Encryption is exercised by the compact path.
		}
		integrated++
		t.Run(v.Alg, func(t *testing.T) {
			s, err := hpke.LookupLabel(v.Alg)
			if err != nil {
				t.Fatalf("unable to resolve suite: %v", err)
			}
			set, err := jwk.Parse(v.JWK)
			if err != nil {
				t.Fatalf("unable to parse PQ vector JWK: %v", err)
			}
			entry, ok := set.Key(0)
			if !ok {
				t.Fatal("vector key set is empty")
			}
			priv, err := hpke.KEMPrivateKey(entry, s)
			if err != nil {
				t.Fatalf("unable to resolve KEM private key: %v", err)
			}
			ek, err := base64.RawURLEncoding.DecodeString(v.Flattened.EncryptedKey)
			if err != nil {
				t.Fatalf("unable to decode encrypted_key: %v", err)
			}
			ciphertext, err := base64.RawURLEncoding.DecodeString(v.Flattened.Ciphertext)
			if err != nil {
				t.Fatalf("unable to decode ciphertext: %v", err)
			}

			aad := []byte(v.Flattened.Protected + "." + v.Flattened.AAD)
			recipient, err := chpke.NewRecipient(ek, priv, s.KDF, s.AEAD, nil)
			if err != nil {
				t.Fatalf("unable to build recipient: %v", err)
			}
			pt, err := recipient.Open(aad, ciphertext)
			if err != nil {
				t.Fatalf("unable to open flattened vector: %v", err)
			}
			if len(pt) == 0 {
				t.Fatal("empty plaintext")
			}
		})
	}
	if integrated != 5 {
		t.Fatalf("expected 5 Integrated vectors, got %d", integrated)
	}
}

// TestPQRoundTripAllSuites signs an inner JWT with ES256, encrypts it
// with every PQ suite, and recovers the verified claims — mirrors
// TestRoundTripAllSuites for the PQ family.
func TestPQRoundTripAllSuites(t *testing.T) {
	claims := map[string]any{
		"iss":       "https://issuer.example.org",
		"sub":       "subject-reference",
		"client_id": "confidential-client",
		"scope":     "openid profile",
	}

	for _, alg := range []string{HPKE8, HPKE9, HPKE10, HPKE12, HPKE13, HPKE8KE, HPKE9KE, HPKE10KE, HPKE12KE, HPKE13KE} {
		t.Run(alg, func(t *testing.T) {
			keys := newTestKeys(t, alg)

			// Key Encryption suites carry a content-encryption algorithm;
			// Integrated suites ignore the enc parameter.
			enc := ""
			if strings.HasSuffix(alg, "-KE") {
				enc = EncA256GCM
			}
			encrypted := encryptWith(t, keys, alg, enc, claims)
			if got := len(strings.Split(encrypted, ".")); got != 5 {
				t.Fatalf("expected 5 compact segments, got %d", got)
			}

			verifier := Verifier(func(context.Context) (jwk.Set, error) {
				return keys.encSet, nil
			}, innerVerifier(keys))

			var recovered map[string]any
			if err := verifier.Claims(context.Background(), encrypted, &recovered); err != nil {
				t.Fatalf("unable to decrypt and verify: %v", err)
			}
			if recovered["client_id"] != claims["client_id"] {
				t.Fatalf("claim mismatch: expected client_id %q, got %v", claims["client_id"], recovered["client_id"])
			}
		})
	}
}
