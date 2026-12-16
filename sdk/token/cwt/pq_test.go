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
	chpke "crypto/hpke"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"testing"

	cbor "github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"zntr.io/solid/sdk/hpke"
	"zntr.io/solid/sdk/jwk"
)

// -----------------------------------------------------------------------------
// PQ/PQ-T draft test vectors (draft-ietf-cose-hpke-pq-pqt)
//
// The official companion vector file (examples/cose-vectors.json of the
// draft's repository) carries twelve entries — the ten supported PQ suites
// plus the two ML-KEM-512 suites (HPKE-11/HPKE-11-KE, rejected by the
// registry) — each with the COSE_Key (hex) and the COSE_Encrypt0 /
// COSE_Encrypt structure (hex). The vector file is committed verbatim as
// testdata.
//
// The vector tests are mechanism-level by design: the official vectors
// seal with draft-ietf-cose-hpke-27's OPTIONAL external aad ("The
// Fellowship of the Ring"), while the token contract pins external aad
// empty — so they drive crypto/hpke directly instead of the token
// verifier.
// -----------------------------------------------------------------------------

//go:embed testdata/pq-cose-vectors.json
var pqCoseVectorData []byte

// pqCoseVector is one entry of the official PQ companion vector file: the
// suite's JOSE label, the COSE_Key (hex) and the encryption structure
// (hex).
type pqCoseVector struct {
	Alg string `json:"alg"`
	Key string `json:"key"`
	Hex string `json:"hex"`
}

func loadPQCoseVectors(t *testing.T) []pqCoseVector {
	t.Helper()
	var vectors []pqCoseVector
	require.NoError(t, json.Unmarshal(pqCoseVectorData, &vectors))
	return vectors
}

// TestPQCoseDraftVectors decrypts the official PQ companion vectors for
// the ten supported suites: a successful open proves KEM/KDF/AEAD
// selection, the Enc_structure aad binding (Integrated) and the
// Recipient_structure info binding (Key Encryption) all match the draft.
func TestPQCoseDraftVectors(t *testing.T) {
	vectors := loadPQCoseVectors(t)
	require.Len(t, vectors, 12)

	const extAAD = "The Fellowship of the Ring"
	decrypted := 0
	skipped := 0
	for _, v := range vectors {
		// HPKE-11/HPKE-11-KE are ML-KEM-512 suites: rejected by the
		// registry (asserted in TestPQCoseMLKEM512Rejected).
		if v.Alg == "HPKE-11" || v.Alg == "HPKE-11-KE" {
			skipped++
			continue
		}
		t.Run(v.Alg, func(t *testing.T) {
			// COSE_Key (draft section 4): {1: kty, 3: alg, -1: pub,
			// -2: priv} — the KEM key material is the raw
			// SerializePublicKey/SerializePrivateKey output.
			keyBytes, err := hex.DecodeString(v.Key)
			require.NoError(t, err)
			var km map[int64]cbor.RawMessage
			require.NoError(t, cborDeterministicDecode.Unmarshal(keyBytes, &km))
			// The COSE_Key suite identifier is label 3 (draft section
			// 4) — distinct from the structure-header alg label 1.
			var alg int64
			require.NoError(t, cborDeterministicDecode.Unmarshal(km[3], &alg))
			var pub, priv []byte
			require.NoError(t, cborDeterministicDecode.Unmarshal(km[-1], &pub))
			require.NoError(t, cborDeterministicDecode.Unmarshal(km[-2], &priv))
			require.NotEmpty(t, pub)
			require.NotEmpty(t, priv)

			s, err := hpke.LookupCOSE(alg)
			require.NoError(t, err)
			sk, err := s.KEM.NewPrivateKey(priv)
			require.NoError(t, err)

			structureBytes, err := hex.DecodeString(v.Hex)
			require.NoError(t, err)
			var tag cbor.Tag
			require.NoError(t, cborDeterministicDecode.Unmarshal(structureBytes, &tag))

			switch tag.Number {
			case cborTagEncrypt0:
				// Integrated: ek in the unprotected bucket, aad =
				// Enc_structure("Encrypt0", protected, extAAD).
				fields, err := decodeCoseArray(tag.Content, 3, "COSE_Encrypt0")
				require.NoError(t, err)
				protected, ok := fields[0].([]byte)
				require.True(t, ok)
				unprotected, ok := asHeaderMap(fields[1])
				require.True(t, ok)
				ek, err := unprotectedEK(unprotected)
				require.NoError(t, err)
				ciphertext, ok := fields[2].([]byte)
				require.True(t, ok)

				aad, err := cborDeterministicMode.Marshal([]any{"Encrypt0", protected, []byte(extAAD)})
				require.NoError(t, err)
				recipient, err := chpke.NewRecipient(ek, sk, s.KDF, s.AEAD, nil)
				require.NoError(t, err)
				pt, err := recipient.Open(aad, ciphertext)
				require.NoError(t, err)
				require.NotEmpty(t, pt)
			case cborTagEncrypt:
				// Key Encryption: two-layer decryption — the CEK is
				// HPKE-encrypted under the Recipient_structure info,
				// the content under the CEK with the layer-0 protected
				// header and the external aad.
				fields, err := decodeCoseArray(tag.Content, 4, "COSE_Encrypt")
				require.NoError(t, err)
				layer0Protected, ok := fields[0].([]byte)
				require.True(t, ok)
				unprotected, ok := asHeaderMap(fields[1])
				require.True(t, ok)
				iv, err := unprotectedIV(unprotected)
				require.NoError(t, err)
				contentCiphertext, ok := fields[2].([]byte)
				require.True(t, ok)
				recipients, ok := fields[3].([]any)
				require.True(t, ok)
				require.Len(t, recipients, 1)
				recipientFields, ok := recipients[0].([]any)
				require.True(t, ok)
				require.Len(t, recipientFields, 3)
				recipientProtected, ok := recipientFields[0].([]byte)
				require.True(t, ok)
				recipientUnprotected, ok := asHeaderMap(recipientFields[1])
				require.True(t, ok)
				ek, err := unprotectedEK(recipientUnprotected)
				require.NoError(t, err)
				recipientCiphertext, ok := recipientFields[2].([]byte)
				require.True(t, ok)

				// Content algorithm from the layer-0 protected header.
				var layer0 map[int64]cbor.RawMessage
				require.NoError(t, cborDeterministicDecode.Unmarshal(layer0Protected, &layer0))
				var contentAlg int64
				require.NoError(t, cborDeterministicDecode.Unmarshal(layer0[headerLabelAlg], &contentAlg))

				// CEK: Recipient_structure info, empty aad.
				info, err := recipientStructure(contentAlg, recipientProtected, nil)
				require.NoError(t, err)
				cekRecipient, err := chpke.NewRecipient(ek, sk, s.KDF, s.AEAD, info)
				require.NoError(t, err)
				cek, err := cekRecipient.Open(nil, recipientCiphertext)
				require.NoError(t, err)
				require.Len(t, cek, 32, "A256GCM content key")

				// Content layer.
				contentAAD, err := cborDeterministicMode.Marshal([]any{"Encrypt", layer0Protected, []byte(extAAD)})
				require.NoError(t, err)
				contentAEAD, err := coseGcmForKey(cek, contentAlg, len(iv))
				require.NoError(t, err)
				pt, err := contentAEAD.Open(nil, iv, contentCiphertext, contentAAD)
				require.NoError(t, err)
				require.NotEmpty(t, pt)
			default:
				t.Fatalf("unexpected COSE tag %d", tag.Number)
			}
			decrypted++
		})
	}
	require.Equal(t, 10, decrypted)
	require.Equal(t, 2, skipped)
}

// TestPQCoseMLKEM512Rejected asserts the ML-KEM-512-based COSE
// identifiers (60, 61) are rejected at registry and encrypter level with
// an error naming the standard library limitation.
func TestPQCoseMLKEM512Rejected(t *testing.T) {
	keys := newCoseTestKeys(t, AlgHPKE7)
	for _, alg := range []int64{60, 61} {
		_, err := hpke.LookupCOSE(alg)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "ML-KEM-512")

		encrypter := CoseHPKEEncrypter(alg, func(context.Context) (jwk.Key, error) {
			return keys.encPrivate, nil
		})
		_, err = encrypter.Encrypt(context.Background(), "CWT", "payload", nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "ML-KEM-512")
	}
}
