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
	"encoding/json"
	"testing"
)

// -----------------------------------------------------------------------------
// Fuzz
// -----------------------------------------------------------------------------

// FuzzParseHPKEJWK fuzzes the HPKE AKP JWK parser with arbitrary bytes: it
// must never panic and must be deterministic.
func FuzzParseHPKEJWK(f *testing.F) {
	f.Add([]byte(VecHPKE8JWK))
	f.Add([]byte(`{"kty":"AKP","alg":"HPKE-8","pub":""}`))
	f.Add([]byte(`{"kty":"AKP","alg":"HPKE-8-KE","kid":"k","pub":"AAAA","priv":"AAAA"}`))
	f.Add([]byte(`not json`))

	f.Fuzz(func(t *testing.T, data []byte) {
		k1, err1 := ParseHPKEJWK(data)
		k2, err2 := ParseHPKEJWK(data)
		if (err1 == nil) != (err2 == nil) {
			t.Fatal("parsing is not deterministic")
		}
		if err1 == nil {
			if k1.AlgorithmName() != k2.AlgorithmName() {
				t.Fatal("parsing produced different algorithms")
			}
			out1, errM1 := json.Marshal(k1)
			out2, errM2 := json.Marshal(k2)
			if errM1 != nil || errM2 != nil {
				t.Fatal("marshaling failed")
			}
			if !bytes.Equal(out1, out2) {
				t.Fatal("marshaling is not deterministic")
			}
		}
	})
}

// FuzzParseHPKE fuzzes the JWK/JWKS document parser — including the AKP
// routing by alg — with HPKE-flavored inputs: it must never panic and must
// be deterministic.
func FuzzParseHPKE(f *testing.F) {
	f.Add([]byte(VecHPKE8JWK))
	f.Add([]byte(`{"kty":"AKP","alg":"HPKE-8","pub":""}`))
	f.Add([]byte(`{"keys":[{"kty":"AKP","alg":"HPKE-13-KE","pub":"AAAA"}]}`))
	f.Add([]byte(`{"keys":[]}`))
	f.Add([]byte(`not json`))

	f.Fuzz(func(t *testing.T, data []byte) {
		set1, err1 := Parse(data)
		set2, err2 := Parse(data)
		if (err1 == nil) != (err2 == nil) {
			t.Fatal("Parse is not deterministic")
		}
		if err1 != nil {
			return
		}
		if set1.Len() != set2.Len() {
			t.Fatal("Parse produced sets of different lengths")
		}
	})
}
