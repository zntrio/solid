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
	"testing"
)

// FuzzVerifyEd25519 fuzzes composite verification of the ML-DSA-44-Ed25519
// algorithm with arbitrary signature bytes: verification must never panic,
// must be deterministic, and must never accept a tampered signature.
func FuzzVerifyEd25519(f *testing.F) {
	k, err := GenerateKey(MLDSA44Ed25519)
	if err != nil {
		f.Fatalf("GenerateKey: %v", err)
	}
	msg := []byte("fuzz seed message")
	sig, err := k.Sign(msg)
	if err != nil {
		f.Fatalf("Sign: %v", err)
	}
	f.Add(sig)

	f.Fuzz(func(t *testing.T, sig []byte) {
		err1 := Verify(MLDSA44Ed25519, k, msg, sig)
		err2 := Verify(MLDSA44Ed25519, k, msg, sig)
		if (err1 == nil) != (err2 == nil) {
			t.Fatal("verification is not deterministic")
		}
		if len(sig) > 0 {
			tampered := append([]byte(nil), sig...)
			tampered[len(tampered)-1] ^= 0x01
			if err3 := Verify(MLDSA44Ed25519, k, msg, tampered); err3 == nil {
				t.Fatal("accepted a tampered signature")
			}
		}
	})
}

// FuzzVerifyES256 fuzzes composite verification of the ML-DSA-44-ES256
// algorithm (strict Ecdsa-Sig-Value DER parsing) with arbitrary signature
// bytes: verification must never panic, must be deterministic, and must
// never accept a tampered signature.
func FuzzVerifyES256(f *testing.F) {
	k, err := GenerateKey(MLDSA44ES256)
	if err != nil {
		f.Fatalf("GenerateKey: %v", err)
	}
	msg := []byte("fuzz seed message")
	sig, err := k.Sign(msg)
	if err != nil {
		f.Fatalf("Sign: %v", err)
	}
	f.Add(sig)

	f.Fuzz(func(t *testing.T, sig []byte) {
		err1 := Verify(MLDSA44ES256, k, msg, sig)
		err2 := Verify(MLDSA44ES256, k, msg, sig)
		if (err1 == nil) != (err2 == nil) {
			t.Fatal("verification is not deterministic")
		}
		if len(sig) > 0 {
			tampered := append([]byte(nil), sig...)
			tampered[len(tampered)-1] ^= 0x01
			if err3 := Verify(MLDSA44ES256, k, msg, tampered); err3 == nil {
				t.Fatal("accepted a tampered signature")
			}
		}
	})
}

// FuzzParseEcdsaSignature fuzzes the strict Ecdsa-Sig-Value parser with
// arbitrary bytes: it must never panic.
func FuzzParseEcdsaSignature(f *testing.F) {
	f.Add([]byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01})
	f.Add([]byte{
		0x30, 0x45, 0x02, 0x20, 0x4b, 0x68, 0xa9, 0x52, 0xf3, 0x5e, 0x1e, 0x27, 0xf4, 0x2a, 0x2e, 0x0f,
		0x90, 0x3b, 0x71, 0xd1, 0xa3, 0xc8, 0xec, 0x6a, 0x59, 0x89, 0xa7, 0x22, 0x8d, 0xa4, 0x37, 0x82, 0xe9,
		0x04, 0x0f, 0xca, 0x02, 0x21, 0x00, 0xfc, 0x3e, 0xc2, 0x38, 0xf3, 0x40, 0x36, 0x03, 0xac, 0x67, 0x8e,
		0x62, 0x0d, 0x3d, 0x28, 0xc6, 0x8d, 0xb6, 0x2c, 0x40, 0x3d, 0xb6, 0x94, 0xd2, 0x3d, 0x23, 0xa5, 0xe9,
		0xa6, 0xbd, 0x91, 0x87,
	})

	f.Fuzz(func(t *testing.T, data []byte) {
		r1, s1, err1 := parseEcdsaSignature(data)
		r2, s2, err2 := parseEcdsaSignature(data)
		if (err1 == nil) != (err2 == nil) {
			t.Fatal("parsing is not deterministic")
		}
		if err1 == nil {
			if r1.Cmp(r2) != 0 || s1.Cmp(s2) != 0 {
				t.Fatal("parsing produced different integers")
			}
		}
	})
}

// FuzzDeserializePublicKey fuzzes composite public key deserialization with
// arbitrary bytes: it must never panic.
func FuzzDeserializePublicKey(f *testing.F) {
	k, err := GenerateKey(MLDSA65ES384)
	if err != nil {
		f.Fatalf("GenerateKey: %v", err)
	}
	pub, err := SerializePublicKey(k)
	if err != nil {
		f.Fatalf("SerializePublicKey: %v", err)
	}
	f.Add(pub)

	f.Fuzz(func(t *testing.T, data []byte) {
		key1, err1 := DeserializePublicKey(MLDSA65ES384, data)
		key2, err2 := DeserializePublicKey(MLDSA65ES384, data)
		if (err1 == nil) != (err2 == nil) {
			t.Fatal("deserialization is not deterministic")
		}
		if err1 == nil {
			out1, errS1 := SerializePublicKey(key1)
			out2, errS2 := SerializePublicKey(key2)
			if errS1 != nil || errS2 != nil {
				t.Fatal("re-serialization failed")
			}
			if !equalBytes(out1, out2) {
				t.Fatal("re-serialization is not deterministic")
			}
		}
	})
}

// FuzzDeserializePrivateKey fuzzes composite private key deserialization
// with arbitrary bytes: it must never panic.
func FuzzDeserializePrivateKey(f *testing.F) {
	k, err := GenerateKey(MLDSA44Ed25519)
	if err != nil {
		f.Fatalf("GenerateKey: %v", err)
	}
	priv, err := SerializePrivateKey(k)
	if err != nil {
		f.Fatalf("SerializePrivateKey: %v", err)
	}
	f.Add(priv)

	f.Fuzz(func(t *testing.T, data []byte) {
		key1, err1 := DeserializePrivateKey(MLDSA44Ed25519, data)
		key2, err2 := DeserializePrivateKey(MLDSA44Ed25519, data)
		if (err1 == nil) != (err2 == nil) {
			t.Fatal("deserialization is not deterministic")
		}
		if err1 == nil {
			out1, errS1 := SerializePrivateKey(key1)
			out2, errS2 := SerializePrivateKey(key2)
			if errS1 != nil || errS2 != nil {
				t.Fatal("re-serialization failed")
			}
			if !equalBytes(out1, out2) {
				t.Fatal("re-serialization is not deterministic")
			}
		}
	})
}
