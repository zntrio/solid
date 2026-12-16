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
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	jwxjwk "github.com/lestrrat-go/jwx/v3/jwk"
)

// -----------------------------------------------------------------------------
// Draft test vector
//
// Verbatim constant from draft-ietf-jose-hpke-pq-pqt-02 Appendix A.1,
// Figure 1 (HPKE-8 Private JWK), identical to the official vector set
// (examples/jose-vectors.json, entry HPKE-8).
// -----------------------------------------------------------------------------

const (
	VecHPKE8JWK = "{\"kty\":\"AKP\",\"alg\":\"HPKE-8\",\"kid\":\"DmOWQi-VwrjZWjO6mQQWdv3C" +
		"J_v9k_PH3vS7S0xoah8\",\"pub\":\"6XRnIatC1KtI7DZlj8ISDxZvtsFeBOPKQETMRR" +
		"Yb45dR0kw6TDSb8UMXHHWhUBdbEBof5gvIJacZG4exGku4JsysQcc9AVR6Ydih7kaPNQgC" +
		"iiKw9QACNCMWx2p171RVCpGSFoOwaejNGZeNJKS4jqulOWFQHGtbWhl64HZzlkZMxhqdA-" +
		"EecEOLhzCkbCMMtXxb-cxUVkOxQpKkO5ofmEaKH7tjyNZyVsxqgUZFn6K8jOq9g6GCOEG4" +
		"awGB6AZC72yNXLDBnVCy_7OMn2bAeos8AvhHkbsL0hsFFjsnWcG_IYvNPzUAcyGZlpsqjX" +
		"JIh4AUxTi6iFeJFOE08nNM3KQEYlxkMAulVas2E4KU_TGeoEJeZjA5TPWVAQiPFFQ4nNRh" +
		"1kotf4OHtHQVpaMzAypItIXAU8LI_gl4rdFKTfYu18MKnygjEnO9Z7e2cYwj_hqx-AQdA6" +
		"ulQBcNR4DFSCOTLnMB22GMXGVOMDCmiaxZvchp9iEKNJG4TkZQmoKwR9pbEbahmsm1WvUb" +
		"R6kEqNYOE0MMsRWNM3RBNltm0Iqo8RKMlpRq5RceWRRdjRkKdChyhuJ2ebBI05iRsuE6Aw" +
		"WEbCV6dQqNZ0gqdeU5imECjFWLNqYvs0BaxDgmoSdg4rFlq3UrZ3gLD4UTT4kM97HO5ied" +
		"xoox__octTEEImMTf8uJI2M0nKTIpbWBHlofTfulcqVXjFYpr9GvuKM_mElaoJwn3MQYrF" +
		"NLcwY-fzy9fqvGFtF-62fHcpcL7SVUu9KW7igiAHQfwXmCnMQzsxwLowVk8mFjDYgV2iIo" +
		"NIeuwZdc8-I0A1CLiqOQNwCLObgSMVeo-WUvzmocsFOUtSUS1chNNwpjMCGKuHxOYOcvKL" +
		"xH7mvPp6czIovPsqQUZdloA5Wqt8U1sDRZfrhRlUi4IVoTmevBpaEYK_Jze3cIMOkRKdO5" +
		"Y1tB4TIcAHE8oNUarUEYx1YDUinIolRBBDyBAmR7rbV4iGenGHwgeTIZ0cpppFEDbkAX4A" +
		"aG4YKGdGWrgWhhiDoPX2mda_BLOSilnlhmM2BhqGZBkKK2E1B5fgER-_AMYeVl9HEoKCFH" +
		"m6KApgnLVnYMQjEv7kC6tsqxs-pOcnSs2EpGKMMk4gdIlcFNxsVU6sXINHADvNmtNyQgjR" +
		"FKhmNPtYchXHWz_tgccWNkm1DD6qMATOoZcscAu8BBpKUwUIkIUICwKpay5KUsFjKpC9HP" +
		"qSONVMVu7GYysVC8UDTMetWoXlSiDetoiolwFGGpIscf1ic_rUhbD3pyxVI8DqCsdFg2Nc" +
		"SvIJRoJBO12KHKRIYnc8ObgCzJBULNZ1Rmc5tCbmcW_mmhg0OiA7EJjwi_eoY82_g0eiyA" +
		"r0K4DmBy8yqWDZV45KfAnYQBQZvK8zlj0npGqVWusxzP1mw_Dbhnp-Z6SyIrHNI9unG7Db" +
		"eDhcnBD2QBp2t6cNgvUoCLzPReQPYy_bwVEwcrPSO4SjUG8mhuybiU5NWdgIRD95gD1ApN" +
		"RoZeJIhfP7yM1vt1ZCxfV0xEvUSb25DOebimyplEvv7nxam2hbnlRQme00B5wPt9pETxPS" +
		"QE4ZUd6u60U9e6F3C-Fqjwfg_xYMk3oOcZQ-P5NrsNxK3ho7xmtpSKVahpf_2P_o2Vz8YF" +
		"c7t2S7jAx9bRLQQpbA\",\"priv\":\"c1il1CJwUdajeAm8PMZMq4mw2PH9Z2vThLkHU2" +
		"MQ10A\"}"
	VecHPKE8Kid = "DmOWQi-VwrjZWjO6mQQWdv3CJ_v9k_PH3vS7S0xoah8"
)

// TestParseHPKEVectorJWK parses the official HPKE-8 vector JWK (draft
// Appendix A.1, Figure 1) into an *HPKEKey carrying the ciphersuite
// identifier, kid and the raw KEM key material.
func TestParseHPKEVectorJWK(t *testing.T) {
	k, err := ParseHPKEJWK([]byte(VecHPKE8JWK))
	if err != nil {
		t.Fatalf("ParseHPKEJWK: %v", err)
	}
	if k.AlgorithmName() != "HPKE-8" {
		t.Errorf("AlgorithmName = %q, want HPKE-8", k.AlgorithmName())
	}
	if kty := k.KeyType().String(); kty != akpKty {
		t.Errorf("KeyType = %q, want AKP", kty)
	}
	kid, ok := k.KeyID()
	if !ok || kid != VecHPKE8Kid {
		t.Errorf("KeyID = %q (ok=%v), want %q", kid, ok, VecHPKE8Kid)
	}
	var pub []byte
	if err := k.Get(akpPub, &pub); err != nil {
		t.Fatalf("Get(pub): %v", err)
	}
	if len(pub) != 1249 {
		t.Errorf("public key length = %d, want 1249 (MLKEM768-P256 hybrid)", len(pub))
	}
	var priv []byte
	if err := k.Get(akpPriv, &priv); err != nil {
		t.Fatalf("Get(priv): %v", err)
	}
	if len(priv) != 32 {
		t.Errorf("private key length = %d, want 32 (hybrid KEM seed)", len(priv))
	}
	// HPKE labels have no jwa key-algorithm registry entry.
	if _, ok := k.Algorithm(); ok {
		t.Errorf("Algorithm() resolved for an HPKE label, want false")
	}
	if _, ok := k.KeyOps(); ok {
		t.Errorf("KeyOps() reported ops, want none")
	}
}

// TestNewHPKEKeyRoundTrip exercises the constructor for the public-only and
// the private-carrying shape: the fields survive a marshal/unmarshal round
// trip, and the private material never crosses the wire.
func TestNewHPKEKeyRoundTrip(t *testing.T) {
	vec, err := ParseHPKEJWK([]byte(VecHPKE8JWK))
	if err != nil {
		t.Fatalf("ParseHPKEJWK: %v", err)
	}
	var pub []byte
	if err := vec.Get(akpPub, &pub); err != nil {
		t.Fatalf("Get(pub): %v", err)
	}
	var priv []byte
	if err := vec.Get(akpPriv, &priv); err != nil {
		t.Fatalf("Get(priv): %v", err)
	}

	t.Run("pub+priv", func(t *testing.T) {
		k, err := NewHPKEKey("HPKE-8", pub, priv)
		if err != nil {
			t.Fatalf("NewHPKEKey: %v", err)
		}
		if err := k.Set(KeyIDKey, "kid-1"); err != nil {
			t.Fatalf("Set kid: %v", err)
		}
		if err := k.Set(KeyUsageKey, "enc"); err != nil {
			t.Fatalf("Set use: %v", err)
		}
		if !k.Has(akpPriv) {
			t.Errorf("Has(priv) = false, want true")
		}
		var gotPriv []byte
		if err := k.Get(akpPriv, &gotPriv); err != nil {
			t.Fatalf("Get(priv): %v", err)
		}
		if !bytes.Equal(gotPriv, priv) {
			t.Errorf("Get(priv) does not return the raw KEM bytes")
		}

		data, err := json.Marshal(k)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		if bytes.Contains(data, []byte(akpPriv)) {
			t.Errorf("marshaled JWK carries private material: %s", data)
		}
		parsed, err := ParseHPKEJWK(data)
		if err != nil {
			t.Fatalf("ParseHPKEJWK: %v", err)
		}
		if parsed.AlgorithmName() != "HPKE-8" {
			t.Errorf("parsed alg = %q", parsed.AlgorithmName())
		}
		kid, _ := parsed.KeyID()
		if kid != "kid-1" {
			t.Errorf("parsed kid = %q, want kid-1", kid)
		}
		use, ok := parsed.KeyUsage()
		if !ok || use != "enc" {
			t.Errorf("parsed use = %q (ok=%v), want enc", use, ok)
		}
		if parsed.Has(akpPriv) {
			t.Errorf("parsed key carries private material, want none")
		}
		var parsedPub []byte
		if err := parsed.Get(akpPub, &parsedPub); err != nil {
			t.Fatalf("Get(pub): %v", err)
		}
		if !bytes.Equal(parsedPub, pub) {
			t.Errorf("parsed public key does not match the original")
		}
	})

	t.Run("pub only", func(t *testing.T) {
		k, err := NewHPKEKey("HPKE-13-KE", pub, nil)
		if err != nil {
			t.Fatalf("NewHPKEKey: %v", err)
		}
		if k.Has(akpPriv) {
			t.Errorf("Has(priv) = true for a public-only key")
		}
		var priv []byte
		if err := k.Get(akpPriv, &priv); err == nil {
			t.Errorf("Get(priv) succeeded for a public-only key")
		}
		keys := k.Keys()
		for _, name := range keys {
			if name == akpPriv {
				t.Errorf("Keys() lists %q for a public-only key: %v", akpPriv, keys)
			}
		}
		if _, err := NewHPKEKey("HPKE-8", pub, []byte{}); err != nil {
			t.Errorf("NewHPKEKey with empty priv rejected: %v", err)
		}
	})
}

// TestHPKEKeyRejections asserts the constructor refuses malformed key
// material and ciphersuite labels.
func TestHPKEKeyRejections(t *testing.T) {
	pub := []byte(strings.Repeat("k", 64))
	for _, tc := range []struct {
		name string
		alg  string
		pub  []byte
	}{
		{"empty alg", "", pub},
		{"non-HPKE alg", "ES256", pub},
		{"bare HPKE prefix", "HPKE-", pub},
		{"non-numeric suite", "HPKE-X8", pub},
		{"double KE suffix", "HPKE-8-KE-KE", pub},
		{"lowercase prefix", "hpke-8", pub},
		{"empty pub", "HPKE-8", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewHPKEKey(tc.alg, tc.pub, nil); err == nil {
				t.Errorf("NewHPKEKey(%q, %d bytes) accepted", tc.alg, len(tc.pub))
			}
		})
	}
}

// TestHPKEKeyParseRejections asserts the JWK parser refuses malformed AKP
// HPKE documents.
func TestHPKEKeyParseRejections(t *testing.T) {
	vec, err := ParseHPKEJWK([]byte(VecHPKE8JWK))
	if err != nil {
		t.Fatalf("ParseHPKEJWK: %v", err)
	}
	var pub []byte
	if err := vec.Get(akpPub, &pub); err != nil {
		t.Fatalf("Get(pub): %v", err)
	}
	pub64 := base64.RawURLEncoding.EncodeToString(pub)

	for _, tc := range []struct {
		name string
		jwk  string
	}{
		{"wrong kty", `{"kty":"EC","alg":"HPKE-8","pub":"` + pub64 + `"}`},
		{"missing alg", `{"kty":"AKP","pub":"` + pub64 + `"}`},
		{"non-HPKE alg", `{"kty":"AKP","alg":"ES256","pub":"` + pub64 + `"}`},
		{"missing pub", `{"kty":"AKP","alg":"HPKE-8"}`},
		{"padded pub", `{"kty":"AKP","alg":"HPKE-8","pub":"` + pub64 + `=="}`},
		{"malformed pub", `{"kty":"AKP","alg":"HPKE-8","pub":"!!!!"}`},
		{"padded priv", `{"kty":"AKP","alg":"HPKE-8","pub":"` + pub64 + `","priv":"AAAA=="}`},
		{"malformed priv", `{"kty":"AKP","alg":"HPKE-8","pub":"` + pub64 + `","priv":"!!!!"}`},
		{"not json", `not json`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseHPKEJWK([]byte(tc.jwk)); err == nil {
				t.Errorf("ParseHPKEJWK accepted a malformed document")
			}
		})
	}
}

// TestHPKEKeyThumbprint asserts the RFC 9964 section 6 canonical form for
// the AKP key type and thumbprint stability across parses.
func TestHPKEKeyThumbprint(t *testing.T) {
	k, err := ParseHPKEJWK([]byte(VecHPKE8JWK))
	if err != nil {
		t.Fatalf("ParseHPKEJWK: %v", err)
	}
	var pub []byte
	if err := k.Get(akpPub, &pub); err != nil {
		t.Fatalf("Get(pub): %v", err)
	}
	canonical := `{"alg":"HPKE-8","kty":"AKP","pub":"` + base64.RawURLEncoding.EncodeToString(pub) + `"}`
	want := sha256.Sum256([]byte(canonical))

	got, err := k.Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatalf("Thumbprint: %v", err)
	}
	if !bytes.Equal(got, want[:]) {
		t.Errorf("Thumbprint = %x, want %x (RFC 9964 canonical form)", got, want)
	}

	again, err := ParseHPKEJWK([]byte(VecHPKE8JWK))
	if err != nil {
		t.Fatalf("ParseHPKEJWK: %v", err)
	}
	got2, err := again.Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatalf("Thumbprint: %v", err)
	}
	if !bytes.Equal(got, got2) {
		t.Errorf("thumbprint is not stable across parses")
	}
}

// TestHPKEKeyPublicKeyStripsPrivate asserts PublicKey() returns a
// public-only copy that keeps kid, alg and use.
func TestHPKEKeyPublicKeyStripsPrivate(t *testing.T) {
	k, err := ParseHPKEJWK([]byte(VecHPKE8JWK))
	if err != nil {
		t.Fatalf("ParseHPKEJWK: %v", err)
	}
	if err := k.Set(KeyUsageKey, "enc"); err != nil {
		t.Fatalf("Set use: %v", err)
	}
	pub, err := k.PublicKey()
	if err != nil {
		t.Fatalf("PublicKey: %v", err)
	}
	hk, ok := pub.(*HPKEKey)
	if !ok {
		t.Fatalf("PublicKey returned %T, want *HPKEKey", pub)
	}
	if hk.Has(akpPriv) {
		t.Errorf("PublicKey() result carries private material")
	}
	if kid, _ := hk.KeyID(); kid != VecHPKE8Kid {
		t.Errorf("PublicKey() lost the kid: %q", kid)
	}
	if use, ok := hk.KeyUsage(); !ok || use != "enc" {
		t.Errorf("PublicKey() lost the use: %q (ok=%v)", use, ok)
	}
	if hk.AlgorithmName() != "HPKE-8" {
		t.Errorf("PublicKey() lost the alg: %q", hk.AlgorithmName())
	}
}

// TestHPKEKeyFieldAccess covers the Has/Keys/Get/Set/Remove surface.
func TestHPKEKeyFieldAccess(t *testing.T) {
	k, err := NewHPKEKey("HPKE-8", []byte(strings.Repeat("k", 64)), []byte("seed"))
	if err != nil {
		t.Fatalf("NewHPKEKey: %v", err)
	}
	if err := k.Set(KeyIDKey, "kid-1"); err != nil {
		t.Fatalf("Set kid: %v", err)
	}
	if err := k.Set(KeyUsageKey, "enc"); err != nil {
		t.Fatalf("Set use: %v", err)
	}

	for _, name := range []string{KeyTypeKey, AlgorithmKey, KeyIDKey, KeyUsageKey, akpPub, akpPriv} {
		if !k.Has(name) {
			t.Errorf("Has(%q) = false, want true", name)
		}
	}
	if k.Has("bogus") {
		t.Errorf("Has(bogus) = true, want false")
	}

	keys := k.Keys()
	for _, name := range []string{KeyTypeKey, AlgorithmKey, KeyIDKey, KeyUsageKey, akpPub, akpPriv} {
		found := false
		for _, got := range keys {
			if got == name {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("Keys() = %v, missing %q", keys, name)
		}
	}

	if err := k.Remove(KeyIDKey); err != nil {
		t.Fatalf("Remove kid: %v", err)
	}
	if k.Has(KeyIDKey) {
		t.Errorf("Has(kid) = true after Remove")
	}
	if err := k.Remove(akpPub); err == nil {
		t.Errorf("Remove(pub) succeeded, want error")
	}
	if err := k.Set("bogus", "x"); err == nil {
		t.Errorf("Set(bogus) succeeded, want error")
	}
	if err := k.Set(KeyTypeKey, "RSA"); err != nil {
		t.Errorf("Set(kty) rejected: %v (kty is immutable, must be ignored)", err)
	}
}

// TestParseHPKEVectorJWKRouting asserts Parse routes a single AKP HPKE JWK
// to the native HPKE parser.
func TestParseHPKEVectorJWKRouting(t *testing.T) {
	set, err := Parse([]byte(VecHPKE8JWK))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if set.Len() != 1 {
		t.Fatalf("set length = %d, want 1", set.Len())
	}
	entry, ok := set.Key(0)
	if !ok {
		t.Fatalf("set.Key(0) not found")
	}
	k, ok := entry.(*HPKEKey)
	if !ok {
		t.Fatalf("set key is %T, want *HPKEKey", entry)
	}
	if k.AlgorithmName() != "HPKE-8" {
		t.Errorf("alg = %q, want HPKE-8", k.AlgorithmName())
	}
}

// TestParseMixedAKPJWKS asserts a JWKS mixing an HPKE AKP entry, a standard
// EC entry and a composite AKP entry routes each entry to its native
// parser.
func TestParseMixedAKPJWKS(t *testing.T) {
	ecJWK := `{"kty":"EC","crv":"P-256","x":"bzPOh-UArc5jiOK2_xe7Z9Cwf1Far845IDMNoPLIUUs","y":"aeupyw4SC0t0EzAo27V2K2EihqxTBPSUts3Uhrdweak","alg":"ES256","use":"sig"}`
	doc := `{"keys":[` + VecHPKE8JWK + `,` + ecJWK + `,` + Vec1JWK + `]}`

	set, err := Parse([]byte(doc))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if set.Len() != 3 {
		t.Fatalf("set length = %d, want 3", set.Len())
	}
	k0, _ := set.Key(0)
	if _, ok := k0.(*HPKEKey); !ok {
		t.Errorf("key 0 is %T, want *HPKEKey", k0)
	}
	k1, _ := set.Key(1)
	if _, ok := k1.(jwxjwk.ECDSAPublicKey); !ok {
		t.Errorf("key 1 is %T, want an EC key", k1)
	}
	k2, _ := set.Key(2)
	if _, ok := k2.(*CompositeKey); !ok {
		t.Errorf("key 2 is %T, want *CompositeKey", k2)
	}
}

// TestParseAKPNonHPKEAlgRouting asserts an AKP entry whose alg is not an
// HPKE ciphersuite label keeps routing to the composite parser (and is
// rejected there for a non-composite alg).
func TestParseAKPNonHPKEAlgRouting(t *testing.T) {
	for _, alg := range []string{"ES256", "ML-DSA-44-ES256"} {
		doc := `{"kty":"AKP","alg":"` + alg + `","pub":"AAAA"}`
		_, err := Parse([]byte(doc))
		if alg == "ES256" {
			if err == nil {
				t.Errorf("Parse accepted an AKP JWK with alg %q", alg)
			}
			continue
		}
		// ML-DSA-44-ES256 is a composite alg: "AAAA" is not valid
		// composite key material, so the composite parser must reject
		// it rather than the HPKE parser.
		if err == nil {
			t.Errorf("Parse accepted composite AKP JWK with bogus pub")
		} else if strings.Contains(err.Error(), "HPKE") {
			t.Errorf("Parse routed alg %q to the HPKE parser: %v", alg, err)
		}
	}
}
