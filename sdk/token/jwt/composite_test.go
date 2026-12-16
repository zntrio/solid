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

package jwt_test

import (
	"context"
	"crypto"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	jwxjwk "github.com/lestrrat-go/jwx/v3/jwk"

	"zntr.io/solid/sdk/compsig"
	"zntr.io/solid/sdk/jwk"
	solidjwt "zntr.io/solid/sdk/token/jwt"
)

func TestCompositeEndToEnd(t *testing.T) {
	ck, err := compsig.GenerateKey(jwk.MLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	key, err := jwk.NewCompositeKey(ck)
	if err != nil {
		t.Fatal(err)
	}
	tp, err := key.Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	kid := base64.RawURLEncoding.EncodeToString(tp)
	if err := key.Set(jwxjwk.KeyIDKey, kid); err != nil {
		t.Fatal(err)
	}

	provider := func(context.Context) (jwk.Key, error) { return key, nil }

	// MaterializeSigningKey unwraps the composite key to its raw form.
	raw, err := solidjwt.MaterializeSigningKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := raw.(*compsig.Key); !ok {
		t.Fatalf("MaterializeSigningKey returned %T, want *compsig.Key", raw)
	}

	// Sign an access token.
	signer := solidjwt.AccessTokenSigner(jwk.MLDSA44Ed25519, provider)
	token, err := signer.Sign(context.Background(), map[string]any{"sub": "alice", "iss": "https://as.example"})
	if err != nil {
		t.Fatal(err)
	}

	// Wire-format check: header alg/kid.
	parts := strings.Split(token, ".")
	hdrJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	var hdr map[string]any
	if err := json.Unmarshal(hdrJSON, &hdr); err != nil {
		t.Fatal(err)
	}
	if hdr["alg"] != jwk.MLDSA44Ed25519 {
		t.Fatalf("alg = %v", hdr["alg"])
	}
	if hdr["kid"] != kid {
		t.Fatalf("kid = %v want %v", hdr["kid"], kid)
	}

	// Verify with DefaultVerifier through a keyset.
	pubKey, _ := key.PublicKey()
	set := jwxjwk.NewSet()
	if err := set.AddKey(pubKey); err != nil {
		t.Fatal(err)
	}
	verifier := solidjwt.DefaultVerifier(func(context.Context) (jwk.Set, error) { return set, nil },
		[]string{jwk.MLDSA44Ed25519})

	claims := map[string]any{}
	if err := verifier.Claims(context.Background(), token, &claims); err != nil {
		t.Fatalf("verify failed: %v", err)
	}
	if claims["sub"] != "alice" {
		t.Fatalf("sub = %v", claims["sub"])
	}

	// Negative: wrong alg allowlist must reject.
	wrongVerifier := solidjwt.DefaultVerifier(func(context.Context) (jwk.Set, error) { return set, nil },
		[]string{"ES256"})
	if err := wrongVerifier.Claims(context.Background(), token, &claims); err == nil {
		t.Fatal("expected rejection with ES-only allowlist")
	}

	// golang-jwt registry check.
	if jwt.GetSigningMethod(jwk.MLDSA44Ed25519) == nil {
		t.Fatal("composite signing method not registered in golang-jwt registry")
	}
}
