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
// KIND, either express or implied. See the License for the
// specific language governing permissions and limitations
// under the License.

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"

	jwxjwk "github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/veraison/go-cose"

	"zntr.io/solid/sdk/idjag"
	"zntr.io/solid/sdk/jwk"
	cwt "zntr.io/solid/sdk/token/cwt"
	jwttoken "zntr.io/solid/sdk/token/jwt"
)

const (
	// idjagIdPIssuer is the trusted upstream IdP issuing ID-JAGs.
	idjagIdPIssuer = "https://idp.example.org"
	// idjagLocalAS is the local resource AS the ID-JAG is addressed to.
	idjagLocalAS = "https://as.example.org"
)

// staticIssuerResolver resolves the fixture IdP issuer to its key set.
type staticIssuerResolver struct {
	issuer string
	jwks   jwk.Set
}

func (r *staticIssuerResolver) Resolve(_ context.Context, issuer string) (jwk.Set, error) {
	if issuer != r.issuer {
		return nil, errUnknownIssuer
	}
	return r.jwks, nil
}

// newIdjagCwtFixture wires the idjag and cwt members of f. The ID-JAG
// chain needs its OWN key pair (the upstream IdP), distinct from the
// main fixture AS key: an ID-JAG issued by the local issuer must be
// rejected (no trust-domain crossing).
func newIdjagCwtFixture(f *tokenFixture) error {
	// --- ID-JAG: upstream IdP key pair and verifier ---
	idpPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	idpKey, err := jwxjwk.Import(idpPriv)
	if err != nil {
		return err
	}
	if err := idpKey.Set(jwxjwk.AlgorithmKey, "ES256"); err != nil {
		return err
	}
	if err := idpKey.Set(jwxjwk.KeyUsageKey, "sig"); err != nil {
		return err
	}
	if err := idpKey.Set(jwxjwk.KeyIDKey, "ephyra-idp-key"); err != nil {
		return err
	}
	idpPub, err := jwxjwk.PublicKeyOf(idpKey)
	if err != nil {
		return err
	}
	idpSet := jwxjwk.NewSet()
	if err := idpSet.AddKey(idpPub); err != nil {
		return err
	}
	idpKP := func(context.Context) (jwk.Key, error) { return idpKey, nil }
	idpJWTVerifier := jwttoken.DefaultVerifier(func(context.Context) (jwk.Set, error) { return idpSet, nil }, []string{"ES256"})

	f.idjagSigner = idjag.DefaultSigner(jwttoken.IDJAG("ES256", idpKP))
	f.idjagVerifier = idjag.DefaultVerifier(idjagLocalAS, &staticIssuerResolver{issuer: idjagIdPIssuer, jwks: idpSet}, idpJWTVerifier)

	// --- CWT: COSE_Sign1 access tokens over the main fixture key ---
	mainKP := func(context.Context) (jwk.Key, error) { return f.mainSigningKey, nil }
	f.coseSigner = cwt.AccessTokenSigner(cose.AlgorithmES256, mainKP)
	f.coseVerifier = cwt.DefaultVerifier(func(context.Context) (jwk.Set, error) { return f.mainKeySet, nil }, []cose.Algorithm{cose.AlgorithmES256})

	return nil
}

// errUnknownIssuer is returned by staticIssuerResolver for untrusted issuers.
var errUnknownIssuer = fmt.Errorf("unknown issuer")
