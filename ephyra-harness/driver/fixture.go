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
	"encoding/json"
	"fmt"
	"time"

	jwxjwk "github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/veraison/go-cose"

	"zntr.io/solid/sdk/cimd"
	"zntr.io/solid/sdk/dpop"
	"zntr.io/solid/sdk/idjag"
	"zntr.io/solid/sdk/jarm"
	"zntr.io/solid/sdk/jwk"
	"zntr.io/solid/sdk/jwsreq"
	"zntr.io/solid/sdk/sdtoken/sdcwt"
	"zntr.io/solid/sdk/sdtoken/sdjwt"
	"zntr.io/solid/sdk/token"
	jwttoken "zntr.io/solid/sdk/token/jwt"

	"zntr.io/solid/server/clientauthentication"
)

const fixtureIssuer = "https://as.example.org"

type tokenFixture struct {
	issuer       string
	jarmEnc      jarm.ResponseEncoder
	jarmDec      jarm.ResponseDecoder
	jarmForeign  jarm.ResponseEncoder
	sdIssuer     sdjwt.Issuer
	sdHolder     sdjwt.Holder
	sdVerifier   sdjwt.Verifier
	sdVerifierN  sdjwt.Verifier  // key binding optional
	sdVerifierKB sdjwt.Verifier  // key binding required, audience-bound
	holderPubJWK json.RawMessage // cnf.jwk injected into claims at issue time

	reqEnc jwsreq.AuthorizationEncoder
	reqDec jwsreq.AuthorizationDecoder

	// sdcwt: draft-ietf-spice-sd-cwt-08
	cwtIssuer   sdcwt.Issuer
	cwtHolder   sdcwt.Holder
	cwtVerifier sdcwt.Verifier
	cwtCnf      map[any]any // holder confirmation claim (COSE_Key form)

	// dpop: RFC 9449
	dpopProver   dpop.Prover
	dpopVerifier dpop.Verifier

	// hpke: recipient key pair for the JWE encrypt/decrypt round trip
	innerSigner  token.Signer // signs the inner at+jwt payload
	encPrivJWK   jwk.Key
	encPubSetP   jwk.KeySetProviderFunc
	hpkeVerifier token.Verifier // decrypts HPKE-0/HPKE-7 JWE, verifies inner at+jwt

	// idjag: draft-ietf-oauth-id-jag
	idjagSigner   idjag.Signer
	idjagVerifier idjag.Verifier

	// cwt (token codec): COSE_Sign1 access tokens over the main fixture key
	mainSigningKey jwk.Key      // the main ES256 signing key
	mainKeySet     jwk.Set      // its public key set
	coseSigner     token.Signer // at+cwt COSE_Sign1 signer
	coseVerifier   token.Verifier

	// cimd resolver + clientauthentication
	cimdFetch         *cimdFetcher
	cimdResolve       cimd.Resolver
	cimdPolicyResolve cimd.Resolver
	authClients       *memClientReader
	authProofs        *memDPoP
	authProcessor     clientauthentication.AuthenticationProcessor
}

var fixture *tokenFixture

func newFixture() (*tokenFixture, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	signingKey, err := jwxjwk.Import(key)
	if err != nil {
		return nil, err
	}
	_ = signingKey.Set(jwxjwk.AlgorithmKey, "ES256")
	_ = signingKey.Set(jwxjwk.KeyUsageKey, "sig")
	_ = signingKey.Set(jwxjwk.KeyIDKey, "ephyra-key")
	provider := jwk.KeyProviderFunc(func(context.Context) (jwk.Key, error) { return signingKey, nil })

	foreignKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	foreignSigningKey, err := jwxjwk.Import(foreignKey)
	if err != nil {
		return nil, err
	}
	_ = foreignSigningKey.Set(jwxjwk.AlgorithmKey, "ES256")
	_ = foreignSigningKey.Set(jwxjwk.KeyUsageKey, "sig")
	_ = foreignSigningKey.Set(jwxjwk.KeyIDKey, "ephyra-foreign")
	foreignProvider := jwk.KeyProviderFunc(func(context.Context) (jwk.Key, error) { return foreignSigningKey, nil })

	pubKey, err := jwxjwk.PublicKeyOf(signingKey)
	if err != nil {
		return nil, err
	}
	keySet := jwxjwk.NewSet()
	if err := keySet.AddKey(pubKey); err != nil {
		return nil, err
	}
	jwtVerifier := jwttoken.DefaultVerifier(func(context.Context) (jwk.Set, error) { return keySet, nil }, []string{"ES256"})

	// The holder's KB signing key is the same EC key: cnf.jwk in the
	// issued claims carries its public JWK so the KB verifier can route.
	holderPub, err := jwxjwk.PublicKeyOf(signingKey)
	if err != nil {
		return nil, err
	}
	holderPubJSON, err := json.Marshal(holderPub)
	if err != nil {
		return nil, err
	}
	// sdcwt roles over the same EC key (issuer signs, holder KBT-signs
	// with the same key, verifier routes through the issuer key set).
	cwtIssuer := sdcwt.NewIssuer(cose.AlgorithmES256, provider)
	holderKP := jwk.KeyProviderFunc(func(context.Context) (jwk.Key, error) { return signingKey, nil })
	issuerSetP := jwk.KeySetProviderFunc(func(context.Context) (jwk.Set, error) { return keySet, nil })
	cwtHolder := sdcwt.NewHolder(issuerSetP, cose.AlgorithmES256, holderKP)
	cwtCnf, cerr := sdcwt.Confirmation(&key.PublicKey)
	if cerr != nil {
		return nil, fmt.Errorf("sdcwt confirmation: %w", cerr)
	}
	cwtVerifier := sdcwt.NewVerifier(issuerSetP,
		sdcwt.WithAudience("verifier.example.com"),
		sdcwt.WithCnonceValidator(func(b []byte) error {
			if len(b) == 0 {
				return fmt.Errorf("empty cnonce")
			}
			return nil
		}),
	)

	// dpop + hpke wiring (fixture_dpop_hpke.go).
	dummy := &tokenFixture{}
	if err := newDPoPHpkeFixture(dummy, signingKey, jwtVerifier); err != nil {
		return nil, err
	}
	fx := &tokenFixture{
		dpopProver:     dummy.dpopProver,
		dpopVerifier:   dummy.dpopVerifier,
		innerSigner:    dummy.innerSigner,
		encPrivJWK:     dummy.encPrivJWK,
		encPubSetP:     dummy.encPubSetP,
		hpkeVerifier:   dummy.hpkeVerifier,
		mainSigningKey: signingKey,
		mainKeySet:     keySet,
		cwtIssuer:      cwtIssuer,
		cwtHolder:      cwtHolder,
		cwtVerifier:    cwtVerifier,
		cwtCnf:         cwtCnf,
		issuer:         fixtureIssuer,
		jarmEnc:        jarm.Encoder(jwttoken.JARMSigner("ES256", provider)),
		jarmDec:        jarm.Decoder(fixtureIssuer, jwtVerifier),
		jarmForeign:    jarm.Encoder(jwttoken.JARMSigner("ES256", foreignProvider)),
		sdIssuer:       sdjwt.NewIssuer(jwttoken.AccessTokenSigner("ES256", provider)),
		sdHolder:       sdjwt.NewHolder(jwtVerifier, jwttoken.RawTypedSigner("kb+jwt", "ES256", provider)),
		sdVerifier:     sdjwt.NewVerifier(jwtVerifier, sdjwt.WithExpectedTyp("at+jwt")),
		sdVerifierN:    sdjwt.NewVerifier(jwtVerifier, sdjwt.WithExpectedTyp("at+jwt"), sdjwt.WithOptionalKeyBinding()),
		sdVerifierKB: sdjwt.NewVerifier(jwtVerifier,
			sdjwt.WithExpectedTyp("at+jwt"),
			sdjwt.WithAudience("kb-audience"),
			sdjwt.WithNonceValidator(func(nonce string) error {
				if nonce == "" {
					return fmt.Errorf("empty nonce")
				}
				return nil
			}),
		),
		holderPubJWK: holderPubJSON,

		// RFC 9101: the signer must stamp typ oauth-authz-req+jwt
		// (RequestSigner does); the decoder expects the AS issuer as aud.
		reqEnc: jwsreq.AuthorizationRequestEncoderWithOptions(
			jwttoken.RequestSigner("ES256", provider),
			map[string]any{
				"iss": "client-a",
				"aud": fixtureIssuer,
				"exp": time.Now().Add(10 * time.Minute).Unix(),
			},
		),
		reqDec: jwsreq.AuthorizationRequestDecoder(jwtVerifier, fixtureIssuer),
	}

	if err := newIdjagCwtFixture(fx); err != nil {
		return nil, err
	}
	if err := newResolvAuthFixture(fx); err != nil {
		return nil, err
	}

	return fx, nil
}
