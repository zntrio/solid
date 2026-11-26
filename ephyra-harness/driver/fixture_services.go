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
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"
	jwxjwk "github.com/lestrrat-go/jwx/v3/jwk"

	clientv1 "zntr.io/solid/api/oidc/client/v1"
	flowv1 "zntr.io/solid/api/oidc/flow/v1"
	"zntr.io/solid/oidc"
	"zntr.io/solid/sdk/authzdetails"
	"zntr.io/solid/sdk/generator"
	random "zntr.io/solid/sdk/random"
	"zntr.io/solid/sdk/token/verifiable"
	"zntr.io/solid/server/clientauthentication"
	"zntr.io/solid/server/services"
	authorization "zntr.io/solid/server/services/authorization"
	servicestoken "zntr.io/solid/server/services/token"
	"zntr.io/solid/server/storage"
	"zntr.io/solid/server/storage/inmemory"
)

// servicesFixture mirrors integration/harness_test.go: the full
// authorization + token service stack over in-memory stores, with an
// ES256 client key for private_key_jwt assertions.
type servicesFixture struct {
	issuer       string
	clients      storage.Client
	authRequests storage.AuthorizationRequest
	authz        services.Authorization
	tokenz       services.Token
	clientAuth   clientauthentication.AuthenticationProcessor
	clientKey    interface{} // materialized EC private key
	clientJWKS   []byte
}

var svcFixture *servicesFixture

// ephyraClientPrivateKey is an ES256 P-256 key pair (fixture) shared by
// every property-registered client; the JWKS below publishes its public
// half. The kid is stable so kid routing is deterministic.
const (
	ephyraClientPrivateKey = `{"kty":"EC","d":"olYJLJ3aiTyP44YXs0R3g1qChRKnYnk7GDxffQhAgL8","use":"sig","crv":"P-256","x":"h6jud8ozOJ93MvHZCxvGZnOVHLeTX-3K9LkAvKy1RSs","y":"yY0UQDLFPM8OAgkOYfotwzXCGXtBYinBk1EURJQ7ONk","alg":"ES256","kid":"ephyra-client-key"}`
	ephyraClientJWKS       = `{"keys": [{"kty":"EC","use":"sig","crv":"P-256","x":"h6jud8ozOJ93MvHZCxvGZnOVHLeTX-3K9LkAvKy1RSs","y":"yY0UQDLFPM8OAgkOYfotwzXCGXtBYinBk1EURJQ7ONk","alg":"ES256","kid":"ephyra-client-key"}]}`
)

func newServicesFixture() (*servicesFixture, error) {
	issuer := "https://as.example.org"
	storageKey := []byte("ephyra-services-storage-key-01")

	privateJWK, err := jwxjwk.ParseKey([]byte(ephyraClientPrivateKey))
	if err != nil {
		return nil, fmt.Errorf("client key: %w", err)
	}
	var clientKey interface{}
	if err := jwxjwk.Export(privateJWK, &clientKey); err != nil {
		return nil, fmt.Errorf("client key export: %w", err)
	}

	clients := inmemory.Clients()
	tokens := inmemory.Tokens(storageKey)
	resources := inmemory.Resources()
	proofs := inmemory.DPoPProofs()
	authRequests := inmemory.AuthorizationRequests(storageKey)
	authSessions := inmemory.AuthorizationCodeSessions(storageKey)
	deviceSessions := inmemory.DeviceCodeSessions(storageKey)
	backchannelSessions := inmemory.BackchannelAuthenticationSessions(storageKey)
	userCodeAttempts := inmemory.UserCodeAttempts()

	accessTokens := verifiable.Token(verifiable.UUIDv7Source(), []byte("ephyra-at-mac-key"))
	refreshTokens := verifiable.Token(verifiable.UUIDv7Source(), []byte("ephyra-rt-mac-key"))

	authz := authorization.New(clients, authRequests, authSessions,
		generator.DefaultAuthorizationCode(), generator.DefaultRequestURI(),
		authzdetails.NewStaticValidator(map[string]struct{}{"payment_initiation": {}}))

	deps := &servicestoken.Deps{
		AccessTokenGen:            accessTokens,
		RefreshTokenGen:           refreshTokens,
		Clients:                   clients,
		Tokens:                    tokens,
		Resources:                 resources,
		AuthorizationCodeSessions: authSessions,
		DeviceCodeSessions:        deviceSessions,
		BackchannelSessions:       backchannelSessions,
		UserCodeAttempts:          userCodeAttempts,
	}
	tokenz, err := servicestoken.New(deps,
		servicestoken.AuthorizationCodeGrant(deps),
		servicestoken.RefreshTokenGrant(deps),
		servicestoken.ClientCredentialsGrant(deps),
		servicestoken.DeviceCodeGrant(deps),
		servicestoken.TokenExchangeGrant(deps),
		servicestoken.JWTBearerGrant(deps),
		servicestoken.CIBAGrant(deps),
	)
	if err != nil {
		return nil, fmt.Errorf("token service: %w", err)
	}

	clientAuth := clientauthentication.PrivateKeyJWT(clients, proofs, issuer, []string{"ES256"})

	return &servicesFixture{
		issuer:       issuer,
		clients:      clients,
		authRequests: authRequests,
		authz:        authz,
		tokenz:       tokenz,
		clientAuth:   clientAuth,
		clientKey:    clientKey,
		clientJWKS:   []byte(ephyraClientJWKS),
	}, nil
}

// getServicesFixture lazily builds the shared services fixture.
func getServicesFixture() (*servicesFixture, error) {
	if svcFixture != nil {
		return svcFixture, nil
	}
	f, err := newServicesFixture()
	if err != nil {
		return nil, err
	}
	svcFixture = f
	return svcFixture, nil
}

// registerClient registers a confidential private_key_jwt client with the
// given grants and redirect URIs; returns the assigned client_id.
func (s *servicesFixture) registerClient(ctx context.Context, redirectURIs, grantTypes []string) (string, error) {
	c := &clientv1.Client{
		ClientName:              "ephyra-client",
		ClientType:              clientv1.ClientType_CLIENT_TYPE_CONFIDENTIAL,
		GrantTypes:              grantTypes,
		ResponseTypes:           []string{oidc.ResponseTypeCode},
		ResponseModes:           []string{oidc.ResponseModeQueryJWT},
		RedirectUris:            redirectURIs,
		TokenEndpointAuthMethod: oidc.AuthMethodPrivateKeyJWT,
		Jwks:                    s.clientJWKS,
	}
	id, err := s.clients.Register(ctx, c)
	if err != nil {
		return "", err
	}
	return id, nil
}

// svcDPoPJkt is the fixture DPoP key thumbprint (43-char base64url).
const svcDPoPJkt = "0ZCat6lh5RWAddz9W0j43PFtzl6Ph2K54NfLxQXT2M8"

// authorizeWithClient seeds a PAR-style request_uri bound to clientObj
// and drives Authorize; returns the code.
func (s *servicesFixture) authorizeWithClient(ctx context.Context, clientObj *clientv1.Client, clientID, verifier, redirectURI, scope string, mutate func(*flowv1.AuthorizationRequest)) (string, error) {
	challenge := s256ChallengeOf(verifier)
	req := &flowv1.AuthorizationRequest{
		Scope:        scope,
		ResponseType: oidc.ResponseTypeCode,
		ClientId:     clientID,
		RedirectUri:  redirectURI,
		// protovalidate: state >= 32 chars, audience non-empty.
		State:               "ephyra-state-0123456789abcdef-0001",
		Nonce:               "ephyra-nonce",
		Audience:            "urn:example:cooperation-context",
		CodeChallenge:       challenge,
		CodeChallengeMethod: oidc.CodeChallengeMethodSha256,
		ResponseMode:        new(oidc.ResponseModeQueryJWT),
		// offline_access requires the consent prompt (RFC 6749 section
		// 3.3 / authorization service policy): the harness fixture sets
		// it, so refresh tokens are minted.
		Prompt: new(oidc.PromptConsent),
	}
	if mutate != nil {
		mutate(req)
	}
	requestURI := "urn:solid:" + random.String(32)
	if _, err := s.authRequests.Register(ctx, s.issuer, requestURI, req); err != nil {
		return "", err
	}
	req.RequestUri = new(string)
	*req.RequestUri = requestURI

	res, err := s.authz.Authorize(ctx, &flowv1.AuthorizeRequest{
		Issuer:  s.issuer,
		Client:  clientObj,
		Subject: "user-1",
		Request: req,
	})
	if err != nil {
		return "", err
	}
	if res.Error != nil {
		return "", fmt.Errorf("authorize: %s", res.Error.Error)
	}
	if res.Code == "" {
		return "", fmt.Errorf("authorize: no code in response")
	}
	return res.Code, nil
}

// signAssertion signs a private_key_jwt client assertion over the ES256
// client key (iss=sub=clientID, aud=issuer, fresh jti, 5-minute lifetime).
func (s *servicesFixture) signAssertion(clientID string, mutate func(gojwt.MapClaims)) (string, error) {
	now := time.Now().Unix()
	claims := gojwt.MapClaims{
		"jti": fmt.Sprintf("ephyra-jti-%d-%d", now, time.Now().UnixNano()),
		"sub": clientID,
		"iss": clientID,
		"aud": s.issuer,
		"exp": now + 300,
		"iat": now,
	}
	if mutate != nil {
		mutate(claims)
	}
	tok := gojwt.NewWithClaims(gojwt.SigningMethodES256, claims)
	tok.Header["typ"] = "JWT"
	return tok.SignedString(s.clientKey)
}

// s256ChallengeOf computes the RFC 7636 S256 challenge.
func s256ChallengeOf(verifier string) string {
	h := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(h[:])
}
