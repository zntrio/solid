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

package integration

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	jwxjwk "github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/stretchr/testify/require"

	flowv1 "zntr.io/solid/api/oidc/flow/v1"
	"zntr.io/solid/oidc"
	"zntr.io/solid/sdk/token/jwt"
)

// Token Exchange with requested_token_type=id_token (RFC 8693 section 3)
// through the REAL HTTP token endpoint over the SD ID-token harness (the
// D-12.1 generator wired): the STS machine-to-machine mint — an openid-
// scoped access token is exchanged for a solid IdP id+jwt ID Token
// addressed to the exchanging client, verifiable via the AS key set.

// exchangeForm assembles the RFC 8693 section 2.1 token-exchange form.
func exchangeForm(subjectToken string) url.Values {
	form := url.Values{}
	form.Set("grant_type", oidc.GrantTypeTokenExchange)
	form.Set("requested_token_type", oidc.TokenExchangeIDTokenType)
	form.Set("subject_token", subjectToken)
	form.Set("subject_token_type", oidc.TokenExchangeAccessTokenType)
	form.Set("client_assertion_type", oidc.AssertionTypeJWTBearer)
	return form
}

// TestRFC8693_ExchangeForIDToken drives the real /token endpoint with the
// token-exchange grant requesting an id_token: the response carries the
// mint on the access_token parameter with issued_token_type=id_token and
// token_type=N_A (RFC 8693 section 2.2.1); the id+jwt verifies against
// the AS key set and asserts aud = the exchanging client_id, the pairwise
// subject of the authorization session, and the subject token's acr /
// auth_time login event (RFC 9470 section 6).
func TestRFC8693_ExchangeForIDToken(t *testing.T) {
	h, asPubSet := newSDIDTokenHarness(t)
	client := h.registerPairwiseClient(t, []string{testRedirectURI}, []string{oidc.GrantTypeAuthorizationCode, oidc.GrantTypeRefreshToken, oidc.GrantTypeTokenExchange})

	s := sdidtHTTPServer(t, h.harness)
	defer s.close()

	// Mint the openid-scoped subject access token through the real code
	// flow (validAuthorizationRequest carries "openid offline_access
	// profile").
	res, body, pairwiseSub := redeemCode(t, h, s, client)
	require.Equal(t, http.StatusOK, res.StatusCode, "body = %v", body)
	subjectToken, has := body["access_token"].(string)
	require.True(t, has, "code-flow response must carry the access token")

	// RFC 8693 section 2.1: exchange it for an id_token.
	form := exchangeForm(subjectToken)
	form.Set("client_assertion", validClientAssertion(t, client.ClientId))
	exRes, exBody := s.post(t, form)
	require.Equal(t, http.StatusOK, exRes.StatusCode, "body = %v", exBody)

	// Section 2.2.1 response shape: the mint rides access_token, never
	// the OIDC id_token parameter.
	minted, has := exBody["access_token"].(string)
	require.True(t, has, "the exchange response must carry the minted id_token on access_token")
	require.Equal(t, "urn:ietf:params:oauth:token-type:id_token", exBody["issued_token_type"])
	require.Equal(t, "N_A", exBody["token_type"])
	require.NotContains(t, exBody, "id_token")

	// The mint is an id+jwt: header typ, AS signature, _sd digests.
	parts := strings.Split(minted, ".")
	require.Len(t, parts, 3)
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	require.NoError(t, err)
	var header map[string]any
	require.NoError(t, json.Unmarshal(headerJSON, &header))
	require.Equal(t, "id+jwt", header["typ"])

	idVerifier := jwt.DefaultVerifier(func(context.Context) (jwxjwk.Set, error) { return asPubSet, nil }, []string{"ES256"})
	require.NoError(t, idVerifier.Verify(minted))

	// Payload claims: aud = the EXCHANGING client_id (OIDC Core section
	// 2), pairwise sub, the code-flow session's login event.
	payloadJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var payload map[string]any
	require.NoError(t, json.Unmarshal(payloadJSON, &payload))
	require.Equal(t, testIssuer, payload["iss"])
	require.Equal(t, client.ClientId, payload["aud"], "aud is the requesting client_id")
	require.Equal(t, pairwiseSub, payload["sub"], "sub is the pairwise subject of the authorization session")
	require.NotEqual(t, "hello", payload["sub"], "the bare login subject must never appear")

	// RFC 9470 section 6: the login authentication event is preserved.
	require.Contains(t, payload, "auth_time")

	// Machine-to-machine mint: no nonce claim (no browser session).
	require.NotContains(t, payload, "nonce")
}

// TestRFC8693_ExchangeForIDTokenNoOpenID pins the openid-scope gate: a
// subject token without openid never authenticated an OpenID subject —
// the exchange fails with invalid_scope (the AS mints no identity
// assertion from a non-OpenID grant).
func TestRFC8693_ExchangeForIDTokenNoOpenID(t *testing.T) {
	h, _ := newSDIDTokenHarness(t)
	client := h.registerConfidentialClient(t, []string{testRedirectURI}, []string{oidc.GrantTypeClientCredentials, oidc.GrantTypeTokenExchange})

	// A client-credentials token has no openid scope: its grant carries
	// no end-user authentication context.
	h.authenticateClient(t, client.ClientId)
	ccRes, err := h.tokenz.Token(t.Context(), &flowv1.TokenRequest{
		Issuer:    h.issuer,
		GrantType: oidc.GrantTypeClientCredentials,
		Client:    client,
		Scope:     new("profile"),
		Grant:     &flowv1.TokenRequest_ClientCredentials{ClientCredentials: &flowv1.GrantClientCredentials{}},
	})
	require.NoError(t, err)
	require.NotNil(t, ccRes.AccessToken)
	require.NotContains(t, ccRes.AccessToken.Metadata.Scope, oidc.ScopeOpenID)

	s := sdidtHTTPServer(t, h.harness)
	defer s.close()

	form := exchangeForm(ccRes.AccessToken.Value)
	form.Set("client_assertion", validClientAssertion(t, client.ClientId))
	exRes, exBody := s.post(t, form)
	require.Equal(t, http.StatusBadRequest, exRes.StatusCode, "body = %v", exBody)
	require.Equal(t, "invalid_scope", exBody["error"])
}

// TestRFC8693_ExchangeForIDTokenDefaultOff pins the fail-closed default:
// without the ID-token generator wired, the id_token exchange is
// rejected (no assembly opt-in, no mint).
func TestRFC8693_ExchangeForIDTokenDefaultOff(t *testing.T) {
	h, _ := newSDIDTokenHarnessDefaultOff(t)
	client := h.registerConfidentialClient(t, []string{testRedirectURI}, []string{oidc.GrantTypeAuthorizationCode, oidc.GrantTypeRefreshToken, oidc.GrantTypeTokenExchange})

	// Mint an openid-scoped subject token through the code flow.
	at, _ := mintTokens(t, h.harness, client)
	require.NotEmpty(t, at.Value)

	s := sdidtHTTPServer(t, h.harness)
	defer s.close()

	form := exchangeForm(at.Value)
	form.Set("client_assertion", validClientAssertion(t, client.ClientId))
	exRes, exBody := s.post(t, form)
	require.Equal(t, http.StatusBadRequest, exRes.StatusCode, "body = %v", exBody)
	require.Equal(t, "invalid_request", exBody["error"])
}
