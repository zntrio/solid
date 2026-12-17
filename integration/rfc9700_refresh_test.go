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
	"testing"

	"github.com/stretchr/testify/require"

	"zntr.io/solid/oidc"
)

// Attacker model A5 (token attacker, RFC 9700 section 3): steals refresh
// tokens and replays them.

// TestRFC9700_RefreshTokenBoundToClient_2_2_2 asserts a refresh token
// minted for client A cannot be used by client B (RFC 9700 section 2.2.2:
// refresh tokens are bound to a single client).
func TestRFC9700_RefreshTokenBoundToClient_2_2_2(t *testing.T) {
	h := newHarness(t)
	clientA := h.registerConfidentialClient(t, []string{testRedirectURI}, []string{oidc.GrantTypeAuthorizationCode, oidc.GrantTypeRefreshToken})
	clientB := h.registerConfidentialClient(t, []string{"https://client-b.example.org/cb"}, []string{oidc.GrantTypeAuthorizationCode, oidc.GrantTypeRefreshToken})

	verifier, _ := newPKCEPair(t)
	code := h.seedAuthorization(t, clientA, validAuthorizationRequest(clientA.ClientId, verifier, testRedirectURI))
	res1, err := h.redeemCode(t, clientA.ClientId, code, verifier, testRedirectURI)
	require.NoError(t, err)
	require.NotNil(t, res1.RefreshToken)

	// Attacker client B replays client A's refresh token.
	res, err := h.refresh(t, clientB.ClientId, res1.RefreshToken.Value)
	require.Error(t, err, "refresh token must be bound to its issuing client")
	require.NotNil(t, res.Error)
	require.Equal(t, "invalid_grant", res.Error.Error)
}

// TestRFC9700_RefreshTokenNotAnAccessToken_4_14 asserts an access token value
// cannot be redeemed through the refresh grant (prevents token-type
// confusion).
func TestRFC9700_RefreshTokenNotAnAccessToken_4_14(t *testing.T) {
	h := newHarness(t)
	client := h.registerConfidentialClient(t, []string{testRedirectURI}, []string{oidc.GrantTypeAuthorizationCode, oidc.GrantTypeRefreshToken})

	verifier, _ := newPKCEPair(t)
	code := h.seedAuthorization(t, client, validAuthorizationRequest(client.ClientId, verifier, testRedirectURI))
	res1, err := h.redeemCode(t, client.ClientId, code, verifier, testRedirectURI)
	require.NoError(t, err)
	require.NotNil(t, res1.AccessToken)

	// Attacker presents the access token value as a refresh token.
	res, err := h.refresh(t, client.ClientId, res1.AccessToken.Value)
	require.Error(t, err, "access tokens must not be redeemable as refresh tokens")
	require.NotNil(t, res.Error)
	require.Equal(t, "invalid_grant", res.Error.Error)
}
