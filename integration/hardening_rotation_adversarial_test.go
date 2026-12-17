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
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	clientv1 "zntr.io/solid/api/oidc/client/v1"
	tokenv1 "zntr.io/solid/api/oidc/token/v1"
	"zntr.io/solid/oidc"
)

// TestAdversarial_ConcurrentRefreshReusableAllSucceed pins the FAPI 2.0
// section 5.3.2.1(9) reusable refresh token: the same token presented
// CONCURRENTLY redeems every time — rotation is prohibited, so there is no
// consume race and no replay-driven grant-family revocation.
func TestAdversarial_ConcurrentRefreshReusableAllSucceed(t *testing.T) {
	h := newHarness(t)
	client := h.registerConfidentialClient(t, []string{testRedirectURI}, []string{oidc.GrantTypeAuthorizationCode, oidc.GrantTypeRefreshToken})

	verifier, _ := newPKCEPair(t)
	code := h.seedAuthorization(t, client, validAuthorizationRequest(client.ClientId, verifier, testRedirectURI))
	res, err := h.redeemCode(t, client.ClientId, code, verifier, testRedirectURI)
	require.NoError(t, err)
	require.NotNil(t, res.RefreshToken)

	// Fire N concurrent refreshes with the SAME token: every racer must
	// succeed (the token is reusable, not consumed by the first use), and
	// no response may carry a rotated refresh token.
	const racers = 8
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		wins    int
		rotated int
	)
	for range racers {
		wg.Go(func() {
			r, errR := h.tokenz.Token(context.Background(), refreshGrantRequest(h.issuer, client.ClientId, res.RefreshToken.Value))
			mu.Lock()
			defer mu.Unlock()
			if errR == nil && r != nil && r.Error == nil {
				wins++
				if r.RefreshToken != nil {
					rotated++
				}
			}
		})
	}
	wg.Wait()

	assert.Equal(t, racers, wins, "every concurrent refresh must succeed (reusable token)")
	assert.Equal(t, 0, rotated, "the refresh response must not carry a rotated refresh token")
}

// TestAdversarial_ExchangeGrantFamilyRevocation pins the GrantId
// inheritance on exchanged tokens (RFC 9700 section 4.14.2 family scope):
// revoking the subject token's grant family reaches the exchange
// derivative.
func TestAdversarial_ExchangeGrantFamilyRevocation(t *testing.T) {
	h := newHarness(t)
	client := h.registerConfidentialClient(t, []string{testRedirectURI}, []string{oidc.GrantTypeAuthorizationCode, oidc.GrantTypeRefreshToken, oidc.GrantTypeTokenExchange})

	verifier, _ := newPKCEPair(t)
	code := h.seedAuthorization(t, client, validAuthorizationRequest(client.ClientId, verifier, testRedirectURI))
	res, err := h.redeemCode(t, client.ClientId, code, verifier, testRedirectURI)
	require.NoError(t, err)
	require.NotNil(t, res.AccessToken)
	require.NotEmpty(t, res.AccessToken.Metadata.GrantId)

	// Exchange the subject token (same audience, delegated flow not needed).
	h.authenticateClient(t, client.ClientId)
	exRes, err := h.tokenz.Token(context.Background(), exchangeRequest(h.issuer, client.ClientId, res.AccessToken.Value, "urn:example:cooperation-context"))
	require.NoError(t, err)
	require.NotNil(t, exRes.AccessToken)
	require.Equal(t, res.AccessToken.Metadata.GrantId, exRes.AccessToken.Metadata.GrantId,
		"the exchanged token must inherit the subject token's grant id")

	// Revoke the subject refresh token: family revocation must cascade to
	// the exchanged derivative.
	revRes, err := h.tokenz.Revoke(context.Background(), &tokenv1.RevokeRequest{
		Issuer: h.issuer,
		Client: &clientv1.Client{ClientId: client.ClientId},
		Token:  res.RefreshToken.Value,
	})
	require.NoError(t, err)
	require.Nil(t, revRes.Error)

	inRes, err := h.introspect(t, client.ClientId, exRes.AccessToken.Value)
	require.NoError(t, err)
	require.NotEqual(t, tokenv1.TokenStatus_TOKEN_STATUS_ACTIVE, inRes.Token.Status,
		"family revocation must reach the exchanged derivative")
}
