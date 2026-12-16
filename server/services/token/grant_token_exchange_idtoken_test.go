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

package token

import (
	"context"
	"testing"
	"time"

	"go.uber.org/mock/gomock"

	clientv1 "zntr.io/solid/api/oidc/client/v1"
	flowv1 "zntr.io/solid/api/oidc/flow/v1"
	tokenv1 "zntr.io/solid/api/oidc/token/v1"
	"zntr.io/solid/oidc"
	tokenmock "zntr.io/solid/sdk/token/mock"
	"zntr.io/solid/server/storage"
	storagemock "zntr.io/solid/server/storage/mock"
)

// idTokenExchangeSubjectValue is the subject-token fixture value.
const idTokenExchangeSubjectValue = "cwE.HcbVtkyQCyCUfjxYvjHNODfTbVpSlmyo"

// activeOpenIDSubjectToken assembles an ACTIVE access-token fixture with
// the openid scope (the mint's authorization context).
func activeOpenIDSubjectToken() *tokenv1.Token {
	return &tokenv1.Token{
		Value:     idTokenExchangeSubjectValue,
		TokenId:   "0123456789",
		TokenType: tokenv1.TokenType_TOKEN_TYPE_ACCESS_TOKEN,
		Status:    tokenv1.TokenStatus_TOKEN_STATUS_ACTIVE,
		Metadata: &tokenv1.TokenMeta{
			Issuer:    "http://127.0.0.1:8080",
			ClientId:  "s6BhdRkqt3",
			Subject:   "pairwise-subject-1",
			Scope:     "openid profile email",
			ExpiresAt: 3601,
			GrantId:   "grant-1",
			Acr:       new("urn:solid:loa:1fa:any"),
			AuthTime:  new(uint64(3000)),
		},
	}
}

// idTokenExchangeRequest assembles a Token Exchange request with
// requested_token_type=id_token over the given subject token type.
func idTokenExchangeRequest(subjectTokenType string) *flowv1.TokenRequest {
	requested := oidc.TokenExchangeIDTokenType
	return &flowv1.TokenRequest{
		Issuer:    "http://127.0.0.1:8080",
		Client:    &clientv1.Client{ClientId: "s6BhdRkqt3"},
		GrantType: oidc.GrantTypeTokenExchange,
		Grant: &flowv1.TokenRequest_TokenExchange{
			TokenExchange: &flowv1.GrantTokenExchange{
				RequestedTokenType: &requested,
				SubjectToken:       idTokenExchangeSubjectValue,
				SubjectTokenType:   subjectTokenType,
			},
		},
	}
}

// newIDTokenExchangeHarness assembles the token-exchange grant handler
// wired with an ID-token generator (nil mock = default posture, fail
// closed).
func newIDTokenExchangeHarness(t *testing.T, withGenerator bool) (*tokenExchangeGrantHandler, *tokenmock.MockGenerator, *storagemock.MockToken) {
	t.Helper()
	ctrl := gomock.NewController(t)

	idGen := tokenmock.NewMockGenerator(ctrl)
	tokens := storagemock.NewMockToken(ctrl)

	h := &tokenExchangeGrantHandler{tokens: tokens}
	if withGenerator {
		h.idTokenGen = idGen
	}
	return h, idGen, tokens
}

// -----------------------------------------------------------------------------

func TestTokenExchangeIDToken(t *testing.T) {
	t.Run("mints an id_token addressed to the requesting client", func(t *testing.T) {
		h, idGen, tokens := newIDTokenExchangeHarness(t, true)
		timeFunc = func() time.Time { return time.Unix(1, 0) }
		t.Cleanup(func() { timeFunc = time.Now })

		st := activeOpenIDSubjectToken()
		tokens.EXPECT().GetByValue(gomock.Any(), "http://127.0.0.1:8080", idTokenExchangeSubjectValue).Return(st, nil)
		idGen.EXPECT().Generate(gomock.Any(), gomock.Any()).DoAndReturn(func(_ context.Context, idt *tokenv1.Token) (string, error) {
			// OIDC Core section 2: aud is the requesting client_id.
			if idt.Metadata.Audience != "s6BhdRkqt3" {
				t.Errorf("aud = %q, want the requesting client_id", idt.Metadata.Audience)
			}
			// Subject preservation: the pairwise subject, verbatim.
			if idt.Metadata.Subject != "pairwise-subject-1" {
				t.Errorf("sub = %q, want the subject token's subject", idt.Metadata.Subject)
			}
			// Scope: the subject token's scope, never a narrowed subset.
			if idt.Metadata.Scope != "openid profile email" {
				t.Errorf("scope = %q, want the subject token's scope", idt.Metadata.Scope)
			}
			// RFC 9470 section 6: login event preserved.
			if idt.Metadata.Acr == nil || *idt.Metadata.Acr != "urn:solid:loa:1fa:any" {
				t.Error("acr must be preserved from the subject token")
			}
			if idt.Metadata.AuthTime == nil || *idt.Metadata.AuthTime != 3000 {
				t.Error("auth_time must be preserved from the subject token")
			}
			// Grant-family linkage inherited.
			if idt.Metadata.GrantId != "grant-1" {
				t.Errorf("grant_id = %q, want the subject token's grant id", idt.Metadata.GrantId)
			}
			// RFC 8693 section 2.2.1: short-lived mint (5 minutes).
			if idt.Metadata.ExpiresAt != 301 {
				t.Errorf("exp = %d, want 301 (iat 1 + 300s)", idt.Metadata.ExpiresAt)
			}
			return "id-token-value", nil
		})

		res, err := h.handle(context.Background(), &clientv1.Client{
			ClientId:   "s6BhdRkqt3",
			GrantTypes: []string{oidc.GrantTypeTokenExchange},
		}, idTokenExchangeRequest(oidc.TokenExchangeAccessTokenType))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.Error != nil {
			t.Fatalf("unexpected protocol error: %v", res.Error.Error)
		}

		// RFC 8693 section 2.2.1: the token rides access_token with
		// issued_token_type=id_token.
		if res.IssuedTokenType == nil || *res.IssuedTokenType != oidc.TokenExchangeIDTokenType {
			t.Fatal("issued_token_type must be the id_token type URI")
		}
		if res.AccessToken == nil || res.AccessToken.Value != "id-token-value" {
			t.Fatal("the minted id_token must ride the access_token parameter")
		}
		if res.AccessToken.TokenType != tokenv1.TokenType_TOKEN_TYPE_ID_TOKEN {
			t.Error("the minted spec must be typed ID_TOKEN")
		}
		// No nonce: the mint is machine-to-machine, not session-bound.
		if res.AccessToken.Metadata.Nonce != nil {
			t.Error("nonce must not be set on an exchange-minted id_token")
		}
		// No refresh token from exchange.
		if res.RefreshToken != nil {
			t.Error("token exchange must never mint a refresh token")
		}
		// No id_token response parameter either: the mint rides
		// access_token per RFC 8693.
		if res.IdToken != nil {
			t.Error("the D-12.1 id_token response parameter is the code flow's surface")
		}
	})

	t.Run("fails closed without the ID-token generator wired", func(t *testing.T) {
		h, _, tokens := newIDTokenExchangeHarness(t, false)
		timeFunc = func() time.Time { return time.Unix(1, 0) }
		t.Cleanup(func() { timeFunc = time.Now })

		// No storage call: the generator gate precedes the lookup.
		res, err := h.handle(context.Background(), &clientv1.Client{
			ClientId:   "s6BhdRkqt3",
			GrantTypes: []string{oidc.GrantTypeTokenExchange},
		}, idTokenExchangeRequest(oidc.TokenExchangeAccessTokenType))
		if err == nil {
			t.Fatal("must fail without the generator")
		}
		if res.Error == nil || res.Error.Error != "invalid_request" {
			t.Fatalf("error = %v, want invalid_request", res.Error)
		}
		_ = tokens
	})

	t.Run("rejects a subject token without the openid scope", func(t *testing.T) {
		h, _, tokens := newIDTokenExchangeHarness(t, true)
		timeFunc = func() time.Time { return time.Unix(1, 0) }
		t.Cleanup(func() { timeFunc = time.Now })

		st := activeOpenIDSubjectToken()
		st.Metadata.Scope = "profile email" // openid stripped
		tokens.EXPECT().GetByValue(gomock.Any(), "http://127.0.0.1:8080", idTokenExchangeSubjectValue).Return(st, nil)

		res, err := h.handle(context.Background(), &clientv1.Client{
			ClientId:   "s6BhdRkqt3",
			GrantTypes: []string{oidc.GrantTypeTokenExchange},
		}, idTokenExchangeRequest(oidc.TokenExchangeAccessTokenType))
		if err == nil {
			t.Fatal("must fail without openid on the subject token")
		}
		if res.Error == nil || res.Error.Error != "invalid_scope" {
			t.Fatalf("error = %v, want invalid_scope", res.Error)
		}
	})

	t.Run("rejects a non-access subject_token_type", func(t *testing.T) {
		h, _, _ := newIDTokenExchangeHarness(t, true)

		res, err := h.handle(context.Background(), &clientv1.Client{
			ClientId:   "s6BhdRkqt3",
			GrantTypes: []string{oidc.GrantTypeTokenExchange},
		}, idTokenExchangeRequest(oidc.TokenExchangeRefreshTokenType))
		if err == nil {
			t.Fatal("must reject a refresh_token subject_token_type")
		}
		if res.Error == nil || res.Error.Error != "invalid_request" {
			t.Fatalf("error = %v, want invalid_request", res.Error)
		}
	})

	t.Run("rejects an unknown subject token", func(t *testing.T) {
		h, _, tokens := newIDTokenExchangeHarness(t, true)
		timeFunc = func() time.Time { return time.Unix(1, 0) }
		t.Cleanup(func() { timeFunc = time.Now })

		tokens.EXPECT().GetByValue(gomock.Any(), "http://127.0.0.1:8080", idTokenExchangeSubjectValue).
			Return(nil, storage.ErrNotFound)

		res, err := h.handle(context.Background(), &clientv1.Client{
			ClientId:   "s6BhdRkqt3",
			GrantTypes: []string{oidc.GrantTypeTokenExchange},
		}, idTokenExchangeRequest(oidc.TokenExchangeAccessTokenType))
		if err == nil {
			t.Fatal("must reject an unknown subject token")
		}
		if res.Error == nil || res.Error.Error != "invalid_request" {
			t.Fatalf("error = %v, want invalid_request", res.Error)
		}
	})

	t.Run("rejects an actor_token", func(t *testing.T) {
		h, _, tokens := newIDTokenExchangeHarness(t, true)
		timeFunc = func() time.Time { return time.Unix(1, 0) }
		t.Cleanup(func() { timeFunc = time.Now })

		tokens.EXPECT().GetByValue(gomock.Any(), "http://127.0.0.1:8080", idTokenExchangeSubjectValue).
			Return(activeOpenIDSubjectToken(), nil)

		req := idTokenExchangeRequest(oidc.TokenExchangeAccessTokenType)
		req.GetTokenExchange().ActorToken = new("some-actor-token")
		res, err := h.handle(context.Background(), &clientv1.Client{
			ClientId:   "s6BhdRkqt3",
			GrantTypes: []string{oidc.GrantTypeTokenExchange},
		}, req)
		if err == nil {
			t.Fatal("must reject an actor_token")
		}
		if res.Error == nil || res.Error.Error != "invalid_request" {
			t.Fatalf("error = %v, want invalid_request", res.Error)
		}
	})

	t.Run("rejects a DPoP proof-key swap", func(t *testing.T) {
		h, _, tokens := newIDTokenExchangeHarness(t, true)
		timeFunc = func() time.Time { return time.Unix(1, 0) }
		t.Cleanup(func() { timeFunc = time.Now })

		st := activeOpenIDSubjectToken()
		st.Confirmation = &tokenv1.TokenConfirmation{Jkt: "bound-jkt"}
		tokens.EXPECT().GetByValue(gomock.Any(), "http://127.0.0.1:8080", idTokenExchangeSubjectValue).Return(st, nil)

		req := idTokenExchangeRequest(oidc.TokenExchangeAccessTokenType)
		req.TokenConfirmation = &tokenv1.TokenConfirmation{Jkt: "attacker-jkt"}
		res, err := h.handle(context.Background(), &clientv1.Client{
			ClientId:   "s6BhdRkqt3",
			GrantTypes: []string{oidc.GrantTypeTokenExchange},
		}, req)
		if err == nil {
			t.Fatal("must reject a proof-key swap")
		}
		if res.Error == nil || res.Error.Error != "invalid_grant" {
			t.Fatalf("error = %v, want invalid_grant", res.Error)
		}
	})

	t.Run("rejects an escalated scope", func(t *testing.T) {
		h, _, tokens := newIDTokenExchangeHarness(t, true)
		timeFunc = func() time.Time { return time.Unix(1, 0) }
		t.Cleanup(func() { timeFunc = time.Now })

		tokens.EXPECT().GetByValue(gomock.Any(), "http://127.0.0.1:8080", idTokenExchangeSubjectValue).
			Return(activeOpenIDSubjectToken(), nil)

		req := idTokenExchangeRequest(oidc.TokenExchangeAccessTokenType)
		req.Scope = new("openid admin")
		res, err := h.handle(context.Background(), &clientv1.Client{
			ClientId:   "s6BhdRkqt3",
			GrantTypes: []string{oidc.GrantTypeTokenExchange},
		}, req)
		if err == nil {
			t.Fatal("must reject an escalated scope")
		}
		if res.Error == nil || res.Error.Error != "invalid_scope" {
			t.Fatalf("error = %v, want invalid_scope", res.Error)
		}
	})

	t.Run("rejects an audience parameter", func(t *testing.T) {
		h, _, tokens := newIDTokenExchangeHarness(t, true)
		timeFunc = func() time.Time { return time.Unix(1, 0) }
		t.Cleanup(func() { timeFunc = time.Now })

		tokens.EXPECT().GetByValue(gomock.Any(), "http://127.0.0.1:8080", idTokenExchangeSubjectValue).
			Return(activeOpenIDSubjectToken(), nil)

		req := idTokenExchangeRequest(oidc.TokenExchangeAccessTokenType)
		req.Audience = new("https://rs.example/api")
		res, err := h.handle(context.Background(), &clientv1.Client{
			ClientId:   "s6BhdRkqt3",
			GrantTypes: []string{oidc.GrantTypeTokenExchange},
		}, req)
		if err == nil {
			t.Fatal("must reject an audience parameter")
		}
		if res.Error == nil || res.Error.Error != "invalid_request" {
			t.Fatalf("error = %v, want invalid_request", res.Error)
		}
	})

	t.Run("rejects authorization_details", func(t *testing.T) {
		h, _, tokens := newIDTokenExchangeHarness(t, true)
		timeFunc = func() time.Time { return time.Unix(1, 0) }
		t.Cleanup(func() { timeFunc = time.Now })

		tokens.EXPECT().GetByValue(gomock.Any(), "http://127.0.0.1:8080", idTokenExchangeSubjectValue).
			Return(activeOpenIDSubjectToken(), nil)

		req := idTokenExchangeRequest(oidc.TokenExchangeAccessTokenType)
		req.AuthorizationDetails = []*tokenv1.AuthorizationDetail{
			{Type: "mcp_tools", Locations: []string{"http://127.0.0.1:8085"}, Actions: []string{"timestamp:read"}},
		}
		res, err := h.handle(context.Background(), &clientv1.Client{
			ClientId:   "s6BhdRkqt3",
			GrantTypes: []string{oidc.GrantTypeTokenExchange},
		}, req)
		if err == nil {
			t.Fatal("must reject authorization_details")
		}
		if res.Error == nil || res.Error.Error != "invalid_authorization_details" {
			t.Fatalf("error = %v, want invalid_authorization_details", res.Error)
		}
	})

	t.Run("rejects an expired subject token", func(t *testing.T) {
		h, _, tokens := newIDTokenExchangeHarness(t, true)
		timeFunc = func() time.Time { return time.Unix(5000, 0) }
		t.Cleanup(func() { timeFunc = time.Now })

		tokens.EXPECT().GetByValue(gomock.Any(), "http://127.0.0.1:8080", idTokenExchangeSubjectValue).
			Return(activeOpenIDSubjectToken(), nil)

		res, err := h.handle(context.Background(), &clientv1.Client{
			ClientId:   "s6BhdRkqt3",
			GrantTypes: []string{oidc.GrantTypeTokenExchange},
		}, idTokenExchangeRequest(oidc.TokenExchangeAccessTokenType))
		if err == nil {
			t.Fatal("must reject an expired subject token")
		}
		if res.Error == nil || res.Error.Error != "invalid_request" {
			t.Fatalf("error = %v, want invalid_request", res.Error)
		}
	})
}
