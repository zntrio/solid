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
	"errors"
	"fmt"
	"strings"
	"time"

	clientv1 "zntr.io/solid/api/oidc/client/v1"
	flowv1 "zntr.io/solid/api/oidc/flow/v1"
	tokenv1 "zntr.io/solid/api/oidc/token/v1"
	"zntr.io/solid/oidc"
	"zntr.io/solid/sdk/random"
	"zntr.io/solid/sdk/rfcerrors"
	"zntr.io/solid/sdk/types"
	"zntr.io/solid/server/storage"
)

// idTokenExchangeLifetime is the lifetime of an ID Token minted through
// token exchange (RFC 8693 section 2.1 l.385: short-lived by nature — the
// STS-side consumer verifies and redeems it immediately; machine-to-machine
// minting keeps the replay window tight).
const idTokenExchangeLifetime = 5 * time.Minute

// tokenExchangeIDToken handles Token Exchange requests with
// requested_token_type=urn:ietf:params:oauth:token-type:id_token
// (RFC 8693 section 3 / OpenID.Core section 2): the IdP mints one of its
// own id+jwt ID Tokens for the requesting client, machine-to-machine —
// no browser session, no nonce (OIDC Core section 2 nonce OPTIONAL).
//
// Policy settled with this profile: the subject token MUST carry the
// openid scope (an id_token asserts an authenticated OpenID subject) and
// the audience is the requesting client_id (OIDC Core section 2: aud of
// an id_token is the client_id). The minted token is NOT persisted in
// token storage — same posture as the D-12.1 code-flow id_token: a
// one-shot authentication assertion, nothing server-side consumes it,
// and keeping it out of the store guarantees introspection can never
// surface its disclosures.
//
//nolint:gocyclo,funlen // linear RFC-ordered validation chain; each guard is a protocol requirement
func (h *tokenExchangeGrantHandler) tokenExchangeIDToken(ctx context.Context, client *clientv1.Client, req *flowv1.TokenRequest, res *flowv1.TokenResponse) error {
	// Check parameters
	if res == nil {
		return fmt.Errorf("unable to process with nil result")
	}
	if client == nil {
		res.Error = rfcerrors.ServerError().Build()
		return fmt.Errorf("unable to process with nil client")
	}
	if req == nil {
		res.Error = rfcerrors.ServerError().Build()
		return fmt.Errorf("unable to process with nil request")
	}
	grant := req.GetTokenExchange()
	if grant == nil {
		res.Error = rfcerrors.ServerError().Build()
		return fmt.Errorf("unable to process with nil grant")
	}

	// The ID-token generator is the D-12.1 opt-in surface; fail closed
	// when unwired (the assembly decides the serialization format and
	// the selectively disclosable claims, never this handler).
	if h.idTokenGen == nil {
		res.Error = rfcerrors.InvalidRequest().Build()
		return fmt.Errorf("ID-token issuance is not configured on this authorization server")
	}

	// Only this AS's own access tokens carry the authorization context an
	// id_token mints from (subject, openid scope, login event). The
	// ID-JAG subject types (refresh_token) address the cross-domain
	// slice; here the subject_token_type MUST be access_token.
	if grant.SubjectTokenType != oidc.TokenExchangeAccessTokenType {
		res.Error = rfcerrors.InvalidRequest().Build()
		return fmt.Errorf("subject_token_type '%s' is not supported for ID-token issuance", grant.SubjectTokenType)
	}

	// Check given token
	st, err := h.tokens.GetByValue(ctx, req.Issuer, grant.SubjectToken)
	if err != nil {
		if !errors.Is(err, storage.ErrNotFound) {
			res.Error = rfcerrors.ServerError().Build()
		} else {
			res.Error = rfcerrors.InvalidRequest().Build()
		}
		return fmt.Errorf("unable to retrieve subject token from storage: %w", err)
	}

	// Check token state
	if st.Status != tokenv1.TokenStatus_TOKEN_STATUS_ACTIVE {
		res.Error = rfcerrors.InvalidRequest().Build()
		return fmt.Errorf("subject_token is not active")
	}
	if st.TokenType != tokenv1.TokenType_TOKEN_TYPE_ACCESS_TOKEN {
		res.Error = rfcerrors.InvalidRequest().Build()
		return fmt.Errorf("subject_token is not an access token")
	}
	if st.Metadata == nil {
		res.Error = rfcerrors.ServerError().Build()
		return fmt.Errorf("token doesn't have metadata")
	}

	// If expired
	if st.Metadata.ExpiresAt < uint64(timeFunc().Unix()) { //nolint:gosec // unix time is non-negative
		res.Error = rfcerrors.InvalidRequest().Build()
		return fmt.Errorf("subject_token is expired")
	}

	// An id_token asserts an authenticated OpenID subject: the subject
	// token MUST carry the openid scope. A subject token without it
	// never authenticated the end-user as an OpenID subject — minting an
	// identity assertion from it would launder a non-OpenID grant into an
	// authentication statement.
	if !types.StringArray(strings.Fields(st.Metadata.Scope)).Contains(oidc.ScopeOpenID) {
		res.Error = rfcerrors.InvalidScope().Build()
		return fmt.Errorf("subject_token does not carry the openid scope")
	}

	// RFC 8693 section 2.2.2 / section 5: an actor_token would mint a
	// delegated-identity id_token (sub == subject, act == the actor) —
	// that is the impersonation/delegation semantics of an ACCESS token,
	// not of an authentication assertion. Rejected: an id_token issued
	// through exchange asserts the subject's authentication, and OIDC
	// Core has no delegation semantics on ID Tokens.
	if grant.ActorToken != nil && *grant.ActorToken != "" {
		res.Error = rfcerrors.InvalidRequest().Build()
		return fmt.Errorf("actor_token is not supported for ID-token issuance")
	}

	// DPoP confirmation binding (RFC 9449 section 8): when the subject
	// token is key-bound, the proof presented with this exchange MUST be
	// made with the same key — no proof-key swap during exchange.
	if st.Confirmation != nil && st.Confirmation.Jkt != "" {
		if req.TokenConfirmation == nil || !types.SecureCompareString(st.Confirmation.Jkt, req.TokenConfirmation.Jkt) {
			res.Error = rfcerrors.InvalidGrant().Build()
			return fmt.Errorf("token confirmation does not match subject token")
		}
	}

	// Scope narrowing: the requested scope MUST NOT exceed the subject
	// token scope (RFC 8693 section 5), and openid is REQUIRED in the
	// granted set of the minted token — it stays when narrowing omits
	// it: the mint keeps subject-scope (the default), never a narrowed
	// set, because an id_token's scope claim mirrors the subject token's
	// authorization context, not a caller-chosen subset.
	scope := st.Metadata.Scope
	if req.Scope != nil && *req.Scope != "" {
		subject := types.StringArray(strings.Fields(st.Metadata.Scope))
		for sc := range strings.FieldsSeq(*req.Scope) {
			if !subject.Contains(sc) {
				res.Error = rfcerrors.InvalidScope().Build()
				return fmt.Errorf("requested scope '%s' exceeds subject token scope", *req.Scope)
			}
		}
	}

	// Audience: an id_token minted through exchange addresses the
	// requesting client (OIDC Core section 2: aud is the client_id) —
	// never a caller-supplied resource/audience value, which addresses
	// access tokens (RFC 8707).
	if req.Audience != nil && *req.Audience != "" {
		res.Error = rfcerrors.InvalidRequest().Build()
		return fmt.Errorf("audience is not supported for ID-token issuance (aud is the requesting client_id)")
	}

	// RFC 9396 section 6: authorization_details are consent-bound access
	// semantics — an ID Token carries no authorization details. Rejected
	// rather than silently dropped.
	if len(req.AuthorizationDetails) > 0 {
		res.Error = rfcerrors.InvalidAuthorizationDetails().Build()
		return fmt.Errorf("authorization_details are not supported for ID-token issuance")
	}

	// Assemble the ID Token spec (D-12.1 shape: the same generator the
	// code flow uses; pairwise subject preserved from the subject token;
	// no nonce — this mint is not bound to a browser session).
	now := timeFunc()
	idt := &tokenv1.Token{
		TokenType: tokenv1.TokenType_TOKEN_TYPE_ID_TOKEN,
		TokenId:   random.String(jtiLength),
		Metadata: &tokenv1.TokenMeta{
			Issuer:   st.Metadata.Issuer,
			Subject:  st.Metadata.Subject,
			ClientId: client.ClientId,
			// Grant-family linkage inherited (RFC 9700 section 4.14.2):
			// revoking the source grant family must reach this mint's
			// lineage too.
			GrantId:   st.Metadata.GrantId,
			IssuedAt:  uint64(now.Unix()),                              //nolint:gosec // unix time is non-negative
			NotBefore: uint64(now.Unix()),                              //nolint:gosec // unix time is non-negative
			ExpiresAt: uint64(now.Add(idTokenExchangeLifetime).Unix()), //nolint:gosec // unix time is non-negative
			Scope:     scope,
			// OIDC Core section 2: aud of an id_token is the client_id.
			Audience: client.ClientId,
			// RFC 9470 section 6: preserve the login authentication
			// event from the subject token — the assertion inherits the
			// authentication context it vouches for.
			Acr:      st.Metadata.Acr,
			AuthTime: st.Metadata.AuthTime,
		},
		Status: tokenv1.TokenStatus_TOKEN_STATUS_ACTIVE,
	}

	// Generate the id_token value (format-agnostic: JWT/CWT decided by
	// the wired generator).
	v, err := h.idTokenGen.Generate(ctx, idt)
	if err != nil {
		res.Error = rfcerrors.ServerError().Build()
		return fmt.Errorf("unable to generate the id token: %w", err)
	}
	if v == "" {
		res.Error = rfcerrors.ServerError().Build()
		return fmt.Errorf("idTokenGenerator generated an empty value")
	}
	idt.Value = v

	// RFC 8693 section 2.2.1 response: a non-access-token rides the
	// access_token parameter with issued_token_type=id_token; token_type
	// is N_A (rendered by the presentation layer).
	res.Issuer = st.Metadata.Issuer
	res.AccessToken = idt
	idTokenType := oidc.TokenExchangeIDTokenType
	res.IssuedTokenType = &idTokenType

	// RFC 8693 section 2.2.1: scope MUST be included when different from
	// the requested scope; the minted token keeps the subject scope.
	if req.Scope != nil && *req.Scope != "" && *req.Scope != scope {
		res.Scope = new(scope)
	}

	// No error
	return nil
}
