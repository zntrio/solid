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
	"net/url"
	"strings"

	clientv1 "zntr.io/solid/api/oidc/client/v1"
	flowv1 "zntr.io/solid/api/oidc/flow/v1"
	tokenv1 "zntr.io/solid/api/oidc/token/v1"
	"zntr.io/solid/oidc"
	"zntr.io/solid/sdk/rfcerrors"
	sdktoken "zntr.io/solid/sdk/token"
	"zntr.io/solid/sdk/types"
	"zntr.io/solid/server/storage"
)

// ClientCredentialsGrant builds the RFC 6749 section 4.4 client-credentials
// grant handler from the shared Deps. It reads only its own dependency
// subset — the resource registry, the access-token generator and the token
// store — and validates them at construction so a miswired assembly fails
// fast.
func ClientCredentialsGrant(deps *Deps) Grant {
	return Grant{
		GrantType: oidc.GrantTypeClientCredentials,
		Validate: func() error {
			var missing []string
			if isNil(deps.Resources) {
				missing = append(missing, "Resources")
			}
			if isNil(deps.AccessTokenGen) {
				missing = append(missing, "AccessTokenGen")
			}
			if isNil(deps.Tokens) {
				missing = append(missing, "Tokens")
			}
			if len(missing) > 0 {
				return fmt.Errorf("missing dependencies: %v", missing)
			}
			return nil
		},
		Handle: func(ctx context.Context, client *clientv1.Client, req *flowv1.TokenRequest) (*flowv1.TokenResponse, error) {
			return clientCredentialsGrantHandler{
				resources:      deps.Resources,
				accessTokenGen: deps.AccessTokenGen,
				tokens:         deps.Tokens,
			}.handle(ctx, client, req)
		},
	}
}

// clientCredentialsGrantHandler closes over only the client_credentials
// grant's deps.
type clientCredentialsGrantHandler struct {
	resources      storage.ResourceReader
	accessTokenGen sdktoken.Generator
	tokens         storage.Token
}

//nolint:gocyclo,funlen // linear RFC-ordered validation chain; each guard is a protocol requirement
func (h clientCredentialsGrantHandler) handle(ctx context.Context, client *clientv1.Client, req *flowv1.TokenRequest) (*flowv1.TokenResponse, error) {
	res := &flowv1.TokenResponse{}
	grant := req.GetClientCredentials()

	// Check parameters
	if client == nil {
		res.Error = rfcerrors.ServerError().Build()
		return res, fmt.Errorf("unable to process with nil client")
	}
	if req == nil {
		res.Error = rfcerrors.ServerError().Build()
		return res, fmt.Errorf("unable to process with nil request")
	}
	if grant == nil {
		res.Error = rfcerrors.ServerError().Build()
		return res, fmt.Errorf("unable to process with nil grant")
	}

	// Sender-constrained token policy (RFC 10027 section 6.1.12 for DPoP,
	// RFC 8705 section 3 for certificate bindings).
	if errBind := enforceSenderBinding(res, client, req); errBind != nil {
		return res, errBind
	}

	// Check issuer syntax (RFC 6749 section 5.2: malformed client input is
	// an invalid_request, not a server fault).
	if req.Issuer == "" {
		res.Error = rfcerrors.InvalidRequest().Build()
		return res, fmt.Errorf("issuer must not be blank")
	}

	// Enforce issuer to be a valid URI
	_, err := url.ParseRequestURI(req.Issuer)
	if err != nil {
		res.Error = rfcerrors.InvalidRequest().Build()
		return res, fmt.Errorf("issuer must be a valid url: %w", err)
	}

	// Ensure client type: only credentialed machine-to-machine clients may
	// use the client_credentials grant.
	switch client.ClientType {
	case clientv1.ClientType_CLIENT_TYPE_CONFIDENTIAL, clientv1.ClientType_CLIENT_TYPE_CREDENTIALED:
		// Valid
	case clientv1.ClientType_CLIENT_TYPE_UNSPECIFIED, clientv1.ClientType_CLIENT_TYPE_PUBLIC:
		res.Error = rfcerrors.InvalidClient().Build()
		return res, fmt.Errorf("client must be credentialed or confidential to use client_credential grant type")
	default:
		res.Error = rfcerrors.InvalidClient().Build()
		return res, fmt.Errorf("client must be credentialed or confidential to use client_credential grant type")
	}

	// RFC 9396: authorization_details are bound to end-user consent, which
	// the client_credentials grant has none of. Fail closed rather than
	// minting details without a consent authority.
	if len(req.AuthorizationDetails) > 0 {
		res.Error = rfcerrors.InvalidAuthorizationDetails().Build()
		return res, fmt.Errorf("authorization_details is not supported for this grant type")
	}

	// Validate client capabilities (RFC 6749 section 5.2:
	// unauthorized_client).
	if !types.StringArray(client.GrantTypes).Contains(oidc.GrantTypeClientCredentials) {
		res.Error = rfcerrors.UnauthorizedClient().Build()
		return res, fmt.Errorf("client is not authorized to use grant type '%s'", oidc.GrantTypeClientCredentials)
	}

	// RFC 8707 section 2.2 (solid stronger posture): a resource parameter
	// on a token request MUST be registered and singular — the RFC
	// "encourages" a single resource; a multi-audience token is not
	// offered here.
	if len(req.Resource) > 0 {
		if len(req.Resource) > 1 {
			res.Error = rfcerrors.InvalidTarget().Build()
			return res, fmt.Errorf("multiple resource indicators are not supported (RFC 8707 section 3)")
		}
		if _, errRes := h.resources.GetByURI(ctx, req.Resource[0]); errRes != nil {
			if errors.Is(errRes, storage.ErrNotFound) {
				res.Error = rfcerrors.InvalidTarget().Build()
				return res, fmt.Errorf("unknown resource indicator '%s'", req.Resource[0])
			}
			res.Error = rfcerrors.ServerError().Build()
			return res, fmt.Errorf("unable to validate resource indicator '%s': %w", req.Resource[0], errRes)
		}
	}

	// RFC 8707 section 2.2: the audience parameter MUST be validated
	// against the resource registry — an attacker-controlled string never
	// lands verbatim in the aud claim of the minted token.
	if len(req.Resource) == 0 && req.Audience != nil && *req.Audience != "" {
		if _, errAud := h.resources.GetByURI(ctx, *req.Audience); errAud != nil {
			if errors.Is(errAud, storage.ErrNotFound) {
				res.Error = rfcerrors.InvalidTarget().Build()
				return res, fmt.Errorf("unknown audience '%s'", *req.Audience)
			}
			res.Error = rfcerrors.ServerError().Build()
			return res, fmt.Errorf("unable to validate audience '%s': %w", *req.Audience, errAud)
		}
	}

	// RFC 6749 section 3.3 / F.1.1 (solid stronger posture): a requested
	// scope MUST stay within the client-registered scope — the AS never
	// grants scope beyond the client's entitlement. An open-ended
	// registration (no registered scope) is unrestricted.
	if req.Scope != nil && *req.Scope != "" && client.Scope != nil && *client.Scope != "" {
		registered := types.StringArray(strings.Fields(*client.Scope))
		for sc := range strings.FieldsSeq(*req.Scope) {
			if !registered.Contains(sc) {
				res.Error = rfcerrors.InvalidScope().Build()
				return res, fmt.Errorf("requested scope '%s' exceeds client registered scope", sc)
			}
		}
	}

	// Prepare token: with client_credentials the client is the resource
	// owner, so it is also the token subject (RFC 9068 section 4; the
	// client identifier is the subject claim).
	tokenMeta := &tokenv1.TokenMeta{
		Issuer:  req.Issuer,
		Subject: client.ClientId,
		GrantId: newGrantID(),
	}
	if req.Scope != nil {
		tokenMeta.Scope = *req.Scope
	}
	// RFC 8707 section 2: the validated resource indicator is the minted
	// audience; the bare audience parameter only applies when no
	// resource was requested.
	if len(req.Resource) > 0 {
		tokenMeta.Audience = req.Resource[0]
	} else if req.Audience != nil {
		tokenMeta.Audience = *req.Audience
	}

	// Generate access token
	at, err := mintAccessToken(ctx, h.accessTokenGen, h.tokens, client, tokenMeta, req.TokenConfirmation)
	if err != nil {
		res.Error = rfcerrors.ServerError().Build()
		return res, fmt.Errorf("unable to generate access token: %w", err)
	}

	// Assign response
	res.AccessToken = at

	// No error
	return res, nil
}
