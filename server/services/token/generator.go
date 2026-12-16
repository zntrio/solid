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
	"fmt"
	"reflect"
	"time"

	clientv1 "zntr.io/solid/api/oidc/client/v1"
	tokenv1 "zntr.io/solid/api/oidc/token/v1"
	random "zntr.io/solid/sdk/random"
	sdktoken "zntr.io/solid/sdk/token"
	"zntr.io/solid/server/storage"
)

const (
	// jtiLength of 16 base62 characters carries ~95 bits of entropy
	// (RFC 9700 section 4.12.2 recommends at least 64 bits of entropy for
	// token identifiers).
	jtiLength = 16
)

var timeFunc = time.Now

// newGrantID mints a unique identifier for an authorization grant family.
func newGrantID() string {
	return random.String(16)
}

// mintAccessToken builds, generates and persists an access token from the
// given generator and token store (grant handlers close over their own
// copies of these core deps).
func mintAccessToken(ctx context.Context, accessTokenGen sdktoken.Generator, tokens storage.Token, client *clientv1.Client, meta *tokenv1.TokenMeta, cnf *tokenv1.TokenConfirmation) (*tokenv1.Token, error) {
	var err error

	// Create access token spec
	now := timeFunc()
	at := &tokenv1.Token{
		TokenType: tokenv1.TokenType_TOKEN_TYPE_ACCESS_TOKEN,
		TokenId:   random.String(jtiLength),
		Metadata: &tokenv1.TokenMeta{
			Issuer:    meta.Issuer,
			Subject:   meta.Subject,
			ClientId:  client.ClientId,
			IssuedAt:  uint64(now.Unix()),                    //nolint:gosec // unix time is non-negative
			NotBefore: uint64(now.Unix() + 1),                //nolint:gosec // unix time is non-negative
			ExpiresAt: uint64(now.Add(1 * time.Hour).Unix()), //nolint:gosec // unix time is non-negative
			Scope:     meta.Scope,
			Audience:  meta.Audience,
			GrantId:   meta.GrantId,
			// RFC 9396 section 9: the granted authorization details ride
			// the token metadata into access-token claims and
			// introspection responses.
			AuthorizationDetails: meta.AuthorizationDetails,
			// RFC 9470 section 6: the authentication event of the login rides the
			// token metadata into access-token claims and introspection responses.
			Acr:      meta.Acr,
			AuthTime: meta.AuthTime,
		},
		Confirmation: cnf,
		Status:       tokenv1.TokenStatus_TOKEN_STATUS_ACTIVE,
	}

	// Generate an access token
	at.Value, err = accessTokenGen.Generate(ctx, at)
	if err != nil {
		return nil, fmt.Errorf("unable to generate an accessToken: %w", err)
	}

	// Check generator value
	if at.Value == "" {
		return nil, fmt.Errorf("accessTokenGenerator generated an empty value")
	}

	// Store the token spec
	if err := tokens.Create(ctx, meta.Issuer, at); err != nil {
		return nil, fmt.Errorf("unable to register access token spec in token storage: %w", err)
	}

	// No error
	return at, nil
}

func mintRefreshToken(ctx context.Context, refreshTokenGen sdktoken.Generator, tokens storage.Token, client *clientv1.Client, meta *tokenv1.TokenMeta, cnf *tokenv1.TokenConfirmation, expiresBy uint64) (*tokenv1.Token, error) {
	var err error

	// Create access token spec
	now := timeFunc()
	expires := uint64(now.AddDate(0, 0, 7).Unix()) //nolint:gosec // unix time is non-negative
	if expiresBy != 0 {
		expires = min(expires, expiresBy)
	}
	at := &tokenv1.Token{
		TokenType: tokenv1.TokenType_TOKEN_TYPE_REFRESH_TOKEN,
		TokenId:   random.String(jtiLength),
		Metadata: &tokenv1.TokenMeta{
			Issuer:    meta.Issuer,
			Subject:   meta.Subject,
			ClientId:  client.ClientId,
			IssuedAt:  uint64(now.Unix()),     //nolint:gosec // unix time is non-negative
			NotBefore: uint64(now.Unix() + 1), //nolint:gosec // unix time is non-negative
			ExpiresAt: expires,
			Scope:     meta.Scope,
			Audience:  meta.Audience,
			GrantId:   meta.GrantId,
			// RFC 9396 section 9: authorization details survive refresh
			// token rotation so narrowed families stay narrowed.
			AuthorizationDetails: meta.AuthorizationDetails,
			// RFC 9470 section 6: the authentication event of the login rides the
			// token metadata into access-token claims and introspection responses.
			Acr:      meta.Acr,
			AuthTime: meta.AuthTime,
		},
		Confirmation: cnf,
		Status:       tokenv1.TokenStatus_TOKEN_STATUS_ACTIVE,
	}

	// Generate an access token
	at.Value, err = refreshTokenGen.Generate(ctx, at)
	if err != nil {
		return nil, fmt.Errorf("unable to generate an refresh token: %w", err)
	}

	// Check generator value
	if at.Value == "" {
		return nil, fmt.Errorf("refreshTokenGenerator generated an empty value")
	}

	// Store the token spec
	if err := tokens.Create(ctx, meta.Issuer, at); err != nil {
		return nil, fmt.Errorf("unable to register refresh token spec in token storage: %w", err)
	}
	// No error
	return at, nil
}

// isNil reports whether a dependency value is nil, including the typed-nil
// interface trap (non-nil interface holding a nil concrete pointer).
func isNil(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() { //nolint:exhaustive // only nilable kinds matter; the rest cannot be nil
	case reflect.Pointer, reflect.Func, reflect.Map, reflect.Slice, reflect.Chan, reflect.Interface:
		return rv.IsNil()
	default:
		return false
	}
}
