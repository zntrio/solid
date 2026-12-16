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

package features

import (
	"fmt"

	"zntr.io/solid/sdk/idjag"
	sdktoken "zntr.io/solid/sdk/token"
	"zntr.io/solid/server/assembly"
	"zntr.io/solid/server/services"
	"zntr.io/solid/server/services/token"
	"zntr.io/solid/server/storage"
)

// TokenService materializes the token service from a validated assembly
// Configuration: every enabled grant feature becomes a registered grant
// handler; grants that are not enabled answer unsupported_grant_type. The
// Configuration's dependency values are cast to their storage/sdk interface
// types — the With* options guarantee the shapes.
func TokenService(cfg *assembly.Configuration) (services.Token, error) {
	if cfg == nil {
		return nil, fmt.Errorf("features: nil configuration")
	}

	deps := &token.Deps{
		AccessTokenGen:  cast[sdktoken.Generator](cfg, assembly.DepAccessTokens),
		RefreshTokenGen: cast[sdktoken.Generator](cfg, assembly.DepRefreshTokens),
		Clients:         cast[storage.ClientReader](cfg, assembly.DepClients),
		Tokens:          cast[storage.Token](cfg, assembly.DepTokens),
		Resources:       cast[storage.ResourceReader](cfg, assembly.DepResources),

		AuthorizationCodeSessions: castOrNil[storage.AuthorizationCodeSession](cfg, assembly.DepAuthorizationCodeSessions),
		DeviceCodeSessions:        castOrNil[storage.DeviceCodeSession](cfg, assembly.DepDeviceCodeSessions),
		BackchannelSessions:       castOrNil[storage.BackchannelAuthenticationSession](cfg, assembly.DepBackchannelSessions),
		UserCodeAttempts:          castOrNil[storage.UserCodeAttempts](cfg, assembly.DepUserCodeAttempts),

		DelegationPolicy:      castOrNil[token.DelegationPolicy](cfg, assembly.DepDelegationPolicy),
		IDJAGVerifier:         castOrNil[idjag.Verifier](cfg, assembly.DepIDJAGVerifier),
		IDJAGSigner:           castOrNil[idjag.Signer](cfg, assembly.DepIDJAGSigner),
		IDJAGAudienceResolver: castOrNil[token.IDJAGAudienceResolver](cfg, assembly.DepIDJAGAudienceResolver),
		IDJAGSubjectResolver:  castOrNil[token.IDJAGSubjectResolver](cfg, assembly.DepIDJAGSubjectResolver),
		IDTokenGen:            castOrNil[sdktoken.Generator](cfg, assembly.DepIDTokenGen),
	}

	// Register exactly the enabled grant features.
	var grants []token.Grant
	for _, f := range cfg.Features() {
		switch f.ID() {
		case "authorization_code":
			grants = append(grants, token.AuthorizationCodeGrant(deps))
		case "refresh_token":
			grants = append(grants, token.RefreshTokenGrant(deps))
		case "client_credentials":
			grants = append(grants, token.ClientCredentialsGrant(deps))
		case "device_code":
			grants = append(grants, token.DeviceCodeGrant(deps))
		case "token_exchange":
			grants = append(grants, token.TokenExchangeGrant(deps))
		case "jwt_bearer":
			grants = append(grants, token.JWTBearerGrant(deps))
		case "ciba":
			grants = append(grants, token.CIBAGrant(deps))
		}
	}

	return token.New(deps, grants...)
}

// cast retrieves a required dependency and casts it to T. A missing value
// is a materialization error (valid Configurations hold it: the feature
// manifest declared it and Build() validated it).
func cast[T any](cfg *assembly.Configuration, key assembly.DepKey) T {
	v, ok := cfg.Dep(key)
	if !ok || v == nil {
		panic(fmt.Sprintf("features: required dependency %v missing from configuration", key))
	}
	return v.(T)
}

// castOrNil retrieves an optional dependency and casts it to T, returning
// the zero value when absent.
func castOrNil[T any](cfg *assembly.Configuration, key assembly.DepKey) T {
	v, ok := cfg.Dep(key)
	if !ok || v == nil {
		var zero T
		return zero
	}
	return v.(T)
}
