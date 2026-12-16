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

	sdktoken "zntr.io/solid/sdk/token"
	"zntr.io/solid/server/services"
	"zntr.io/solid/server/services/token"
	"zntr.io/solid/server/storage"
	"zntr.io/solid/server/storage/inmemory"
)

// newAllGrantsService assembles the integration-test token service with
// every grant registered over the shared Deps — the test-fixture analogue
// of the reference assemblies. It fails the test on construction errors.
func newAllGrantsService(t testing.TB, deps *token.Deps) services.Token {

	svc, err := token.New(deps,
		token.AuthorizationCodeGrant(deps),
		token.RefreshTokenGrant(deps),
		token.ClientCredentialsGrant(deps),
		token.DeviceCodeGrant(deps),
		token.TokenExchangeGrant(deps),
		token.JWTBearerGrant(deps),
		token.CIBAGrant(deps),
	)
	if err != nil {
		t.Fatalf("unable to assemble token service: %v", err)
	}
	return svc
}

// fullDeps is the complete wiring the integration harness uses: every
// session store and resource registry the grants declare.
func fullDeps(accessTokenGen, refreshTokenGen sdktoken.Generator, clients storage.ClientReader, authorizationCodeSessions storage.AuthorizationCodeSession, deviceCodeSessions storage.DeviceCodeSession, backchannelSessions storage.BackchannelAuthenticationSession, tokens storage.Token, resources storage.ResourceReader) *token.Deps {
	return &token.Deps{
		AccessTokenGen:            accessTokenGen,
		RefreshTokenGen:           refreshTokenGen,
		Clients:                   clients,
		Tokens:                    tokens,
		Resources:                 resources,
		AuthorizationCodeSessions: authorizationCodeSessions,
		DeviceCodeSessions:        deviceCodeSessions,
		BackchannelSessions:       backchannelSessions,
		UserCodeAttempts:          inmemory.UserCodeAttempts(),
	}
}
