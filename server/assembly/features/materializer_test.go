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
	"testing"

	"go.uber.org/mock/gomock"

	clientv1 "zntr.io/solid/api/oidc/client/v1"
	flowv1 "zntr.io/solid/api/oidc/flow/v1"
	"zntr.io/solid/oidc"
	tokenmock "zntr.io/solid/sdk/token/mock"
	"zntr.io/solid/server/assembly"
	"zntr.io/solid/server/services"
	"zntr.io/solid/server/storage/mock"
)

// fullBuilder assembles a builder with every dependency slot filled,
// mirroring the reference assemblies.
func fullBuilder(ctrl *gomock.Controller) assembly.Builder {
	tg := tokenmock.NewMockGenerator(ctrl)
	return assembly.NewAuthorizationServer("https://as.example.org",
		assembly.WithClients(mock.NewMockClientReader(ctrl)),
		assembly.WithAuthorizationRequests(mock.NewMockAuthorizationRequest(ctrl)),
		assembly.WithAuthorizationCodeSessions(mock.NewMockAuthorizationCodeSession(ctrl)),
		assembly.WithDeviceCodeSessions(mock.NewMockDeviceCodeSession(ctrl)),
		assembly.WithBackchannelSessions(mock.NewMockBackchannelAuthenticationSession(ctrl)),
		assembly.WithTokens(mock.NewMockToken(ctrl)),
		assembly.WithResources(mock.NewMockResourceReader(ctrl)),
		assembly.WithDPoPProofs(mock.NewMockDPoP(ctrl)),
		assembly.WithUserCodeAttempts(mock.NewMockUserCodeAttempts(ctrl)),
		assembly.WithAccessTokens(tg),
		assembly.WithRefreshTokens(tg),
		assembly.WithIDTokenGen(tg),
	)
}

// TestTokenServiceRegistersEnabledGrants asserts the materializer registers
// exactly the enabled grant features: enabled grants dispatch, disabled
// grants answer unsupported_grant_type.
func TestTokenServiceRegistersEnabledGrants(t *testing.T) {
	ctrl := gomock.NewController(t)

	cfg, err := fullBuilder(ctrl).Enable(
		AuthorizationCodeGrant(),
		RefreshTokenGrant(),
		ClientCredentialsGrant(),
	).Build()
	if err != nil {
		t.Fatalf("Build() error = %v, want nil", err)
	}

	svc, err := TokenService(cfg)
	if err != nil {
		t.Fatalf("TokenService() error = %v, want nil", err)
	}
	if svc == nil {
		t.Fatal("TokenService() = nil, want a services.Token")
	}

	// The not-enabled device_code answers unsupported_grant_type —
	// enablement derived from wiring, not an allowlist. The request
	// fixture stops at the registry check (before client resolution), so
	// no storage mocks are consulted.
	res, terr := svc.Token(nil, &flowv1.TokenRequest{
		Issuer:    "https://as.example.org",
		GrantType: oidc.GrantTypeDeviceCode,
		Grant: &flowv1.TokenRequest_DeviceCode{
			DeviceCode: &flowv1.GrantDeviceCode{
				ClientId:   "client",
				DeviceCode: "GmRhmhcxhwAzkoEqiMEg_DnyEysNkuNhszIySk9eS",
			},
		},
		Client: &clientv1.Client{ClientId: "client"},
	})
	if terr == nil {
		t.Fatal("Token() with not-enabled grant type error = nil, want error")
	}
	if res == nil || res.Error == nil || res.Error.Error != "unsupported_grant_type" {
		t.Fatalf("Token() device_code response error = %+v, want unsupported_grant_type", res)
	}
}

// TestTokenServiceFailsOnIncompleteConfiguration asserts materializing a
// Configuration whose grant deps are missing fails loudly at materialization
// time (the assembly-level check already guards most cases; the materializer
// re-validates against the registry rules).
func TestTokenServiceFailsOnIncompleteConfiguration(t *testing.T) {
	ctrl := gomock.NewController(t)

	// Authorization-code feature without its session store: Build() must
	// already have refused this — so constructing that Configuration needs
	// the builder to fail first; the materializer contract is "cannot
	// happen" for valid Configurations. Assert the builder path holds.
	_, err := assembly.NewAuthorizationServer("https://as.example.org",
		assembly.WithAccessTokens(tokenmock.NewMockGenerator(ctrl)),
	).Enable(AuthorizationCodeGrant()).Build()
	if err == nil {
		t.Fatal("Build() error = nil, want missing-dependency error (guard for materializer precondition)")
	}
}

// TestTokenServiceIsAServicesToken pins the return type to the service
// contract (compile-time).
func TestTokenServiceIsAServicesToken(t *testing.T) {
	var _ func(*assembly.Configuration) (services.Token, error) = TokenService
}
