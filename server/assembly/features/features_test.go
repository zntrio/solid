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
	"slices"
	"strings"
	"testing"

	"zntr.io/solid/oidc"
	"zntr.io/solid/server/assembly"
)

// grantFeatureCases is the full manifest/metadata matrix: every built-in
// grant feature, its required deps (exactly), and its advertised grant
// type.
var grantFeatureCases = []struct {
	name    string
	feature assembly.Feature
	id      assembly.FeatureID
	deps    []assembly.DepKey
	grant   string
}{
	{
		name:    "authorization_code",
		feature: AuthorizationCodeGrant(),
		id:      "authorization_code",
		deps: []assembly.DepKey{
			assembly.DepAuthorizationCodeSessions,
			assembly.DepClients, assembly.DepTokens, assembly.DepResources,
			assembly.DepAccessTokens, assembly.DepRefreshTokens,
		},
		grant: oidc.GrantTypeAuthorizationCode,
	},
	{
		name:    "refresh_token",
		feature: RefreshTokenGrant(),
		id:      "refresh_token",
		deps: []assembly.DepKey{
			assembly.DepTokens, assembly.DepAccessTokens, assembly.DepRefreshTokens,
		},
		grant: oidc.GrantTypeRefreshToken,
	},
	{
		name:    "client_credentials",
		feature: ClientCredentialsGrant(),
		id:      "client_credentials",
		deps: []assembly.DepKey{
			assembly.DepTokens, assembly.DepResources, assembly.DepAccessTokens,
		},
		grant: oidc.GrantTypeClientCredentials,
	},
	{
		name:    "device_code",
		feature: DeviceCodeGrant(),
		id:      "device_code",
		deps: []assembly.DepKey{
			assembly.DepDeviceCodeSessions, assembly.DepUserCodeAttempts,
			assembly.DepTokens, assembly.DepAccessTokens,
		},
		grant: oidc.GrantTypeDeviceCode,
	},
	{
		name:    "token_exchange",
		feature: TokenExchangeGrant(),
		id:      "token_exchange",
		deps: []assembly.DepKey{
			assembly.DepTokens, assembly.DepResources, assembly.DepAccessTokens,
		},
		grant: oidc.GrantTypeTokenExchange,
	},
	{
		name:    "jwt_bearer",
		feature: JWTBearerGrant(),
		id:      "jwt_bearer",
		deps: []assembly.DepKey{
			assembly.DepTokens, assembly.DepResources, assembly.DepAccessTokens,
		},
		grant: oidc.GrantTypeJWTBearer,
	},
	{
		name:    "ciba",
		feature: CIBAGrant(),
		id:      "ciba",
		deps: []assembly.DepKey{
			assembly.DepBackchannelSessions, assembly.DepTokens,
			assembly.DepResources, assembly.DepAccessTokens,
		},
		grant: oidc.GrantTypeCIBA,
	},
}

// TestGrantFeatureManifests asserts each built-in grant feature declares
// exactly its own dependency set — no more (kitchen-sink smell), no less
// (fail-fast would let a wrong assembly build).
func TestGrantFeatureManifests(t *testing.T) {
	for _, tc := range grantFeatureCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.feature.ID(); got != tc.id {
				t.Errorf("ID() = %q, want %q", got, tc.id)
			}

			m := tc.feature.Manifest()
			if len(m.RequiresFeatures) != 0 {
				t.Errorf("Manifest().RequiresFeatures = %v, want none (grants are independent)", m.RequiresFeatures)
			}

			got := slices.Clone(m.RequiresDeps)
			slices.Sort(got)
			want := slices.Clone(tc.deps)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Errorf("Manifest().RequiresDeps = %v, want exactly %v", got, want)
			}
		})
	}
}

// TestGrantFeatureMetadata asserts each feature advertises exactly its grant
// type in the discovery fragment.
func TestGrantFeatureMetadata(t *testing.T) {
	for _, tc := range grantFeatureCases {
		t.Run(tc.name, func(t *testing.T) {
			md := tc.feature.Metadata()
			if md == nil {
				t.Fatal("Metadata() = nil, want a fragment")
			}
			if len(md.GrantTypesSupported) != 1 || md.GrantTypesSupported[0] != tc.grant {
				t.Errorf("GrantTypesSupported = %v, want [%s]", md.GrantTypesSupported, tc.grant)
			}
		})
	}
}

// TestBuildFailsWhenGrantDepsMissing asserts the assembly-core fail-fast
// covers grant features: enabling ciba without its backchannel sessions
// errors naming exactly that dependency.
func TestBuildFailsWhenGrantDepsMissing(t *testing.T) {
	_, err := assembly.NewAuthorizationServer("https://as.example.org").
		Enable(CIBAGrant()).
		Build()
	if err == nil {
		t.Fatal("Build() error = nil, want missing-dependency error")
	}
	want := "ciba: missing storage.BackchannelAuthenticationSession (provide via assembly.WithBackchannelSessions)"
	if !strings.Contains(err.Error(), want) {
		t.Errorf("error missing line %q\ngot: %s", want, err.Error())
	}
}

// TestAllSevenGrantsCovered guards the matrix itself: the seven RFC grant
// types each have a feature.
func TestAllSevenGrantsCovered(t *testing.T) {
	if len(grantFeatureCases) != 7 {
		t.Fatalf("grant feature matrix has %d entries, want 7", len(grantFeatureCases))
	}
	seen := map[string]bool{}
	for _, tc := range grantFeatureCases {
		seen[tc.grant] = true
	}
	for _, g := range []string{
		oidc.GrantTypeAuthorizationCode, oidc.GrantTypeRefreshToken,
		oidc.GrantTypeClientCredentials, oidc.GrantTypeDeviceCode,
		oidc.GrantTypeTokenExchange, oidc.GrantTypeJWTBearer,
		oidc.GrantTypeCIBA,
	} {
		if !seen[g] {
			t.Errorf("grant %q has no feature in the matrix", g)
		}
	}
}
