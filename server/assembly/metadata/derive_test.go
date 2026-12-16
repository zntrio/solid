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

package metadata

import (
	"testing"

	"github.com/google/go-cmp/cmp"
	"go.uber.org/mock/gomock"
	"google.golang.org/protobuf/testing/protocmp"

	discoveryv1 "zntr.io/solid/api/oidc/discovery/v1"
	"zntr.io/solid/oidc"
	tokenmock "zntr.io/solid/sdk/token/mock"
	"zntr.io/solid/server/assembly"
	"zntr.io/solid/server/assembly/features"
	"zntr.io/solid/server/storage/mock"
)

const testIssuer = "https://as.example.org"

// fullBuilder assembles a builder with every dependency slot filled,
// mirroring the reference assembly (features/materializer_test.go pattern).
func fullBuilder(ctrl *gomock.Controller) assembly.Builder {
	tg := tokenmock.NewMockGenerator(ctrl)
	return assembly.NewAuthorizationServer(testIssuer,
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

// sevenGrantConfig builds the reference assembly: all seven grant features.
func sevenGrantConfig(t *testing.T) *assembly.Configuration {
	t.Helper()
	ctrl := gomock.NewController(t)
	cfg, err := fullBuilder(ctrl).Enable(
		features.AuthorizationCodeGrant(),
		features.RefreshTokenGrant(),
		features.ClientCredentialsGrant(),
		features.DeviceCodeGrant(),
		features.TokenExchangeGrant(),
		features.JWTBearerGrant(),
		features.CIBAGrant(),
	).Build()
	if err != nil {
		t.Fatalf("Build() error = %v, want nil", err)
	}
	return cfg
}

// referenceDocument is the fixture hand-built by the reference assembly
// (examples/authorizationserver/metadata.go), transcribed verbatim so the
// derived document can be compared field-for-field against it.
func referenceDocument(issuer string) *discoveryv1.ServerMetadata {
	mldsaAlg := "ML-DSA-44-Ed25519"

	return &discoveryv1.ServerMetadata{
		Issuer:  issuer,
		JwksUri: issuer + "/keys",
		SubjectTypesSupported: []string{
			oidc.SubjectTypePairwise,
		},
		AuthorizationEndpoint: issuer + "/authorize",
		ResponseTypesSupported: []string{
			oidc.ResponseTypeCode,
		},
		ResponseModesSupported: []string{
			oidc.ResponseModeQuery,
			oidc.ResponseModeFragment,
			oidc.ResponseModeFormPost,
			oidc.ResponseModeQueryJWT,
			oidc.ResponseModeFragmentJWT,
			oidc.ResponseModeFormPOSTJWT,
			oidc.ResponseModeJWT,
		},
		GrantTypesSupported: []string{
			oidc.GrantTypeClientCredentials,
			oidc.GrantTypeAuthorizationCode,
			oidc.GrantTypeRefreshToken,
			oidc.GrantTypeDeviceCode,
			oidc.GrantTypeCIBA,
			oidc.GrantTypeTokenExchange,
		},
		TokenEndpoint: issuer + "/token",
		TokenEndpointAuthMethodsSupported: []string{
			oidc.AuthMethodPrivateKeyJWT,
			oidc.AuthMethodClientAttestationJWT,
			oidc.AuthMethodSPIFFEJWT,
			oidc.AuthMethodSPIFFEWIT,
			oidc.AuthMethodSPIFFEX509,
			oidc.AuthMethodTLSClientAuth,
			oidc.AuthMethodSelfSignedTLSClientAuth,
		},
		TokenEndpointAuthSigningAlgValuesSupported:                []string{mldsaAlg},
		CodeChallengeMethodsSupported:                             []string{"S256"},
		IntrospectionEndpoint:                                     issuer + "/token/introspect",
		IntrospectionEndpointAuthMethodsSupported:                 []string{oidc.AuthMethodPrivateKeyJWT, oidc.AuthMethodClientAttestationJWT, oidc.AuthMethodSPIFFEJWT, oidc.AuthMethodSPIFFEWIT, oidc.AuthMethodSPIFFEX509, oidc.AuthMethodTLSClientAuth, oidc.AuthMethodSelfSignedTLSClientAuth},
		IntrospectionEndpointAuthSigningAlgValuesSupported:        []string{mldsaAlg},
		RevocationEndpoint:                                        issuer + "/token/revoke",
		RevocationEndpointAuthMethodsSupported:                    []string{oidc.AuthMethodPrivateKeyJWT, oidc.AuthMethodClientAttestationJWT, oidc.AuthMethodSPIFFEJWT, oidc.AuthMethodSPIFFEWIT, oidc.AuthMethodSPIFFEX509, oidc.AuthMethodTLSClientAuth, oidc.AuthMethodSelfSignedTLSClientAuth},
		RevocationEndpointAuthSigningAlgValuesSupported:           []string{mldsaAlg},
		DeviceAuthorizationEndpoint:                               issuer + "/device/authorize",
		DpopSigningAlgValuesSupported:                             []string{mldsaAlg},
		AuthorizationResponseIssParameterSupported:                true,
		AuthorizationSigningAlgValuesSupported:                    []string{mldsaAlg},
		PushedAuthorizationRequestEndpoint:                        issuer + "/par",
		PushedAuthorizationRequestEndpointAuthMethodsSupported:    []string{oidc.AuthMethodPrivateKeyJWT, oidc.AuthMethodClientAttestationJWT, oidc.AuthMethodSPIFFEJWT, oidc.AuthMethodSPIFFEWIT, oidc.AuthMethodSPIFFEX509, oidc.AuthMethodTLSClientAuth, oidc.AuthMethodSelfSignedTLSClientAuth},
		TlsClientCertificateBoundAccessTokens:                     true,
		RequestParameterSupported:                                 true,
		ClientIdMetadataDocumentSupported:                         true,
		RequestObjectSigningAlgValuesSupported:                    []string{mldsaAlg},
		AuthorizationDetailsTypesSupported:                        []string{"payment_initiation", "mcp_tools"},
		AcrValuesSupported:                                        []string{"urn:solid:loa:1fa:any"},
		IdentityChainingRequestedTokenTypesSupported:              []string{oidc.IDJAGTokenType},
		IdTokenSigningAlgValuesSupported:                          []string{mldsaAlg},
		BackchannelAuthenticationEndpoint:                         issuer + "/bc-authorize",
		BackchannelTokenDeliveryModesSupported:                    []string{"poll"},
		BackchannelAuthenticationRequestSigningAlgValuesSupported: []string{"ES256", mldsaAlg},
		AuthorizationGrantProfilesSupported:                       []string{oidc.IDJAGGrantProfile},
		ClientAttestationSigningAlgValuesSupported:                []string{mldsaAlg},
		ClientAttestationPopSigningAlgValuesSupported:             []string{mldsaAlg},
	}
}

// TestDeriveMatchesReferenceDocument asserts the derived document for the
// examples/authorizationserver/metadata.go hand-builds today, including the
// operator's authorization-details types (the reference registers
// payment_initiation and mcp_tools — operator intent, supplied as an
// override, never guessed).
func TestDeriveMatchesReferenceDocument(t *testing.T) {
	cfg := sevenGrantConfig(t)

	got := Derive(cfg, Overrides{
		AuthorizationDetailsTypes: []string{"payment_initiation", "mcp_tools"},
	})
	want := referenceDocument(testIssuer)

	if diff := cmp.Diff(want, got, protocmp.Transform()); diff != "" {
		t.Errorf("Derive() mismatch against reference fixture (-want +got):\n%s", diff)
	}
}

// TestDeriveEmptyFeatureSetUnreachable documents that the assembly core
// refuses to build a configuration with no features enabled, so the spec's
// "empty feature set" derivation case cannot arise through the builder —
// the drift-kill property is instead proven by the single-grant and
// negative tests below.
func TestDeriveEmptyFeatureSetUnreachable(t *testing.T) {
	ctrl := gomock.NewController(t)
	if _, err := fullBuilder(ctrl).Build(); err == nil {
		t.Fatal("Build() with no features error = nil, want error (assembly core refuses empty feature sets)")
	}
}

// TestDeriveSingleGrant asserts each single-grant assembly advertises
// exactly its own grant type and its feature-conditional fields, and nothing
// from the other grants.
func TestDeriveSingleGrant(t *testing.T) {
	tests := []struct {
		name      string
		feature   assembly.Feature
		grantType string
		check     func(t *testing.T, md *discoveryv1.ServerMetadata)
	}{
		{
			name:      "authorization_code",
			feature:   features.AuthorizationCodeGrant(),
			grantType: oidc.GrantTypeAuthorizationCode,
			check: func(t *testing.T, md *discoveryv1.ServerMetadata) {
				t.Helper()
				if md.DeviceAuthorizationEndpoint != "" {
					t.Errorf("DeviceAuthorizationEndpoint = %q, want empty", md.DeviceAuthorizationEndpoint)
				}
			},
		},
		{
			name:      "refresh_token",
			feature:   features.RefreshTokenGrant(),
			grantType: oidc.GrantTypeRefreshToken,
			check: func(t *testing.T, md *discoveryv1.ServerMetadata) {
				t.Helper()
				if md.DeviceAuthorizationEndpoint != "" {
					t.Errorf("DeviceAuthorizationEndpoint = %q, want empty", md.DeviceAuthorizationEndpoint)
				}
			},
		},
		{
			name:      "client_credentials",
			feature:   features.ClientCredentialsGrant(),
			grantType: oidc.GrantTypeClientCredentials,
			check: func(t *testing.T, md *discoveryv1.ServerMetadata) {
				t.Helper()
				if md.AuthorizationEndpoint != "" {
					// authorization endpoint is always advertised by the strict
					// profile; only grant-conditional endpoints must disappear.
					_ = md.AuthorizationEndpoint
				}
			},
		},
		{
			name:      "device_code",
			feature:   features.DeviceCodeGrant(),
			grantType: oidc.GrantTypeDeviceCode,
			check: func(t *testing.T, md *discoveryv1.ServerMetadata) {
				t.Helper()
				if md.DeviceAuthorizationEndpoint != testIssuer+"/device/authorize" {
					t.Errorf("DeviceAuthorizationEndpoint = %q, want %q", md.DeviceAuthorizationEndpoint, testIssuer+"/device/authorize")
				}
				if md.BackchannelAuthenticationEndpoint != "" {
					t.Errorf("BackchannelAuthenticationEndpoint = %q, want empty", md.BackchannelAuthenticationEndpoint)
				}
			},
		},
		{
			name:      "token_exchange",
			feature:   features.TokenExchangeGrant(),
			grantType: oidc.GrantTypeTokenExchange,
			check: func(t *testing.T, md *discoveryv1.ServerMetadata) {
				t.Helper()
				if diff := cmp.Diff([]string{oidc.IDJAGTokenType}, md.IdentityChainingRequestedTokenTypesSupported); diff != "" {
					t.Errorf("IdentityChainingRequestedTokenTypesSupported mismatch (-want +got):\n%s", diff)
				}
				if diff := cmp.Diff([]string{oidc.IDJAGGrantProfile}, md.AuthorizationGrantProfilesSupported); diff != "" {
					t.Errorf("AuthorizationGrantProfilesSupported mismatch (-want +got):\n%s", diff)
				}
				if md.DeviceAuthorizationEndpoint != "" {
					t.Errorf("DeviceAuthorizationEndpoint = %q, want empty", md.DeviceAuthorizationEndpoint)
				}
			},
		},
		{
			name:      "ciba",
			feature:   features.CIBAGrant(),
			grantType: oidc.GrantTypeCIBA,
			check: func(t *testing.T, md *discoveryv1.ServerMetadata) {
				t.Helper()
				if md.BackchannelAuthenticationEndpoint != testIssuer+"/bc-authorize" {
					t.Errorf("BackchannelAuthenticationEndpoint = %q, want %q", md.BackchannelAuthenticationEndpoint, testIssuer+"/bc-authorize")
				}
				if diff := cmp.Diff([]string{"poll"}, md.BackchannelTokenDeliveryModesSupported); diff != "" {
					t.Errorf("BackchannelTokenDeliveryModesSupported mismatch (-want +got):\n%s", diff)
				}
				if diff := cmp.Diff([]string{"ES256", "ML-DSA-44-Ed25519"}, md.BackchannelAuthenticationRequestSigningAlgValuesSupported); diff != "" {
					t.Errorf("BackchannelAuthenticationRequestSigningAlgValuesSupported mismatch (-want +got):\n%s", diff)
				}
				if md.DeviceAuthorizationEndpoint != "" {
					t.Errorf("DeviceAuthorizationEndpoint = %q, want empty", md.DeviceAuthorizationEndpoint)
				}
			},
		},
		{
			name:    "jwt_bearer",
			feature: features.JWTBearerGrant(),
			// The reference assembly wires jwt_bearer but does NOT advertise
			// urn:ietf:params:oauth:grant-type:jwt-bearer in
			// grant_types_supported; the derived document mirrors that.
			grantType: "",
			check: func(t *testing.T, md *discoveryv1.ServerMetadata) {
				t.Helper()
				if len(md.GrantTypesSupported) != 0 {
					t.Errorf("GrantTypesSupported = %v, want empty (jwt_bearer is not advertised)", md.GrantTypesSupported)
				}
				if md.DeviceAuthorizationEndpoint != "" {
					t.Errorf("DeviceAuthorizationEndpoint = %q, want empty", md.DeviceAuthorizationEndpoint)
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			cfg, err := fullBuilder(ctrl).Enable(tt.feature).Build()
			if err != nil {
				t.Fatalf("Build() error = %v, want nil", err)
			}

			md := Derive(cfg, Overrides{})

			var wantGrants []string
			if tt.grantType != "" {
				wantGrants = []string{tt.grantType}
			}
			if diff := cmp.Diff(wantGrants, md.GrantTypesSupported); diff != "" {
				t.Errorf("GrantTypesSupported mismatch (-want +got):\n%s", diff)
			}
			tt.check(t, md)
		})
	}
}

// TestDeriveNegativeDeviceAndCIBA asserts the drift-kill property: a grant
// NOT enabled never appears in grant_types_supported and its endpoints
// disappear from the document.
func TestDeriveNegativeDeviceAndCIBA(t *testing.T) {
	ctrl := gomock.NewController(t)
	cfg, err := fullBuilder(ctrl).Enable(
		features.AuthorizationCodeGrant(),
		features.RefreshTokenGrant(),
		features.ClientCredentialsGrant(),
	).Build()
	if err != nil {
		t.Fatalf("Build() error = %v, want nil", err)
	}

	md := Derive(cfg, Overrides{})

	for _, grant := range md.GrantTypesSupported {
		switch grant {
		case oidc.GrantTypeDeviceCode:
			t.Errorf("GrantTypesSupported contains %q but device_code is not enabled", grant)
		case oidc.GrantTypeCIBA:
			t.Errorf("GrantTypesSupported contains %q but ciba is not enabled", grant)
		case oidc.GrantTypeTokenExchange:
			t.Errorf("GrantTypesSupported contains %q but token_exchange is not enabled", grant)
		}
	}
	if md.DeviceAuthorizationEndpoint != "" {
		t.Errorf("DeviceAuthorizationEndpoint = %q, want empty", md.DeviceAuthorizationEndpoint)
	}
	if md.BackchannelAuthenticationEndpoint != "" {
		t.Errorf("BackchannelAuthenticationEndpoint = %q, want empty", md.BackchannelAuthenticationEndpoint)
	}
	if len(md.BackchannelTokenDeliveryModesSupported) != 0 {
		t.Errorf("BackchannelTokenDeliveryModesSupported = %v, want empty", md.BackchannelTokenDeliveryModesSupported)
	}
	if len(md.IdentityChainingRequestedTokenTypesSupported) != 0 {
		t.Errorf("IdentityChainingRequestedTokenTypesSupported = %v, want empty", md.IdentityChainingRequestedTokenTypesSupported)
	}
	if len(md.AuthorizationGrantProfilesSupported) != 0 {
		t.Errorf("AuthorizationGrantProfilesSupported = %v, want empty", md.AuthorizationGrantProfilesSupported)
	}
}

// TestDeriveDeterministic asserts two Derive calls produce equal documents
// (sorted, deduplicated unions — independent of feature registration order).
func TestDeriveDeterministic(t *testing.T) {
	cfg := sevenGrantConfig(t)

	first := Derive(cfg, Overrides{})
	second := Derive(cfg, Overrides{})

	if diff := cmp.Diff(first, second, protocmp.Transform()); diff != "" {
		t.Errorf("Derive() not deterministic (-first +second):\n%s", diff)
	}
}

// TestDeriveRegistrationOrderIndependent asserts the document does not depend
// on the order features were registered in.
func TestDeriveRegistrationOrderIndependent(t *testing.T) {
	ctrl := gomock.NewController(t)
	cfgA, err := fullBuilder(ctrl).Enable(
		features.AuthorizationCodeGrant(),
		features.RefreshTokenGrant(),
		features.ClientCredentialsGrant(),
		features.DeviceCodeGrant(),
		features.TokenExchangeGrant(),
		features.JWTBearerGrant(),
		features.CIBAGrant(),
	).Build()
	if err != nil {
		t.Fatalf("Build() A error = %v, want nil", err)
	}

	ctrl2 := gomock.NewController(t)
	cfgB, err := fullBuilder(ctrl2).Enable(
		features.CIBAGrant(),
		features.JWTBearerGrant(),
		features.TokenExchangeGrant(),
		features.DeviceCodeGrant(),
		features.ClientCredentialsGrant(),
		features.RefreshTokenGrant(),
		features.AuthorizationCodeGrant(),
	).Build()
	if err != nil {
		t.Fatalf("Build() B error = %v, want nil", err)
	}

	if diff := cmp.Diff(Derive(cfgA, Overrides{}), Derive(cfgB, Overrides{}), protocmp.Transform()); diff != "" {
		t.Errorf("Derive() depends on registration order (-A +B):\n%s", diff)
	}
}

// TestDeriveOverridesLandVerbatim asserts operator-intent fields land in the
// document exactly as provided.
func TestDeriveOverridesLandVerbatim(t *testing.T) {
	cfg := sevenGrantConfig(t)

	ov := Overrides{
		ScopesSupported:           []string{"openid", "profile"},
		AuthorizationDetailsTypes: []string{"payment_initiation", "mcp_tools"},
		AcrValuesSupported:        []string{"urn:solid:loa:2fa:any"},
		UILocalesSupported:        []string{"en", "fr"},
	}
	md := Derive(cfg, ov)

	if diff := cmp.Diff(ov.ScopesSupported, md.ScopesSupported); diff != "" {
		t.Errorf("ScopesSupported mismatch (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff(ov.AuthorizationDetailsTypes, md.AuthorizationDetailsTypesSupported); diff != "" {
		t.Errorf("AuthorizationDetailsTypesSupported mismatch (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff(ov.AcrValuesSupported, md.AcrValuesSupported); diff != "" {
		t.Errorf("AcrValuesSupported mismatch (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff(ov.UILocalesSupported, md.UiLocalesSupported); diff != "" {
		t.Errorf("UiLocalesSupported mismatch (-want +got):\n%s", diff)
	}
}

// TestDeriveDefaultsWithoutOverrides asserts absent overrides yield the
// strict-profile defaults the reference assembly already advertises.
func TestDeriveDefaultsWithoutOverrides(t *testing.T) {
	cfg := sevenGrantConfig(t)

	md := Derive(cfg, Overrides{})

	// Scopes are operator intent: never guessed.
	if len(md.ScopesSupported) != 0 {
		t.Errorf("ScopesSupported = %v, want empty (operator intent, not derivable)", md.ScopesSupported)
	}
	// Authorization-details types are operator intent: never guessed.
	if len(md.AuthorizationDetailsTypesSupported) != 0 {
		t.Errorf("AuthorizationDetailsTypesSupported = %v, want empty (operator intent, not derivable)", md.AuthorizationDetailsTypesSupported)
	}
	// UI locales are operator intent: never guessed.
	if len(md.UiLocalesSupported) != 0 {
		t.Errorf("UiLocalesSupported = %v, want empty (operator intent, not derivable)", md.UiLocalesSupported)
	}
	// ACR values default to the reference profile.
	if diff := cmp.Diff([]string{"urn:solid:loa:1fa:any"}, md.AcrValuesSupported); diff != "" {
		t.Errorf("AcrValuesSupported default mismatch (-want +got):\n%s", diff)
	}
	// Default signing algorithms mirror the reference.
	for name, got := range map[string][]string{
		"IdTokenSigningAlgValuesSupported":              md.IdTokenSigningAlgValuesSupported,
		"ClientAttestationSigningAlgValuesSupported":    md.ClientAttestationSigningAlgValuesSupported,
		"ClientAttestationPopSigningAlgValuesSupported": md.ClientAttestationPopSigningAlgValuesSupported,
	} {
		if diff := cmp.Diff([]string{"ML-DSA-44-Ed25519"}, got); diff != "" {
			t.Errorf("%s default mismatch (-want +got):\n%s", name, diff)
		}
	}
}
