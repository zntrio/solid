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

// Package features provides the built-in protocol features of the
// authorization-server assembly: one Feature per OAuth grant type, mapping
// 1:1 to the grant handlers of server/services/token. Each feature declares
// exactly its own dependency manifest and contributes its grant type to the
// discovery metadata.
package features

import (
	discoveryv1 "zntr.io/solid/api/oidc/discovery/v1"
	"zntr.io/solid/oidc"
	"zntr.io/solid/server/assembly"
)

// grantFeature is the shared shape of every built-in grant feature.
type grantFeature struct {
	id    assembly.FeatureID
	grant string
	deps  []assembly.DepKey
}

// ID returns the stable feature identifier.
func (f grantFeature) ID() assembly.FeatureID { return f.id }

// Manifest declares exactly this grant's dependency set.
func (f grantFeature) Manifest() assembly.Manifest {
	return assembly.Manifest{RequiresDeps: f.deps}
}

// Metadata returns the discovery fragment advertising this grant type.
func (f grantFeature) Metadata() *discoveryv1.ServerMetadata {
	return &discoveryv1.ServerMetadata{
		GrantTypesSupported: []string{f.grant},
	}
}

// AuthorizationCodeGrant returns the authorization_code grant feature
// (RFC 6749 section 4.1, strict profile: PAR + DPoP + JARM, PKCE mandatory).
func AuthorizationCodeGrant() assembly.Feature {
	return grantFeature{
		id:    "authorization_code",
		grant: oidc.GrantTypeAuthorizationCode,
		deps: []assembly.DepKey{
			assembly.DepAuthorizationCodeSessions,
			assembly.DepClients,
			assembly.DepTokens,
			assembly.DepResources,
			assembly.DepAccessTokens,
			assembly.DepRefreshTokens,
		},
	}
}

// RefreshTokenGrant returns the refresh_token grant feature (RFC 6749
// section 6, rotation semantics enforced by the handler).
func RefreshTokenGrant() assembly.Feature {
	return grantFeature{
		id:    "refresh_token",
		grant: oidc.GrantTypeRefreshToken,
		deps: []assembly.DepKey{
			assembly.DepTokens,
			assembly.DepAccessTokens,
			assembly.DepRefreshTokens,
		},
	}
}

// ClientCredentialsGrant returns the client_credentials grant feature
// (RFC 6749 section 4.4).
func ClientCredentialsGrant() assembly.Feature {
	return grantFeature{
		id:    "client_credentials",
		grant: oidc.GrantTypeClientCredentials,
		deps: []assembly.DepKey{
			assembly.DepTokens,
			assembly.DepResources,
			assembly.DepAccessTokens,
		},
	}
}

// DeviceCodeGrant returns the device_code grant feature (RFC 8628).
func DeviceCodeGrant() assembly.Feature {
	return grantFeature{
		id:    "device_code",
		grant: oidc.GrantTypeDeviceCode,
		deps: []assembly.DepKey{
			assembly.DepDeviceCodeSessions,
			assembly.DepUserCodeAttempts,
			assembly.DepTokens,
			assembly.DepAccessTokens,
		},
	}
}

// TokenExchangeGrant returns the token-exchange grant feature (RFC 8693,
// including the ID-JAG and id_token sub-paths when their optional deps are
// provided).
func TokenExchangeGrant() assembly.Feature {
	return grantFeature{
		id:    "token_exchange",
		grant: oidc.GrantTypeTokenExchange,
		deps: []assembly.DepKey{
			assembly.DepTokens,
			assembly.DepResources,
			assembly.DepAccessTokens,
		},
	}
}

// JWTBearerGrant returns the jwt-bearer grant feature (RFC 7523 /
// draft-ietf-oauth-identity-assertion-authz-grant-04; fails closed without
// an ID-JAG verifier).
func JWTBearerGrant() assembly.Feature {
	return grantFeature{
		id:    "jwt_bearer",
		grant: oidc.GrantTypeJWTBearer,
		deps: []assembly.DepKey{
			assembly.DepTokens,
			assembly.DepResources,
			assembly.DepAccessTokens,
		},
	}
}

// CIBAGrant returns the CIBA grant feature (OpenID CIBA Core 1.0).
func CIBAGrant() assembly.Feature {
	return grantFeature{
		id:    "ciba",
		grant: oidc.GrantTypeCIBA,
		deps: []assembly.DepKey{
			assembly.DepBackchannelSessions,
			assembly.DepTokens,
			assembly.DepResources,
			assembly.DepAccessTokens,
		},
	}
}
