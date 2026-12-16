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

// Package metadata derives the RFC 8414 discovery document from a validated
// assembly Configuration. Grant types, client-authentication methods,
// endpoints and algorithm lists are computed from the enabled features plus
// operator overrides: the authorization server can no longer advertise what
// it did not wire.
package metadata

import (
	"sort"

	discoveryv1 "zntr.io/solid/api/oidc/discovery/v1"
	"zntr.io/solid/oidc"
	"zntr.io/solid/sdk/jwk"
	"zntr.io/solid/server/assembly"
	"zntr.io/solid/server/assembly/paths"
)

// ----------------------------------------------------------------------------
// Operator overrides
// ----------------------------------------------------------------------------

// Overrides carries operator-intent metadata that wiring cannot derive:
// scopes, authorization-details types, ACR values, UI locales. Everything
// else (grant types, endpoints, algorithm lists) is derived from the
// assembly. Absent fields yield the strict-profile defaults already
// advertised by the reference assembly; operator-intent fields the wiring
// cannot know (scopes, authorization-details types, UI locales) are never
// guessed and stay absent.
type Overrides struct {
	// ScopesSupported is the scope set this AS is prepared to issue.
	ScopesSupported []string

	// AuthorizationDetailsTypes are the RFC 9396 authorization-details
	// types this AS registers and validates. Override-only: never guessed.
	AuthorizationDetailsTypes []string

	// AcrValuesSupported overrides the default ACR values advertised
	// (default: urn:solid:loa:1fa:any, RFC 9470 section 7).
	AcrValuesSupported []string

	// UILocalesSupported is the UI locale set (BCP 47). Override-only.
	UILocalesSupported []string

	// IdTokenSigningAlgValues overrides the default id_token signing
	// algorithm list (default: ML-DSA-44-Ed25519).
	IdTokenSigningAlgValues []string

	// ClientAttestationSigningAlgValues overrides the default client
	// attestation signing algorithm list (default: ML-DSA-44-Ed25519).
	ClientAttestationSigningAlgValues []string

	// ClientAttestationPopSigningAlgValues overrides the default client
	// attestation PoP signing algorithm list (default: ML-DSA-44-Ed25519).
	ClientAttestationPopSigningAlgValues []string
}

// ----------------------------------------------------------------------------
// Strict-profile defaults
// ----------------------------------------------------------------------------

// defaultAcrValues is the RFC 9470 section 7 authentication context class
// reference set advertised when the operator provides none.
var defaultAcrValues = []string{"urn:solid:loa:1fa:any"}

// defaultSigningAlgs is the default signature-algorithm list: the PQ/T
// composite ML-DSA-44-Ed25519 (draft-ietf-jose-pq-composite-sigs), the
// default signing algorithm of the assembly.
var defaultSigningAlgs = []string{jwk.MLDSA44Ed25519}

// strictAuthMethods is the strict-profile client-authentication method set
// accepted at the token, introspection, revocation and PAR endpoints:
// assertion-based (private_key_jwt, client attestation), SPIFFE (JWT, WIT,
// X.509) and mutual-TLS (RFC 8705) methods.
var strictAuthMethods = []string{
	oidc.AuthMethodPrivateKeyJWT,
	oidc.AuthMethodClientAttestationJWT,
	oidc.AuthMethodSPIFFEJWT,
	oidc.AuthMethodSPIFFEWIT,
	oidc.AuthMethodSPIFFEX509,
	oidc.AuthMethodTLSClientAuth,
	oidc.AuthMethodSelfSignedTLSClientAuth,
}

// grantTypeOrder is the canonical advertisement order of grant types,
// mirroring the order of the reference document. Grant types outside the
// canonical list (third-party features) sort after it, lexicographically.
// The order is fixed so the document is deterministic and independent of
// feature registration order.
var grantTypeOrder = []string{
	oidc.GrantTypeClientCredentials,
	oidc.GrantTypeAuthorizationCode,
	oidc.GrantTypeRefreshToken,
	oidc.GrantTypeDeviceCode,
	oidc.GrantTypeCIBA,
	oidc.GrantTypeTokenExchange,
}

// sortGrantsCanonical sorts grant types into the canonical advertisement
// order, with unknown grant types after the known ones in lexicographic
// order.
func sortGrantsCanonical(grants []string) {
	rank := make(map[string]int, len(grantTypeOrder))
	for i, g := range grantTypeOrder {
		rank[g] = i
	}
	sort.Slice(grants, func(i, j int) bool {
		ri, iok := rank[grants[i]]
		rj, jok := rank[grants[j]]
		switch {
		case iok && jok:
			return ri < rj
		case iok:
			return true
		case jok:
			return false
		default:
			return grants[i] < grants[j]
		}
	})
}

// backchannelSigningAlgs is the CIBA signed-authentication-request algorithm
// list: elliptic-curve ES256 alongside the composite PQ/T default.
var backchannelSigningAlgs = []string{"ES256", jwk.MLDSA44Ed25519}

// unadvertisedGrants lists feature ids whose grant is wired but deliberately
// NOT advertised in grant_types_supported. The reference assembly wires
// jwt_bearer without advertising urn:ietf:params:oauth:grant-type:jwt-bearer;
// the derived document mirrors that posture.
var unadvertisedGrants = map[assembly.FeatureID]struct{}{
	"jwt_bearer": {},
}

// ----------------------------------------------------------------------------
// Derivation
// ----------------------------------------------------------------------------

// Derive computes the RFC 8414 metadata document for a validated assembly.
// The output is fully deterministic: multi-valued fields derived from
// feature unions are sorted and deduplicated, so two calls on the same
// configuration produce equal documents regardless of feature registration
// order.
//
// Derivation rules:
//   - Grant types are the union of the enabled features' grant-type metadata
//     fragments, sorted and deduplicated. jwt_bearer contributes none:
//     the reference assembly wires the grant without advertising it.
//   - Feature-conditional endpoints and fields (device authorization,
//     CIBA backchannel, ID-JAG identity chaining) appear only when their
//     feature is enabled.
//   - All remaining fields are the strict-profile constants the reference
//     assembly advertises.
//   - Operator overrides land verbatim; absent overrides fall back to the
//     strict-profile defaults. Operator-intent fields the wiring cannot
//     derive (scopes, authorization-details types, UI locales) are never
//     guessed.
func Derive(cfg *assembly.Configuration, ov Overrides) *discoveryv1.ServerMetadata { //nolint:gocritic // hugeParam: value type pinned by SPEC-derive-metadata (operator-intent struct; a pointer would add a nil case)
	issuer := cfg.Issuer()

	md := &discoveryv1.ServerMetadata{
		// Core identifiers and endpoints (RFC 8414 section 2), derived from
		// the issuer and the shared path constants — the single source also
		// consumed by the HTTP route derivation.
		Issuer:                             issuer,
		JwksUri:                            issuer + paths.JWKS,
		AuthorizationEndpoint:              issuer + paths.Authorization,
		TokenEndpoint:                      issuer + paths.Token,
		IntrospectionEndpoint:              issuer + paths.Introspection,
		RevocationEndpoint:                 issuer + paths.Revocation,
		PushedAuthorizationRequestEndpoint: issuer + paths.PushedAuthorizationRequest,

		// Strict authorization-endpoint profile.
		SubjectTypesSupported:  []string{oidc.SubjectTypePairwise},
		ResponseTypesSupported: []string{oidc.ResponseTypeCode},
		ResponseModesSupported: []string{
			oidc.ResponseModeQuery,
			oidc.ResponseModeFragment,
			oidc.ResponseModeFormPost,
			oidc.ResponseModeQueryJWT,
			oidc.ResponseModeFragmentJWT,
			oidc.ResponseModeFormPOSTJWT,
			oidc.ResponseModeJWT,
		},
		CodeChallengeMethodsSupported: []string{oidc.CodeChallengeMethodSha256},

		// Derived from the enabled feature set.
		GrantTypesSupported: grantTypes(cfg),

		// Strict client-authentication profile at every token-family
		// endpoint (RFC 8705, SPIFFE client auth, client attestation).
		TokenEndpointAuthMethodsSupported:                      append([]string(nil), strictAuthMethods...),
		IntrospectionEndpointAuthMethodsSupported:              append([]string(nil), strictAuthMethods...),
		RevocationEndpointAuthMethodsSupported:                 append([]string(nil), strictAuthMethods...),
		PushedAuthorizationRequestEndpointAuthMethodsSupported: append([]string(nil), strictAuthMethods...),
		TokenEndpointAuthSigningAlgValuesSupported:             append([]string(nil), defaultSigningAlgs...),
		IntrospectionEndpointAuthSigningAlgValuesSupported:     append([]string(nil), defaultSigningAlgs...),
		RevocationEndpointAuthSigningAlgValuesSupported:        append([]string(nil), defaultSigningAlgs...),

		// Strict capability flags.
		TlsClientCertificateBoundAccessTokens:      true, // RFC 8705 section 3.
		RequestParameterSupported:                  true,
		ClientIdMetadataDocumentSupported:          true,
		AuthorizationResponseIssParameterSupported: true,

		// Default signing algorithms.
		DpopSigningAlgValuesSupported:          append([]string(nil), defaultSigningAlgs...),
		AuthorizationSigningAlgValuesSupported: append([]string(nil), defaultSigningAlgs...),
		RequestObjectSigningAlgValuesSupported: append([]string(nil), defaultSigningAlgs...),
	}

	// Feature-conditional blocks: endpoints and fields that exist only when
	// their feature is enabled.
	applyFeatureConditionals(md, issuer, enabledFeatureIDs(cfg))

	// Operator overrides, verbatim when present; strict-profile defaults
	// otherwise. Operator-intent fields that wiring cannot derive (scopes,
	// authorization-details types, UI locales) are never guessed.
	md.ScopesSupported = append([]string(nil), ov.ScopesSupported...)
	md.AuthorizationDetailsTypesSupported = append([]string(nil), ov.AuthorizationDetailsTypes...)
	md.UiLocalesSupported = append([]string(nil), ov.UILocalesSupported...)
	md.AcrValuesSupported = overrideOrDefault(ov.AcrValuesSupported, defaultAcrValues)
	md.IdTokenSigningAlgValuesSupported = overrideOrDefault(ov.IdTokenSigningAlgValues, defaultSigningAlgs)
	md.ClientAttestationSigningAlgValuesSupported = overrideOrDefault(ov.ClientAttestationSigningAlgValues, defaultSigningAlgs)
	md.ClientAttestationPopSigningAlgValuesSupported = overrideOrDefault(ov.ClientAttestationPopSigningAlgValues, defaultSigningAlgs)

	return md
}

// enabledFeatureIDs collects the enabled feature ids.
func enabledFeatureIDs(cfg *assembly.Configuration) map[assembly.FeatureID]struct{} {
	fs := cfg.Features()
	enabled := make(map[assembly.FeatureID]struct{}, len(fs))
	for _, f := range fs {
		enabled[f.ID()] = struct{}{}
	}
	return enabled
}

// grantTypes computes the deduplicated union of the enabled features'
// grant-type metadata fragments, in the canonical advertisement order.
// Features advertise their grant type through their Metadata fragment; a
// feature listed in unadvertisedGrants contributes nothing (mirroring the
// reference posture).
func grantTypes(cfg *assembly.Configuration) []string {
	seen := make(map[string]struct{})
	var out []string

	for _, f := range cfg.Features() {
		if _, skip := unadvertisedGrants[f.ID()]; skip {
			continue
		}
		frag := f.Metadata()
		if frag == nil {
			continue
		}
		for _, g := range frag.GrantTypesSupported {
			if _, dup := seen[g]; dup {
				continue
			}
			seen[g] = struct{}{}
			out = append(out, g)
		}
	}
	sortGrantsCanonical(out)
	return out
}

// applyFeatureConditionals sets the fields that exist only when their
// feature is enabled: device authorization (RFC 8628 section 3.1), the CIBA
// backchannel (OpenID CIBA Core 1.0 section 4, poll mode only) and ID-JAG
// identity chaining (draft-ietf-oauth-identity-assertion-authz-grant-04
// section 7, token exchange).
func applyFeatureConditionals(md *discoveryv1.ServerMetadata, issuer string, enabled map[assembly.FeatureID]struct{}) {
	if _, ok := enabled["device_code"]; ok {
		md.DeviceAuthorizationEndpoint = issuer + paths.DeviceAuthorization
	}

	if _, ok := enabled["ciba"]; ok {
		md.BackchannelAuthenticationEndpoint = issuer + paths.BackchannelAuthentication
		md.BackchannelTokenDeliveryModesSupported = []string{"poll"}
		md.BackchannelAuthenticationRequestSigningAlgValuesSupported = append([]string(nil), backchannelSigningAlgs...)
	}

	if _, ok := enabled["token_exchange"]; ok {
		md.IdentityChainingRequestedTokenTypesSupported = []string{oidc.IDJAGTokenType}
		md.AuthorizationGrantProfilesSupported = []string{oidc.IDJAGGrantProfile}
	}
}

// overrideOrDefault returns the override verbatim when non-empty, otherwise
// a copy of the strict-profile default.
func overrideOrDefault(override, defaults []string) []string {
	if len(override) > 0 {
		return append([]string(nil), override...)
	}
	return append([]string(nil), defaults...)
}
