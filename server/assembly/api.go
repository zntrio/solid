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
// KIND, either express or implied. See the License for the
// specific language governing permissions and limitations
// under the License.

// Package assembly provides the composition surface for building an
// authorization server from protocol features. A Feature declares what it
// needs; the builder resolves the dependency closure of the enabled feature
// set and either produces an immutable, transport-free Configuration or a
// single fail-fast error enumerating everything that is missing.
//
// See SPEC-assembly-core.md and CAPABILITY-MAP.md at the repository root.
package assembly

import (
	discoveryv1 "zntr.io/solid/api/oidc/discovery/v1"
)

// ----------------------------------------------------------------------------
// Feature contract
// ----------------------------------------------------------------------------

// FeatureID is the stable identifier of a protocol feature (e.g. a grant, a
// client-authentication method). IDs are kebab-case strings owned by their
// defining feature; the builder treats them as opaque.
type FeatureID string

// Feature is the extension seam of the SDK: a self-contained protocol
// capability (grant, client-auth method, token format) that declares its
// dependencies and contributes a metadata fragment. Third parties implement
// this interface to register custom capabilities without forking the SDK.
type Feature interface {
	// ID returns the stable feature identifier.
	ID() FeatureID

	// Manifest declares the feature's requirements: other features it needs
	// and dependency keys the builder must resolve. The builder reads it at
	// Build() time to validate the assembly; a manifest is data, never code
	// that runs during resolution.
	Manifest() Manifest

	// Metadata returns the discovery-document fragment the feature
	// contributes (e.g. GrantTypesSupported entries). Fragments are merged
	// by downstream metadata derivation, not by this package.
	Metadata() *discoveryv1.ServerMetadata
}

// Manifest declares what a Feature requires from the assembly.
type Manifest struct {
	// RequiresFeatures lists feature IDs that must also be enabled. The
	// builder computes the transitive closure; cycles are invalid.
	RequiresFeatures []FeatureID

	// RequiresDeps lists dependency keys the builder must hold non-nil
	// values for. Every key must be one of the Dep* constants; unknown keys
	// are reported as missing dependencies.
	RequiresDeps []DepKey
}

// ----------------------------------------------------------------------------
// Dependency keys
// ----------------------------------------------------------------------------

// DepKey identifies a dependency slot in the assembly. Keys are typed
// constants so that fail-fast errors can name the exact missing dependency.
type DepKey string

// Dependency slots filled via With* builder options. The interface named in
// each comment is the expected implementation; the builder checks presence,
// not type — the With* options carry the type constraint.
const (
	// DepClients holds a storage.ClientReader.
	DepClients DepKey = "clients"

	// DepAuthorizationRequests holds a storage.AuthorizationRequest.
	DepAuthorizationRequests DepKey = "authorization_requests"

	// DepAuthorizationCodeSessions holds a storage.AuthorizationCodeSession.
	DepAuthorizationCodeSessions DepKey = "authorization_code_sessions"

	// DepDeviceCodeSessions holds a storage.DeviceCodeSession.
	DepDeviceCodeSessions DepKey = "device_code_sessions"

	// DepBackchannelSessions holds a storage.BackchannelAuthenticationSession.
	DepBackchannelSessions DepKey = "backchannel_sessions"

	// DepTokens holds a storage.Token.
	DepTokens DepKey = "tokens"

	// DepResources holds a storage.ResourceReader.
	DepResources DepKey = "resources"

	// DepDPoPProofs holds a storage.DPoP (dpop jti replay store).
	DepDPoPProofs DepKey = "dpop_proofs"

	// DepUserCodeAttempts holds a storage.UserCodeAttempts.
	DepUserCodeAttempts DepKey = "user_code_attempts"

	// DepAccessTokens holds a token.Generator for access tokens.
	DepAccessTokens DepKey = "access_tokens"

	// DepRefreshTokens holds a token.Generator for refresh tokens.
	DepRefreshTokens DepKey = "refresh_tokens"

	// DepDelegationPolicy holds a token.DelegationPolicy (optional:
	// absent means no may_act issuance on exchanged tokens).
	DepDelegationPolicy DepKey = "delegation_policy"

	// DepIDJAGVerifier holds an idjag.Verifier (optional: absent makes
	// jwt-bearer fail closed).
	DepIDJAGVerifier DepKey = "idjag_verifier"

	// DepIDJAGSigner holds an idjag.Signer (optional: absent makes ID-JAG
	// issuance fail closed).
	DepIDJAGSigner DepKey = "idjag_signer"

	// DepIDJAGAudienceResolver holds a token.IDJAGAudienceResolver.
	DepIDJAGAudienceResolver DepKey = "idjag_audience_resolver"

	// DepIDJAGSubjectResolver holds a token.IDJAGSubjectResolver.
	DepIDJAGSubjectResolver DepKey = "idjag_subject_resolver"

	// DepIDTokenGen holds a token.Generator for opt-in id_tokens
	// (D-12.1; absent means no id_token issuance).
	DepIDTokenGen DepKey = "id_token_gen"
)

// depDescriptor describes a dependency slot for fail-fast error reporting:
// the interface a missing value should implement, and the With* option that
// provides it.
type depDescriptor struct {
	// Interface is the Go interface name expected for this slot, e.g.
	// "storage.DeviceCodeSession".
	Interface string

	// Fix is the builder option that provides the dependency, e.g.
	// "assembly.WithDeviceCodeSessions".
	Fix string
}

// depDescriptors is the registry of known dependency slots. It is the single
// place that maps a DepKey to its reporting metadata; adding a dependency
// class means adding a constant and an entry here.
var depDescriptors = map[DepKey]depDescriptor{
	DepClients:                   {Interface: "storage.ClientReader", Fix: "assembly.WithClients"},
	DepAuthorizationRequests:     {Interface: "storage.AuthorizationRequest", Fix: "assembly.WithAuthorizationRequests"},
	DepAuthorizationCodeSessions: {Interface: "storage.AuthorizationCodeSession", Fix: "assembly.WithAuthorizationCodeSessions"},
	DepDeviceCodeSessions:        {Interface: "storage.DeviceCodeSession", Fix: "assembly.WithDeviceCodeSessions"},
	DepBackchannelSessions:       {Interface: "storage.BackchannelAuthenticationSession", Fix: "assembly.WithBackchannelSessions"},
	DepTokens:                    {Interface: "storage.Token", Fix: "assembly.WithTokens"},
	DepResources:                 {Interface: "storage.ResourceReader", Fix: "assembly.WithResources"},
	DepDPoPProofs:                {Interface: "storage.DPoP", Fix: "assembly.WithDPoPProofs"},
	DepUserCodeAttempts:          {Interface: "storage.UserCodeAttempts", Fix: "assembly.WithUserCodeAttempts"},
	DepAccessTokens:              {Interface: "token.Generator", Fix: "assembly.WithAccessTokens"},
	DepRefreshTokens:             {Interface: "token.Generator", Fix: "assembly.WithRefreshTokens"},
	DepDelegationPolicy:          {Interface: "token.DelegationPolicy", Fix: "assembly.WithDelegationPolicy"},
	DepIDJAGVerifier:             {Interface: "idjag.Verifier", Fix: "assembly.WithIDJAGVerifier"},
	DepIDJAGSigner:               {Interface: "idjag.Signer", Fix: "assembly.WithIDJAGSigner"},
	DepIDJAGAudienceResolver:     {Interface: "token.IDJAGAudienceResolver", Fix: "assembly.WithIDJAGAudienceResolver"},
	DepIDJAGSubjectResolver:      {Interface: "token.IDJAGSubjectResolver", Fix: "assembly.WithIDJAGSubjectResolver"},
	DepIDTokenGen:                {Interface: "token.Generator", Fix: "assembly.WithIDTokenGen"},
}

// describeDep returns the reporting descriptor for a dependency key. The
// boolean is false for keys outside the known registry.
func describeDep(key DepKey) (depDescriptor, bool) {
	d, ok := depDescriptors[key]
	return d, ok
}

// ----------------------------------------------------------------------------
// Configuration
// ----------------------------------------------------------------------------

// Configuration is the validated, immutable result of an assembly. It is the
// single source of truth from which services, endpoints and the discovery
// document are derived. Fields are unexported and there is no downstream
// constructor: immutability is compile-enforced.
//
// Configuration is transport-free by contract: it never holds HTTP, gRPC or
// any presentation types (enforced by the package import-lint test).
type Configuration struct {
	issuer   string
	features []Feature
	deps     map[DepKey]any
}

// Issuer returns the authorization-server issuer identifier.
func (c *Configuration) Issuer() string {
	return c.issuer
}

// Features returns the enabled features, in registration order. The returned
// slice is a defensive copy.
func (c *Configuration) Features() []Feature {
	out := make([]Feature, len(c.features))
	copy(out, c.features)
	return out
}

// Dep returns the dependency registered under key, if present and non-nil.
func (c *Configuration) Dep(key DepKey) (any, bool) {
	v, ok := c.deps[key]
	if !ok || v == nil {
		return nil, false
	}
	return v, true
}
