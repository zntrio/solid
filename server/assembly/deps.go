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

package assembly

import (
	"zntr.io/solid/sdk/idjag"
	"zntr.io/solid/sdk/token"
	servtoken "zntr.io/solid/server/services/token"
	"zntr.io/solid/server/storage"
)

// WithClients provides the client registry (storage.ClientReader).
func WithClients(v storage.ClientReader) Option {
	return func(b *builder) {
		b.deps[DepClients] = v
	}
}

// WithAuthorizationRequests provides the pushed authorization request store
// (storage.AuthorizationRequest).
func WithAuthorizationRequests(v storage.AuthorizationRequest) Option {
	return func(b *builder) {
		b.deps[DepAuthorizationRequests] = v
	}
}

// WithAuthorizationCodeSessions provides the authorization-code session
// store (storage.AuthorizationCodeSession).
func WithAuthorizationCodeSessions(v storage.AuthorizationCodeSession) Option {
	return func(b *builder) {
		b.deps[DepAuthorizationCodeSessions] = v
	}
}

// WithDeviceCodeSessions provides the device-code session store
// (storage.DeviceCodeSession).
func WithDeviceCodeSessions(v storage.DeviceCodeSession) Option {
	return func(b *builder) {
		b.deps[DepDeviceCodeSessions] = v
	}
}

// WithBackchannelSessions provides the CIBA backchannel session store
// (storage.BackchannelAuthenticationSession).
func WithBackchannelSessions(v storage.BackchannelAuthenticationSession) Option {
	return func(b *builder) {
		b.deps[DepBackchannelSessions] = v
	}
}

// WithTokens provides the token store (storage.Token).
func WithTokens(v storage.Token) Option {
	return func(b *builder) {
		b.deps[DepTokens] = v
	}
}

// WithResources provides the resource registry (storage.ResourceReader).
func WithResources(v storage.ResourceReader) Option {
	return func(b *builder) {
		b.deps[DepResources] = v
	}
}

// WithDPoPProofs provides the DPoP jti replay store (storage.DPoP).
func WithDPoPProofs(v storage.DPoP) Option {
	return func(b *builder) {
		b.deps[DepDPoPProofs] = v
	}
}

// WithUserCodeAttempts provides the user-code throttle
// (storage.UserCodeAttempts).
func WithUserCodeAttempts(v storage.UserCodeAttempts) Option {
	return func(b *builder) {
		b.deps[DepUserCodeAttempts] = v
	}
}

// WithAccessTokens provides the access-token generator (token.Generator).
func WithAccessTokens(v token.Generator) Option {
	return func(b *builder) {
		b.deps[DepAccessTokens] = v
	}
}

// WithRefreshTokens provides the refresh-token generator (token.Generator).
func WithRefreshTokens(v token.Generator) Option {
	return func(b *builder) {
		b.deps[DepRefreshTokens] = v
	}
}

// WithDelegationPolicy provides the RFC 8693 may_act delegation policy
// (token.DelegationPolicy; optional — absent means no re-delegation).
func WithDelegationPolicy(v servtoken.DelegationPolicy) Option {
	return func(b *builder) {
		b.deps[DepDelegationPolicy] = v
	}
}

// WithIDJAGVerifier provides the ID-JAG verifier (idjag.Verifier;
// optional — absent makes jwt-bearer fail closed).
func WithIDJAGVerifier(v idjag.Verifier) Option {
	return func(b *builder) {
		b.deps[DepIDJAGVerifier] = v
	}
}

// WithIDJAGSigner provides the ID-JAG signer (idjag.Signer; optional —
// absent makes ID-JAG issuance fail closed).
func WithIDJAGSigner(v idjag.Signer) Option {
	return func(b *builder) {
		b.deps[DepIDJAGSigner] = v
	}
}

// WithIDJAGAudienceResolver provides the ID-JAG audience resolver
// (token.IDJAGAudienceResolver).
func WithIDJAGAudienceResolver(v servtoken.IDJAGAudienceResolver) Option {
	return func(b *builder) {
		b.deps[DepIDJAGAudienceResolver] = v
	}
}

// WithIDJAGSubjectResolver provides the ID-JAG subject resolver
// (token.IDJAGSubjectResolver).
func WithIDJAGSubjectResolver(v servtoken.IDJAGSubjectResolver) Option {
	return func(b *builder) {
		b.deps[DepIDJAGSubjectResolver] = v
	}
}

// WithIDTokenGen provides the opt-in id_token generator
// (token.Generator; D-12.1 — absent means no id_token issuance).
func WithIDTokenGen(v token.Generator) Option {
	return func(b *builder) {
		b.deps[DepIDTokenGen] = v
	}
}
