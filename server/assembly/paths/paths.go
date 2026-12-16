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

// Package paths is the single source of authorization-server endpoint path
// constants. The metadata derivation (server/assembly/metadata) and the
// HTTP route derivation (server/assembly/httpderive) both consume these
// constants so the advertised document and the mounted routes can never
// disagree about a path.
package paths

// Authorization-server endpoint paths, mirrored from the reference assembly
// (examples/authorizationserver). Changing a constant here changes both the
// discovery document and the route table — deliberately.
const (
	// Authorization is the interactive authorization endpoint.
	Authorization = "/authorize"

	// PushedAuthorizationRequest is the PAR endpoint (RFC 9126).
	PushedAuthorizationRequest = "/par"

	// Token is the token endpoint (RFC 6749 section 3.2).
	Token = "/token"

	// Introspection is the token introspection endpoint (RFC 7662).
	Introspection = "/token/introspect"

	// Revocation is the token revocation endpoint (RFC 7009).
	Revocation = "/token/revoke"

	// DeviceAuthorization is the device-authorization endpoint
	// (RFC 8628 section 3.1).
	DeviceAuthorization = "/device/authorize"

	// Device is the device-interaction endpoint (RFC 8628 section 3.3).
	Device = "/device"

	// BackchannelAuthentication is the CIBA authorization endpoint
	// (OpenID CIBA Core 1.0 section 7).
	BackchannelAuthentication = "/bc-authorize"

	// Backchannel is the CIBA validation endpoint (OpenID CIBA Core 1.0
	// section 8).
	Backchannel = "/backchannel"

	// JWKS is the server JWK Set endpoint.
	JWKS = "/keys"

	// Metadata is the RFC 8414 discovery document endpoint (OAuth). The
	// OpenID variant uses the same handler under its well-known name.
	Metadata = "/.well-known/oauth-authorization-server"
)
