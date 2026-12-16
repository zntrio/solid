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

// Package httpderive mounts the HTTP endpoint surface of an authorization
// server from a validated assembly Configuration: enabled features become
// httpkit routes, and the middleware chain (security headers, the login
// seam, client authentication, the error issuer) is assembled here and
// applied per-surface exactly as the reference assembly wires it.
//
// This is the only assembly-adjacent package allowed to import transport
// packages (net/http, server/httpkit): everything upstream of the
// Configuration is transport-free by contract. It routes httpkit handlers;
// it does not reimplement or weaken any of them.
//
// See SPEC-derive-http.md and CAPABILITY-MAP.md at the repository root.
package httpderive

import (
	"fmt"
	"net/http"

	"zntr.io/solid/sdk/dpop"
	"zntr.io/solid/sdk/jarm"
	"zntr.io/solid/sdk/pairwise"
	"zntr.io/solid/server/assembly"
	"zntr.io/solid/server/assembly/features"
	"zntr.io/solid/server/assembly/paths"
	"zntr.io/solid/server/httpkit"
	"zntr.io/solid/server/profile"
	"zntr.io/solid/server/services"
	"zntr.io/solid/server/storage"
)

// ----------------------------------------------------------------------------
// Feature ids (owned by server/assembly/features)
// ----------------------------------------------------------------------------

// The route derivation switches on the stable feature ids of the built-in
// grant features. The ids are the contract between the feature package and
// this derivation; they are pinned here as constants so a rename in the
// feature package fails these cases loudly instead of silently dropping
// routes.
const (
	featureAuthorizationCode = "authorization_code"
	featureDeviceCode        = "device_code"
	featureCIBA              = "ciba"
)

// grantFeatureIDs is the grant-feature id set of the materializer's
// registry (features/materializer.go): the features that imply a token
// service. Third-party features are not grants — they own their transport
// mounting.
var grantFeatureIDs = []string{
	"authorization_code",
	"refresh_token",
	"client_credentials",
	"device_code",
	"token_exchange",
	"jwt_bearer",
	"ciba",
}

// ----------------------------------------------------------------------------
// HTTP-surface dependencies
// ----------------------------------------------------------------------------

// Deps carries the HTTP-surface inputs that are not in the Configuration:
// the presentation-layer services (authorization, device, backchannel),
// the middleware seams (client authentication, resource-owner login) and
// the crypto/presentation verifiers the httpkit handlers consume. It is
// transport-adjacent by design — the Configuration stays services+deps
// only, these are the values only the HTTP terminal can supply.
type Deps struct {
	// Authorization is the authorization-endpoint service (also backs PAR).
	Authorization services.Authorization

	// Device is the device-authorization service (RFC 8628).
	Device services.Device

	// Backchannel is the CIBA backchannel service (OpenID CIBA Core 1.0).
	Backchannel services.BackchannelAuthentication

	// ClientAuth is the client-authentication middleware applied to every
	// client-facing endpoint (token family, PAR, device authorization,
	// bc-authorize). Build it with httpkit.ClientAuthentication.
	ClientAuth httpkit.Adapter

	// Login is the resource-owner login seam applied to every user-facing
	// surface (authorize, device validation, backchannel validation). The
	// shape mirrors httpkit.BasicAuthentication, which is the reference
	// implementation.
	Login func(http.Handler) http.Handler

	// DPoPVerifier verifies DPoP proofs at the token and PAR endpoints
	// (RFC 9449). Build it with dpop.DefaultVerifier.
	DPoPVerifier dpop.Verifier

	// Profiles is the application-type profile constraining grants,
	// response types and token-endpoint auth methods. The reference
	// assembly uses profile.Strict().
	Profiles profile.Server

	// JARMEncoder encodes authorization responses (RFC 9470 response_mode
	// jwt).
	JARMEncoder jarm.ResponseEncoder

	// PairwiseEncoder derives pairwise subject identifiers for clients
	// registered with the pairwise subject type.
	PairwiseEncoder pairwise.Encoder

	// RequestObjectAlgorithms is the request-object (JAR, RFC 9101)
	// signature-algorithm allowlist accepted at the authorization and PAR
	// endpoints.
	RequestObjectAlgorithms []string
}

// ----------------------------------------------------------------------------
// Route derivation
// ----------------------------------------------------------------------------

// Routes derives the HTTP endpoint surface of cfg and mounts it on mux:
// every enabled feature contributes its protocol routes, and the
// middleware chain is applied per-surface as the reference assembly wires
// it — clientAuth + errorIssuer on client-facing endpoints, secHeaders +
// login + errorIssuer on user-facing surfaces.
//
// The caller keeps ownership of the non-derivable mounts: the RFC 8414
// discovery endpoints (fed by the metadata derivation), the JWKS endpoint
// and any trust-bundle endpoints. This function mounts the protocol
// surface only, using the shared path constants (server/assembly/paths) so
// the advertised document and the mounted routes can never disagree about
// a path.
//
// Routes fails fast with a single aggregated error when the enabled
// features require surface dependencies that Deps does not carry, or when
// the token service cannot be materialized from the Configuration — a
// miswired assembly must refuse to mount, not panic on the first request.
func Routes(cfg *assembly.Configuration, deps Deps, mux *http.ServeMux) error { //nolint:gocritic // hugeParam: value type pinned by SPEC-derive-http (mirrors metadata.Overrides)
	if cfg == nil {
		return fmt.Errorf("httpderive: nil configuration")
	}
	if mux == nil {
		return fmt.Errorf("httpderive: nil mux")
	}

	enabled := enabledFeatures(cfg)

	// Assemble the per-surface middleware stacks once, then fail fast on
	// every missing surface dependency before mounting anything: a
	// half-mounted route table is the worst outcome.
	issuer := cfg.Issuer()
	chain := newChain(issuer, &deps)
	if err := chain.validate(enabled); err != nil {
		return err
	}

	// Resolve the token service once — only when the token endpoint family
	// is part of the derived surface. The materializer's contract is a
	// Configuration built through the builder (it panics on a
	// configuration with missing grant deps); a feature set without any
	// built-in grant has no token service and mounts no token route.
	var tokenz services.Token
	if tokenSurfaceEnabled(enabled) {
		if err := validateTokenSurfaceDeps(cfg); err != nil {
			return err
		}
		svc, err := features.TokenService(cfg)
		if err != nil {
			return fmt.Errorf("httpderive: unable to materialize token service: %w", err)
		}
		tokenz = svc
	}

	// Authorization endpoint surface (RFC 6749 section 3.1): the
	// interactive flow — authorize + PAR.
	if _, ok := enabled[featureAuthorizationCode]; ok {
		mux.Handle(paths.Authorization, chain.userFacing(
			httpkit.Authorization(issuer, deps.Authorization, clientsReader(cfg), deps.JARMEncoder, deps.PairwiseEncoder, deps.RequestObjectAlgorithms, deps.Profiles),
		))
		mux.Handle(paths.PushedAuthorizationRequest, chain.clientFacing(
			httpkit.PushedAuthorizationRequest(issuer, deps.Authorization, deps.DPoPVerifier, deps.RequestObjectAlgorithms, deps.Profiles),
		))
	}

	// Token endpoint surface (RFC 6749 section 3.2): mounted whenever a
	// grant feature is enabled — the token service exists exactly then
	// (token.New refuses an empty grant registry, and the builder refuses
	// an empty feature set).
	if tokenSurfaceEnabled(enabled) {
		mux.Handle(paths.Token, chain.clientFacing(
			httpkit.Token(issuer, tokenz, deps.DPoPVerifier, deps.Profiles),
		))
		mux.Handle(paths.Introspection, chain.clientFacing(
			httpkit.TokenIntrospection(issuer, tokenz),
		))
		mux.Handle(paths.Revocation, chain.clientFacing(
			httpkit.TokenRevocation(issuer, tokenz),
		))
	}

	// Device endpoint surface (RFC 8628 sections 3.1/3.3).
	if _, ok := enabled[featureDeviceCode]; ok {
		mux.Handle(paths.DeviceAuthorization, chain.clientFacing(
			httpkit.DeviceAuthorization(issuer, deps.Device, issuer+paths.Device),
		))
		mux.Handle(paths.Device, chain.userFacing(
			httpkit.Device(issuer, deps.Device),
		))
	}

	// CIBA endpoint surface (OpenID CIBA Core 1.0 sections 7/8).
	if _, ok := enabled[featureCIBA]; ok {
		mux.Handle(paths.BackchannelAuthentication, chain.clientFacing(
			httpkit.BackchannelAuthorization(issuer, deps.Backchannel),
		))
		mux.Handle(paths.Backchannel, chain.userFacing(
			httpkit.BackchannelValidation(issuer, deps.Backchannel),
		))
	}

	return nil
}

// ----------------------------------------------------------------------------
// Derivation helpers
// ----------------------------------------------------------------------------

// enabledFeatures collects the enabled feature ids of the configuration.
func enabledFeatures(cfg *assembly.Configuration) map[string]struct{} {
	out := make(map[string]struct{}, len(cfg.Features()))
	for _, f := range cfg.Features() {
		out[string(f.ID())] = struct{}{}
	}
	return out
}

// tokenSurfaceEnabled reports whether the token endpoint family is part of
// the derived surface: any enabled grant feature implies the token
// service exists, so the token, introspection and revocation endpoints
// are wired. Third-party features without a grant contribute nothing —
// they own their transport mounting.
func tokenSurfaceEnabled(enabled map[string]struct{}) bool {
	for _, id := range grantFeatureIDs {
		if _, ok := enabled[id]; ok {
			return true
		}
	}
	return false
}

// validateTokenSurfaceDeps asserts the token service's core dependencies
// are present in the configuration before materialization: the grant
// features' manifests cover their own session stores, generators and token
// store at Build time, but the client registry is a core service
// dependency no grant manifest declares — an assembly of grants that all
// skip it (e.g. refresh_token only) would otherwise reach the
// materializer's fail-fast panic instead of a Routes error.
func validateTokenSurfaceDeps(cfg *assembly.Configuration) error {
	if v, ok := cfg.Dep(assembly.DepClients); !ok || v == nil {
		return fmt.Errorf("httpderive: token endpoint surface requires the clients dependency (provide via assembly.WithClients)")
	}
	return nil
}

// clientsReader resolves the client registry from the configuration's
// dependency set. The authorization handler resolves client details per
// request; the With* options guarantee the stored shape.
func clientsReader(cfg *assembly.Configuration) storage.ClientReader {
	v, ok := cfg.Dep(assembly.DepClients)
	if !ok || v == nil {
		// Unreachable for a configuration carrying the authorization_code
		// feature: Build() refuses the assembly without the clients
		// dependency, and the mount below only runs for that feature.
		return nil
	}
	clients, _ := v.(storage.ClientReader)
	return clients
}
