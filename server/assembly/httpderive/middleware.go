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

package httpderive

import (
	"fmt"
	"net/http"
	"sort"
	"strings"

	"zntr.io/solid/server/assembly/paths"
	"zntr.io/solid/server/httpkit"
)

// ----------------------------------------------------------------------------
// Middleware chain
// ----------------------------------------------------------------------------

// chain assembles the per-surface middleware stacks of the derived route
// table. The stacks mirror the reference assembly exactly:
//
//   - client-facing endpoints (token family, PAR, device authorization,
//     bc-authorize): client authentication, then the error issuer.
//   - user-facing surfaces (authorize, device validation, backchannel
//     validation): security headers, the resource-owner login seam, then
//     the error issuer.
//
// httpkit.Adapt applies adapters in order, so the first listed adapter is
// the outermost: requests traverse clientAuth → errorIssuer → handler on
// client-facing surfaces, and secHeaders → login → errorIssuer → handler
// on user-facing surfaces.
type chain struct {
	issuer      string
	deps        *Deps
	clientAuth  httpkit.Adapter
	login       func(http.Handler) http.Handler
	secHeaders  httpkit.Adapter
	errorIssuer httpkit.Adapter
}

// newChain assembles the middleware stacks from the issuer and the
// HTTP-surface dependencies. The httpkit adapters (SecurityHeaders,
// WithErrorIssuer) are built once and shared by every surface; the
// injected seams (ClientAuth, Login) are carried through so validation
// can check them against the enabled surface.
func newChain(issuer string, deps *Deps) *chain {
	return &chain{
		issuer:      issuer,
		deps:        deps,
		clientAuth:  deps.ClientAuth,
		login:       deps.Login,
		secHeaders:  httpkit.SecurityHeaders(),
		errorIssuer: httpkit.WithErrorIssuer(issuer),
	}
}

// clientFacing wraps a client-authenticated endpoint handler: the client
// resolves its identity through the ClientAuth middleware; 401 challenges
// carry the configured issuer as their realm.
func (c *chain) clientFacing(h http.Handler) http.Handler {
	return httpkit.Adapt(h, c.clientAuth, c.errorIssuer)
}

// userFacing wraps an interactive, user-facing surface handler: strict
// security headers on every response, the resource-owner login seam as a
// gate before the handler, and the error-issuer realm on 401 challenges.
func (c *chain) userFacing(h http.Handler) http.Handler {
	return httpkit.Adapt(h, c.secHeaders, c.login, c.errorIssuer)
}

// ----------------------------------------------------------------------------
// Surface-dependency validation
// ----------------------------------------------------------------------------

// surfaceDep describes one middleware or handler input the derived surface
// requires, the endpoints affected when it is missing, and the Deps field
// that supplies it.
type surfaceDep struct {
	field     string
	endpoints []string
	present   func(d *Deps) bool
}

// The endpoint sets of the derived surface, named once: the validation
// matrix and the affected-endpoint resolution below share them.
var (
	// tokenFamilyEndpoints is the token endpoint family.
	tokenFamilyEndpoints = []string{paths.Token, paths.Introspection, paths.Revocation}

	// clientFacingEndpoints is the full client-authenticated surface.
	clientFacingEndpoints = append([]string{
		paths.PushedAuthorizationRequest,
		paths.DeviceAuthorization,
		paths.BackchannelAuthentication,
	}, tokenFamilyEndpoints...)

	// userFacingEndpoints is the full interactive surface gated by the
	// login seam.
	userFacingEndpoints = []string{paths.Authorization, paths.Device, paths.Backchannel}
)

// surfaceDeps is the validation matrix: the derivation's own view of what
// each mounted endpoint consumes, independent of the httpkit constructor
// signatures. Adding a route means adding its dependencies here so a
// miswired Deps fails at mount time, never as a runtime nil dereference.
var surfaceDeps = []surfaceDep{
	// The client-authentication middleware protects every client-facing
	// endpoint.
	{
		field:     "ClientAuth",
		endpoints: clientFacingEndpoints,
		present:   func(d *Deps) bool { return d.ClientAuth != nil },
	},
	// The authorization surface: the service backs authorize + PAR; the
	// DPoP verifier and the application-type profile gate both; JARM and
	// the pairwise encoder are authorize-only.
	{
		field:     "Authorization",
		endpoints: []string{paths.Authorization, paths.PushedAuthorizationRequest},
		present:   func(d *Deps) bool { return d.Authorization != nil },
	},
	{
		field:     "DPoPVerifier",
		endpoints: []string{paths.Token, paths.PushedAuthorizationRequest},
		present:   func(d *Deps) bool { return d.DPoPVerifier != nil },
	},
	{
		field: "Profiles",
		endpoints: append([]string{
			paths.Authorization, paths.PushedAuthorizationRequest,
		}, tokenFamilyEndpoints...),
		present: func(d *Deps) bool { return d.Profiles != nil },
	},
	{
		field:     "JARMEncoder",
		endpoints: []string{paths.Authorization},
		present:   func(d *Deps) bool { return d.JARMEncoder != nil },
	},
	{
		field:     "PairwiseEncoder",
		endpoints: []string{paths.Authorization},
		present:   func(d *Deps) bool { return d.PairwiseEncoder != nil },
	},
	// The device surface: the service backs both endpoints; the login
	// seam gates the user-facing validation page.
	{
		field:     "Device",
		endpoints: []string{paths.DeviceAuthorization, paths.Device},
		present:   func(d *Deps) bool { return d.Device != nil },
	},
	// The CIBA surface: the service backs both endpoints; the login seam
	// gates the user-facing validation page.
	{
		field:     "Backchannel",
		endpoints: []string{paths.BackchannelAuthentication, paths.Backchannel},
		present:   func(d *Deps) bool { return d.Backchannel != nil },
	},
	// The login seam gates every user-facing surface.
	{
		field:     "Login",
		endpoints: userFacingEndpoints,
		present:   func(d *Deps) bool { return d.Login != nil },
	},
}

// validate reports every missing surface dependency of the enabled
// feature set as a single aggregated error, one line per dependency with
// the affected endpoints — the same fail-fast posture as the assembly
// builder. Routes must not mount a half-wired surface.
func (c *chain) validate(enabled map[string]struct{}) error {
	var lines []string

	for _, dep := range surfaceDeps {
		if !mountsAny(dep.endpoints, enabled) {
			continue // the feature set does not mount this surface
		}
		if dep.present == nil || dep.present(c.deps) {
			continue // present
		}
		lines = append(lines, fmt.Sprintf("httpderive: Deps.%s is required by %s",
			dep.field, strings.Join(affected(dep.endpoints, enabled), ", ")))
	}

	if len(lines) == 0 {
		return nil
	}
	sort.Strings(lines)
	return fmt.Errorf("httpderive: missing HTTP-surface dependencies:\n\t%s",
		strings.Join(lines, "\n\t"))
}

// mountsAny reports whether any of the endpoints is mounted by the enabled
// feature set.
func mountsAny(endpoints []string, enabled map[string]struct{}) bool {
	for _, e := range endpoints {
		if isEndpointEnabled(e, enabled) {
			return true
		}
	}
	return false
}

// affected filters the endpoints down to those the enabled feature set
// actually mounts, so the error names exactly the surface at fault.
func affected(endpoints []string, enabled map[string]struct{}) []string {
	var out []string
	for _, e := range endpoints {
		if isEndpointEnabled(e, enabled) {
			out = append(out, e)
		}
	}
	return out
}

// isEndpointEnabled maps an endpoint path to the feature that mounts it.
// The token family is mounted whenever any grant feature is enabled.
func isEndpointEnabled(endpoint string, enabled map[string]struct{}) bool {
	switch endpoint {
	case paths.Authorization, paths.PushedAuthorizationRequest:
		_, ok := enabled[featureAuthorizationCode]
		return ok
	case paths.Token, paths.Introspection, paths.Revocation:
		return tokenSurfaceEnabled(enabled)
	case paths.DeviceAuthorization, paths.Device:
		_, ok := enabled[featureDeviceCode]
		return ok
	case paths.BackchannelAuthentication, paths.Backchannel:
		_, ok := enabled[featureCIBA]
		return ok
	default:
		return false
	}
}
