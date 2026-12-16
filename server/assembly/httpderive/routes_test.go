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
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.uber.org/mock/gomock"

	clientv1 "zntr.io/solid/api/oidc/client/v1"
	discoveryv1 "zntr.io/solid/api/oidc/discovery/v1"
	flowv1 "zntr.io/solid/api/oidc/flow/v1"
	"zntr.io/solid/sdk/dpop"
	tokenmock "zntr.io/solid/sdk/token/mock"
	"zntr.io/solid/server/assembly"
	"zntr.io/solid/server/assembly/features"
	"zntr.io/solid/server/assembly/metadata"
	"zntr.io/solid/server/assembly/paths"
	"zntr.io/solid/server/httpkit"
	"zntr.io/solid/server/profile"
	"zntr.io/solid/server/services"
	"zntr.io/solid/server/storage"
	storagemock "zntr.io/solid/server/storage/mock"
)

// ----------------------------------------------------------------------------
// Test fixtures
// ----------------------------------------------------------------------------

const testIssuer = "https://as.example.org"

// fullBuilderWithClients assembles a builder with every dependency slot
// filled, sharing the given client registry with the HTTP surface under
// test (mirrors the reference wiring, where the client reader backs both
// the client-auth middleware and the authorization endpoint).
func fullBuilderWithClients(ctrl *gomock.Controller, clients storage.ClientReader) assembly.Builder {
	tg := tokenmock.NewMockGenerator(ctrl)
	return assembly.NewAuthorizationServer(testIssuer,
		assembly.WithClients(clients),
		assembly.WithAuthorizationRequests(storagemock.NewMockAuthorizationRequest(ctrl)),
		assembly.WithAuthorizationCodeSessions(storagemock.NewMockAuthorizationCodeSession(ctrl)),
		assembly.WithDeviceCodeSessions(storagemock.NewMockDeviceCodeSession(ctrl)),
		assembly.WithBackchannelSessions(storagemock.NewMockBackchannelAuthenticationSession(ctrl)),
		assembly.WithTokens(storagemock.NewMockToken(ctrl)),
		assembly.WithResources(storagemock.NewMockResourceReader(ctrl)),
		assembly.WithDPoPProofs(storagemock.NewMockDPoP(ctrl)),
		assembly.WithUserCodeAttempts(storagemock.NewMockUserCodeAttempts(ctrl)),
		assembly.WithAccessTokens(tg),
		assembly.WithRefreshTokens(tg),
		assembly.WithIDTokenGen(tg),
	)
}

// fullBuilder is fullBuilderWithClients with a fresh client-registry mock.
func fullBuilder(ctrl *gomock.Controller) assembly.Builder {
	return fullBuilderWithClients(ctrl, storagemock.NewMockClientReader(ctrl))
}

// allGrants is the seven-grant feature set of the reference assembly.
func allGrants() []assembly.Feature {
	return []assembly.Feature{
		features.AuthorizationCodeGrant(),
		features.RefreshTokenGrant(),
		features.ClientCredentialsGrant(),
		features.DeviceCodeGrant(),
		features.TokenExchangeGrant(),
		features.JWTBearerGrant(),
		features.CIBAGrant(),
	}
}

// ----------------------------------------------------------------------------
// Stub services and presentation inputs
// ----------------------------------------------------------------------------

// stubAuthz is a services.Authorization whose every request fails — the
// chain tests observe the response envelope, not the service outcome.
type stubAuthz struct{}

func (stubAuthz) Authorize(_ context.Context, _ *flowv1.AuthorizeRequest) (*flowv1.AuthorizeResponse, error) {
	return nil, context.Canceled
}

func (stubAuthz) Register(_ context.Context, _ *flowv1.RegistrationRequest) (*flowv1.RegistrationResponse, error) {
	return nil, context.Canceled
}

// stubDevice is a services.Device whose every request fails.
type stubDevice struct{}

func (stubDevice) Authorize(_ context.Context, _ *flowv1.DeviceAuthorizationRequest) (*flowv1.DeviceAuthorizationResponse, error) {
	return nil, context.Canceled
}

func (stubDevice) Validate(_ context.Context, _ *flowv1.DeviceCodeValidationRequest) (*flowv1.DeviceCodeValidationResponse, error) {
	return nil, context.Canceled
}

func (stubDevice) Deny(_ context.Context, _ *flowv1.DeviceCodeValidationRequest) (*flowv1.DeviceCodeValidationResponse, error) {
	return nil, context.Canceled
}

// stubBackchannel is a services.BackchannelAuthentication whose every
// request fails.
type stubBackchannel struct{}

func (stubBackchannel) Authorize(_ context.Context, _ *flowv1.BackchannelAuthenticationRequest) (*flowv1.BackchannelAuthenticationResponse, error) {
	return nil, context.Canceled
}

func (stubBackchannel) Validate(_ context.Context, _ *flowv1.BackchannelAuthenticationValidationRequest) (*flowv1.BackchannelAuthenticationValidationResponse, error) {
	return nil, context.Canceled
}

func (stubBackchannel) Deny(_ context.Context, _ *flowv1.BackchannelAuthenticationValidationRequest) (*flowv1.BackchannelAuthenticationValidationResponse, error) {
	return nil, context.Canceled
}

// stubDPoPVerifier accepts every proof.
type stubDPoPVerifier struct{}

func (stubDPoPVerifier) Verify(_ context.Context, _, _, _ string, _ ...dpop.Option) (string, error) {
	return "jkt-stub", nil
}

// stubJARMEncoder signs nothing.
type stubJARMEncoder struct{}

func (stubJARMEncoder) Encode(_ context.Context, _ string, _ *flowv1.AuthorizeResponse) (string, error) {
	return "jarm-stub", nil
}

// stubPairwiseEncoder hashes nothing.
type stubPairwiseEncoder struct{}

func (stubPairwiseEncoder) Encode(_, _ string) (string, error) {
	return "sub-stub", nil
}

// passThroughClientAuth satisfies the ClientAuth slot without any client
// resolution: tests exercising client authentication mount the real
// httpkit.ClientAuthentication middleware instead.
func passThroughClientAuth(next http.Handler) http.Handler {
	return next
}

// recordingLogin records invocation of the login seam before delegating.
type recordingLogin struct {
	called *bool
}

func (l recordingLogin) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*l.called = true
		next.ServeHTTP(w, r)
	})
}

// passThroughLogin satisfies the Login slot without gating: route-set
// tests are not exercising the login seam.
func passThroughLogin(next http.Handler) http.Handler {
	return next
}

// deps builds the full Deps fixture with stub services and pass-through
// middleware seams; the chain tests override them with recording or real
// implementations.
func deps() Deps {
	return Deps{
		Authorization:           stubAuthz{},
		Device:                  stubDevice{},
		Backchannel:             stubBackchannel{},
		ClientAuth:              passThroughClientAuth,
		Login:                   passThroughLogin,
		DPoPVerifier:            stubDPoPVerifier{},
		Profiles:                profile.Strict(),
		JARMEncoder:             stubJARMEncoder{},
		PairwiseEncoder:         stubPairwiseEncoder{},
		RequestObjectAlgorithms: []string{"ES256"},
	}
}

// ----------------------------------------------------------------------------
// Probing helpers
// ----------------------------------------------------------------------------

// protocolPaths is the full protocol path surface (the reference route
// table minus the caller-owned well-known/JWKS/SPIFFE mounts).
var protocolPaths = []string{
	paths.Authorization,
	paths.PushedAuthorizationRequest,
	paths.Token,
	paths.Introspection,
	paths.Revocation,
	paths.DeviceAuthorization,
	paths.Device,
	paths.BackchannelAuthentication,
	paths.Backchannel,
}

// buildMux runs Routes on a fresh mux.
func buildMux(t *testing.T, cfg *assembly.Configuration, d Deps) *http.ServeMux {
	t.Helper()
	mux := http.NewServeMux()
	if err := Routes(cfg, d, mux); err != nil {
		t.Fatalf("Routes() error = %v, want nil", err)
	}
	return mux
}

// mountedRoutes resolves each protocol path through the mux and reports
// which ones are backed by a registered handler.
func mountedRoutes(t *testing.T, cfg *assembly.Configuration, d Deps) map[string]bool {
	t.Helper()
	mux := buildMux(t, cfg, d)

	out := make(map[string]bool, len(protocolPaths))
	for _, p := range protocolPaths {
		req := httptest.NewRequest(http.MethodPost, p, nil)
		_, pattern := mux.Handler(req)
		out[p] = pattern != ""
	}
	return out
}

// probeRoute serves one request through a freshly derived mux and returns
// the recorder.
func probeRoute(t *testing.T, cfg *assembly.Configuration, d Deps, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	mux := buildMux(t, cfg, d)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	return w
}

// ----------------------------------------------------------------------------
// Route-set derivation
// ----------------------------------------------------------------------------

// TestRoutesFullGrantSetMountsAllProtocolEndpoints asserts the seven-grant
// reference assembly mounts every protocol endpoint of the reference route
// table (the well-known, JWKS and SPIFFE mounts stay caller-owned).
func TestRoutesFullGrantSetMountsAllProtocolEndpoints(t *testing.T) {
	ctrl := gomock.NewController(t)
	cfg, err := fullBuilder(ctrl).Enable(allGrants()...).Build()
	if err != nil {
		t.Fatalf("Build() error = %v, want nil", err)
	}

	mounted := mountedRoutes(t, cfg, deps())
	if len(mounted) != len(protocolPaths) {
		t.Errorf("mounted %d of %d protocol paths, want all", len(mounted), len(protocolPaths))
	}
	for _, p := range protocolPaths {
		if !mounted[p] {
			t.Errorf("route %s not mounted, want mounted (seven-grant assembly)", p)
		}
	}
}

// TestRoutesDeviceCodeOnly asserts a device_code-only assembly mounts the
// device pair and the shared token surface — and neither the
// authorization/PAR pair nor the CIBA pair.
func TestRoutesDeviceCodeOnly(t *testing.T) {
	ctrl := gomock.NewController(t)
	cfg, err := fullBuilder(ctrl).Enable(features.DeviceCodeGrant()).Build()
	if err != nil {
		t.Fatalf("Build() error = %v, want nil", err)
	}

	mounted := mountedRoutes(t, cfg, deps())
	for _, p := range []string{paths.Token, paths.Introspection, paths.Revocation, paths.DeviceAuthorization, paths.Device} {
		if !mounted[p] {
			t.Errorf("route %s not mounted, want mounted (device_code-only assembly)", p)
		}
	}
	for _, p := range []string{paths.Authorization, paths.PushedAuthorizationRequest, paths.BackchannelAuthentication, paths.Backchannel} {
		if mounted[p] {
			t.Errorf("route %s mounted, want NOT mounted (device_code-only assembly)", p)
		}
	}
}

// TestRoutesAuthorizationCodeOnly asserts an authorization_code-only
// assembly mounts the authorize + PAR pair and the token surface — and
// neither the device pair nor the CIBA pair.
func TestRoutesAuthorizationCodeOnly(t *testing.T) {
	ctrl := gomock.NewController(t)
	cfg, err := fullBuilder(ctrl).Enable(features.AuthorizationCodeGrant()).Build()
	if err != nil {
		t.Fatalf("Build() error = %v, want nil", err)
	}

	mounted := mountedRoutes(t, cfg, deps())
	for _, p := range []string{paths.Authorization, paths.PushedAuthorizationRequest, paths.Token, paths.Introspection, paths.Revocation} {
		if !mounted[p] {
			t.Errorf("route %s not mounted, want mounted (authorization_code-only assembly)", p)
		}
	}
	for _, p := range []string{paths.DeviceAuthorization, paths.Device, paths.BackchannelAuthentication, paths.Backchannel} {
		if mounted[p] {
			t.Errorf("route %s mounted, want NOT mounted (authorization_code-only assembly)", p)
		}
	}
}

// TestRoutesCIBAOnly asserts a ciba-only assembly mounts the backchannel
// pair and the token surface — and neither the authorization/PAR pair nor
// the device pair.
func TestRoutesCIBAOnly(t *testing.T) {
	ctrl := gomock.NewController(t)
	cfg, err := fullBuilder(ctrl).Enable(features.CIBAGrant()).Build()
	if err != nil {
		t.Fatalf("Build() error = %v, want nil", err)
	}

	mounted := mountedRoutes(t, cfg, deps())
	for _, p := range []string{paths.BackchannelAuthentication, paths.Backchannel, paths.Token, paths.Introspection, paths.Revocation} {
		if !mounted[p] {
			t.Errorf("route %s not mounted, want mounted (ciba-only assembly)", p)
		}
	}
	for _, p := range []string{paths.Authorization, paths.PushedAuthorizationRequest, paths.DeviceAuthorization, paths.Device} {
		if mounted[p] {
			t.Errorf("route %s mounted, want NOT mounted (ciba-only assembly)", p)
		}
	}
}

// TestRoutesMachineGrantsMountOnlyTokenSurface asserts the machine-to-
// machine grants (client_credentials, refresh_token, token_exchange,
// jwt_bearer) contribute only the shared token surface: no interactive
// endpoints, no device pair, no CIBA pair.
func TestRoutesMachineGrantsMountOnlyTokenSurface(t *testing.T) {
	for _, f := range []assembly.Feature{
		features.ClientCredentialsGrant(),
		features.RefreshTokenGrant(),
		features.TokenExchangeGrant(),
		features.JWTBearerGrant(),
	} {
		ctrl := gomock.NewController(t)
		cfg, err := fullBuilder(ctrl).Enable(f).Build()
		if err != nil {
			t.Fatalf("Build() error = %v, want nil", err)
		}

		mounted := mountedRoutes(t, cfg, deps())
		for _, p := range []string{paths.Token, paths.Introspection, paths.Revocation} {
			if !mounted[p] {
				t.Errorf("[%s] route %s not mounted, want mounted (machine-grant assembly)", f.ID(), p)
			}
		}
		for _, p := range []string{
			paths.Authorization, paths.PushedAuthorizationRequest,
			paths.DeviceAuthorization, paths.Device,
			paths.BackchannelAuthentication, paths.Backchannel,
		} {
			if mounted[p] {
				t.Errorf("[%s] route %s mounted, want NOT mounted (machine-grant assembly)", f.ID(), p)
			}
		}
	}
}

// TestRoutesNotEnabledAreUnreachable404 asserts the drift-kill property at
// the transport level: a path whose feature is not enabled answers 404
// from the mux, never a protocol response from a mounted handler.
func TestRoutesNotEnabledAreUnreachable404(t *testing.T) {
	ctrl := gomock.NewController(t)
	cfg, err := fullBuilder(ctrl).Enable(features.DeviceCodeGrant()).Build()
	if err != nil {
		t.Fatalf("Build() error = %v, want nil", err)
	}

	for _, p := range []string{paths.Authorization, paths.PushedAuthorizationRequest, paths.BackchannelAuthentication, paths.Backchannel} {
		w := probeRoute(t, cfg, deps(), httptest.NewRequest(http.MethodGet, p, nil))
		if w.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want %d (feature not enabled)", p, w.Code, http.StatusNotFound)
		}
	}
}

// TestRoutesCustomFeatureOnlyMountsNothing documents the extension
// boundary: a third-party feature that is not one of the built-in grants
// contributes no route to the derived surface (extensions own their
// transport mounting), and Routes neither fails nor invents endpoints.
func TestRoutesCustomFeatureOnlyMountsNothing(t *testing.T) {
	ctrl := gomock.NewController(t)
	cfg, err := fullBuilder(ctrl).Enable(customGrantFeature{}).Build()
	if err != nil {
		t.Fatalf("Build() error = %v, want nil", err)
	}

	mounted := mountedRoutes(t, cfg, deps())
	for _, p := range protocolPaths {
		if mounted[p] {
			t.Errorf("route %s mounted, want NOT mounted (custom feature carries no built-in grant)", p)
		}
	}
}

// customGrantFeature is a third-party feature proving the derivation
// ignores unknown feature ids (the extension seam of the assembly core).
type customGrantFeature struct{}

func (customGrantFeature) ID() assembly.FeatureID                { return "test_grant" }
func (customGrantFeature) Manifest() assembly.Manifest           { return assembly.Manifest{} }
func (customGrantFeature) Metadata() *discoveryv1.ServerMetadata { return nil }

// ----------------------------------------------------------------------------
// Route/metadata cross-module consistency
// ----------------------------------------------------------------------------

// TestAdvertisedEndpointsMatchMountedRoutes is the transport-level
// drift-kill test against derive-metadata: every feature-conditional
// endpoint the discovery document advertises resolves to a mounted route,
// and the device/CIBA endpoint pairs are advertised exactly when they are
// mounted.
//
// The authorization and PAR endpoints are advertised unconditionally by
// derive-metadata (strict-profile stance, see its derive_test.go), while
// the route derivation mounts them only for the authorization_code feature
// — they serve no grant otherwise. Their bidirectional consistency is
// therefore asserted only when authorization_code is enabled.
func TestAdvertisedEndpointsMatchMountedRoutes(t *testing.T) {
	tests := []struct {
		name string
		f    []assembly.Feature
	}{
		{"seven grants", allGrants()},
		{"device only", []assembly.Feature{features.DeviceCodeGrant()}},
		{"ciba only", []assembly.Feature{features.CIBAGrant()}},
		{"authorization code only", []assembly.Feature{features.AuthorizationCodeGrant()}},
		{"client credentials only", []assembly.Feature{features.ClientCredentialsGrant()}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			cfg, err := fullBuilder(ctrl).Enable(tt.f...).Build()
			if err != nil {
				t.Fatalf("Build() error = %v, want nil", err)
			}

			md := metadata.Derive(cfg, metadata.Overrides{})
			mounted := mountedRoutes(t, cfg, deps())

			// Every advertised endpoint backed by a mounted route: the
			// token family (always advertised, always mounted for a valid
			// assembly — the builder refuses zero-feature assemblies) and
			// the feature-conditional device/CIBA endpoints.
			advertised := []struct {
				absolute string
				route    string
			}{
				{md.TokenEndpoint, paths.Token},
				{md.IntrospectionEndpoint, paths.Introspection},
				{md.RevocationEndpoint, paths.Revocation},
				{md.DeviceAuthorizationEndpoint, paths.DeviceAuthorization},
				{md.BackchannelAuthenticationEndpoint, paths.BackchannelAuthentication},
			}
			for _, a := range advertised {
				if a.absolute == "" {
					continue // not advertised for this feature set
				}
				if !mounted[a.route] {
					t.Errorf("advertised endpoint %s (route %s) not mounted", a.absolute, a.route)
				}
			}

			// The inverse drift direction: feature-conditional endpoints
			// are advertised exactly when their route is mounted.
			if mounted[paths.DeviceAuthorization] != (md.DeviceAuthorizationEndpoint != "") {
				t.Errorf("device authorization endpoint mounted=%v but advertised=%q",
					mounted[paths.DeviceAuthorization], md.DeviceAuthorizationEndpoint)
			}
			if mounted[paths.BackchannelAuthentication] != (md.BackchannelAuthenticationEndpoint != "") {
				t.Errorf("backchannel authentication endpoint mounted=%v but advertised=%q",
					mounted[paths.BackchannelAuthentication], md.BackchannelAuthenticationEndpoint)
			}

			// Authorization/PAR: bidirectional only under authorization_code
			// (derive-metadata advertises them unconditionally; see the
			// comment above).
			if _, ok := enabledIDs(cfg)["authorization_code"]; ok {
				if md.AuthorizationEndpoint == "" || !mounted[paths.Authorization] {
					t.Errorf("authorization endpoint advertised=%q mounted=%v, want both (authorization_code enabled)",
						md.AuthorizationEndpoint, mounted[paths.Authorization])
				}
				if md.PushedAuthorizationRequestEndpoint == "" || !mounted[paths.PushedAuthorizationRequest] {
					t.Errorf("par endpoint advertised=%q mounted=%v, want both (authorization_code enabled)",
						md.PushedAuthorizationRequestEndpoint, mounted[paths.PushedAuthorizationRequest])
				}
			}
		})
	}
}

// enabledIDs collects the enabled feature ids of a configuration (mirror
// of the derivation's own resolution, for the cross-module test).
func enabledIDs(cfg *assembly.Configuration) map[string]struct{} {
	out := make(map[string]struct{})
	for _, f := range cfg.Features() {
		out[string(f.ID())] = struct{}{}
	}
	return out
}

// ----------------------------------------------------------------------------
// Middleware chain
// ----------------------------------------------------------------------------

// TestAuthorizeSurfaceChain asserts the user-facing stack on /authorize:
// security headers, the login seam, the error-issuer realm — a request
// through the chain carries the security headers, the 401 challenge names
// the configured issuer (never the request host), and the login seam ran.
func TestAuthorizeSurfaceChain(t *testing.T) {
	ctrl := gomock.NewController(t)
	cfg, err := fullBuilder(ctrl).Enable(allGrants()...).Build()
	if err != nil {
		t.Fatalf("Build() error = %v, want nil", err)
	}

	loginCalled := false
	d := deps()
	d.Login = recordingLogin{called: &loginCalled}.wrap

	r := httptest.NewRequest(http.MethodGet, paths.Authorization, nil)
	r.Host = "evil.example.org"
	w := probeRoute(t, cfg, d, r)

	if !loginCalled {
		t.Error("login seam not invoked on the authorize surface")
	}
	for header, want := range map[string]string{
		"X-Frame-Options":         "DENY",
		"X-Content-Type-Options":  "nosniff",
		"Content-Security-Policy": "default-src 'none'",
		"Referrer-Policy":         "no-referrer",
	} {
		// Cache-Control is deliberately not asserted here: on this error
		// path the handler overwrites the security-header value with the
		// RFC 6749 section 5.1 no-store directive, the stricter posture.
		if got := w.Header().Get(header); got != want {
			t.Errorf("authorize response header %s = %q, want %q", header, got, want)
		}
	}
	// The handler rejects the request (no subject in the context without a
	// real login) — the 401 challenge must carry the configured issuer as
	// its realm, not the client-controlled Host.
	if w.Code != http.StatusUnauthorized {
		t.Errorf("GET /authorize = %d, want %d (no subject)", w.Code, http.StatusUnauthorized)
	}
	if got := w.Header().Get("WWW-Authenticate"); !strings.Contains(got, testIssuer) {
		t.Errorf("WWW-Authenticate = %q, want realm containing the configured issuer %q", got, testIssuer)
	}
}

// TestDeviceAndBackchannelUserSurfacesApplyChain asserts the other two
// user-facing surfaces (device validation, backchannel validation) run
// the same user-facing stack: login seam first, security headers on the
// response.
func TestDeviceAndBackchannelUserSurfacesApplyChain(t *testing.T) {
	ctrl := gomock.NewController(t)
	cfg, err := fullBuilder(ctrl).Enable(allGrants()...).Build()
	if err != nil {
		t.Fatalf("Build() error = %v, want nil", err)
	}

	for _, target := range []string{paths.Device, paths.Backchannel} {
		loginCalled := false
		d := deps()
		d.Login = recordingLogin{called: &loginCalled}.wrap

		w := probeRoute(t, cfg, d, httptest.NewRequest(http.MethodGet, target, nil))
		if !loginCalled {
			t.Errorf("GET %s: login seam not invoked", target)
		}
		if v := w.Header().Get("X-Frame-Options"); v != "DENY" {
			t.Errorf("GET %s: X-Frame-Options = %q, want DENY", target, v)
		}
	}
}

// TestAuthorizeSurfaceLoginGateRejects401 asserts the login seam is a
// gate, not a decorator: with the real httpkit.BasicAuthentication as the
// seam, missing or wrong credentials answer 401 with a Basic challenge
// before the handler runs; valid credentials pass the gate into the
// handler (which then answers from its own validation).
func TestAuthorizeSurfaceLoginGateRejects401(t *testing.T) {
	ctrl := gomock.NewController(t)
	clients := storagemock.NewMockClientReader(ctrl)
	// The handler resolves every client lookup against the registry: an
	// unknown client is a 400 invalid_request (RFC 6749 section 4.1.2.1).
	clients.EXPECT().Get(gomock.Any(), gomock.Any()).Return(nil, storage.ErrNotFound).AnyTimes()
	cfg, err := fullBuilderWithClients(ctrl, clients).Enable(allGrants()...).Build()
	if err != nil {
		t.Fatalf("Build() error = %v, want nil", err)
	}

	d := deps()
	d.Login = httpkit.BasicAuthentication(func(u, p string) (string, *httpkit.AuthenticationEvent, bool) {
		if u == "hello" && p == "world" {
			return u, &httpkit.AuthenticationEvent{ACR: "urn:solid:loa:1fa:any"}, true
		}
		return "", nil, false
	})

	// No credentials: 401 with a Basic challenge.
	w := probeRoute(t, cfg, d, httptest.NewRequest(http.MethodGet, paths.Authorization, nil))
	if w.Code != http.StatusUnauthorized {
		t.Errorf("GET /authorize without credentials = %d, want %d", w.Code, http.StatusUnauthorized)
	}
	if got := w.Header().Get("WWW-Authenticate"); !strings.HasPrefix(got, "Basic ") {
		t.Errorf("WWW-Authenticate = %q, want a Basic challenge", got)
	}

	// Valid credentials: past the login gate, the handler answers from its
	// own validation (unknown client → 400).
	r := httptest.NewRequest(http.MethodGet, paths.Authorization, nil)
	r.SetBasicAuth("hello", "world")
	w2 := probeRoute(t, cfg, d, r)
	if w2.Code != http.StatusBadRequest {
		t.Errorf("GET /authorize with valid credentials = %d, want %d (handler-level unknown client)", w2.Code, http.StatusBadRequest)
	}
}

// TestTokenSurfaceAppliesClientAuthGate asserts the client-facing chain:
// through the real httpkit.ClientAuthentication middleware, a POST /token
// from a registered public client reaches the handler through the chain
// and answers from the grant registry (the public client is refused by
// the client_credentials grant itself — a protocol response, proving the
// request traversed client authentication into the handler).
func TestTokenSurfaceAppliesClientAuthGate(t *testing.T) {
	ctrl := gomock.NewController(t)
	clients := storagemock.NewMockClientReader(ctrl)
	proofs := storagemock.NewMockDPoP(ctrl)

	publicClient := &clientv1.Client{
		ClientId:   "public-client",
		ClientType: clientv1.ClientType_CLIENT_TYPE_PUBLIC,
	}
	clients.EXPECT().Get(gomock.Any(), "public-client").Return(publicClient, nil).AnyTimes()

	cfg, err := fullBuilderWithClients(ctrl, clients).Enable(allGrants()...).Build()
	if err != nil {
		t.Fatalf("Build() error = %v, want nil", err)
	}

	d := deps()
	d.ClientAuth = httpkit.ClientAuthentication(clients, testIssuer, nil, nil, proofs, nil)

	r := httptest.NewRequest(http.MethodPost, paths.Token,
		strings.NewReader("grant_type=client_credentials&client_id=public-client"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := probeRoute(t, cfg, d, r)

	if w.Code == http.StatusNotFound {
		t.Fatal("POST /token = 404, want the token route mounted")
	}
	if w.Code != http.StatusBadRequest {
		t.Errorf("POST /token through the client-auth chain = %d, want %d (grant-level refusal of the public client), body=%s",
			w.Code, http.StatusBadRequest, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "invalid_client") {
		t.Errorf("POST /token body = %q, want the invalid_client protocol error from the grant registry", w.Body.String())
	}
}

// TestTokenSurfaceRejectsUnauthenticatedClient401 asserts the strict
// posture: a token request WITHOUT any client credential is rejected 401
// by the client-auth middleware before the handler runs, with a
// realm-bearing challenge.
func TestTokenSurfaceRejectsUnauthenticatedClient401(t *testing.T) {
	ctrl := gomock.NewController(t)
	clients := storagemock.NewMockClientReader(ctrl)
	proofs := storagemock.NewMockDPoP(ctrl)

	cfg, err := fullBuilder(ctrl).Enable(allGrants()...).Build()
	if err != nil {
		t.Fatalf("Build() error = %v, want nil", err)
	}

	d := deps()
	d.ClientAuth = httpkit.ClientAuthentication(clients, testIssuer, nil, nil, proofs, nil)

	r := httptest.NewRequest(http.MethodPost, paths.Token, strings.NewReader("grant_type=client_credentials"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := probeRoute(t, cfg, d, r)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("POST /token without client credentials = %d, want %d", w.Code, http.StatusUnauthorized)
	}
	if got := w.Header().Get("WWW-Authenticate"); !strings.Contains(got, "realm=") {
		t.Errorf("WWW-Authenticate = %q, want a realm-bearing challenge", got)
	}
}

// TestErrorIssuerRealmIsTheConfiguredIssuer asserts the error-issuer
// middleware stamps the WWW-Authenticate realm with the assembly issuer,
// never the client-controlled request Host.
func TestErrorIssuerRealmIsTheConfiguredIssuer(t *testing.T) {
	ctrl := gomock.NewController(t)
	clients := storagemock.NewMockClientReader(ctrl)
	proofs := storagemock.NewMockDPoP(ctrl)
	clients.EXPECT().Get(gomock.Any(), "unknown").Return(nil, storage.ErrNotFound).AnyTimes()

	cfg, err := fullBuilderWithClients(ctrl, clients).Enable(allGrants()...).Build()
	if err != nil {
		t.Fatalf("Build() error = %v, want nil", err)
	}

	d := deps()
	d.ClientAuth = httpkit.ClientAuthentication(clients, testIssuer, nil, nil, proofs, nil)

	r := httptest.NewRequest(http.MethodPost, paths.Token,
		strings.NewReader("grant_type=client_credentials&client_id=unknown"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Host = "evil.example.org"
	w := probeRoute(t, cfg, d, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("POST /token with unknown client = %d, want %d", w.Code, http.StatusUnauthorized)
	}
	if got := w.Header().Get("WWW-Authenticate"); !strings.Contains(got, testIssuer) {
		t.Errorf("WWW-Authenticate = %q, want realm containing the configured issuer %q, not the request host", got, testIssuer)
	}
	if got2 := w.Header().Get("WWW-Authenticate"); strings.Contains(got2, "evil.example.org") {
		t.Errorf("WWW-Authenticate = %q, must not reflect the client-controlled Host", got2)
	}
}

// ----------------------------------------------------------------------------
// Input validation and fail-fast
// ----------------------------------------------------------------------------

// TestRoutesRejectsNilInputs asserts Routes fails fast on a nil
// configuration and a nil mux instead of panicking.
func TestRoutesRejectsNilInputs(t *testing.T) {
	ctrl := gomock.NewController(t)
	cfg, err := fullBuilder(ctrl).Enable(features.DeviceCodeGrant()).Build()
	if err != nil {
		t.Fatalf("Build() error = %v, want nil", err)
	}

	if err := Routes(nil, deps(), http.NewServeMux()); err == nil {
		t.Error("Routes(nil, ...) error = nil, want error")
	}
	if err := Routes(cfg, deps(), nil); err == nil {
		t.Error("Routes(cfg, deps, nil) error = nil, want error")
	}
}

// TestRoutesFailsFastOnMissingSurfaceDeps asserts missing HTTP-surface
// dependencies are reported as a single aggregated error naming the
// affected endpoints — fail-fast at mount time instead of a runtime panic
// on the first request.
func TestRoutesFailsFastOnMissingSurfaceDeps(t *testing.T) {
	t.Run("zero-value deps on the seven-grant assembly", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		cfg, err := fullBuilder(ctrl).Enable(allGrants()...).Build()
		if err != nil {
			t.Fatalf("Build() error = %v, want nil", err)
		}

		err = Routes(cfg, Deps{}, http.NewServeMux())
		if err == nil {
			t.Fatal("Routes() with zero-value Deps error = nil, want aggregated missing-dependency error")
		}
		for _, needle := range []string{paths.Token, "ClientAuth", paths.Authorization, "Login", "JARMEncoder"} {
			if !strings.Contains(err.Error(), needle) {
				t.Errorf("Routes() error %q does not mention %q", err.Error(), needle)
			}
		}
	})

	t.Run("device surface without login seam", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		cfg, err := fullBuilder(ctrl).Enable(features.DeviceCodeGrant()).Build()
		if err != nil {
			t.Fatalf("Build() error = %v, want nil", err)
		}

		d := deps()
		d.Login = nil
		err = Routes(cfg, d, http.NewServeMux())
		if err == nil {
			t.Fatal("Routes() without Login error = nil, want error (device surface needs the login seam)")
		}
		if !strings.Contains(err.Error(), "Login") || !strings.Contains(err.Error(), paths.Device) {
			t.Errorf("Routes() error %q, want it to name %s and the Login seam", err.Error(), paths.Device)
		}
	})
}

// TestRoutesFailsWhenTokenDepsMissing asserts the token-surface
// pre-validation: a refresh_token-only assembly carries no clients
// dependency at Build time (its manifest does not require one), and Routes
// refuses to mount the token family instead of letting the materializer
// panic.
func TestRoutesFailsWhenTokenDepsMissing(t *testing.T) {
	ctrl := gomock.NewController(t)
	tg := tokenmock.NewMockGenerator(ctrl)
	cfg, err := assembly.NewAuthorizationServer(testIssuer,
		assembly.WithTokens(storagemock.NewMockToken(ctrl)),
		assembly.WithAccessTokens(tg),
		assembly.WithRefreshTokens(tg),
	).Enable(features.RefreshTokenGrant()).Build()
	if err != nil {
		t.Fatalf("Build() error = %v, want nil", err)
	}

	err = Routes(cfg, deps(), http.NewServeMux())
	if err == nil {
		t.Fatal("Routes() error = nil, want missing clients dependency error")
	}
	if !strings.Contains(err.Error(), "clients") {
		t.Errorf("Routes() error %q, want it to name the clients dependency", err.Error())
	}
}

// ----------------------------------------------------------------------------
// Compile-time contract pins
// ----------------------------------------------------------------------------

// TestDepsCarriesHandlerInputs pins the Deps shape to the service and
// httpkit contracts (compile-time).
func TestDepsCarriesHandlerInputs(t *testing.T) {
	d := deps()
	var _ services.Authorization = d.Authorization
	var _ services.Device = d.Device
	var _ services.BackchannelAuthentication = d.Backchannel
	var _ httpkit.Adapter = d.ClientAuth
	var _ func(http.Handler) http.Handler = d.Login
}
