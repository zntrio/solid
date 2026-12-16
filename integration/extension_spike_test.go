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

// SPEC-extension-spike.md: proof-by-consumer that a third party can extend
// the authorization-server assembly with a custom protocol feature — a
// novel grant type "urn:example:tea-pot" — without forking the SDK. Every
// layer of the seam is exercised: the Feature contract (builder + manifest
// + metadata fragment), the discovery derivation (custom grant advertised
// alongside the built-ins), the token-service grant registry (custom grant
// construction + dispatch + strict posture), and the HTTP token endpoint
// (custom grant redeemed over a real POST). Zero edits under server/**.
//
// Findings — the seam's real backlog, hit while writing this spike (each
// is a report, NOT a fork; any core change is a gated follow-up decision
// per the spec's Boundaries):
//
//   - F1 (closed DepKey set, by design): a custom feature's Manifest can
//     only reference existing dependency classes (assembly.DepClients,
//     DepTokens, DepAccessTokens, ...). Custom features consume existing
//     slots; they cannot invent new dependency classes without a core
//     edit. Deliberate constraint: fail-fast errors name the exact missing
//     slot, and unknown keys are reported as missing dependencies. The
//     friction is visible in the negative test below: the reporting is
//     excellent (feature id + interface + fix), but a feature needing a
//     novel dependency type (e.g. a proprietary consent store) must
//     either implement an existing storage interface or capture the
//     dependency in its own handler closure outside the assembly's
//     validation.
//
//   - F2 (FOUND AND FIXED — custom-grant dispatch through the registry):
//     token.New accepts a custom Grant (GrantType + Handle + Validate) and
//     service.Token now dispatches it. The second-level validator
//     (validateGrantPresence, a closed enumeration of the seven built-in
//     grant arms) used to answer unsupported_grant_type for a registered
//     custom grant BEFORE its handler ran — construction succeeded,
//     dispatch never reached the handler. The dispatch loop now skips
//     that enumeration's unsupported_grant_type outcome for grant types
//     the registry accepted: the registry, not a closed enumeration,
//     defines what the service supports. Unregistered types are still
//     rejected (posture preserved). Regression-guarded by
//     TestExtensionSpikeServiceRegistersAndRejectsCustomGrant.
//
//   - F3 (features.TokenService feature-ID switch): the materializer maps
//     enabled feature IDs to grant constructors through a switch that
//     knows only the built-in ids; custom feature IDs fall through
//     silently, so the token service httpderive.Routes materializes
//     internally would not register a custom grant. Third parties write
//     their own glue (their handler + their own token.New), or a future
//     materializer extension hook picks it up (the spec's Open Question —
//     follow-up decision, out of this module's scope). The practical
//     consequence: an assembly whose derived metadata advertises the
//     custom grant but whose Routes-built service cannot dispatch it
//     overpromises in the discovery document unless the operator also
//     wires the custom transport deliberately.
//
//   - F4 (httpkit.Token is service-coupled, not registry-coupled —
//     RESOLVED BY THE F2 FIX): the HTTP token handler wraps a
//     services.Token, so the service's dispatch rules reach the HTTP
//     surface. With F2 fixed, a custom grant registered in the service
//     dispatches through the standard pipeline over HTTP. The
//     dispatching-wrapper pattern below predates the fix and remains the
//     documented workaround for F3 (the derived-Routes materializer switch
//     does not know custom feature IDs).
//
//   - F5 (profile gate is open to custom grants): the HTTP handler gates
//     grant types through profile.AllowsGrantType; unknown client
//     application types impose no constraint, so a custom grant passes
//     the profile gate for profile-less clients. No friction encountered
//     (noted for completeness).
//
//   - F6 (metadata fragment merge is fully open): the custom feature's
//     Metadata fragment merges into the derived RFC 8414 document
//     alongside the built-ins, deterministically ordered after the
//     canonical grant list (sortGrantsCanonical). No friction: the
//     advertisement seam works exactly as the Feature contract promises.
package integration

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	clientv1 "zntr.io/solid/api/oidc/client/v1"
	discoveryv1 "zntr.io/solid/api/oidc/discovery/v1"
	flowv1 "zntr.io/solid/api/oidc/flow/v1"
	tokenv1 "zntr.io/solid/api/oidc/token/v1"
	"zntr.io/solid/oidc"
	"zntr.io/solid/sdk/rfcerrors"
	"zntr.io/solid/sdk/spiffe"
	"zntr.io/solid/sdk/token/verifiable"
	"zntr.io/solid/server/assembly"
	"zntr.io/solid/server/assembly/features"
	"zntr.io/solid/server/assembly/metadata"
	"zntr.io/solid/server/httpkit"
	"zntr.io/solid/server/profile"
	"zntr.io/solid/server/services"
	"zntr.io/solid/server/services/token"
	"zntr.io/solid/server/storage"
	"zntr.io/solid/server/storage/inmemory"
)

// -----------------------------------------------------------------------------
// The custom feature: tea_pot, advertising the urn:example:tea-pot grant.
// -----------------------------------------------------------------------------

// teaPotGrantType is the third-party grant type URI of the spike.
const teaPotGrantType = "urn:example:tea-pot"

// teaPotResource is the grant's custom parameter fixture (the target tea
// pot rides the RFC 8707 resource indicator).
const teaPotResource = "urn:example:tea-pot:china"

// teaPotIssuer is the spike's authorization-server issuer.
const teaPotIssuer = "http://spike-as.example.com/"

// teaPotFeature is the third-party Feature implementation: a novel grant
// declaring its dependencies through the existing DepKey classes (F1) and
// advertising its grant type through the metadata fragment (F6).
type teaPotFeature struct{}

// ID returns the stable feature identifier.
func (teaPotFeature) ID() assembly.FeatureID { return "tea_pot" }

// Manifest declares the tea-pot grant's requirements: the same dependency
// classes the client_credentials grant consumes. Custom features reuse
// existing slots — the closed DepKey set is the constraint documented as
// F1.
func (teaPotFeature) Manifest() assembly.Manifest {
	return assembly.Manifest{
		RequiresDeps: []assembly.DepKey{
			assembly.DepClients,
			assembly.DepTokens,
			assembly.DepAccessTokens,
		},
	}
}

// Metadata advertises the tea-pot grant type in the discovery document.
func (teaPotFeature) Metadata() *discoveryv1.ServerMetadata {
	return &discoveryv1.ServerMetadata{
		GrantTypesSupported: []string{teaPotGrantType},
	}
}

// Interface guard: the custom feature satisfies the assembly seam.
var _ assembly.Feature = teaPotFeature{}

// -----------------------------------------------------------------------------
// The custom grant handler: minimal protocol-conformant tea-pot handler.
// -----------------------------------------------------------------------------

// teaPotGrant builds the custom Grant for the token-service registry. The
// handler mirrors the built-in grant handlers' shape: a preamble (client /
// request nullity, issuer syntax, client capability for the grant type —
// the validateGrantPreamble steps, inlined because the SDK's is
// unexported), then grant-specific logic that mints a REAL access token
// through the same generator + token store the built-in grants use, so
// the response is structurally identical to a built-in grant's. A missing
// grant arm (no resource parameter) answers invalid_grant (RFC 6749
// section 5.2).
func teaPotGrant(deps *token.Deps) token.Grant {
	return token.Grant{
		GrantType: teaPotGrantType,
		Validate: func() error {
			var missing []string
			if deps.AccessTokenGen == nil {
				missing = append(missing, "AccessTokenGen")
			}
			if deps.Tokens == nil {
				missing = append(missing, "Tokens")
			}
			if deps.Clients == nil {
				missing = append(missing, "Clients")
			}
			if len(missing) > 0 {
				return fmt.Errorf("missing dependencies: %v", missing)
			}
			return nil
		},
		Handle: func(ctx context.Context, client *clientv1.Client, req *flowv1.TokenRequest) (*flowv1.TokenResponse, error) {
			res := &flowv1.TokenResponse{}

			// Preamble (the validateGrantPreamble steps, inlined because
			// the SDK's is unexported): client and request nullity,
			// issuer syntax, client capability for the grant type.
			if client == nil {
				res.Error = rfcerrors.ServerError().Build()
				return res, fmt.Errorf("unable to process with nil client")
			}
			if req == nil {
				res.Error = rfcerrors.ServerError().Build()
				return res, fmt.Errorf("unable to process with nil request")
			}
			if req.Issuer == "" {
				res.Error = rfcerrors.InvalidRequest().Build()
				return res, fmt.Errorf("issuer must not be blank")
			}
			if _, err := url.ParseRequestURI(req.Issuer); err != nil {
				res.Error = rfcerrors.InvalidRequest().Build()
				return res, fmt.Errorf("issuer must be a valid url: %w", err)
			}
			if !slices.Contains(client.GrantTypes, teaPotGrantType) {
				res.Error = rfcerrors.UnauthorizedClient().Build()
				return res, fmt.Errorf("client is not authorized to use grant type '%s'", teaPotGrantType)
			}

			// Grant-arm presence (the tea-pot custom parameter rides the
			// resource indicator: the target tea pot). Over HTTP the
			// resource parameter maps to the audience field (buildTokenRequest),
			// so the arm is the resource indicator OR the audience —
			// mirroring the built-in client_credentials handler's
			// resource/audience duality. A missing arm is an invalid_grant.
			teaPotTarget := ""
			if len(req.Resource) > 0 {
				teaPotTarget = req.Resource[0]
			} else if req.Audience != nil && *req.Audience != "" {
				teaPotTarget = *req.Audience
			}
			if teaPotTarget == "" {
				res.Error = rfcerrors.InvalidGrant().Build()
				return res, fmt.Errorf("tea-pot grant requires a resource parameter")
			}

			// Mint a real access token through the same generator + store
			// the built-in grants consume — a first-class TokenResponse,
			// not a stub.
			now := uint64(time.Now().Unix())
			at := &tokenv1.Token{
				TokenType: tokenv1.TokenType_TOKEN_TYPE_ACCESS_TOKEN,
				TokenId:   fmt.Sprintf("tea-pot-%d", now),
				Metadata: &tokenv1.TokenMeta{
					Issuer:    req.Issuer,
					Subject:   client.ClientId,
					ClientId:  client.ClientId,
					IssuedAt:  now,
					NotBefore: now + 1,
					ExpiresAt: now + 3600,
					Audience:  teaPotTarget,
					GrantId:   "tea-pot-grant",
				},
				Status: tokenv1.TokenStatus_TOKEN_STATUS_ACTIVE,
			}
			var err error
			if at.Value, err = deps.AccessTokenGen.Generate(ctx, at); err != nil {
				res.Error = rfcerrors.ServerError().Build()
				return res, fmt.Errorf("unable to generate an accessToken: %w", err)
			}
			if at.Value == "" {
				res.Error = rfcerrors.ServerError().Build()
				return res, fmt.Errorf("accessTokenGenerator generated an empty value")
			}
			if err := deps.Tokens.Create(ctx, req.Issuer, at); err != nil {
				res.Error = rfcerrors.ServerError().Build()
				return res, fmt.Errorf("unable to register access token spec in token storage: %w", err)
			}

			res.AccessToken = at
			return res, nil
		},
	}
}

// -----------------------------------------------------------------------------
// Test harness
// -----------------------------------------------------------------------------

// teaPotHarness wires the consumer-side stack of the spike: an assembly
// Configuration built through the builder with the custom feature enabled
// alongside a built-in, plus the token-service deps shared by the proof
// layers.
type teaPotHarness struct {
	cfg     *assembly.Configuration
	clients storage.Client
	tokens  storage.Token
	deps    *token.Deps
}

// newTeaPotHarness assembles the consumer-side stack:
//   - the builder path (NewAuthorizationServer → With* options → Enable
//     client_credentials + tea_pot → Build) proving the Feature contract
//     and dependency resolution accept the custom feature (F1);
//   - in-memory deps shared by the assembly and the token services.
func newTeaPotHarness(t *testing.T) *teaPotHarness {
	t.Helper()

	clients := inmemory.Clients()
	tokens := inmemory.Tokens([]byte("tea-pot-storage-key-0123"))
	resources := inmemory.Resources()
	accessTokens := verifiable.Token(verifiable.UUIDv7Source(), []byte("tea-pot-at-key-0123456789"))
	refreshTokens := verifiable.Token(verifiable.UUIDv7Source(), []byte("tea-pot-rt-key-0123456789"))

	// The assembly: builder + With* options (the closed dep classes, F1) +
	// built-in and custom features. Build() must resolve the custom
	// manifest through the same dependency slots the built-ins use.
	cfg, err := assembly.NewAuthorizationServer(teaPotIssuer,
		assembly.WithClients(clients),
		assembly.WithTokens(tokens),
		assembly.WithResources(resources),
		assembly.WithAccessTokens(accessTokens),
		assembly.WithRefreshTokens(refreshTokens),
	).Enable(
		features.ClientCredentialsGrant(),
		teaPotFeature{},
	).Build()
	require.NoError(t, err, "Build() must accept the custom feature alongside a built-in")

	// The token-service Deps: the same dependency values the assembly
	// holds (the With* options guarantee the interface shapes — mirrors
	// features.TokenService's casts).
	deps := &token.Deps{
		AccessTokenGen:  accessTokens,
		RefreshTokenGen: refreshTokens,
		Clients:         clients,
		Tokens:          tokens,
		Resources:       resources,
	}

	return &teaPotHarness{cfg: cfg, clients: clients, tokens: tokens, deps: deps}
}

// registerTeaPotClient registers a confidential client entitled to the
// tea-pot and client_credentials grants.
func (h *teaPotHarness) registerTeaPotClient(t *testing.T) *clientv1.Client {
	t.Helper()

	c := &clientv1.Client{
		ClientName: "tea-pot-client",
		ClientType: clientv1.ClientType_CLIENT_TYPE_CONFIDENTIAL,
		GrantTypes: []string{teaPotGrantType, oidc.GrantTypeClientCredentials},
		RedirectUris: []string{
			"https://client.example.org/cb",
		},
	}
	_, err := h.clients.Register(context.Background(), c)
	require.NoError(t, err)
	return c
}

// teaPotRequest builds the TokenRequest for the custom grant.
func teaPotRequest(clientID string) *flowv1.TokenRequest {
	return &flowv1.TokenRequest{
		Issuer:    teaPotIssuer,
		GrantType: teaPotGrantType,
		Client:    &clientv1.Client{ClientId: clientID},
		Resource:  []string{teaPotResource},
		Grant:     &flowv1.TokenRequest_ClientCredentials{ClientCredentials: &flowv1.GrantClientCredentials{}},
	}
}

// -----------------------------------------------------------------------------
// Tests — assembly level
// -----------------------------------------------------------------------------

// TestExtensionSpikeAssemblyBuildsAndAdvertisesCustomGrant proves the
// assembly-level seam (SPEC-extension-spike success criterion 1, builder +
// metadata halves): the builder resolves the custom feature's manifest
// through the existing DepKey classes, and the derived RFC 8414 document
// advertises the custom grant type alongside the built-in.
func TestExtensionSpikeAssemblyBuildsAndAdvertisesCustomGrant(t *testing.T) {
	h := newTeaPotHarness(t)

	// The configuration carries the custom feature alongside the
	// built-in, in registration order.
	ids := make([]string, 0, len(h.cfg.Features()))
	for _, f := range h.cfg.Features() {
		ids = append(ids, string(f.ID()))
	}
	require.Equal(t, []string{"client_credentials", "tea_pot"}, ids,
		"Configuration must carry the built-in and custom features in registration order")

	// The custom feature's dependencies resolve through the closed DepKey
	// classes (F1): the values the builder holds are retrievable under
	// the same keys the manifest declared.
	manifest := teaPotFeature{}.Manifest()
	for _, key := range manifest.RequiresDeps {
		v, ok := h.cfg.Dep(key)
		require.True(t, ok, "custom feature dependency %v must resolve", key)
		require.NotNil(t, v, "custom feature dependency %v must be non-nil", key)
	}

	// The derived discovery document advertises BOTH the built-in and the
	// custom grant type (F6: the fragment merge seam is fully open), in
	// the deterministic canonical-then-unknown order.
	md := metadata.Derive(h.cfg, metadata.Overrides{})
	require.Equal(t, []string{
		oidc.GrantTypeClientCredentials,
		teaPotGrantType,
	}, md.GrantTypesSupported,
		"derived document must advertise built-in client_credentials and the custom urn:example:tea-pot grant, canonical order first")
}

// TestExtensionSpikeNegativeAssemblyMissingCustomDeps proves the fail-fast
// posture holds for the custom feature exactly as for built-ins (F1's
// other half): a custom manifest referencing slots the builder does not
// hold fails Build() with an error naming the feature, the interface, and
// the fix.
func TestExtensionSpikeNegativeAssemblyMissingCustomDeps(t *testing.T) {
	// No With* options at all: every dependency the tea-pot manifest
	// declares is missing.
	_, err := assembly.NewAuthorizationServer(teaPotIssuer).
		Enable(
			features.ClientCredentialsGrant(),
			teaPotFeature{},
		).
		Build()
	require.Error(t, err, "Build() must fail fast on the custom feature's unmet manifest")

	msg := err.Error()
	require.Contains(t, msg, "tea_pot", "the error must name the custom feature id")
	require.Contains(t, msg, "storage.ClientReader", "the error must name the missing clients interface")
	require.Contains(t, msg, "assembly.WithClients", "the error must name the fix")
	require.Contains(t, msg, "storage.Token", "the error must name the missing tokens interface")
	require.Contains(t, msg, "assembly.WithTokens", "the error must name the tokens fix")
	require.Contains(t, msg, "token.Generator", "the error must name the missing generator interface")
	require.Contains(t, msg, "assembly.WithAccessTokens", "the error must name the generator fix")
}

// -----------------------------------------------------------------------------
// Tests — service level
// -----------------------------------------------------------------------------

// TestExtensionSpikeServiceRegistersAndRejectsCustomGrant pins the
// service-level seam, both halves (SPEC-extension-spike success criteria 1
// and 2): token.New accepts the custom Grant alongside a built-in
// (construction), the strict posture is preserved — a THIRD grant type
// (CIBA) answers unsupported_grant_type through the same service — and the
// formerly-blocking F2 behavior is regression-guarded: a REGISTERED
// custom grant dispatches to its handler through the service pipeline
// (the registry-aware skip in the dispatch loop; see the F2 note above).
func TestExtensionSpikeServiceRegistersAndRejectsCustomGrant(t *testing.T) {
	h := newTeaPotHarness(t)
	client := h.registerTeaPotClient(t)

	// Construction succeeds: the custom Grant registers alongside the
	// built-in (the registry itself is open).
	svc, err := token.New(h.deps,
		token.ClientCredentialsGrant(h.deps),
		teaPotGrant(h.deps),
	)
	require.NoError(t, err, "token.New must accept the custom grant alongside a built-in")

	// Strict posture preserved (criterion 2): a third grant type — CIBA —
	// answers unsupported_grant_type through the same service. The
	// registered tea-pot handler does not weaken the closed posture.
	res, err := svc.Token(context.Background(), &flowv1.TokenRequest{
		Issuer:    teaPotIssuer,
		GrantType: oidc.GrantTypeCIBA,
		Client:    &clientv1.Client{ClientId: client.ClientId},
		Grant: &flowv1.TokenRequest_Ciba{
			Ciba: &flowv1.GrantCIBA{
				AuthReqId: "auth-req-id",
				ClientId:  client.ClientId,
			},
		},
	})
	require.Error(t, err, "CIBA grant must be rejected by the two-grant assembly")
	require.NotNil(t, res.Error)
	require.Equal(t, "unsupported_grant_type", res.Error.Error,
		"the unregistered third grant type answers unsupported_grant_type (RFC 6749 section 5.2)")

	// F2 FIXED (was pinned): the registered custom grant now dispatches
	// through the service pipeline. The registry, not the closed
	// enumeration in the second-level validator, defines what this
	// service supports: a type the registry accepted skips the built-in
	// arm validation and reaches its handler.
	teaRes, teaErr := svc.Token(context.Background(), teaPotRequest(client.ClientId))
	require.NoError(t, teaErr,
		"the registered custom grant dispatches to its handler (F2 fixed)")
	require.Nil(t, teaRes.Error,
		"the custom handler's response carries no protocol error")
	require.NotNil(t, teaRes.AccessToken,
		"the custom handler mints through the shared core deps")
}

// TestExtensionSpikeServiceDispatchesCustomGrant proves the dispatch half
// of the service-level seam the way a third party CAN drive it today: the
// custom grant handler runs and its response is observed. With F2 fixed
// this runs through the standard service pipeline; the wrapper below
// remains as the documented F3 workaround (derived Routes' materializer
// switch does not know custom feature IDs).
//
// The wrapper is deliberately adversarially shaped: it dispatches ONLY the
// custom grant and delegates everything else, so the strict posture of the
// wrapped service is preserved for every other grant type.
func TestExtensionSpikeServiceDispatchesCustomGrant(t *testing.T) {
	h := newTeaPotHarness(t)
	client := h.registerTeaPotClient(t)

	inner, err := token.New(h.deps,
		token.ClientCredentialsGrant(h.deps),
	)
	require.NoError(t, err)

	svc := newTeaPotDispatchWrapper(inner, h.deps)

	// The custom grant dispatches: the handler's real access token is
	// observed in the response, and the token is retrievable from the
	// store the handler persisted it in.
	res, err := svc.Token(context.Background(), teaPotRequest(client.ClientId))
	require.NoError(t, err)
	require.Nil(t, res.Error)
	require.NotNil(t, res.AccessToken)
	require.NotEmpty(t, res.AccessToken.Value, "the custom handler must mint a real access token")
	require.Equal(t, client.ClientId, res.AccessToken.Metadata.Subject)
	require.Equal(t, teaPotResource, res.AccessToken.Metadata.Audience)
	require.Equal(t, tokenv1.TokenType_TOKEN_TYPE_ACCESS_TOKEN, res.AccessToken.TokenType)

	// The minted token is persisted: the store returns it by value.
	stored, err := h.tokens.GetByValue(context.Background(), teaPotIssuer, res.AccessToken.Value)
	require.NoError(t, err, "the custom grant's token must be persisted in the token store")
	require.Equal(t, res.AccessToken.TokenId, stored.TokenId)

	// Adversarial: the missing grant arm (no resource parameter) answers
	// invalid_grant through the custom handler's own validation chain.
	noArm := teaPotRequest(client.ClientId)
	noArm.Resource = nil
	armRes, armErr := svc.Token(context.Background(), noArm)
	require.Error(t, armErr)
	require.NotNil(t, armRes.Error)
	require.Equal(t, "invalid_grant", armRes.Error.Error,
		"a missing grant arm answers invalid_grant (the handler's own preamble)")

	// Adversarial: a client not registered for the custom grant answers
	// unauthorized_client through the handler's capability check.
	other := &clientv1.Client{
		ClientName: "no-tea-client",
		ClientType: clientv1.ClientType_CLIENT_TYPE_CONFIDENTIAL,
		GrantTypes: []string{oidc.GrantTypeClientCredentials},
	}
	_, err = h.clients.Register(context.Background(), other)
	require.NoError(t, err)
	capRes, capErr := svc.Token(context.Background(), teaPotRequest(other.ClientId))
	require.Error(t, capErr)
	require.NotNil(t, capRes.Error)
	require.Equal(t, "unauthorized_client", capRes.Error.Error,
		"a client without the custom grant registration answers unauthorized_client (RFC 6749 section 5.2)")

	// Adversarial: an unknown client answers invalid_client through the
	// wrapper's client resolution (the service-level preamble step).
	unknown := teaPotRequest("no-such-client")
	unkRes, unkErr := svc.Token(context.Background(), unknown)
	require.Error(t, unkErr)
	require.NotNil(t, unkRes.Error)
	require.Equal(t, "invalid_client", unkRes.Error.Error,
		"an unknown client answers invalid_client (client resolution before the handler)")

	// Adversarial: a malformed issuer answers invalid_request through the
	// handler's preamble.
	badIss := teaPotRequest(client.ClientId)
	badIss.Issuer = "::not-a-url::"
	issRes, issErr := svc.Token(context.Background(), badIss)
	require.Error(t, issErr)
	require.NotNil(t, issRes.Error)
	require.Equal(t, "invalid_request", issRes.Error.Error)

	// Adversarial: a blank issuer answers invalid_request too (preamble
	// order: blank check before URI parse).
	blankIss := teaPotRequest(client.ClientId)
	blankIss.Issuer = ""
	blankRes, blankErr := svc.Token(context.Background(), blankIss)
	require.Error(t, blankErr)
	require.NotNil(t, blankRes.Error)
	require.Equal(t, "invalid_request", blankRes.Error.Error)

	// Strict posture preserved through the wrapper: the delegated path
	// still answers unsupported_grant_type for an unregistered grant
	// type.
	cibaRes, cibaErr := svc.Token(context.Background(), &flowv1.TokenRequest{
		Issuer:    teaPotIssuer,
		GrantType: oidc.GrantTypeCIBA,
		Client:    &clientv1.Client{ClientId: client.ClientId},
		Grant: &flowv1.TokenRequest_Ciba{
			Ciba: &flowv1.GrantCIBA{
				AuthReqId: "auth-req-id",
				ClientId:  client.ClientId,
			},
		},
	})
	require.Error(t, cibaErr)
	require.NotNil(t, cibaRes.Error)
	require.Equal(t, "unsupported_grant_type", cibaRes.Error.Error,
		"the wrapper must not weaken the wrapped service's strict posture")
}

// teaPotDispatchWrapper is the consumer-side glue of F4: a services.Token
// that dispatches the custom grant type to the custom handler and
// delegates every other grant type to the wrapped SDK service. This is the
// third-party dispatch layer for the F3 case (wiring a custom grant into
// the transport when Routes' materializer does not know the custom
// feature ID); it reuses the SDK's token.Grant handler shape verbatim.
type teaPotDispatchWrapper struct {
	next   services.Token
	deps   *token.Deps
	custom token.Grant
}

// Interface guard: the wrapper is a services.Token, mountable anywhere the
// SDK accepts one (httpkit.Token, grpckit, ...).
var _ services.Token = (*teaPotDispatchWrapper)(nil)

// newTeaPotDispatchWrapper builds the wrapper. The custom grant registers
// through the same token.Grant shape the SDK uses; the constructor runs
// the grant's Validate to mirror token.New's construction-time re-check
// (fail fast, not at request time).
func newTeaPotDispatchWrapper(next services.Token, deps *token.Deps) *teaPotDispatchWrapper {
	g := teaPotGrant(deps)
	if err := g.Validate(); err != nil {
		panic(fmt.Sprintf("tea-pot grant construction failed: %v", err))
	}
	return &teaPotDispatchWrapper{next: next, deps: deps, custom: g}
}

// Token dispatches the custom grant; everything else delegates to the
// wrapped SDK service. The custom path resolves the client the way
// service.Token does (registry lookup, invalid_client on unknown) before
// handing the resolved client to the handler.
func (w *teaPotDispatchWrapper) Token(ctx context.Context, req *flowv1.TokenRequest) (*flowv1.TokenResponse, error) {
	if req != nil && req.GrantType == teaPotGrantType {
		if req.Client == nil {
			res := &flowv1.TokenResponse{Error: rfcerrors.InvalidClient().Build()}
			return res, fmt.Errorf("no client in request")
		}
		client, err := w.deps.Clients.Get(ctx, req.Client.ClientId)
		if err != nil {
			res := &flowv1.TokenResponse{}
			if errors.Is(err, storage.ErrNotFound) {
				res.Error = rfcerrors.InvalidClient().Build()
			} else {
				res.Error = rfcerrors.ServerError().Build()
			}
			return res, fmt.Errorf("unable to retrieve client details: %w", err)
		}
		return w.custom.Handle(ctx, client, req)
	}
	return w.next.Token(ctx, req)
}

// Introspect delegates (the custom grant mints standard access tokens;
// the SDK introspection surface applies unchanged).
func (w *teaPotDispatchWrapper) Introspect(ctx context.Context, req *tokenv1.IntrospectRequest) (*tokenv1.IntrospectResponse, error) {
	return w.next.Introspect(ctx, req)
}

// Revoke delegates.
func (w *teaPotDispatchWrapper) Revoke(ctx context.Context, req *tokenv1.RevokeRequest) (*tokenv1.RevokeResponse, error) {
	return w.next.Revoke(ctx, req)
}

// -----------------------------------------------------------------------------
// Tests — HTTP level
// -----------------------------------------------------------------------------

// TestExtensionSpikeHTTPCustomGrantRedeemed proves the HTTP-level seam (the
// spec's user story end-to-end): a real HTTP POST /token with
// grant_type=urn:example:tea-pot dispatches to the custom handler, the
// response envelope is the standard token-endpoint JSON, and the same
// endpoint still answers unsupported_grant_type for a third grant type —
// the strict posture is untouched.
//
// The route is mounted consumer-side (the httpkit.Token handler wrapped in
// the real client-authentication middleware, the reference wiring):
// httpderive.Routes materializes its token service internally via
// features.TokenService, whose feature-ID switch does not know custom
// grants (F3) — so the derived Routes cannot register a custom grant
// today. The consumer glue is the F4 wrapper mounted behind the SAME
// httpkit.Token handler the derived Routes mount, proving the transport
// surface itself is grant-agnostic once a dispatching services.Token is
// supplied.
func TestExtensionSpikeHTTPCustomGrantRedeemed(t *testing.T) {
	h := newTeaPotHarness(t)

	// Register a PUBLIC client (client_id in the POST form, no assertion):
	// the client-auth middleware's public path resolves and injects the
	// client without credentials (RFC 6749 section 2.3.1).
	pub := &clientv1.Client{
		ClientName: "tea-pot-public-client",
		ClientType: clientv1.ClientType_CLIENT_TYPE_PUBLIC,
		GrantTypes: []string{teaPotGrantType},
	}
	_, err := h.clients.Register(context.Background(), pub)
	require.NoError(t, err)

	inner, err := token.New(h.deps,
		token.ClientCredentialsGrant(h.deps),
	)
	require.NoError(t, err)
	svc := newTeaPotDispatchWrapper(inner, h.deps)

	// The reference token-endpoint wiring: the real client-auth
	// middleware wrapping the real httpkit.Token handler.
	proofs := inmemory.DPoPProofs()
	cleanupStores(t, proofs)
	mux := http.NewServeMux()
	mux.Handle("/token", httpkit.ClientAuthentication(
		h.clients,
		teaPotIssuer,
		[]string{"ES256"},
		spiffe.NewStaticBundleSource(nil),
		proofs,
		profile.Strict(),
	)(httpkit.Token(teaPotIssuer, svc, buildDPoPVerifier(t), profile.Strict())))
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)

	// A real token request for the custom grant over HTTP.
	form := url.Values{
		"grant_type": {teaPotGrantType},
		"client_id":  {pub.ClientId},
		"resource":   {teaPotResource},
	}
	res, body := postTeaPotForm(t, ts.URL+"/token", form)
	require.Equal(t, http.StatusOK, res.StatusCode, "the custom grant must redeem over HTTP: %v", body)
	require.NotEmpty(t, body["access_token"], "the token-endpoint JSON must carry the custom handler's access token")
	require.Equal(t, "Bearer", body["token_type"], "the response envelope is the standard token-endpoint JSON")
	require.Equal(t, "no-store", res.Header.Get("Cache-Control"), "RFC 6749 section 5.1: token responses are non-cacheable")

	// Strict posture preserved at the HTTP surface: a third grant type —
	// CIBA — answers unsupported_grant_type over the same endpoint
	// (delegated to the wrapped service through the wrapper's default
	// path).
	cibaForm := url.Values{
		"grant_type":  {oidc.GrantTypeCIBA},
		"client_id":   {pub.ClientId},
		"auth_req_id": {"some-auth-req-id"},
	}
	cibaRes, cibaBody := postTeaPotForm(t, ts.URL+"/token", cibaForm)
	require.Equal(t, http.StatusBadRequest, cibaRes.StatusCode, "the third grant type must be rejected: %v", cibaBody)
	require.Equal(t, "unsupported_grant_type", cibaBody["error"],
		"the unregistered CIBA grant answers unsupported_grant_type over HTTP (RFC 6749 section 5.2)")

	// Adversarial: the missing grant arm answers invalid_grant over HTTP
	// through the custom handler's own chain.
	noArmForm := url.Values{
		"grant_type": {teaPotGrantType},
		"client_id":  {pub.ClientId},
	}
	noArmRes, noArmBody := postTeaPotForm(t, ts.URL+"/token", noArmForm)
	require.Equal(t, http.StatusBadRequest, noArmRes.StatusCode)
	require.Equal(t, "invalid_grant", noArmBody["error"],
		"a missing tea-pot arm answers invalid_grant over HTTP")

	// Adversarial: a client not registered for the custom grant answers
	// unauthorized_client over HTTP (the handler's capability check).
	other := &clientv1.Client{
		ClientName: "http-no-tea-client",
		ClientType: clientv1.ClientType_CLIENT_TYPE_PUBLIC,
		GrantTypes: []string{oidc.GrantTypeClientCredentials},
	}
	_, err = h.clients.Register(context.Background(), other)
	require.NoError(t, err)
	capForm := url.Values{
		"grant_type": {teaPotGrantType},
		"client_id":  {other.ClientId},
		"resource":   {teaPotResource},
	}
	capRes, capBody := postTeaPotForm(t, ts.URL+"/token", capForm)
	require.Equal(t, http.StatusBadRequest, capRes.StatusCode)
	require.Equal(t, "unauthorized_client", capBody["error"],
		"a client without the custom grant registration answers unauthorized_client over HTTP")
}

// postTeaPotForm posts urlencoded form values to the token endpoint and
// decodes the JSON body.
func postTeaPotForm(t *testing.T, endpoint string, form url.Values) (*http.Response, map[string]any) {
	t.Helper()

	res, err := http.PostForm(endpoint, form)
	require.NoError(t, err)
	t.Cleanup(func() { _ = res.Body.Close() })

	body := map[string]any{}
	require.NoError(t, json.NewDecoder(io.Reader(res.Body)).Decode(&body)) //nolint:errcheck // harness helper
	return res, body
}
