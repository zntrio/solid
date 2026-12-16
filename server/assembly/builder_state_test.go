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

package assembly

import (
	"context"
	"testing"

	"go.uber.org/mock/gomock"

	discoveryv1 "zntr.io/solid/api/oidc/discovery/v1"
	idjagmock "zntr.io/solid/sdk/idjag/mock"
	"zntr.io/solid/sdk/token"
	servtoken "zntr.io/solid/server/services/token"
	"zntr.io/solid/server/storage"
	"zntr.io/solid/server/storage/mock"
)

// stubTokenGenerator satisfies token.Generator for builder-state tests.
type stubTokenGenerator struct {
	token.Generator
}

// bareFeature has an empty manifest: builder-state tests exercise builder
// mechanics, not dependency resolution (resolution has its own test file).
type bareFeature struct{}

func (bareFeature) ID() FeatureID                         { return FeatureID("bare") }
func (bareFeature) Manifest() Manifest                    { return Manifest{} }
func (bareFeature) Metadata() *discoveryv1.ServerMetadata { return nil }

// TestNewAuthorizationServerBuildsConfiguration proves the minimal chain:
// NewAuthorizationServer + Enable + Build produces a Configuration carrying
// the issuer and the registered feature, with injected deps resolvable.
func TestNewAuthorizationServerBuildsConfiguration(t *testing.T) {
	ctrl := gomock.NewController(t)

	cfg, err := NewAuthorizationServer("https://as.example.org",
		WithClients(mock.NewMockClientReader(ctrl)),
		WithAccessTokens(stubTokenGenerator{}),
		WithRefreshTokens(stubTokenGenerator{}),
		WithTokens(mock.NewMockToken(ctrl)),
		WithResources(mock.NewMockResourceReader(ctrl)),
	).Enable(bareFeature{}).Build()
	if err != nil {
		t.Fatalf("Build() error = %v, want nil", err)
	}

	if got, want := cfg.Issuer(), "https://as.example.org"; got != want {
		t.Errorf("Issuer() = %q, want %q", got, want)
	}

	features := cfg.Features()
	if len(features) != 1 || features[0].ID() != FeatureID("bare") {
		t.Fatalf("Features() = %v, want the single enabled bare feature", features)
	}

	if _, ok := cfg.Dep(DepClients); !ok {
		t.Error("Dep(clients) absent after WithClients; want present")
	}
}

// TestEnableIsIdempotent asserts double registration of the same feature id
// is a no-op, not an error and not a duplicate.
func TestEnableIsIdempotent(t *testing.T) {
	ctrl := gomock.NewController(t)
	b := NewAuthorizationServer("https://as.example.org",
		WithClients(mock.NewMockClientReader(ctrl)),
	)
	b = b.Enable(bareFeature{}).Enable(bareFeature{})

	cfg, err := b.Build()
	if err != nil {
		t.Fatalf("Build() error = %v, want nil (duplicate Enable is idempotent)", err)
	}
	if got := len(cfg.Features()); got != 1 {
		t.Errorf("Features() length = %d, want 1 (duplicate Enable deduplicated)", got)
	}
}

// TestTypedNilDependencyStoredNotPanicking asserts that a typed-nil
// interface value injected through a With* option is stored without panic;
// the resolution step (Task 3) must treat it as missing.
func TestTypedNilDependencyStoredNotPanicking(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("With*(typed nil) panicked: %v", r)
		}
	}()

	var typedNil storage.ClientReader
	b := NewAuthorizationServer("https://as.example.org",
		WithClients(typedNil),
	).Enable(bareFeature{})
	if b == nil {
		t.Fatal("NewAuthorizationServer returned nil builder")
	}
	_, _ = b.Build()
}

// TestEveryWithOptionRegistersItsKey asserts every exported With* option
// writes a non-nil value into the dependency slot it names, using the
// depDescriptors registry as the source of truth for the full option surface.
func TestEveryWithOptionRegistersItsKey(t *testing.T) {
	ctrl := gomock.NewController(t)
	tg := stubTokenGenerator{}

	b := NewAuthorizationServer("https://as.example.org",
		WithClients(mock.NewMockClientReader(ctrl)),
		WithAuthorizationRequests(mock.NewMockAuthorizationRequest(ctrl)),
		WithAuthorizationCodeSessions(mock.NewMockAuthorizationCodeSession(ctrl)),
		WithDeviceCodeSessions(mock.NewMockDeviceCodeSession(ctrl)),
		WithBackchannelSessions(mock.NewMockBackchannelAuthenticationSession(ctrl)),
		WithTokens(mock.NewMockToken(ctrl)),
		WithResources(mock.NewMockResourceReader(ctrl)),
		WithDPoPProofs(mock.NewMockDPoP(ctrl)),
		WithUserCodeAttempts(mock.NewMockUserCodeAttempts(ctrl)),
		WithAccessTokens(tg),
		WithRefreshTokens(tg),
		WithDelegationPolicy(stubDelegationPolicy{}),
		WithIDJAGVerifier(idjagmock.NewMockVerifier(ctrl)),
		WithIDJAGSigner(idjagmock.NewMockSigner(ctrl)),
		WithIDJAGAudienceResolver(stubAudienceResolver{}),
		WithIDJAGSubjectResolver(stubSubjectResolver{}),
		WithIDTokenGen(tg),
	)

	bb, ok := b.(*builder)
	if !ok {
		t.Fatalf("NewAuthorizationServer returned %T, want *builder", b)
	}
	for key := range depDescriptors {
		if v, ok := bb.deps[key]; !ok || v == nil {
			t.Errorf("builder dependency %v missing after With* injection", key)
		}
	}
}

// stubDelegationPolicy satisfies servtoken.DelegationPolicy for option tests.
type stubDelegationPolicy struct{}

func (stubDelegationPolicy) MayRedelegate(context.Context, string) ([]string, error) { return nil, nil }

// stubAudienceResolver satisfies servtoken.IDJAGAudienceResolver.
type stubAudienceResolver struct{}

func (stubAudienceResolver) Resolve(context.Context, string) (*servtoken.IDJAGResourceServer, error) {
	return nil, nil
}

// stubSubjectResolver satisfies servtoken.IDJAGSubjectResolver.
type stubSubjectResolver struct{}

func (stubSubjectResolver) Resolve(context.Context, *servtoken.SubjectTokenClaims, *servtoken.IDJAGResourceServer) (*servtoken.IDJAGSubjectResolution, error) {
	return nil, nil
}
