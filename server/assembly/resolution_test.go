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
	"strings"
	"testing"

	"go.uber.org/mock/gomock"

	discoveryv1 "zntr.io/solid/api/oidc/discovery/v1"
	"zntr.io/solid/sdk/token"
	"zntr.io/solid/server/storage"
	"zntr.io/solid/server/storage/mock"
)

// mkFeature builds a test feature with the given id and manifest.
func mkFeature(id FeatureID, manifest Manifest) Feature {
	return featureFunc{id: id, manifest: manifest}
}

// featureFunc adapts a function-shaped test feature.
type featureFunc struct {
	id       FeatureID
	manifest Manifest
}

func (f featureFunc) ID() FeatureID                         { return f.id }
func (f featureFunc) Manifest() Manifest                    { return f.manifest }
func (f featureFunc) Metadata() *discoveryv1.ServerMetadata { return nil }

// TestBuildReportsAllMissingDependencies asserts the fail-fast error
// aggregates every missing dependency across every enabled feature — never
// just the first — in deterministic (feature id, dep key) order, each line
// naming the feature, the interface and the With* fix.
func TestBuildReportsAllMissingDependencies(t *testing.T) {
	ctrl := gomock.NewController(t)

	_, err := NewAuthorizationServer("https://as.example.org",
		WithClients(mock.NewMockClientReader(ctrl)), // clients provided
	).Enable(
		mkFeature("device_code", Manifest{
			RequiresDeps: []DepKey{DepClients, DepDeviceCodeSessions, DepUserCodeAttempts},
		}),
		mkFeature("token_exchange", Manifest{
			RequiresDeps: []DepKey{DepResources, DepTokens},
		}),
	).Build()
	if err == nil {
		t.Fatal("Build() error = nil, want aggregated missing-dependency error")
	}

	msg := err.Error()
	wantLines := []string{
		"device_code: missing storage.DeviceCodeSession (provide via assembly.WithDeviceCodeSessions)",
		"device_code: missing storage.UserCodeAttempts (provide via assembly.WithUserCodeAttempts)",
		"token_exchange: missing storage.ResourceReader (provide via assembly.WithResources)",
		"token_exchange: missing storage.Token (provide via assembly.WithTokens)",
	}
	for _, want := range wantLines {
		if !strings.Contains(msg, want) {
			t.Errorf("error missing line %q\ngot: %s", want, msg)
		}
	}

	// Deterministic order: lines sorted by feature id, then dep key; and the
	// device_code lines precede the token_exchange lines.
	devIdx := strings.Index(msg, "device_code: missing storage.DeviceCodeSession")
	tokIdx := strings.Index(msg, "token_exchange: missing storage.ResourceReader")
	if devIdx < 0 || tokIdx < 0 || devIdx > tokIdx {
		t.Errorf("error lines not in deterministic (feature, dep) order:\n%s", msg)
	}
}

// TestBuildSucceedsWhenAllDepsPresent asserts a fully-provisioned assembly
// builds without error.
func TestBuildSucceedsWhenAllDepsPresent(t *testing.T) {
	ctrl := gomock.NewController(t)

	cfg, err := NewAuthorizationServer("https://as.example.org",
		WithClients(mock.NewMockClientReader(ctrl)),
		WithDeviceCodeSessions(mock.NewMockDeviceCodeSession(ctrl)),
		WithUserCodeAttempts(mock.NewMockUserCodeAttempts(ctrl)),
	).Enable(
		mkFeature("device_code", Manifest{
			RequiresDeps: []DepKey{DepClients, DepDeviceCodeSessions, DepUserCodeAttempts},
		}),
	).Build()
	if err != nil {
		t.Fatalf("Build() error = %v, want nil", err)
	}
	if got := len(cfg.Features()); got != 1 {
		t.Errorf("Features() length = %d, want 1", got)
	}
}

// TestBuildFailsWithNoFeatures asserts the empty assembly never produces a
// server (additive enablement only).
func TestBuildFailsWithNoFeatures(t *testing.T) {
	_, err := NewAuthorizationServer("https://as.example.org").Build()
	if err == nil {
		t.Fatal("Build() with zero features error = nil, want no-features error")
	}
	if !strings.Contains(err.Error(), "no features enabled") {
		t.Errorf("error = %q, want it to mention no features enabled", err.Error())
	}
}

// TestBuildTreatsTypedNilAsMissing asserts the Go typed-nil-interface trap is
// handled: a typed nil injected via With* counts as missing, not present.
func TestBuildTreatsTypedNilAsMissing(t *testing.T) {
	var typedNil storage.ClientReader // non-nil type, nil value

	_, err := NewAuthorizationServer("https://as.example.org",
		WithClients(typedNil),
	).Enable(
		mkFeature("cc", Manifest{RequiresDeps: []DepKey{DepClients}}),
	).Build()
	if err == nil {
		t.Fatal("Build() with typed-nil client reader succeeded, want missing-dep error")
	}
	if !strings.Contains(err.Error(), "cc: missing storage.ClientReader") {
		t.Errorf("error = %q, want cc: missing storage.ClientReader", err.Error())
	}
}

// TestBuildReportsUnknownDepKeyAsMissing asserts a manifest referencing a
// DepKey outside the registry is reported, not silently ignored.
func TestBuildReportsUnknownDepKeyAsMissing(t *testing.T) {
	_, err := NewAuthorizationServer("https://as.example.org").Enable(
		mkFeature("weird", Manifest{RequiresDeps: []DepKey{"nope"}}),
	).Build()
	if err == nil {
		t.Fatal("Build() with unknown dep key error = nil, want missing-dep error")
	}
	if !strings.Contains(err.Error(), "weird: missing") {
		t.Errorf("error = %q, want a weird: missing ... line", err.Error())
	}
}

// TestBuildReportsMissingRequiredFeature asserts a manifest feature
// requirement that isn't enabled surfaces as a missing-feature error line,
// not a nil dereference.
func TestBuildReportsMissingRequiredFeature(t *testing.T) {
	ctrl := gomock.NewController(t)

	_, err := NewAuthorizationServer("https://as.example.org",
		WithClients(mock.NewMockClientReader(ctrl)),
	).Enable(
		mkFeature("jwt_bearer", Manifest{
			RequiresFeatures: []FeatureID{"strict_core"},
			RequiresDeps:     []DepKey{DepClients},
		}),
	).Build()
	if err == nil {
		t.Fatal("Build() with unmet feature requirement error = nil, want missing-feature error")
	}
	if !strings.Contains(err.Error(), "jwt_bearer: missing feature strict_core") {
		t.Errorf("error = %q, want jwt_bearer: missing feature strict_core", err.Error())
	}
}

// TestBuildDeduplicatesIdenticalMissingLines asserts the same missing dep
// declared by two features appears once per feature (feature-scoped), never
// duplicated within a feature.
func TestBuildDeduplicatesIdenticalMissingLines(t *testing.T) {
	_, err := NewAuthorizationServer("https://as.example.org").Enable(
		mkFeature("cc", Manifest{
			RequiresDeps: []DepKey{DepClients, DepClients},
		}),
	).Build()
	if err == nil {
		t.Fatal("Build() error = nil, want missing-dep error")
	}
	msg := err.Error()
	count := strings.Count(msg, "cc: missing storage.ClientReader")
	if count != 1 {
		t.Errorf("missing-dep line for clients appears %d times, want 1:\n%s", count, msg)
	}
}

// TestBuildCountsFeaturesWithMixedDeps asserts the resolution matrix handles
// several features where some deps are present and others missing in the
// same build: present deps do not mask missing ones.
func TestBuildCountsFeaturesWithMixedDeps(t *testing.T) {
	ctrl := gomock.NewController(t)

	_, err := NewAuthorizationServer("https://as.example.org",
		WithClients(mock.NewMockClientReader(ctrl)),
		WithTokens(mock.NewMockToken(ctrl)),
	).Enable(
		mkFeature("a", Manifest{RequiresDeps: []DepKey{DepClients, DepDeviceCodeSessions}}),
		mkFeature("b", Manifest{RequiresDeps: []DepKey{DepTokens, DepResources}}),
	).Build()
	if err == nil {
		t.Fatal("Build() error = nil, want aggregated error with 2 missing deps")
	}
	msg := err.Error()
	for _, want := range []string{
		"a: missing storage.DeviceCodeSession",
		"b: missing storage.ResourceReader",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("error missing %q in:\n%s", want, msg)
		}
	}
}

// Ensure the storage/token imports stay used even if fixtures change.
var _ = token.Generator(nil)
