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
	"strings"
	"testing"

	discoveryv1 "zntr.io/solid/api/oidc/discovery/v1"
)

// testFeature is a hand-implemented feature proving the Feature contract is
// implementable by a third party using only the exported surface, without
// reaching into SDK internals.
type testFeature struct{}

func (testFeature) ID() FeatureID {
	return FeatureID("test_grant")
}

func (testFeature) Manifest() Manifest {
	return Manifest{
		RequiresFeatures: []FeatureID{"strict_core"},
		RequiresDeps:     []DepKey{DepClients, DepDeviceCodeSessions},
	}
}

func (testFeature) Metadata() *discoveryv1.ServerMetadata {
	return &discoveryv1.ServerMetadata{
		GrantTypesSupported: []string{"urn:ietf:params:oauth:grant-type:test-grant"},
	}
}

// TestFeatureContractIsImplementable proves a third party can satisfy the
// Feature contract using only exported types, and that every manifest field
// carries the declared value.
func TestFeatureContractIsImplementable(t *testing.T) {
	f := testFeature{}

	if got, want := f.ID(), FeatureID("test_grant"); got != want {
		t.Errorf("ID() = %q, want %q", got, want)
	}

	m := f.Manifest()
	if len(m.RequiresFeatures) != 1 || m.RequiresFeatures[0] != "strict_core" {
		t.Errorf("Manifest().RequiresFeatures = %v, want [strict_core]", m.RequiresFeatures)
	}
	if len(m.RequiresDeps) != 2 || m.RequiresDeps[0] != DepClients || m.RequiresDeps[1] != DepDeviceCodeSessions {
		t.Errorf("Manifest().RequiresDeps = %v, want [%v %v]", m.RequiresDeps, DepClients, DepDeviceCodeSessions)
	}

	md := f.Metadata()
	if md == nil || len(md.GrantTypesSupported) != 1 || md.GrantTypesSupported[0] != "urn:ietf:params:oauth:grant-type:test-grant" {
		t.Errorf("Metadata() = %v, want a fragment advertising the test grant", md)
	}
}

// TestConfigurationAccessors verifies the read-only surface: issuer, enabled
// features and resolved dependencies are exposed through accessors only.
func TestConfigurationAccessors(t *testing.T) {
	f := testFeature{}
	cfg := &Configuration{
		issuer:   "https://as.example.org",
		features: []Feature{f},
		deps:     map[DepKey]any{DepClients: struct{}{}},
	}

	if got, want := cfg.Issuer(), "https://as.example.org"; got != want {
		t.Errorf("Issuer() = %q, want %q", got, want)
	}

	features := cfg.Features()
	if len(features) != 1 || features[0].ID() != FeatureID("test_grant") {
		t.Errorf("Features() = %v, want the single test feature", features)
	}

	if v, ok := cfg.Dep(DepClients); !ok || v == nil {
		t.Errorf("Dep(%v) = %v, %t; want the injected value, true", DepClients, v, ok)
	}
	if _, ok := cfg.Dep(DepDeviceCodeSessions); ok {
		t.Errorf("Dep(%v) reported present; want absent", DepDeviceCodeSessions)
	}
}

// TestConfigurationAccessorResultsAreDefensiveCopies asserts that mutating a
// returned slice cannot corrupt the configuration.
func TestConfigurationAccessorResultsAreDefensiveCopies(t *testing.T) {
	cfg := &Configuration{
		issuer:   "https://as.example.org",
		features: []Feature{testFeature{}},
	}

	features := cfg.Features()
	features[0] = nil

	if len(cfg.Features()) != 1 || cfg.Features()[0] == nil {
		t.Error("mutating the Features() result corrupted the configuration")
	}
}

// TestDepDescriptorsCoverEveryKey asserts each dependency key carries an
// interface name and a With* fix for fail-fast error reporting.
func TestDepDescriptorsCoverEveryKey(t *testing.T) {
	for _, key := range []DepKey{
		DepClients,
		DepAuthorizationRequests,
		DepAuthorizationCodeSessions,
		DepDeviceCodeSessions,
		DepBackchannelSessions,
		DepTokens,
		DepResources,
		DepDPoPProofs,
		DepUserCodeAttempts,
		DepAccessTokens,
		DepRefreshTokens,
	} {
		d, ok := describeDep(key)
		if !ok {
			t.Errorf("describeDep(%v) = false; want a registered descriptor", key)
			continue
		}
		if d.Interface == "" {
			t.Errorf("describeDep(%v).Interface is empty", key)
		}
		if d.Fix == "" || !strings.HasPrefix(d.Fix, "assembly.With") {
			t.Errorf("describeDep(%v).Fix = %q; want an assembly.With* fix", key, d.Fix)
		}
	}

	if _, ok := describeDep(DepKey("unknown")); ok {
		t.Error("describeDep(unknown) = true; want false for unregistered keys")
	}
}
