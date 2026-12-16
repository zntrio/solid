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
)

// TestClosureTransitiveRequirement asserts a feature requiring a feature
// that itself requires an un-enabled third feature surfaces the indirect
// requirement as a missing-feature error.
func TestClosureTransitiveRequirement(t *testing.T) {
	_, err := NewAuthorizationServer("https://as.example.org").Enable(
		mkFeature("ciba", Manifest{RequiresFeatures: []FeatureID{"strict_core"}}),
		mkFeature("strict_core", Manifest{RequiresFeatures: []FeatureID{"base"}}),
	).Build()
	if err == nil {
		t.Fatal("Build() error = nil, want missing-feature error for base")
	}
	if !strings.Contains(err.Error(), "strict_core: missing feature base") {
		t.Errorf("error = %q, want strict_core: missing feature base (transitive closure)", err.Error())
	}
}

// TestClosureDiamondSatisfied asserts a diamond dependency where all
// referenced features are enabled builds without error.
func TestClosureDiamondSatisfied(t *testing.T) {
	_, err := NewAuthorizationServer("https://as.example.org").Enable(
		mkFeature("left", Manifest{RequiresFeatures: []FeatureID{"base"}}),
		mkFeature("right", Manifest{RequiresFeatures: []FeatureID{"base"}}),
		mkFeature("top", Manifest{RequiresFeatures: []FeatureID{"left", "right"}}),
		mkFeature("base", Manifest{}),
	).Build()
	if err != nil {
		t.Fatalf("Build() error = %v, want nil (diamond with base enabled closes)", err)
	}
}

// TestClosureCycleDetected asserts a two-feature requirement cycle is
// reported as an invalid registration, not recursing forever or nil-derefing.
func TestClosureCycleDetected(t *testing.T) {
	_, err := NewAuthorizationServer("https://as.example.org").Enable(
		mkFeature("a", Manifest{RequiresFeatures: []FeatureID{"b"}}),
		mkFeature("b", Manifest{RequiresFeatures: []FeatureID{"a"}}),
	).Build()
	if err == nil {
		t.Fatal("Build() error = nil, want cycle error")
	}
	if !strings.Contains(err.Error(), "cycle") {
		t.Errorf("error = %q, want it to name a cycle", err.Error())
	}
}

// TestClosureSelfRequirementDetected asserts a feature requiring itself is
// reported as a cycle.
func TestClosureSelfRequirementDetected(t *testing.T) {
	_, err := NewAuthorizationServer("https://as.example.org").Enable(
		mkFeature("ouroboros", Manifest{RequiresFeatures: []FeatureID{"ouroboros"}}),
	).Build()
	if err == nil {
		t.Fatal("Build() error = nil, want self-cycle error")
	}
	if !strings.Contains(err.Error(), "cycle") {
		t.Errorf("error = %q, want it to name a cycle", err.Error())
	}
}

// TestClosureReportsAllMissingAndCyclesTogether asserts cycles and missing
// requirements are aggregated in the same deterministic error, and the build
// does not stop at whichever is found first.
func TestClosureReportsAllMissingAndCyclesTogether(t *testing.T) {
	_, err := NewAuthorizationServer("https://as.example.org").Enable(
		mkFeature("x", Manifest{RequiresFeatures: []FeatureID{"y"}}),
		mkFeature("y", Manifest{RequiresFeatures: []FeatureID{"x"}}),
		mkFeature("z", Manifest{RequiresFeatures: []FeatureID{"absent"}}),
	).Build()
	if err == nil {
		t.Fatal("Build() error = nil, want cycle + missing-feature error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "cycle") {
		t.Errorf("error missing cycle report:\n%s", msg)
	}
	if !strings.Contains(msg, "z: missing feature absent") {
		t.Errorf("error missing z: absent line:\n%s", msg)
	}
}
