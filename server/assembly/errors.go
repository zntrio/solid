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
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strings"
)

// missingDependencyError aggregates every unresolved requirement across the
// enabled feature set. It is the single error Build returns when the
// assembly is incomplete; first-error-only resolution is unacceptable because
// it hides the full repair list from the operator.
type missingDependencyError struct {
	// lines are fully formatted, deduplicated, ordered report lines.
	lines []string
}

// Error renders one line per missing requirement, sorted by feature id then
// dependency identity, prefixed by a summary.
func (e *missingDependencyError) Error() string {
	var sb strings.Builder
	sb.WriteString("assembly: unresolved dependencies")
	for _, line := range e.lines {
		sb.WriteString("\n\t")
		sb.WriteString(line)
	}
	return sb.String()
}

// addLine records a formatted report line if not already present.
func (e *missingDependencyError) addLine(line string) {
	for _, existing := range e.lines {
		if existing == line {
			return
		}
	}
	e.lines = append(e.lines, line)
}

// sort orders lines deterministically by feature id then dependency name so
// identical failing assemblies produce identical errors.
func (e *missingDependencyError) sort() {
	sort.Strings(e.lines)
}

// resolve checks the manifests of every enabled feature against the
// builder's dependency slots and the enabled feature ids. It returns the
// aggregated missing-dependency error, or nil when the assembly closes.
func (b *builder) resolve() error {
	enabled := make(map[FeatureID]struct{}, len(b.features))
	for _, f := range b.features {
		enabled[f.ID()] = struct{}{}
	}
	// Feature-graph integrity: requirements among enabled features must
	// form a DAG. Cycles are invalid registrations, reported per cycle.
	requirements := make(map[FeatureID][]FeatureID, len(b.features))
	for _, f := range b.features {
		requirements[f.ID()] = f.Manifest().RequiresFeatures
	}
	err := &missingDependencyError{}
	for _, cycle := range detectCycles(requirements) {
		err.addLine(fmt.Sprintf("invalid feature registration: cycle %s", cycle))
	}

	for _, f := range b.features {
		m := f.Manifest()

		// Feature requirements: the referenced feature must be enabled, or
		// the requirement is transitively unreachable and reported as
		// missing.
		for _, req := range m.RequiresFeatures {
			if _, ok := enabled[req]; !ok {
				err.addLine(fmt.Sprintf("%s: missing feature %s (enable it via assembly.Enable)", f.ID(), req))
			}
		}

		// Dependency requirements: the slot must hold a non-nil value.
		seen := make(map[DepKey]struct{}, len(m.RequiresDeps))
		for _, dep := range m.RequiresDeps {
			if _, dup := seen[dep]; dup {
				continue // dedup within a feature manifest
			}
			seen[dep] = struct{}{}

			if v, ok := b.deps[dep]; ok && !isNilValue(v) {
				continue // present
			}

			// Missing: report through the registry descriptor when known,
			// with the raw key otherwise.
			if d, known := describeDep(dep); known {
				err.addLine(fmt.Sprintf("%s: missing %s (provide via %s)", f.ID(), d.Interface, d.Fix))
			} else {
				err.addLine(fmt.Sprintf("%s: missing unknown dependency %q", f.ID(), dep))
			}
		}
	}

	if len(err.lines) > 0 {
		err.sort()
		return err
	}
	return nil
}

// detectCycles finds requirement cycles among enabled features with a
// depth-first search, returning one deterministic line per cycle
// (e.g. "a -> b -> a"). Self-requirements are single-node cycles.
func detectCycles(requirements map[FeatureID][]FeatureID) []string {
	const (
		white = iota // unvisited
		gray         // on the current DFS path
		black        // fully explored
	)
	colors := make(map[FeatureID]int, len(requirements))
	var cycles []string

	// Deterministic traversal order: sorted feature ids.
	ids := make([]FeatureID, 0, len(requirements))
	for id := range requirements {
		ids = append(ids, id)
	}
	slices.Sort(ids)

	var path []FeatureID
	var visit func(id FeatureID)
	visit = func(id FeatureID) {
		switch colors[id] {
		case gray:
			// Found a back-edge: extract the cycle from the current path.
			start := 0
			for i, p := range path {
				if p == id {
					start = i
					break
				}
			}
			cycle := make([]FeatureID, 0, len(path)-start+1)
			cycle = append(cycle, path[start:]...)
			cycle = append(cycle, id)
			parts := make([]string, len(cycle))
			for i, c := range cycle {
				parts[i] = string(c)
			}
			cycles = append(cycles, strings.Join(parts, " -> "))
		case white:
			colors[id] = gray
			path = append(path, id)
			for _, req := range requirements[id] {
				if _, enabled := requirements[req]; enabled {
					visit(req)
				}
			}
			path = path[:len(path)-1]
			colors[id] = black
		}
	}

	for _, id := range ids {
		if colors[id] == white {
			visit(id)
		}
	}
	return cycles
}

// isNilValue reports whether a dependency-slot value is nil, including the
// typed-nil-interface trap: a non-nil interface holding a nil concrete
// pointer counts as missing.
func isNilValue(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	//nolint:exhaustive // only nilable kinds matter; the rest cannot be nil
	switch rv.Kind() {
	case reflect.Pointer, reflect.Func, reflect.Map, reflect.Slice, reflect.Chan, reflect.Interface:
		return rv.IsNil()
	default:
		return false
	}
}
