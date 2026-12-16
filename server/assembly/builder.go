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
)

// builder assembles an authorization server configuration from a set of
// enabled features and injected dependencies. It is created through
// NewAuthorizationServer and terminates at Build.
type builder struct {
	issuer   string
	deps     map[DepKey]any
	features []Feature
}

// Builder is the chainable assembly surface returned by
// NewAuthorizationServer.
type Builder interface {
	// Enable registers protocol features (idempotent per feature id).
	Enable(features ...Feature) Builder
	// WithOptions appends dependency-injection options after creation.
	WithOptions(opts ...Option) Builder
	// Build resolves the assembly.
	Build() (*Configuration, error)
}

// Option configures the assembly at creation time.
type Option func(*builder)

// NewAuthorizationServer starts an assembly for the authorization server
// identified by issuer. Dependencies are provided via With* options; protocol
// capabilities via Enable. Build validates the dependency closure and either
// returns a Configuration or a single fail-fast error enumerating every
// missing dependency.
func NewAuthorizationServer(issuer string, opts ...Option) Builder {
	b := &builder{
		issuer: issuer,
		deps:   make(map[DepKey]any),
	}
	for _, opt := range opts {
		opt(b)
	}
	return b
}

// Enable registers protocol features. Registering a feature id twice is
// idempotent: the first registration wins and duplicates are ignored.
func (b *builder) Enable(features ...Feature) Builder {
	for _, f := range features {
		if f == nil {
			continue
		}
		if b.hasFeature(f.ID()) {
			continue
		}
		b.features = append(b.features, f)
	}
	return b
}

// WithOptions appends dependency-injection options after creation (e.g.
// trust configuration resolved at boot that fills optional slots).
func (b *builder) WithOptions(opts ...Option) Builder {
	for _, opt := range opts {
		opt(b)
	}
	return b
}

// Build validates the dependency closure of the enabled feature set and
// returns the immutable Configuration, or a single fail-fast error
// enumerating every missing dependency and unmet feature requirement.
func (b *builder) Build() (*Configuration, error) {
	if len(b.features) == 0 {
		return nil, fmt.Errorf("assembly: no features enabled")
	}

	if err := b.resolve(); err != nil {
		return nil, err
	}

	features := make([]Feature, len(b.features))
	copy(features, b.features)

	deps := make(map[DepKey]any, len(b.deps))
	for k, v := range b.deps {
		deps[k] = v
	}

	return &Configuration{
		issuer:   b.issuer,
		features: features,
		deps:     deps,
	}, nil
}

// hasFeature reports whether a feature id is already registered.
func (b *builder) hasFeature(id FeatureID) bool {
	for _, f := range b.features {
		if f.ID() == id {
			return true
		}
	}
	return false
}
