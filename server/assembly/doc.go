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

// Package assembly is the composition surface for building an authorization
// server out of protocol features.
//
// # Model
//
// An assembly starts at NewAuthorizationServer: dependencies are injected
// via With* options, protocol capabilities are registered via Enable, and
// Build validates the whole set. Enablement is purely additive — an
// assembly with zero features never builds.
//
// A Feature is the extension seam: it declares a stable id, a Manifest of
// required features and dependency slots, and contributes a discovery
// metadata fragment. Third parties implement Feature to register custom
// grants or client-authentication methods without forking the SDK.
//
// # Fail-fast validation
//
// Build resolves the dependency closure of every enabled feature against
// the injected dependencies. An incomplete assembly returns a single error
// enumerating every missing dependency — never just the first — one line
// per requirement in the form:
//
//	device_code: missing storage.DeviceCodeSession (provide via assembly.WithDeviceCodeSessions)
//
// Lines are deduplicated and sorted by (feature id, dependency), so
// identical assemblies produce identical errors. Requirement graphs must be
// acyclic; cycles are reported per cycle as invalid registrations.
//
// # Transport freedom
//
// The resulting Configuration is transport-free: it holds services and
// dependencies only, never HTTP or gRPC types. Presentation layers
// (server/httpkit, server/grpckit) derive endpoints and metadata documents
// from it. This is enforced by test, not convention.
//
// See SPEC-assembly-core.md and CAPABILITY-MAP.md at the repository root
// for the module contract and its place in the composition initiative.
package assembly
