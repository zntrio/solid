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

package token

import (
	"context"
	"errors"
	"fmt"

	clientv1 "zntr.io/solid/api/oidc/client/v1"
	flowv1 "zntr.io/solid/api/oidc/flow/v1"
	"zntr.io/solid/sdk/idjag"
	"zntr.io/solid/sdk/rfcerrors"
	sdktoken "zntr.io/solid/sdk/token"
	"zntr.io/solid/server/services"
	"zntr.io/solid/server/services/msgval"
	"zntr.io/solid/server/storage"
)

// Deps carries every injectable dependency of the token service: the core
// fields shared by all grant handlers, and the grant-specific session
// stores. Each grant handler reads only its own subset — independence is at
// the handler level, the struct is the single injection surface.
type Deps struct {
	// Core (required by every assembly).
	AccessTokenGen  sdktoken.Generator
	RefreshTokenGen sdktoken.Generator
	Clients         storage.ClientReader
	Tokens          storage.Token
	Resources       storage.ResourceReader

	// Grant-specific (validated by the corresponding grant constructor).
	AuthorizationCodeSessions storage.AuthorizationCodeSession
	DeviceCodeSessions        storage.DeviceCodeSession
	BackchannelSessions       storage.BackchannelAuthenticationSession
	UserCodeAttempts          storage.UserCodeAttempts

	// Option-carried grant deps (validated by the corresponding grant
	// constructor; optional per assembly — absent ones fail closed in the
	// grant that needs them).
	DelegationPolicy      DelegationPolicy
	IDJAGVerifier         idjag.Verifier
	IDJAGSigner           idjag.Signer
	IDJAGAudienceResolver IDJAGAudienceResolver
	IDJAGSubjectResolver  IDJAGSubjectResolver
	IDTokenGen            sdktoken.Generator
}

// GrantHandler processes one grant type after the shared preamble (syntax,
// semantic validation, client resolution) has run.
type GrantHandler func(ctx context.Context, client *clientv1.Client, req *flowv1.TokenRequest) (*flowv1.TokenResponse, error)

// Grant registers a grant handler for a grant type. Constructors (e.g.
// DeviceCodeGrant) validate their own captured dependencies at grant
// construction; New re-checks via Validate when present so a miswired
// grant fails at service construction, not at request time.
type Grant struct {
	GrantType string
	Handle    GrantHandler
	Validate  func() error
}

// service dispatches token requests to the registered grant handlers.
// Enablement is derived from wiring: a grant type without a registered
// handler answers unsupported_grant_type (RFC 6749 section 5.2).
type service struct {
	deps   Deps
	grants map[string]GrantHandler
}

// New builds a token service dispatching exactly the registered grants.
// An empty registry is a construction error: a token service with no grants
// is a misconfiguration, not an empty server. Duplicate grant types,
// handlerless grants and grants with unmet dependencies are construction
// errors too.
func New(deps *Deps, grants ...Grant) (services.Token, error) {
	// Fail fast when the shared protovalidate environment is broken.
	if err := msgval.Probe(); err != nil {
		return nil, err
	}

	if len(grants) == 0 {
		return nil, fmt.Errorf("token: no grants registered")
	}

	registry := make(map[string]GrantHandler, len(grants))
	for _, g := range grants {
		if g.Handle == nil {
			return nil, fmt.Errorf("token: grant %q has no handler", g.GrantType)
		}
		if _, dup := registry[g.GrantType]; dup {
			return nil, fmt.Errorf("token: grant %q registered twice", g.GrantType)
		}
		if g.Validate != nil {
			if err := g.Validate(); err != nil {
				return nil, fmt.Errorf("token: grant %q: %w", g.GrantType, err)
			}
		}
		registry[g.GrantType] = g.Handle
	}

	if err := validateCoreDeps(deps); err != nil {
		return nil, err
	}

	svc := &service{
		deps:   *deps,
		grants: registry,
	}
	return svc, nil
}

// validateCoreDeps asserts the dependencies structurally required by the
// service itself (client resolution at dispatch). Grant-level requirements
// are validated by each grant's own Validate — a grants-only dependency
// (e.g. Resources for an introspection-only assembly) is not a service
// construction error.
func validateCoreDeps(deps *Deps) error {
	if deps.Clients == nil {
		return fmt.Errorf("token: missing core dependency: Clients")
	}
	return nil
}

// DelegationPolicy resolves, for a target resource URI, the client IDs
// allowed to re-delegate tokens for that resource through RFC 8693 token
// exchange (may_act issuance). An error must be treated as fail-closed
// by the caller: no token is minted.
type DelegationPolicy interface {
	MayRedelegate(ctx context.Context, resourceURI string) ([]string, error)
}

func (s *service) Token(ctx context.Context, req *flowv1.TokenRequest) (*flowv1.TokenResponse, error) {
	res := &flowv1.TokenResponse{}

	// First validation level: syntactic rules from protovalidate annotations.
	if err := msgval.ValidateOrError(req); err != nil {
		res.Error = err
		return res, fmt.Errorf("unable to validate token request syntax")
	}

	// Enablement is derived from wiring: a grant type without a registered
	// handler answers unsupported_grant_type (RFC 6749 section 5.2) —
	// checked before semantic validation: the AS's capability, not the
	// request's shape, is what's rejected.
	handler, ok := s.grants[req.GrantType]
	if !ok {
		res.Error = rfcerrors.UnsupportedGrantType().Build()
		return res, fmt.Errorf("unsupported grant_type in request '%s'", req.GrantType)
	}

	// Second validation level: semantic checks in business logic. The
	// grant-presence check enumerates the built-in grant arms; a grant
	// type the registry accepted falls outside that enumeration (it
	// passed the check above), so its unsupported_grant_type outcome is
	// skipped — the registered handler owns its request-shape validation.
	if err := validateRequest(ctx, req); err != nil && err.Error != "unsupported_grant_type" {
		res.Error = err
		return res, fmt.Errorf("unable to validate token request")
	}

	// Retrieve client information
	client, err := s.deps.Clients.Get(ctx, req.Client.ClientId)
	if err != nil {
		if !errors.Is(err, storage.ErrNotFound) {
			res.Error = rfcerrors.ServerError().Build()
		} else {
			res.Error = rfcerrors.InvalidClient().Build()
		}
		return res, fmt.Errorf("unable to retrieve client details: %w", err)
	}

	// No error — dispatch to the registered grant handler.
	return handler(ctx, client, req)
}
