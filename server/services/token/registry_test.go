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
	"testing"

	"go.uber.org/mock/gomock"

	clientv1 "zntr.io/solid/api/oidc/client/v1"
	flowv1 "zntr.io/solid/api/oidc/flow/v1"
	"zntr.io/solid/oidc"
	tokenmock "zntr.io/solid/sdk/token/mock"
	"zntr.io/solid/server/storage/mock"
)

// TestNewRejectsEmptyRegistry asserts a token service with zero grants is a
// construction error, not an empty server.
func TestNewRejectsEmptyRegistry(t *testing.T) {
	_, err := New(&Deps{})
	if err == nil {
		t.Fatal("New(&Deps{}) error = nil, want construction error for empty registry")
	}
}

// TestNewRejectsDuplicateGrantType asserts registering two handlers for the
// same grant type is a construction error.
func TestNewRejectsDuplicateGrantType(t *testing.T) {
	ctrl := gomock.NewController(t)

	_, err := New(&Deps{},
		DeviceCodeGrant(&Deps{
			DeviceCodeSessions: mock.NewMockDeviceCodeSession(ctrl),
		}),
		DeviceCodeGrant(&Deps{
			DeviceCodeSessions: mock.NewMockDeviceCodeSession(ctrl),
		}),
	)
	if err == nil {
		t.Fatal("duplicate grant registration error = nil, want construction error")
	}
}

// TestNewRejectsHandlerlessGrant asserts a Grant value with an empty handle
// function cannot be registered.
func TestNewRejectsHandlerlessGrant(t *testing.T) {
	_, err := New(&Deps{}, Grant{GrantType: oidc.GrantTypeDeviceCode})
	if err == nil {
		t.Fatal("handlerless Grant registration error = nil, want construction error")
	}
}

// TestTokenRejectsUnregisteredGrantType asserts an assembly with a strict
// subset of grants rejects other grant types with unsupported_grant_type
// (RFC 6749 section 5.2), derived from wiring rather than an allowlist.
func TestTokenRejectsUnregisteredGrantType(t *testing.T) {
	ctrl := gomock.NewController(t)

	grantDeps := Deps{
		AccessTokenGen:     tokenmock.NewMockGenerator(ctrl),
		RefreshTokenGen:    tokenmock.NewMockGenerator(ctrl),
		Clients:            mock.NewMockClientReader(ctrl),
		Tokens:             mock.NewMockToken(ctrl),
		Resources:          mock.NewMockResourceReader(ctrl),
		DeviceCodeSessions: mock.NewMockDeviceCodeSession(ctrl),
		UserCodeAttempts:   mock.NewMockUserCodeAttempts(ctrl),
	}
	svc, err := New(&grantDeps,
		DeviceCodeGrant(&grantDeps),
	)
	if err != nil {
		t.Fatalf("New() error = %v, want nil", err)
	}

	res, err := svc.Token(context.Background(), &flowv1.TokenRequest{
		Issuer:    "http://127.0.0.1:8080",
		GrantType: oidc.GrantTypeCIBA, // registered nowhere in this assembly
		Grant: &flowv1.TokenRequest_DeviceCode{
			DeviceCode: &flowv1.GrantDeviceCode{
				ClientId:   "client",
				DeviceCode: "GmRhmhcxhwAzkoEqiMEg_DnyEysNkuNhszIySk9eS",
			},
		},
		Client: &clientv1.Client{
			ClientId: "client",
		},
	})
	if err == nil {
		t.Fatal("Token() with unregistered grant type error = nil, want error")
	}
	if res == nil || res.Error == nil {
		t.Fatalf("Token() response error = nil, want unsupported_grant_type")
	}
	if got := res.Error.Error; got != "unsupported_grant_type" {
		t.Errorf("error code = %v, want unsupported_grant_type", got)
	}
}

// TestNewRejectsIncompleteGrantDeps asserts a grant handler missing its own
// declared dependencies fails at construction, not at request time.
func TestNewRejectsIncompleteGrantDeps(t *testing.T) {
	_, err := New(&Deps{},
		DeviceCodeGrant(&Deps{}), // device-code sessions missing
	)
	if err == nil {
		t.Fatal("DeviceCodeGrant with empty deps error = nil, want construction error naming the missing dependency")
	}
}
