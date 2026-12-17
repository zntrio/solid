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

package authorization

import (
	"context"
	"fmt"
	"testing"

	"github.com/google/go-cmp/cmp"
	"go.uber.org/mock/gomock"
	"google.golang.org/protobuf/proto"

	clientv1 "zntr.io/solid/api/oidc/client/v1"
	flowv1 "zntr.io/solid/api/oidc/flow/v1"
	sessionv1 "zntr.io/solid/api/oidc/session/v1"
	tokenv1 "zntr.io/solid/api/oidc/token/v1"
	"zntr.io/solid/oidc"
	"zntr.io/solid/sdk/authzdetails"
	generatormock "zntr.io/solid/sdk/generator/mock"
	"zntr.io/solid/sdk/rfcerrors"
	"zntr.io/solid/server/storage"
	storagemock "zntr.io/solid/server/storage/mock"
)

// protoEqMatcher matches protos by semantic equality: protovalidate touches
// the validated message's internal size caches, which breaks
// reflect.DeepEqual-based gomock expectations on otherwise identical
// messages.
type protoEqMatcher struct {
	want proto.Message
}

func (m protoEqMatcher) Matches(x any) bool {
	got, ok := x.(proto.Message)
	return ok && proto.Equal(got, m.want)
}

func (m protoEqMatcher) String() string {
	return fmt.Sprintf("proto.Equal(%v)", m.want)
}

// protoEq returns a gomock matcher comparing protos semantically.
func protoEq(want proto.Message) gomock.Matcher { return protoEqMatcher{want: want} }

// permissiveAuthzDetails accepts any authorization details type; unit tests
var permissiveAuthzDetails authzdetails.Validator = authzdetails.ValidatorFunc(
	func(context.Context, []*tokenv1.AuthorizationDetail) error { return nil },
)

var authzDetailsValidator = permissiveAuthzDetails

func Test_service_Authorize(t *testing.T) {
	type args struct {
		ctx context.Context
		req *flowv1.AuthorizeRequest
	}
	tests := []struct {
		name    string
		args    args
		prepare func(*storagemock.MockAuthorizationRequest, *storagemock.MockClientReader, *storagemock.MockAuthorizationCodeSessionWriter, *generatormock.MockAuthorizationCode, *generatormock.MockRequestURI)
		want    *flowv1.AuthorizeResponse
		wantErr bool
	}{
		{
			name: "nil",
			args: args{
				ctx: context.Background(),
				req: nil,
			},
			wantErr: true,
			want: &flowv1.AuthorizeResponse{
				Error: rfcerrors.InvalidRequest().Build(),
			},
		},
		{
			name: "nil request",
			args: args{
				ctx: context.Background(),
				req: &flowv1.AuthorizeRequest{
					Request: nil,
				},
			},
			wantErr: true,
			want: &flowv1.AuthorizeResponse{
				Error: rfcerrors.InvalidRequest().Build(),
			},
		},
		{
			name: "empty issuer",
			args: args{
				ctx: context.Background(),
				req: &flowv1.AuthorizeRequest{
					Issuer:  "",
					Subject: "foo",
					Request: &flowv1.AuthorizationRequest{
						RequestUri: new("urn:solid:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
					},
				},
			},
			wantErr: true,
			want: &flowv1.AuthorizeResponse{
				Error: rfcerrors.InvalidRequest().Build(),
			},
		},
		{
			name: "empty subject",
			args: args{
				ctx: context.Background(),
				req: &flowv1.AuthorizeRequest{
					Issuer:  "https://honest.as.example",
					Subject: "",
					Request: &flowv1.AuthorizationRequest{
						RequestUri: new("urn:solid:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
					},
				},
			},
			wantErr: true,
			want: &flowv1.AuthorizeResponse{
				Issuer: "https://honest.as.example",
				Error:  rfcerrors.InvalidRequest().Build(),
			},
		},
		{
			name: "with invalid request_uri",
			args: args{
				ctx: context.Background(),
				req: &flowv1.AuthorizeRequest{
					Issuer:  "https://honest.as.example",
					Subject: "foo",
					Request: &flowv1.AuthorizationRequest{
						RequestUri: new("123-456-789"),
					},
				},
			},
			prepare: func(mar *storagemock.MockAuthorizationRequest, mcr *storagemock.MockClientReader, macsw *storagemock.MockAuthorizationCodeSessionWriter, mac *generatormock.MockAuthorizationCode, mru *generatormock.MockRequestURI) {
				mru.EXPECT().Validate(gomock.Any(), "https://honest.as.example", "123-456-789").Return(fmt.Errorf("test"))
			},
			wantErr: true,
			want: &flowv1.AuthorizeResponse{
				Issuer: "https://honest.as.example",
				Error:  rfcerrors.InvalidRequest().Build(),
			},
		},
		{
			name: "with request_uri not found error",
			args: args{
				ctx: context.Background(),
				req: &flowv1.AuthorizeRequest{
					Issuer:  "https://honest.as.example",
					Subject: "foo",
					Client:  &clientv1.Client{ClientId: "s6BhdRkqt3"},
					Request: &flowv1.AuthorizationRequest{
						RequestUri: new("urn:solid:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
					},
				},
			},
			prepare: func(ar *storagemock.MockAuthorizationRequest, _ *storagemock.MockClientReader, _ *storagemock.MockAuthorizationCodeSessionWriter, _ *generatormock.MockAuthorizationCode, mru *generatormock.MockRequestURI) {
				mru.EXPECT().Validate(gomock.Any(), "https://honest.as.example", "urn:solid:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").Return(nil)
				ar.EXPECT().DeleteAndGet(gomock.Any(), "https://honest.as.example", "urn:solid:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").Return(nil, storage.ErrNotFound)
			},
			wantErr: true,
			want: &flowv1.AuthorizeResponse{
				Issuer: "https://honest.as.example",
				Error:  rfcerrors.InvalidRequest().Build(),
			},
		},
		{
			name: "with request_uri storage error",
			args: args{
				ctx: context.Background(),
				req: &flowv1.AuthorizeRequest{
					Issuer:  "https://honest.as.example",
					Subject: "foo",
					Client:  &clientv1.Client{ClientId: "s6BhdRkqt3"},
					Request: &flowv1.AuthorizationRequest{
						RequestUri: new("urn:solid:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
					},
				},
			},
			prepare: func(ar *storagemock.MockAuthorizationRequest, _ *storagemock.MockClientReader, _ *storagemock.MockAuthorizationCodeSessionWriter, _ *generatormock.MockAuthorizationCode, mru *generatormock.MockRequestURI) {
				mru.EXPECT().Validate(gomock.Any(), "https://honest.as.example", "urn:solid:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").Return(nil)
				ar.EXPECT().DeleteAndGet(gomock.Any(), "https://honest.as.example", "urn:solid:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").Return(nil, fmt.Errorf("foo"))
			},
			wantErr: true,
			want: &flowv1.AuthorizeResponse{
				Issuer: "https://honest.as.example",
				Error:  rfcerrors.ServerError().Build(),
			},
		},
		{
			name: "with request_uri consume storage error",
			args: args{
				ctx: context.Background(),
				req: &flowv1.AuthorizeRequest{
					Issuer:  "https://honest.as.example",
					Subject: "foo",
					Client:  &clientv1.Client{ClientId: "s6BhdRkqt3"},
					Request: &flowv1.AuthorizationRequest{
						RequestUri: new("urn:solid:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
					},
				},
			},
			prepare: func(ar *storagemock.MockAuthorizationRequest, _ *storagemock.MockClientReader, _ *storagemock.MockAuthorizationCodeSessionWriter, _ *generatormock.MockAuthorizationCode, mru *generatormock.MockRequestURI) {
				mru.EXPECT().Validate(gomock.Any(), "https://honest.as.example", "urn:solid:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").Return(nil)
				ar.EXPECT().DeleteAndGet(gomock.Any(), "https://honest.as.example", "urn:solid:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").Return(nil, storage.ErrNotFound)
			},
			wantErr: true,
			want: &flowv1.AuthorizeResponse{
				Issuer: "https://honest.as.example",
				Error:  rfcerrors.InvalidRequest().Build(),
			},
		},
		{
			name: "authorization code generation error",
			args: args{
				ctx: context.Background(),
				req: &flowv1.AuthorizeRequest{
					Issuer:  "https://honest.as.example",
					Subject: "foo",
					Request: &flowv1.AuthorizationRequest{
						Audience:            "mDuGcLjmamjNpLmYZMLIshFcXUDCNDcH",
						ResponseType:        "code",
						Scope:               "openid profile email",
						ClientId:            "s6BhdRkqt3",
						State:               "oESIiuoybVxAJ5fAKmxxM6s2CnVic6zU",
						Nonce:               "XDwbBH4MokU8BmrZ",
						RedirectUri:         "https://client.example.org/cb",
						CodeChallenge:       "K2-ltc83acc4h0c9w6ESC_rEMTJ3bww-uCHaoeK1t8U",
						CodeChallengeMethod: "S256",
						ResponseMode:        new(oidc.ResponseModeQueryJWT),
					},
				},
			},
			prepare: func(ar *storagemock.MockAuthorizationRequest, clients *storagemock.MockClientReader, sessions *storagemock.MockAuthorizationCodeSessionWriter, codes *generatormock.MockAuthorizationCode, _ *generatormock.MockRequestURI) {
				clients.EXPECT().Get(gomock.Any(), "s6BhdRkqt3").Return(&clientv1.Client{
					GrantTypes:    []string{oidc.GrantTypeAuthorizationCode},
					ResponseTypes: []string{"code"},
					ResponseModes: []string{oidc.ResponseModeQueryJWT},
					RedirectUris:  []string{"https://client.example.org/cb"},
				}, nil)
				codes.EXPECT().Generate(gomock.Any(), "https://honest.as.example").Return("", fmt.Errorf("foo"))
			},
			wantErr: true,
			want: &flowv1.AuthorizeResponse{
				Issuer: "https://honest.as.example",
				Error:  rfcerrors.ServerError().State("oESIiuoybVxAJ5fAKmxxM6s2CnVic6zU").Build(),
			},
		},
		{
			name: "authorization session registration error",
			args: args{
				ctx: context.Background(),
				req: &flowv1.AuthorizeRequest{
					Issuer:  "https://honest.as.example",
					Subject: "foo",
					Request: &flowv1.AuthorizationRequest{
						Audience:            "mDuGcLjmamjNpLmYZMLIshFcXUDCNDcH",
						ResponseType:        "code",
						Scope:               "openid profile email",
						ClientId:            "s6BhdRkqt3",
						State:               "oESIiuoybVxAJ5fAKmxxM6s2CnVic6zU",
						Nonce:               "XDwbBH4MokU8BmrZ",
						RedirectUri:         "https://client.example.org/cb",
						CodeChallenge:       "K2-ltc83acc4h0c9w6ESC_rEMTJ3bww-uCHaoeK1t8U",
						CodeChallengeMethod: "S256",
						ResponseMode:        new(oidc.ResponseModeQueryJWT),
					},
				},
			},
			prepare: func(ar *storagemock.MockAuthorizationRequest, clients *storagemock.MockClientReader, sessions *storagemock.MockAuthorizationCodeSessionWriter, codes *generatormock.MockAuthorizationCode, _ *generatormock.MockRequestURI) {
				clients.EXPECT().Get(gomock.Any(), "s6BhdRkqt3").Return(&clientv1.Client{
					GrantTypes:    []string{oidc.GrantTypeAuthorizationCode},
					ResponseTypes: []string{"code"},
					ResponseModes: []string{oidc.ResponseModeQueryJWT},
					RedirectUris:  []string{"https://client.example.org/cb"},
				}, nil)
				codes.EXPECT().Generate(gomock.Any(), "https://honest.as.example").Return("owtjMpUVdrGsn0FPPDTzC0sXWWl3btIYPQC2NGowzNVKeB35EC4RG1ZhLy2OtUT", nil)
				sessions.EXPECT().Register(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(uint64(0), fmt.Errorf("foo"))
			},
			wantErr: true,
			want: &flowv1.AuthorizeResponse{
				Issuer: "https://honest.as.example",
				Error:  rfcerrors.ServerError().State("oESIiuoybVxAJ5fAKmxxM6s2CnVic6zU").Build(),
			},
		},
		{
			name: "offline_access scope with nil prompt",
			args: args{
				ctx: context.Background(),
				req: &flowv1.AuthorizeRequest{
					Issuer:  "https://honest.as.example",
					Subject: "foo",
					Request: &flowv1.AuthorizationRequest{
						Audience:            "mDuGcLjmamjNpLmYZMLIshFcXUDCNDcH",
						ResponseType:        "code",
						Scope:               "openid profile email offline_access",
						ClientId:            "s6BhdRkqt3",
						State:               "oESIiuoybVxAJ5fAKmxxM6s2CnVic6zU",
						Nonce:               "XDwbBH4MokU8BmrZ",
						RedirectUri:         "https://client.example.org/cb",
						CodeChallenge:       "K2-ltc83acc4h0c9w6ESC_rEMTJ3bww-uCHaoeK1t8U",
						CodeChallengeMethod: "S256",
						ResponseMode:        new(oidc.ResponseModeQueryJWT),
						Prompt:              nil,
					},
				},
			},
			prepare: func(ar *storagemock.MockAuthorizationRequest, clients *storagemock.MockClientReader, sessions *storagemock.MockAuthorizationCodeSessionWriter, codes *generatormock.MockAuthorizationCode, _ *generatormock.MockRequestURI) {
				clients.EXPECT().Get(gomock.Any(), "s6BhdRkqt3").Return(&clientv1.Client{
					GrantTypes:    []string{oidc.GrantTypeAuthorizationCode},
					ResponseTypes: []string{"code"},
					ResponseModes: []string{oidc.ResponseModeQueryJWT},
					RedirectUris:  []string{"https://client.example.org/cb"},
				}, nil)
				codes.EXPECT().Generate(gomock.Any(), "https://honest.as.example").Return("owtjMpUVdrGsn0FPPDTzC0sXWWl3btIYPQC2NGowzNVKeB35EC4RG1ZhLy2OtUT", nil)
				sessions.EXPECT().Register(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
					DoAndReturn(func(_ context.Context, _, _ string, s *sessionv1.AuthorizationCodeSession) (uint64, error) {
						if s.GrantId == "" {
							return 0, fmt.Errorf("grant_id must be set at code issuance")
						}
						return uint64(60), nil
					})
			},
			wantErr: false,
			want: &flowv1.AuthorizeResponse{
				Issuer:       "https://honest.as.example",
				Error:        nil,
				Code:         "owtjMpUVdrGsn0FPPDTzC0sXWWl3btIYPQC2NGowzNVKeB35EC4RG1ZhLy2OtUT",
				State:        "oESIiuoybVxAJ5fAKmxxM6s2CnVic6zU",
				RedirectUri:  "https://client.example.org/cb",
				ClientId:     "s6BhdRkqt3",
				ExpiresIn:    uint64(60),
				ResponseMode: oidc.ResponseModeQueryJWT,
			},
		},
		{
			name: "offline_access scope with invalid prompt",
			args: args{
				ctx: context.Background(),
				req: &flowv1.AuthorizeRequest{
					Issuer:  "https://honest.as.example",
					Subject: "foo",
					Request: &flowv1.AuthorizationRequest{
						Audience:            "mDuGcLjmamjNpLmYZMLIshFcXUDCNDcH",
						ResponseType:        "code",
						Scope:               "openid profile email offline_access",
						ClientId:            "s6BhdRkqt3",
						State:               "oESIiuoybVxAJ5fAKmxxM6s2CnVic6zU",
						Nonce:               "XDwbBH4MokU8BmrZ",
						RedirectUri:         "https://client.example.org/cb",
						CodeChallenge:       "K2-ltc83acc4h0c9w6ESC_rEMTJ3bww-uCHaoeK1t8U",
						CodeChallengeMethod: "S256",
						ResponseMode:        new(oidc.ResponseModeQueryJWT),
						Prompt:              new(oidc.PromptLogin),
					},
				},
			},
			prepare: func(ar *storagemock.MockAuthorizationRequest, clients *storagemock.MockClientReader, sessions *storagemock.MockAuthorizationCodeSessionWriter, codes *generatormock.MockAuthorizationCode, _ *generatormock.MockRequestURI) {
				clients.EXPECT().Get(gomock.Any(), "s6BhdRkqt3").Return(&clientv1.Client{
					GrantTypes:    []string{oidc.GrantTypeAuthorizationCode},
					ResponseTypes: []string{"code"},
					ResponseModes: []string{oidc.ResponseModeQueryJWT},
					RedirectUris:  []string{"https://client.example.org/cb"},
				}, nil)
				codes.EXPECT().Generate(gomock.Any(), "https://honest.as.example").Return("owtjMpUVdrGsn0FPPDTzC0sXWWl3btIYPQC2NGowzNVKeB35EC4RG1ZhLy2OtUT", nil)
				sessions.EXPECT().Register(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
					DoAndReturn(func(_ context.Context, _, _ string, s *sessionv1.AuthorizationCodeSession) (uint64, error) {
						if s.GrantId == "" {
							return 0, fmt.Errorf("grant_id must be set at code issuance")
						}
						return uint64(60), nil
					})
			},
			wantErr: false,
			want: &flowv1.AuthorizeResponse{
				Issuer:       "https://honest.as.example",
				Error:        nil,
				Code:         "owtjMpUVdrGsn0FPPDTzC0sXWWl3btIYPQC2NGowzNVKeB35EC4RG1ZhLy2OtUT",
				State:        "oESIiuoybVxAJ5fAKmxxM6s2CnVic6zU",
				RedirectUri:  "https://client.example.org/cb",
				ClientId:     "s6BhdRkqt3",
				ExpiresIn:    uint64(60),
				ResponseMode: oidc.ResponseModeQueryJWT,
			},
		},
		{
			name: "with invalid request",
			args: args{
				ctx: context.Background(),
				req: &flowv1.AuthorizeRequest{
					Issuer:  "https://honest.as.example",
					Subject: "foo",
					Client:  &clientv1.Client{ClientId: "s6BhdRkqt3"},
					Request: &flowv1.AuthorizationRequest{
						RequestUri: new("urn:solid:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
					},
				},
			},
			prepare: func(ar *storagemock.MockAuthorizationRequest, clients *storagemock.MockClientReader, sessions *storagemock.MockAuthorizationCodeSessionWriter, _ *generatormock.MockAuthorizationCode, mru *generatormock.MockRequestURI) {
				mru.EXPECT().Validate(gomock.Any(), "https://honest.as.example", "urn:solid:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").Return(nil)
				ar.EXPECT().DeleteAndGet(gomock.Any(), "https://honest.as.example", "urn:solid:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").Return(&flowv1.AuthorizationRequest{
					Audience:            "mDuGcLjmamjNpLmYZMLIshFcXUDCNDcH",
					ResponseType:        "code",
					Scope:               "openid profile email offline_access",
					ClientId:            "s6BhdRkqt3",
					State:               "oESIiuoybVxAJ5fAKmxxM6s2CnVic6zU",
					Nonce:               "XDwbBH4MokU8BmrZ",
					RedirectUri:         "https://client.example.org/cb",
					CodeChallengeMethod: "S256",
					ResponseMode:        new(oidc.ResponseModeQueryJWT),
					Prompt:              new(oidc.PromptConsent),
				}, nil)
			},
			wantErr: true,
			want: &flowv1.AuthorizeResponse{
				Issuer: "https://honest.as.example",
				Error:  rfcerrors.InvalidRequest().State("oESIiuoybVxAJ5fAKmxxM6s2CnVic6zU").Build(),
				State:  "oESIiuoybVxAJ5fAKmxxM6s2CnVic6zU",
			},
		},
		// ---------------------------------------------------------------------
		{
			name: "with valid request_uri exist",
			args: args{
				ctx: context.Background(),
				req: &flowv1.AuthorizeRequest{
					Issuer:  "https://honest.as.example",
					Subject: "foo",
					Client:  &clientv1.Client{ClientId: "s6BhdRkqt3"},
					Request: &flowv1.AuthorizationRequest{
						RequestUri: new("urn:solid:Jny1CLd0EZAD0tNnDsmR56gVPhsKk9ac"),
					},
				},
			},
			prepare: func(ar *storagemock.MockAuthorizationRequest, clients *storagemock.MockClientReader, sessions *storagemock.MockAuthorizationCodeSessionWriter, codes *generatormock.MockAuthorizationCode, mru *generatormock.MockRequestURI) {
				mru.EXPECT().Validate(gomock.Any(), "https://honest.as.example", "urn:solid:Jny1CLd0EZAD0tNnDsmR56gVPhsKk9ac").Return(nil)
				ar.EXPECT().DeleteAndGet(gomock.Any(), "https://honest.as.example", "urn:solid:Jny1CLd0EZAD0tNnDsmR56gVPhsKk9ac").Return(&flowv1.AuthorizationRequest{
					Audience:            "mDuGcLjmamjNpLmYZMLIshFcXUDCNDcH",
					ResponseType:        "code",
					Scope:               "openid profile email offline_access",
					ClientId:            "s6BhdRkqt3",
					State:               "oESIiuoybVxAJ5fAKmxxM6s2CnVic6zU",
					Nonce:               "XDwbBH4MokU8BmrZ",
					RedirectUri:         "https://client.example.org/cb",
					CodeChallenge:       "K2-ltc83acc4h0c9w6ESC_rEMTJ3bww-uCHaoeK1t8U",
					CodeChallengeMethod: "S256",
					ResponseMode:        new(oidc.ResponseModeQueryJWT),
					Prompt:              new(oidc.PromptConsent),
				}, nil)
				clients.EXPECT().Get(gomock.Any(), "s6BhdRkqt3").Return(&clientv1.Client{
					GrantTypes:    []string{oidc.GrantTypeAuthorizationCode},
					ResponseTypes: []string{"code"},
					ResponseModes: []string{oidc.ResponseModeQueryJWT},
					RedirectUris:  []string{"https://client.example.org/cb"},
				}, nil)
				codes.EXPECT().Generate(gomock.Any(), "https://honest.as.example").Return("owtjMpUVdrGsn0FPPDTzC0sXWWl3btIYPQC2NGowzNVKeB35EC4RG1ZhLy2OtUT", nil)
				sessions.EXPECT().Register(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
					DoAndReturn(func(_ context.Context, _, _ string, s *sessionv1.AuthorizationCodeSession) (uint64, error) {
						if s.GrantId == "" {
							return 0, fmt.Errorf("grant_id must be set at code issuance")
						}
						return uint64(60), nil
					})
			},
			wantErr: false,
			want: &flowv1.AuthorizeResponse{
				Issuer:       "https://honest.as.example",
				Error:        nil,
				Code:         "owtjMpUVdrGsn0FPPDTzC0sXWWl3btIYPQC2NGowzNVKeB35EC4RG1ZhLy2OtUT",
				State:        "oESIiuoybVxAJ5fAKmxxM6s2CnVic6zU",
				RedirectUri:  "https://client.example.org/cb",
				ClientId:     "s6BhdRkqt3",
				ExpiresIn:    uint64(60),
				ResponseMode: oidc.ResponseModeQueryJWT,
			},
		},
		{
			name: "loopback redirect port variance accepted (draft-ietf-oauth-v2-1-16 §8.4.2)",
			args: args{
				ctx: context.Background(),
				req: &flowv1.AuthorizeRequest{
					Issuer:  "https://honest.as.example",
					Subject: "foo",
					Client:  &clientv1.Client{ClientId: "s6BhdRkqt3"},
					Request: &flowv1.AuthorizationRequest{
						RequestUri: new("urn:solid:LoopbackPortVariance0000000000"),
					},
				},
			},
			prepare: func(ar *storagemock.MockAuthorizationRequest, clients *storagemock.MockClientReader, sessions *storagemock.MockAuthorizationCodeSessionWriter, codes *generatormock.MockAuthorizationCode, mru *generatormock.MockRequestURI) {
				mru.EXPECT().Validate(gomock.Any(), "https://honest.as.example", "urn:solid:LoopbackPortVariance0000000000").Return(nil)
				ar.EXPECT().DeleteAndGet(gomock.Any(), "https://honest.as.example", "urn:solid:LoopbackPortVariance0000000000").Return(&flowv1.AuthorizationRequest{
					Audience:            "mDuGcLjmamjNpLmYZMLIshFcXUDCNDcH",
					ResponseType:        "code",
					Scope:               "openid profile email offline_access",
					ClientId:            "s6BhdRkqt3",
					State:               "oESIiuoybVxAJ5fAKmxxM6s2CnVic6zU",
					Nonce:               "XDwbBH4MokU8BmrZ",
					RedirectUri:         "http://127.0.0.1:9527/cb",
					CodeChallenge:       "K2-ltc83acc4h0c9w6ESC_rEMTJ3bww-uCHaoeK1t8U",
					CodeChallengeMethod: "S256",
					ResponseMode:        new(oidc.ResponseModeQueryJWT),
					Prompt:              new(oidc.PromptConsent),
				}, nil)
				clients.EXPECT().Get(gomock.Any(), "s6BhdRkqt3").Return(&clientv1.Client{
					GrantTypes:    []string{oidc.GrantTypeAuthorizationCode},
					ResponseTypes: []string{"code"},
					ResponseModes: []string{oidc.ResponseModeQueryJWT},
					RedirectUris:  []string{"http://127.0.0.1:8080/cb"},
				}, nil)
				codes.EXPECT().Generate(gomock.Any(), "https://honest.as.example").Return("owtjMpUVdrGsn0FPPDTzC0sXWWl3btIYPQC2NGowzNVKeB35EC4RG1ZhLy2OtUT", nil)
				sessions.EXPECT().Register(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
					DoAndReturn(func(_ context.Context, _, _ string, s *sessionv1.AuthorizationCodeSession) (uint64, error) {
						if s.GrantId == "" {
							return 0, fmt.Errorf("grant_id must be set at code issuance")
						}
						return uint64(60), nil
					})
			},
			wantErr: false,
			want: &flowv1.AuthorizeResponse{
				Issuer:       "https://honest.as.example",
				Error:        nil,
				Code:         "owtjMpUVdrGsn0FPPDTzC0sXWWl3btIYPQC2NGowzNVKeB35EC4RG1ZhLy2OtUT",
				State:        "oESIiuoybVxAJ5fAKmxxM6s2CnVic6zU",
				RedirectUri:  "http://127.0.0.1:9527/cb",
				ClientId:     "s6BhdRkqt3",
				ExpiresIn:    uint64(60),
				ResponseMode: oidc.ResponseModeQueryJWT,
			},
		},
		{
			name: "loopback port variance with differing path rejected",
			args: args{
				ctx: context.Background(),
				req: &flowv1.AuthorizeRequest{
					Issuer:  "https://honest.as.example",
					Subject: "foo",
					Client:  &clientv1.Client{ClientId: "s6BhdRkqt3"},
					Request: &flowv1.AuthorizationRequest{
						RequestUri: new("urn:solid:LoopbackPathDiff000000000000000"),
					},
				},
			},
			prepare: func(ar *storagemock.MockAuthorizationRequest, clients *storagemock.MockClientReader, _ *storagemock.MockAuthorizationCodeSessionWriter, _ *generatormock.MockAuthorizationCode, mru *generatormock.MockRequestURI) {
				mru.EXPECT().Validate(gomock.Any(), "https://honest.as.example", "urn:solid:LoopbackPathDiff000000000000000").Return(nil)
				ar.EXPECT().DeleteAndGet(gomock.Any(), "https://honest.as.example", "urn:solid:LoopbackPathDiff000000000000000").Return(&flowv1.AuthorizationRequest{
					Audience:            "mDuGcLjmamjNpLmYZMLIshFcXUDCNDcH",
					ResponseType:        "code",
					Scope:               "openid profile email offline_access",
					ClientId:            "s6BhdRkqt3",
					State:               "oESIiuoybVxAJ5fAKmxxM6s2CnVic6zU",
					Nonce:               "XDwbBH4MokU8BmrZ",
					RedirectUri:         "http://127.0.0.1:9527/other",
					CodeChallenge:       "K2-ltc83acc4h0c9w6ESC_rEMTJ3bww-uCHaoeK1t8U",
					CodeChallengeMethod: "S256",
					ResponseMode:        new(oidc.ResponseModeQueryJWT),
					Prompt:              new(oidc.PromptConsent),
				}, nil)
				clients.EXPECT().Get(gomock.Any(), "s6BhdRkqt3").Return(&clientv1.Client{
					GrantTypes:    []string{oidc.GrantTypeAuthorizationCode},
					ResponseTypes: []string{"code"},
					ResponseModes: []string{oidc.ResponseModeQueryJWT},
					RedirectUris:  []string{"http://127.0.0.1:8080/cb"},
				}, nil)
			},
			wantErr: true,
			want: &flowv1.AuthorizeResponse{
				Issuer: "https://honest.as.example",
				Error:  rfcerrors.InvalidRequest().State("oESIiuoybVxAJ5fAKmxxM6s2CnVic6zU").Build(),
				State:  "oESIiuoybVxAJ5fAKmxxM6s2CnVic6zU",
			},
		},
		{
			name: "port variance on non-loopback host rejected",
			args: args{
				ctx: context.Background(),
				req: &flowv1.AuthorizeRequest{
					Issuer:  "https://honest.as.example",
					Subject: "foo",
					Client:  &clientv1.Client{ClientId: "s6BhdRkqt3"},
					Request: &flowv1.AuthorizationRequest{
						RequestUri: new("urn:solid:NonLoopbackPort00000000000000000"),
					},
				},
			},
			prepare: func(ar *storagemock.MockAuthorizationRequest, clients *storagemock.MockClientReader, _ *storagemock.MockAuthorizationCodeSessionWriter, _ *generatormock.MockAuthorizationCode, mru *generatormock.MockRequestURI) {
				mru.EXPECT().Validate(gomock.Any(), "https://honest.as.example", "urn:solid:NonLoopbackPort00000000000000000").Return(nil)
				ar.EXPECT().DeleteAndGet(gomock.Any(), "https://honest.as.example", "urn:solid:NonLoopbackPort00000000000000000").Return(&flowv1.AuthorizationRequest{
					Audience:            "mDuGcLjmamjNpLmYZMLIshFcXUDCNDcH",
					ResponseType:        "code",
					Scope:               "openid profile email offline_access",
					ClientId:            "s6BhdRkqt3",
					State:               "oESIiuoybVxAJ5fAKmxxM6s2CnVic6zU",
					Nonce:               "XDwbBH4MokU8BmrZ",
					RedirectUri:         "https://client.example.org:9527/cb",
					CodeChallenge:       "K2-ltc83acc4h0c9w6ESC_rEMTJ3bww-uCHaoeK1t8U",
					CodeChallengeMethod: "S256",
					ResponseMode:        new(oidc.ResponseModeQueryJWT),
					Prompt:              new(oidc.PromptConsent),
				}, nil)
				clients.EXPECT().Get(gomock.Any(), "s6BhdRkqt3").Return(&clientv1.Client{
					GrantTypes:    []string{oidc.GrantTypeAuthorizationCode},
					ResponseTypes: []string{"code"},
					ResponseModes: []string{oidc.ResponseModeQueryJWT},
					RedirectUris:  []string{"https://client.example.org/cb"},
				}, nil)
			},
			wantErr: true,
			want: &flowv1.AuthorizeResponse{
				Issuer: "https://honest.as.example",
				Error:  rfcerrors.InvalidRequest().State("oESIiuoybVxAJ5fAKmxxM6s2CnVic6zU").Build(),
				State:  "oESIiuoybVxAJ5fAKmxxM6s2CnVic6zU",
			},
		},
		{
			name: "redirect_uri with fragment rejected (draft-ietf-oauth-v2-1-16 §2.3)",
			args: args{
				ctx: context.Background(),
				req: &flowv1.AuthorizeRequest{
					Issuer:  "https://honest.as.example",
					Subject: "foo",
					Client:  &clientv1.Client{ClientId: "s6BhdRkqt3"},
					Request: &flowv1.AuthorizationRequest{
						RequestUri: new("urn:solid:FragmentRedirect000000000000000000"),
					},
				},
			},
			prepare: func(ar *storagemock.MockAuthorizationRequest, _ *storagemock.MockClientReader, _ *storagemock.MockAuthorizationCodeSessionWriter, _ *generatormock.MockAuthorizationCode, mru *generatormock.MockRequestURI) {
				mru.EXPECT().Validate(gomock.Any(), "https://honest.as.example", "urn:solid:FragmentRedirect000000000000000000").Return(nil)
				ar.EXPECT().DeleteAndGet(gomock.Any(), "https://honest.as.example", "urn:solid:FragmentRedirect000000000000000000").Return(&flowv1.AuthorizationRequest{
					Audience:            "mDuGcLjmamjNpLmYZMLIshFcXUDCNDcH",
					ResponseType:        "code",
					Scope:               "openid profile email offline_access",
					ClientId:            "s6BhdRkqt3",
					State:               "oESIiuoybVxAJ5fAKmxxM6s2CnVic6zU",
					Nonce:               "XDwbBH4MokU8BmrZ",
					RedirectUri:         "https://client.example.org/cb#frag",
					CodeChallenge:       "K2-ltc83acc4h0c9w6ESC_rEMTJ3bww-uCHaoeK1t8U",
					CodeChallengeMethod: "S256",
					ResponseMode:        new(oidc.ResponseModeQueryJWT),
					Prompt:              new(oidc.PromptConsent),
				}, nil)
			},
			wantErr: true,
			want: &flowv1.AuthorizeResponse{
				Issuer: "https://honest.as.example",
				Error:  rfcerrors.InvalidRequest().State("oESIiuoybVxAJ5fAKmxxM6s2CnVic6zU").Build(),
				State:  "oESIiuoybVxAJ5fAKmxxM6s2CnVic6zU",
			},
		},
		{
			name: "non-loopback http redirect_uri rejected (FAPI 2.0 section 5.3.2.2(8))",
			args: args{
				ctx: context.Background(),
				req: &flowv1.AuthorizeRequest{
					Issuer:  "https://honest.as.example",
					Subject: "foo",
					Client:  &clientv1.Client{ClientId: "s6BhdRkqt3"},
					Request: &flowv1.AuthorizationRequest{
						RequestUri: new("urn:solid:NonLoopbackHTTPRedirect0000000000"),
					},
				},
			},
			prepare: func(ar *storagemock.MockAuthorizationRequest, _ *storagemock.MockClientReader, _ *storagemock.MockAuthorizationCodeSessionWriter, _ *generatormock.MockAuthorizationCode, mru *generatormock.MockRequestURI) {
				mru.EXPECT().Validate(gomock.Any(), "https://honest.as.example", "urn:solid:NonLoopbackHTTPRedirect0000000000").Return(nil)
				ar.EXPECT().DeleteAndGet(gomock.Any(), "https://honest.as.example", "urn:solid:NonLoopbackHTTPRedirect0000000000").Return(&flowv1.AuthorizationRequest{
					Audience:            "mDuGcLjmamjNpLmYZMLIshFcXUDCNDcH",
					ResponseType:        "code",
					Scope:               "openid profile email",
					ClientId:            "s6BhdRkqt3",
					State:               "oESIiuoybVxAJ5fAKmxxM6s2CnVic6zU",
					Nonce:               "XDwbBH4MokU8BmrZ",
					RedirectUri:         "http://client.example.org/cb",
					CodeChallenge:       "K2-ltc83acc4h0c9w6ESC_rEMTJ3bww-uCHaoeK1t8U",
					CodeChallengeMethod: "S256",
					ResponseMode:        new(oidc.ResponseModeQueryJWT),
					Prompt:              new(oidc.PromptConsent),
				}, nil)
			},
			wantErr: true,
			want: &flowv1.AuthorizeResponse{
				Issuer: "https://honest.as.example",
				Error:  rfcerrors.InvalidRequest().State("oESIiuoybVxAJ5fAKmxxM6s2CnVic6zU").Build(),
				State:  "oESIiuoybVxAJ5fAKmxxM6s2CnVic6zU",
			},
		},
		{
			name: "request_uri issued to another client",
			args: args{
				ctx: context.Background(),
				req: &flowv1.AuthorizeRequest{
					Issuer:  "https://honest.as.example",
					Subject: "foo",
					Client:  &clientv1.Client{ClientId: "s6BhdRkqt3"},
					Request: &flowv1.AuthorizationRequest{
						RequestUri: new("urn:solid:Jny1CLd0EZAD0tNnDsmR56gVPhsKk9ac"),
					},
				},
			},
			prepare: func(ar *storagemock.MockAuthorizationRequest, _ *storagemock.MockClientReader, _ *storagemock.MockAuthorizationCodeSessionWriter, _ *generatormock.MockAuthorizationCode, mru *generatormock.MockRequestURI) {
				mru.EXPECT().Validate(gomock.Any(), "https://honest.as.example", "urn:solid:Jny1CLd0EZAD0tNnDsmR56gVPhsKk9ac").Return(nil)
				ar.EXPECT().DeleteAndGet(gomock.Any(), "https://honest.as.example", "urn:solid:Jny1CLd0EZAD0tNnDsmR56gVPhsKk9ac").Return(&flowv1.AuthorizationRequest{
					ClientId: "other-client",
					State:    "af0ifjsldkj",
				}, nil)
			},
			wantErr: true,
			want: &flowv1.AuthorizeResponse{
				Issuer: "https://honest.as.example",
				Error:  rfcerrors.InvalidRequest().State("af0ifjsldkj").Build(),
			},
		},
		{
			name: "client/request client_id mismatch",
			args: args{
				ctx: context.Background(),
				req: &flowv1.AuthorizeRequest{
					Issuer:  "https://honest.as.example",
					Subject: "foo",
					Client:  &clientv1.Client{ClientId: "s6BhdRkqt3"},
					Request: &flowv1.AuthorizationRequest{
						Audience:            "mDuGcLjmamjNpLmYZMLIshFcXUDCNDcH",
						ResponseType:        "code",
						Scope:               "openid profile email",
						ClientId:            "other-client",
						State:               "oESIiuoybVxAJ5fAKmxxM6s2CnVic6zU",
						Nonce:               "XDwbBH4MokU8BmrZ",
						RedirectUri:         "https://client.example.org/cb",
						CodeChallenge:       "K2-ltc83acc4h0c9w6ESC_rEMTJ3bww-uCHaoeK1t8U",
						CodeChallengeMethod: "S256",
						ResponseMode:        new(oidc.ResponseModeQueryJWT),
					},
				},
			},
			prepare: func(_ *storagemock.MockAuthorizationRequest, clients *storagemock.MockClientReader, _ *storagemock.MockAuthorizationCodeSessionWriter, _ *generatormock.MockAuthorizationCode, _ *generatormock.MockRequestURI) {
				clients.EXPECT().Get(gomock.Any(), "other-client").Return(&clientv1.Client{
					GrantTypes:    []string{oidc.GrantTypeAuthorizationCode},
					ResponseTypes: []string{"code"},
					ResponseModes: []string{oidc.ResponseModeQueryJWT},
					RedirectUris:  []string{"https://client.example.org/cb"},
				}, nil)
			},
			wantErr: true,
			want: &flowv1.AuthorizeResponse{
				Issuer: "https://honest.as.example",
				Error:  rfcerrors.InvalidRequest().State("oESIiuoybVxAJ5fAKmxxM6s2CnVic6zU").Build(),
			},
		},
		{
			name: "dpop_jkt persisted into session confirmation",
			args: args{
				ctx: context.Background(),
				req: &flowv1.AuthorizeRequest{
					Issuer:  "https://honest.as.example",
					Subject: "foo",
					Request: &flowv1.AuthorizationRequest{
						Audience:            "mDuGcLjmamjNpLmYZMLIshFcXUDCNDcH",
						ResponseType:        "code",
						Scope:               "openid profile email",
						ClientId:            "s6BhdRkqt3",
						State:               "oESIiuoybVxAJ5fAKmxxM6s2CnVic6zU",
						Nonce:               "XDwbBH4MokU8BmrZ",
						RedirectUri:         "https://client.example.org/cb",
						CodeChallenge:       "K2-ltc83acc4h0c9w6ESC_rEMTJ3bww-uCHaoeK1t8U",
						CodeChallengeMethod: "S256",
						ResponseMode:        new(oidc.ResponseModeQueryJWT),
						DpopJkt:             new("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
					},
				},
			},
			prepare: func(ar *storagemock.MockAuthorizationRequest, clients *storagemock.MockClientReader, sessions *storagemock.MockAuthorizationCodeSessionWriter, codes *generatormock.MockAuthorizationCode, _ *generatormock.MockRequestURI) {
				clients.EXPECT().Get(gomock.Any(), "s6BhdRkqt3").Return(&clientv1.Client{
					GrantTypes:    []string{oidc.GrantTypeAuthorizationCode},
					ResponseTypes: []string{"code"},
					ResponseModes: []string{oidc.ResponseModeQueryJWT},
					RedirectUris:  []string{"https://client.example.org/cb"},
				}, nil)
				codes.EXPECT().Generate(gomock.Any(), "https://honest.as.example").Return("owtjMpUVdrGsn0FPPDTzC0sXWWl3btIYPQC2NGowzNVKeB35EC4RG1ZhLy2OtUT", nil)
				sessions.EXPECT().Register(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
					DoAndReturn(func(_ context.Context, _, _ string, s *sessionv1.AuthorizationCodeSession) (uint64, error) {
						if s.Confirmation == nil || s.Confirmation.Jkt != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
							return 0, fmt.Errorf("session confirmation must carry the fixture dpop_jkt")
						}
						return uint64(60), nil
					})
			},
			wantErr: false,
			want: &flowv1.AuthorizeResponse{
				Issuer:       "https://honest.as.example",
				Error:        nil,
				Code:         "owtjMpUVdrGsn0FPPDTzC0sXWWl3btIYPQC2NGowzNVKeB35EC4RG1ZhLy2OtUT",
				State:        "oESIiuoybVxAJ5fAKmxxM6s2CnVic6zU",
				RedirectUri:  "https://client.example.org/cb",
				ClientId:     "s6BhdRkqt3",
				ExpiresIn:    uint64(60),
				ResponseMode: oidc.ResponseModeQueryJWT,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			// Arm mocks
			authorizationRequests := storagemock.NewMockAuthorizationRequest(ctrl)
			clients := storagemock.NewMockClientReader(ctrl)
			authorizationCodeSessions := storagemock.NewMockAuthorizationCodeSessionWriter(ctrl)
			codeGenerator := generatormock.NewMockAuthorizationCode(ctrl)
			requestURIGenerator := generatormock.NewMockRequestURI(ctrl)

			// Prepare them
			if tt.prepare != nil {
				tt.prepare(authorizationRequests, clients, authorizationCodeSessions, codeGenerator, requestURIGenerator)
			}

			// Prepare service
			underTest := New(clients, authorizationRequests, authorizationCodeSessions, codeGenerator, requestURIGenerator, authzDetailsValidator)

			// Do the request
			got, err := underTest.Authorize(tt.args.ctx, tt.args.req)
			if (err != nil) != tt.wantErr {
				t.Errorf("service.Authorize() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if diff := cmp.Diff(got, tt.want, cmpOpts...); diff != "" {
				t.Errorf("service.Authorize() res =%s", diff)
			}
		})
	}
}

func Test_service_Authorize_Fuzz(t *testing.T) {
	// Arm mocks
	ctrl := gomock.NewController(t)
	authorizationRequests := storagemock.NewMockAuthorizationRequest(ctrl)
	clients := storagemock.NewMockClientReader(ctrl)
	authorizationCodeSessions := storagemock.NewMockAuthorizationCodeSessionWriter(ctrl)
	codeGenerator := generatormock.NewMockAuthorizationCode(ctrl)
	requestURIGenerator := generatormock.NewMockRequestURI(ctrl)

	requestURIGenerator.EXPECT().Validate(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
	authorizationRequests.EXPECT().DeleteAndGet(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(func(ctx context.Context, issuer, requestURI string) (*flowv1.AuthorizationRequest, error) {
		return fuzzFillAuthorizationRequest([]byte(requestURI)), nil
	}).AnyTimes()

	// Prepare service
	underTest := New(clients, authorizationRequests, authorizationCodeSessions, codeGenerator, requestURIGenerator, authzDetailsValidator)
	// Making sure the function never panics
	for i := range 1000 {
		// Execute
		underTest.Authorize(context.Background(), fuzzFillAuthorizeRequest([]byte{byte(i), byte(i >> 8), byte(i >> 16)}))
	}
}

func Test_service_Register(t *testing.T) {
	type args struct {
		ctx context.Context
		req *flowv1.RegistrationRequest
	}
	tests := []struct {
		name    string
		args    args
		prepare func(*storagemock.MockAuthorizationRequest, *storagemock.MockClientReader, *storagemock.MockAuthorizationCodeSessionWriter, *generatormock.MockAuthorizationCode, *generatormock.MockRequestURI)
		want    *flowv1.RegistrationResponse
		wantErr bool
	}{
		{
			name: "nil request",
			args: args{
				ctx: context.Background(),
				req: nil,
			},
			wantErr: true,
			want: &flowv1.RegistrationResponse{
				Error: rfcerrors.InvalidRequest().Build(),
			},
		},
		{
			name: "empty request",
			args: args{
				ctx: context.Background(),
				req: &flowv1.RegistrationRequest{},
			},
			wantErr: true,
			want: &flowv1.RegistrationResponse{
				Error: rfcerrors.InvalidRequest().Build(),
			},
		},
		{
			name: "empty issuer",
			args: args{
				ctx: context.Background(),
				req: &flowv1.RegistrationRequest{
					Issuer: "",
				},
			},
			wantErr: true,
			want: &flowv1.RegistrationResponse{
				Error: rfcerrors.InvalidRequest().Build(),
			},
		},
		{
			name: "nil client",
			args: args{
				ctx: context.Background(),
				req: &flowv1.RegistrationRequest{
					Issuer: "https://honest.as.example",
					Client: nil,
				},
			},
			wantErr: true,
			want: &flowv1.RegistrationResponse{
				Error: rfcerrors.InvalidRequest().Build(),
			},
		},
		{
			name: "nil authorization request",
			args: args{
				ctx: context.Background(),
				req: &flowv1.RegistrationRequest{
					Issuer:  "https://honest.as.example",
					Client:  &clientv1.Client{},
					Request: nil,
				},
			},
			wantErr: true,
			want: &flowv1.RegistrationResponse{
				Error: rfcerrors.InvalidRequest().Build(),
			},
		},
		{
			name: "empty authorization request",
			args: args{
				ctx: context.Background(),
				req: &flowv1.RegistrationRequest{
					Issuer:  "https://honest.as.example",
					Client:  &clientv1.Client{},
					Request: &flowv1.AuthorizationRequest{},
				},
			},
			wantErr: true,
			want: &flowv1.RegistrationResponse{
				Error: rfcerrors.InvalidRequest().Build(),
			},
		},
		{
			name: "nested authorization request",
			args: args{
				ctx: context.Background(),
				req: &flowv1.RegistrationRequest{
					Issuer: "https://honest.as.example",
					Client: &clientv1.Client{},
					Request: &flowv1.AuthorizationRequest{
						RequestUri: new("1234567890"),
					},
				},
			},
			wantErr: true,
			want: &flowv1.RegistrationResponse{
				Error: rfcerrors.InvalidRequest().Build(),
			},
		},
		{
			name: "invalid request",
			args: args{
				ctx: context.Background(),
				req: &flowv1.RegistrationRequest{
					Issuer: "https://honest.as.example",
					Client: &clientv1.Client{
						ClientId: "s6BhdRkqt3",
					},
					Request: &flowv1.AuthorizationRequest{
						Audience:            "mDuGcLjmamjNpLmYZMLIshFcXUDCNDcH",
						ResponseType:        "code",
						Scope:               "openid profile email",
						ClientId:            "s6BhdRkqt3",
						State:               "oESIiuoybVxAJ5fAKmxxM6s2CnVic6zU",
						Nonce:               "XDwbBH4MokU8BmrZ",
						RedirectUri:         "https://client.example.org/cb",
						CodeChallenge:       "K2-ltc83acc4h0c9w6ESC_rEMTJ3bww-uCHaoeK1t8U",
						CodeChallengeMethod: "S256",
						ResponseMode:        new(oidc.ResponseModeQueryJWT),
					},
				},
			},
			prepare: func(_ *storagemock.MockAuthorizationRequest, clients *storagemock.MockClientReader, _ *storagemock.MockAuthorizationCodeSessionWriter, _ *generatormock.MockAuthorizationCode, _ *generatormock.MockRequestURI) {
				clients.EXPECT().Get(gomock.Any(), "s6BhdRkqt3").Return(&clientv1.Client{
					ClientId:   "s6BhdRkqt3",
					GrantTypes: []string{"client_credentials"},
				}, nil)
			},
			wantErr: true,
			want: &flowv1.RegistrationResponse{
				Error: rfcerrors.UnsupportedGrantType().State("oESIiuoybVxAJ5fAKmxxM6s2CnVic6zU").Build(),
			},
		},
		{
			name: "client_id mismatch",
			args: args{
				ctx: context.Background(),
				req: &flowv1.RegistrationRequest{
					Issuer: "https://honest.as.example",
					Client: &clientv1.Client{
						ClientId: "foooo",
					},
					Request: &flowv1.AuthorizationRequest{
						Audience:            "mDuGcLjmamjNpLmYZMLIshFcXUDCNDcH",
						ResponseType:        "code",
						Scope:               "openid profile email offline_access",
						ClientId:            "s6BhdRkqt3",
						State:               "oESIiuoybVxAJ5fAKmxxM6s2CnVic6zU",
						Nonce:               "XDwbBH4MokU8BmrZ",
						RedirectUri:         "https://client.example.org/cb",
						CodeChallenge:       "K2-ltc83acc4h0c9w6ESC_rEMTJ3bww-uCHaoeK1t8U",
						CodeChallengeMethod: "S256",
						ResponseMode:        new(oidc.ResponseModeQueryJWT),
						Prompt:              new(oidc.PromptConsent),
					},
				},
			},
			prepare: func(ar *storagemock.MockAuthorizationRequest, clients *storagemock.MockClientReader, _ *storagemock.MockAuthorizationCodeSessionWriter, _ *generatormock.MockAuthorizationCode, _ *generatormock.MockRequestURI) {
				clients.EXPECT().Get(gomock.Any(), "s6BhdRkqt3").Return(&clientv1.Client{
					ClientId:      "s6BhdRkqt3",
					GrantTypes:    []string{oidc.GrantTypeAuthorizationCode},
					ResponseTypes: []string{"code"},
					ResponseModes: []string{oidc.ResponseModeQueryJWT},
					RedirectUris:  []string{"https://client.example.org/cb"},
				}, nil)
			},
			wantErr: true,
			want: &flowv1.RegistrationResponse{
				Error: rfcerrors.InvalidRequest().Build(),
			},
		},
		{
			name: "error while generating uri",
			args: args{
				ctx: context.Background(),
				req: &flowv1.RegistrationRequest{
					Issuer: "https://honest.as.example",
					Client: &clientv1.Client{
						ClientId: "s6BhdRkqt3",
					},
					Request: &flowv1.AuthorizationRequest{
						Audience:            "mDuGcLjmamjNpLmYZMLIshFcXUDCNDcH",
						ResponseType:        "code",
						Scope:               "openid profile email offline_access",
						ClientId:            "s6BhdRkqt3",
						State:               "oESIiuoybVxAJ5fAKmxxM6s2CnVic6zU",
						Nonce:               "XDwbBH4MokU8BmrZ",
						RedirectUri:         "https://client.example.org/cb",
						CodeChallenge:       "K2-ltc83acc4h0c9w6ESC_rEMTJ3bww-uCHaoeK1t8U",
						CodeChallengeMethod: "S256",
						ResponseMode:        new(oidc.ResponseModeQueryJWT),
						Prompt:              new(oidc.PromptConsent),
					},
				},
			},
			prepare: func(ar *storagemock.MockAuthorizationRequest, clients *storagemock.MockClientReader, _ *storagemock.MockAuthorizationCodeSessionWriter, _ *generatormock.MockAuthorizationCode, mru *generatormock.MockRequestURI) {
				clients.EXPECT().Get(gomock.Any(), "s6BhdRkqt3").Return(&clientv1.Client{
					ClientId:      "s6BhdRkqt3",
					GrantTypes:    []string{oidc.GrantTypeAuthorizationCode},
					ResponseTypes: []string{"code"},
					ResponseModes: []string{oidc.ResponseModeQueryJWT},
					RedirectUris:  []string{"https://client.example.org/cb"},
				}, nil)
				mru.EXPECT().Generate(gomock.Any(), "https://honest.as.example").Return("", fmt.Errorf("test"))
			},
			wantErr: true,
			want: &flowv1.RegistrationResponse{
				Error: rfcerrors.ServerError().Build(),
			},
		},
		{
			name: "error while registering the request",
			args: args{
				ctx: context.Background(),
				req: &flowv1.RegistrationRequest{
					Issuer: "https://honest.as.example",
					Client: &clientv1.Client{
						ClientId: "s6BhdRkqt3",
					},
					Request: &flowv1.AuthorizationRequest{
						Audience:            "mDuGcLjmamjNpLmYZMLIshFcXUDCNDcH",
						ResponseType:        "code",
						Scope:               "openid profile email offline_access",
						ClientId:            "s6BhdRkqt3",
						State:               "oESIiuoybVxAJ5fAKmxxM6s2CnVic6zU",
						Nonce:               "XDwbBH4MokU8BmrZ",
						RedirectUri:         "https://client.example.org/cb",
						CodeChallenge:       "K2-ltc83acc4h0c9w6ESC_rEMTJ3bww-uCHaoeK1t8U",
						CodeChallengeMethod: "S256",
						ResponseMode:        new(oidc.ResponseModeQueryJWT),
						Prompt:              new(oidc.PromptConsent),
					},
				},
			},
			prepare: func(ar *storagemock.MockAuthorizationRequest, clients *storagemock.MockClientReader, _ *storagemock.MockAuthorizationCodeSessionWriter, _ *generatormock.MockAuthorizationCode, mru *generatormock.MockRequestURI) {
				clients.EXPECT().Get(gomock.Any(), "s6BhdRkqt3").Return(&clientv1.Client{
					ClientId:      "s6BhdRkqt3",
					GrantTypes:    []string{oidc.GrantTypeAuthorizationCode},
					ResponseTypes: []string{"code"},
					ResponseModes: []string{oidc.ResponseModeQueryJWT},
					RedirectUris:  []string{"https://client.example.org/cb"},
				}, nil)
				mru.EXPECT().Generate(gomock.Any(), "https://honest.as.example").Return("urn:solid:Jny1CLd0EZAD0tNnDsmR56gVPhsKk9ac", nil)
				ar.EXPECT().Register(gomock.Any(), "https://honest.as.example", gomock.Any(), protoEq(&flowv1.AuthorizationRequest{
					Audience:            "mDuGcLjmamjNpLmYZMLIshFcXUDCNDcH",
					ResponseType:        "code",
					Scope:               "openid profile email offline_access",
					ClientId:            "s6BhdRkqt3",
					State:               "oESIiuoybVxAJ5fAKmxxM6s2CnVic6zU",
					Nonce:               "XDwbBH4MokU8BmrZ",
					RedirectUri:         "https://client.example.org/cb",
					CodeChallenge:       "K2-ltc83acc4h0c9w6ESC_rEMTJ3bww-uCHaoeK1t8U",
					CodeChallengeMethod: "S256",
					ResponseMode:        new(oidc.ResponseModeQueryJWT),
					Prompt:              new(oidc.PromptConsent),
				})).Return(uint64(90), fmt.Errorf("foo"))
			},
			wantErr: true,
			want: &flowv1.RegistrationResponse{
				Error: rfcerrors.ServerError().Build(),
			},
		},
		{
			name: "valid",
			args: args{
				ctx: context.Background(),
				req: &flowv1.RegistrationRequest{
					Issuer: "https://honest.as.example",
					Client: &clientv1.Client{
						ClientId: "s6BhdRkqt3",
					},
					Request: &flowv1.AuthorizationRequest{
						Audience:            "mDuGcLjmamjNpLmYZMLIshFcXUDCNDcH",
						ResponseType:        "code",
						Scope:               "openid profile email offline_access",
						ClientId:            "s6BhdRkqt3",
						State:               "oESIiuoybVxAJ5fAKmxxM6s2CnVic6zU",
						Nonce:               "XDwbBH4MokU8BmrZ",
						RedirectUri:         "https://client.example.org/cb",
						CodeChallenge:       "K2-ltc83acc4h0c9w6ESC_rEMTJ3bww-uCHaoeK1t8U",
						CodeChallengeMethod: "S256",
						ResponseMode:        new(oidc.ResponseModeQueryJWT),
						Prompt:              new(oidc.PromptConsent),
					},
				},
			},
			prepare: func(ar *storagemock.MockAuthorizationRequest, clients *storagemock.MockClientReader, _ *storagemock.MockAuthorizationCodeSessionWriter, _ *generatormock.MockAuthorizationCode, mru *generatormock.MockRequestURI) {
				clients.EXPECT().Get(gomock.Any(), "s6BhdRkqt3").Return(&clientv1.Client{
					ClientId:      "s6BhdRkqt3",
					GrantTypes:    []string{oidc.GrantTypeAuthorizationCode},
					ResponseTypes: []string{"code"},
					ResponseModes: []string{oidc.ResponseModeQueryJWT},
					RedirectUris:  []string{"https://client.example.org/cb"},
				}, nil)
				mru.EXPECT().Generate(gomock.Any(), "https://honest.as.example").Return("urn:solid:Jny1CLd0EZAD0tNnDsmR56gVPhsKk9ac", nil)
				ar.EXPECT().Register(gomock.Any(), "https://honest.as.example", gomock.Any(), protoEq(&flowv1.AuthorizationRequest{
					Audience:            "mDuGcLjmamjNpLmYZMLIshFcXUDCNDcH",
					ResponseType:        "code",
					Scope:               "openid profile email offline_access",
					ClientId:            "s6BhdRkqt3",
					State:               "oESIiuoybVxAJ5fAKmxxM6s2CnVic6zU",
					Nonce:               "XDwbBH4MokU8BmrZ",
					RedirectUri:         "https://client.example.org/cb",
					CodeChallenge:       "K2-ltc83acc4h0c9w6ESC_rEMTJ3bww-uCHaoeK1t8U",
					CodeChallengeMethod: "S256",
					ResponseMode:        new(oidc.ResponseModeQueryJWT),
					Prompt:              new(oidc.PromptConsent),
				})).Return(uint64(90), nil)
			},
			wantErr: false,
			want: &flowv1.RegistrationResponse{
				Error:      nil,
				ExpiresIn:  90,
				RequestUri: "urn:solid:Jny1CLd0EZAD0tNnDsmR56gVPhsKk9ac",
				Issuer:     "https://honest.as.example",
			},
		},
		{
			name: "confirmation jkt copied to stored request",
			args: args{
				ctx: context.Background(),
				req: &flowv1.RegistrationRequest{
					Issuer: "https://honest.as.example",
					Client: &clientv1.Client{
						ClientId: "s6BhdRkqt3",
					},
					Confirmation: &tokenv1.TokenConfirmation{
						Jkt: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
					},
					Request: &flowv1.AuthorizationRequest{
						Audience:            "mDuGcLjmamjNpLmYZMLIshFcXUDCNDcH",
						ResponseType:        "code",
						Scope:               "openid profile email offline_access",
						ClientId:            "s6BhdRkqt3",
						State:               "oESIiuoybVxAJ5fAKmxxM6s2CnVic6zU",
						Nonce:               "XDwbBH4MokU8BmrZ",
						RedirectUri:         "https://client.example.org/cb",
						CodeChallenge:       "K2-ltc83acc4h0c9w6ESC_rEMTJ3bww-uCHaoeK1t8U",
						CodeChallengeMethod: "S256",
						ResponseMode:        new(oidc.ResponseModeQueryJWT),
						Prompt:              new(oidc.PromptConsent),
					},
				},
			},
			prepare: func(ar *storagemock.MockAuthorizationRequest, clients *storagemock.MockClientReader, _ *storagemock.MockAuthorizationCodeSessionWriter, _ *generatormock.MockAuthorizationCode, mru *generatormock.MockRequestURI) {
				clients.EXPECT().Get(gomock.Any(), "s6BhdRkqt3").Return(&clientv1.Client{
					ClientId:      "s6BhdRkqt3",
					GrantTypes:    []string{oidc.GrantTypeAuthorizationCode},
					ResponseTypes: []string{"code"},
					ResponseModes: []string{oidc.ResponseModeQueryJWT},
					RedirectUris:  []string{"https://client.example.org/cb"},
				}, nil)
				mru.EXPECT().Generate(gomock.Any(), "https://honest.as.example").Return("urn:solid:Jny1CLd0EZAD0tNnDsmR56gVPhsKk9ac", nil)
				ar.EXPECT().Register(gomock.Any(), "https://honest.as.example", gomock.Any(), gomock.Any()).
					DoAndReturn(func(_ context.Context, _, _ string, r *flowv1.AuthorizationRequest) (uint64, error) {
						if r.DpopJkt == nil || *r.DpopJkt != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
							return 0, fmt.Errorf("stored request must carry the confirmed fixture dpop_jkt")
						}
						return uint64(90), nil
					})
			},
			wantErr: false,
			want: &flowv1.RegistrationResponse{
				Error:      nil,
				ExpiresIn:  90,
				RequestUri: "urn:solid:Jny1CLd0EZAD0tNnDsmR56gVPhsKk9ac",
				Issuer:     "https://honest.as.example",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			// Arm mocks
			authorizationRequests := storagemock.NewMockAuthorizationRequest(ctrl)
			clients := storagemock.NewMockClientReader(ctrl)
			authorizationCodeSessions := storagemock.NewMockAuthorizationCodeSessionWriter(ctrl)
			codeGenerator := generatormock.NewMockAuthorizationCode(ctrl)
			requestUriGenerator := generatormock.NewMockRequestURI(ctrl)

			// Prepare them
			if tt.prepare != nil {
				tt.prepare(authorizationRequests, clients, authorizationCodeSessions, codeGenerator, requestUriGenerator)
			}

			// Prepare service
			underTest := New(clients, authorizationRequests, authorizationCodeSessions, codeGenerator, requestUriGenerator, authzDetailsValidator)

			// Do the request
			got, err := underTest.Register(tt.args.ctx, tt.args.req)
			if (err != nil) != tt.wantErr {
				t.Errorf("service.Register() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if diff := cmp.Diff(got, tt.want, cmpOpts...); diff != "" {
				t.Errorf("service.Register() res =%s", diff)
			}
		})
	}
}

func Test_service_Register_Fuzz(t *testing.T) {
	// Arm mocks
	ctrl := gomock.NewController(t)
	authorizationRequests := storagemock.NewMockAuthorizationRequest(ctrl)
	clients := storagemock.NewMockClientReader(ctrl)
	authorizationCodeSessions := storagemock.NewMockAuthorizationCodeSessionWriter(ctrl)
	codeGenerator := generatormock.NewMockAuthorizationCode(ctrl)
	requestURIGenerator := generatormock.NewMockRequestURI(ctrl)

	// Prepare service
	underTest := New(clients, authorizationRequests, authorizationCodeSessions, codeGenerator, requestURIGenerator, authzDetailsValidator)
	for i := range 1000 {
		// Execute
		underTest.Register(context.Background(), fuzzFillRegistrationRequest([]byte{byte(i), byte(i >> 8), byte(i >> 16)}))
	}
}
