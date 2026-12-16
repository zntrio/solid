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
	"fmt"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"go.uber.org/mock/gomock"

	clientv1 "zntr.io/solid/api/oidc/client/v1"
	tokenv1 "zntr.io/solid/api/oidc/token/v1"
	"zntr.io/solid/oidc"
	"zntr.io/solid/sdk/rfcerrors"
	tokenmock "zntr.io/solid/sdk/token/mock"
	"zntr.io/solid/server/storage"
	storagemock "zntr.io/solid/server/storage/mock"
)

func Test_service_Introspect(t *testing.T) {
	type args struct {
		ctx context.Context
		req *tokenv1.IntrospectRequest
	}
	tests := []struct {
		name    string
		args    args
		prepare func(*storagemock.MockClientReader, *storagemock.MockToken)
		want    *tokenv1.IntrospectResponse
		wantErr bool
	}{
		{
			name: "nil request",
			args: args{
				ctx: context.Background(),
			},
			wantErr: true,
			want: &tokenv1.IntrospectResponse{
				Error: rfcerrors.InvalidRequest().Build(),
			},
		},
		{
			name: "empty issuer",
			args: args{
				ctx: context.Background(),
				req: &tokenv1.IntrospectRequest{
					Issuer: "",
				},
			},
			wantErr: true,
			want: &tokenv1.IntrospectResponse{
				Error: rfcerrors.InvalidRequest().Build(),
			},
		},
		{
			name: "invalid issuer",
			args: args{
				ctx: context.Background(),
				req: &tokenv1.IntrospectRequest{
					Issuer: "foo",
				},
			},
			wantErr: true,
			want: &tokenv1.IntrospectResponse{
				Error: rfcerrors.InvalidRequest().Build(),
			},
		},
		{
			name: "nil client authentication",
			args: args{
				ctx: context.Background(),
				req: &tokenv1.IntrospectRequest{
					Issuer: "https://honest.as.example.com",
				},
			},
			wantErr: true,
			want: &tokenv1.IntrospectResponse{
				Error: rfcerrors.InvalidClient().Build(),
			},
		},
		{
			name: "nil token",
			args: args{
				ctx: context.Background(),
				req: &tokenv1.IntrospectRequest{
					Issuer: "https://honest.as.example.com",
					Client: &clientv1.Client{},
				},
			},
			wantErr: true,
			want: &tokenv1.IntrospectResponse{
				Error: rfcerrors.InvalidRequest().Build(),
			},
		},
		{
			name: "empty token",
			args: args{
				ctx: context.Background(),
				req: &tokenv1.IntrospectRequest{
					Issuer: "https://honest.as.example.com",
					Client: &clientv1.Client{},
					Token:  "",
				},
			},
			wantErr: true,
			want: &tokenv1.IntrospectResponse{
				Error: rfcerrors.InvalidRequest().Build(),
			},
		},
		// ---------------------------------------------------------------------
		{
			name: "client not found",
			args: args{
				ctx: context.Background(),
				req: &tokenv1.IntrospectRequest{
					Issuer: "https://honest.as.example.com",
					Client: &clientv1.Client{
						ClientId: "s6BhdRkqt3",
					},
					Token: "cwE.HcbVtkyQCyCUfjxYvjHNODfTbVpSlmyo",
				},
			},
			prepare: func(clients *storagemock.MockClientReader, tokens *storagemock.MockToken) {
				clients.EXPECT().Get(gomock.Any(), "s6BhdRkqt3").Return(nil, storage.ErrNotFound)
			},
			wantErr: true,
			want: &tokenv1.IntrospectResponse{
				Error: rfcerrors.InvalidClient().Build(),
			},
		},
		{
			name: "client storage error",
			args: args{
				ctx: context.Background(),
				req: &tokenv1.IntrospectRequest{
					Issuer: "https://honest.as.example.com",
					Client: &clientv1.Client{
						ClientId: "s6BhdRkqt3",
					},
					Token: "cwE.HcbVtkyQCyCUfjxYvjHNODfTbVpSlmyo",
				},
			},
			prepare: func(clients *storagemock.MockClientReader, tokens *storagemock.MockToken) {
				clients.EXPECT().Get(gomock.Any(), "s6BhdRkqt3").Return(nil, fmt.Errorf("foo"))
			},
			wantErr: true,
			want: &tokenv1.IntrospectResponse{
				Error: rfcerrors.ServerError().Build(),
			},
		},
		// ---------------------------------------------------------------------
		{
			name: "token not found",
			args: args{
				ctx: context.Background(),
				req: &tokenv1.IntrospectRequest{
					Issuer: "https://honest.as.example.com",
					Client: &clientv1.Client{
						ClientId: "s6BhdRkqt3",
					},
					Token: "cwE.HcbVtkyQCyCUfjxYvjHNODfTbVpSlmyo",
				},
			},
			prepare: func(clients *storagemock.MockClientReader, tokens *storagemock.MockToken) {
				clients.EXPECT().Get(gomock.Any(), "s6BhdRkqt3").Return(&clientv1.Client{
					GrantTypes: []string{oidc.GrantTypeClientCredentials},
				}, nil)
				tokens.EXPECT().GetByValue(gomock.Any(), "https://honest.as.example.com", "cwE.HcbVtkyQCyCUfjxYvjHNODfTbVpSlmyo").Return(nil, storage.ErrNotFound)
			},
			wantErr: false,
			want: &tokenv1.IntrospectResponse{
				Token: &tokenv1.Token{
					Issuer: "https://honest.as.example.com",
					Value:  "cwE.HcbVtkyQCyCUfjxYvjHNODfTbVpSlmyo",
					Status: tokenv1.TokenStatus_TOKEN_STATUS_UNKNOWN,
				},
			},
		},
		{
			name: "token storage error",
			args: args{
				ctx: context.Background(),
				req: &tokenv1.IntrospectRequest{
					Issuer: "https://honest.as.example.com",
					Client: &clientv1.Client{
						ClientId: "s6BhdRkqt3",
					},
					Token: "cwE.HcbVtkyQCyCUfjxYvjHNODfTbVpSlmyo",
				},
			},
			prepare: func(clients *storagemock.MockClientReader, tokens *storagemock.MockToken) {
				clients.EXPECT().Get(gomock.Any(), "s6BhdRkqt3").Return(&clientv1.Client{
					GrantTypes: []string{oidc.GrantTypeClientCredentials},
				}, nil)
				tokens.EXPECT().GetByValue(gomock.Any(), "https://honest.as.example.com", "cwE.HcbVtkyQCyCUfjxYvjHNODfTbVpSlmyo").Return(nil, fmt.Errorf("foo"))
			},
			wantErr: true,
			want: &tokenv1.IntrospectResponse{
				Error: rfcerrors.ServerError().Build(),
			},
		},
		{
			name: "expired token is reported as TOKEN_STATUS_EXPIRED",
			args: args{
				ctx: context.Background(),
				req: &tokenv1.IntrospectRequest{
					Issuer: "https://honest.as.example.com",
					Client: &clientv1.Client{
						ClientId: "s6BhdRkqt3",
					},
					Token: "cwE.HcbVtkyQCyCUfjxYvjHNODfTbVpSlmyo",
				},
			},
			prepare: func(clients *storagemock.MockClientReader, tokens *storagemock.MockToken) {
				old := timeFunc
				timeFunc = func() time.Time { return time.Unix(10000, 0) }
				t.Cleanup(func() { timeFunc = old })
				clients.EXPECT().Get(gomock.Any(), "s6BhdRkqt3").Return(&clientv1.Client{}, nil)
				tokens.EXPECT().GetByValue(gomock.Any(), "https://honest.as.example.com", "cwE.HcbVtkyQCyCUfjxYvjHNODfTbVpSlmyo").Return(&tokenv1.Token{
					Issuer:  "https://honest.as.example.com",
					Status:  tokenv1.TokenStatus_TOKEN_STATUS_ACTIVE,
					TokenId: "123456789",
					Value:   "cwE.HcbVtkyQCyCUfjxYvjHNODfTbVpSlmyo",
					Metadata: &tokenv1.TokenMeta{
						ExpiresAt: 5000,
					},
				}, nil)
			},
			wantErr: false,
			want: &tokenv1.IntrospectResponse{
				Token: &tokenv1.Token{
					Issuer: "https://honest.as.example.com",
					Value:  "cwE.HcbVtkyQCyCUfjxYvjHNODfTbVpSlmyo",
					Status: tokenv1.TokenStatus_TOKEN_STATUS_EXPIRED,
					// RFC 7662 section 2.2: an inactive token carries
					// no claims.
				},
			},
		},
		{
			name: "revoked token gets bare envelope",
			args: args{
				ctx: context.Background(),
				req: &tokenv1.IntrospectRequest{
					Issuer: "https://honest.as.example.com",
					Client: &clientv1.Client{
						ClientId: "s6BhdRkqt3",
					},
					Token: "cwE.HcbVtkyQCyCUfjxYvjHNODfTbVpSlmyo",
				},
			},
			prepare: func(clients *storagemock.MockClientReader, tokens *storagemock.MockToken) {
				clients.EXPECT().Get(gomock.Any(), "s6BhdRkqt3").Return(&clientv1.Client{}, nil)
				tokens.EXPECT().GetByValue(gomock.Any(), "https://honest.as.example.com", "cwE.HcbVtkyQCyCUfjxYvjHNODfTbVpSlmyo").Return(&tokenv1.Token{
					Issuer:  "https://honest.as.example.com",
					Status:  tokenv1.TokenStatus_TOKEN_STATUS_REVOKED,
					TokenId: "123456789",
					Value:   "cwE.HcbVtkyQCyCUfjxYvjHNODfTbVpSlmyo",
				}, nil)
			},
			wantErr: false,
			want: &tokenv1.IntrospectResponse{
				Token: &tokenv1.Token{
					Issuer: "https://honest.as.example.com",
					Value:  "cwE.HcbVtkyQCyCUfjxYvjHNODfTbVpSlmyo",
					Status: tokenv1.TokenStatus_TOKEN_STATUS_REVOKED,
				},
			},
		},
		// ---------------------------------------------------------------------
		{
			name: "valid",
			args: args{
				ctx: context.Background(),
				req: &tokenv1.IntrospectRequest{
					Issuer: "https://honest.as.example.com",
					Client: &clientv1.Client{
						ClientId: "s6BhdRkqt3",
					},
					Token: "cwE.HcbVtkyQCyCUfjxYvjHNODfTbVpSlmyo",
				},
			},
			prepare: func(clients *storagemock.MockClientReader, tokens *storagemock.MockToken) {
				clients.EXPECT().Get(gomock.Any(), "s6BhdRkqt3").Return(&clientv1.Client{}, nil)
				tokens.EXPECT().GetByValue(gomock.Any(), "https://honest.as.example.com", "cwE.HcbVtkyQCyCUfjxYvjHNODfTbVpSlmyo").Return(&tokenv1.Token{
					Issuer:  "https://honest.as.example.com",
					Status:  tokenv1.TokenStatus_TOKEN_STATUS_ACTIVE,
					TokenId: "123456789",
					Value:   "cwE.HcbVtkyQCyCUfjxYvjHNODfTbVpSlmyo",
				}, nil)
			},
			wantErr: false,
			want: &tokenv1.IntrospectResponse{
				Token: &tokenv1.Token{
					Issuer: "https://honest.as.example.com",
					Value:  "cwE.HcbVtkyQCyCUfjxYvjHNODfTbVpSlmyo",
					Status: tokenv1.TokenStatus_TOKEN_STATUS_ACTIVE,
				},
			},
		},
		{
			name: "active SD token strips disclosures (draft-forten 5.3)",
			args: args{
				ctx: context.Background(),
				req: &tokenv1.IntrospectRequest{
					Issuer: "https://honest.as.example.com",
					Client: &clientv1.Client{
						ClientId: "s6BhdRkqt3",
					},
					Token: "cwE.HcbVtkyQCyCUfjxYvjHNODfTbVpSlmyo",
				},
			},
			prepare: func(clients *storagemock.MockClientReader, tokens *storagemock.MockToken) {
				clients.EXPECT().Get(gomock.Any(), "s6BhdRkqt3").Return(&clientv1.Client{}, nil)
				tokens.EXPECT().GetByValue(gomock.Any(), "https://honest.as.example.com", "cwE.HcbVtkyQCyCUfjxYvjHNODfTbVpSlmyo").Return(&tokenv1.Token{
					Issuer:  "https://honest.as.example.com",
					Status:  tokenv1.TokenStatus_TOKEN_STATUS_ACTIVE,
					TokenId: "123456789",
					Value:   "cwE.HcbVtkyQCyCUfjxYvjHNODfTbVpSlmyo",
					// draft-forten: the disclosures carry the actual
					// selectively disclosable values — they MUST NOT
					// surface in any introspection response, whatever
					// the transport.
					Disclosures: []string{"WyIxMjM0NTY3ODkwIiwiZW1haWwiLCJ1c2VyQGV4YW1wbGUuY29tIl0"},
				}, nil)
			},
			wantErr: false,
			want: &tokenv1.IntrospectResponse{
				Token: &tokenv1.Token{
					Issuer: "https://honest.as.example.com",
					Value:  "cwE.HcbVtkyQCyCUfjxYvjHNODfTbVpSlmyo",
					Status: tokenv1.TokenStatus_TOKEN_STATUS_ACTIVE,
				},
			},
		},
		{
			name: "token issued to another client without authorization is UNKNOWN",
			args: args{
				ctx: context.Background(),
				req: &tokenv1.IntrospectRequest{
					Issuer: "https://honest.as.example.com",
					Client: &clientv1.Client{
						ClientId: "s6BhdRkqt3",
					},
					Token: "cwE.HcbVtkyQCyCUfjxYvjHNODfTbVpSlmyo",
				},
			},
			prepare: func(clients *storagemock.MockClientReader, tokens *storagemock.MockToken) {
				clients.EXPECT().Get(gomock.Any(), "s6BhdRkqt3").Return(&clientv1.Client{}, nil)
				tokens.EXPECT().GetByValue(gomock.Any(), "https://honest.as.example.com", "cwE.HcbVtkyQCyCUfjxYvjHNODfTbVpSlmyo").Return(&tokenv1.Token{
					Issuer:  "https://honest.as.example.com",
					Status:  tokenv1.TokenStatus_TOKEN_STATUS_ACTIVE,
					TokenId: "123456789",
					Value:   "cwE.HcbVtkyQCyCUfjxYvjHNODfTbVpSlmyo",
					Metadata: &tokenv1.TokenMeta{
						ClientId:  "other-client",
						ExpiresAt: 50000,
					},
				}, nil)
				// The token owner has not declared the caller as an
				// authorized introspection delegate.
				clients.EXPECT().Get(gomock.Any(), "other-client").Return(&clientv1.Client{}, nil)
			},
			wantErr: false,
			want: &tokenv1.IntrospectResponse{
				Token: &tokenv1.Token{
					Issuer: "https://honest.as.example.com",
					Value:  "cwE.HcbVtkyQCyCUfjxYvjHNODfTbVpSlmyo",
					Status: tokenv1.TokenStatus_TOKEN_STATUS_UNKNOWN,
				},
			},
		},
		{
			name: "token issued to another client with declared authorization is returned",
			args: args{
				ctx: context.Background(),
				req: &tokenv1.IntrospectRequest{
					Issuer: "https://honest.as.example.com",
					Client: &clientv1.Client{
						ClientId: "s6BhdRkqt3",
					},
					Token: "cwE.HcbVtkyQCyCUfjxYvjHNODfTbVpSlmyo",
				},
			},
			prepare: func(clients *storagemock.MockClientReader, tokens *storagemock.MockToken) {
				clients.EXPECT().Get(gomock.Any(), "s6BhdRkqt3").Return(&clientv1.Client{}, nil)
				tokens.EXPECT().GetByValue(gomock.Any(), "https://honest.as.example.com", "cwE.HcbVtkyQCyCUfjxYvjHNODfTbVpSlmyo").Return(&tokenv1.Token{
					Issuer:  "https://honest.as.example.com",
					Status:  tokenv1.TokenStatus_TOKEN_STATUS_ACTIVE,
					TokenId: "123456789",
					Value:   "cwE.HcbVtkyQCyCUfjxYvjHNODfTbVpSlmyo",
					Metadata: &tokenv1.TokenMeta{
						ClientId:  "other-client",
						ExpiresAt: 50000,
					},
				}, nil)
				// The token owner declared the caller as an authorized
				// introspection delegate (RFC 7662 section 2.1).
				clients.EXPECT().Get(gomock.Any(), "other-client").Return(&clientv1.Client{
					AuthorizedIntrospectionClients: []string{"s6BhdRkqt3"},
				}, nil)
			},
			wantErr: false,
			want: &tokenv1.IntrospectResponse{
				Token: &tokenv1.Token{
					Issuer:  "https://honest.as.example.com",
					Status:  tokenv1.TokenStatus_TOKEN_STATUS_ACTIVE,
					TokenId: "123456789",
					Value:   "cwE.HcbVtkyQCyCUfjxYvjHNODfTbVpSlmyo",
					Metadata: &tokenv1.TokenMeta{
						ClientId:  "other-client",
						ExpiresAt: 50000,
					},
				},
			},
		},
		{
			name: "token owner lookup failure yields UNKNOWN envelope",
			args: args{
				ctx: context.Background(),
				req: &tokenv1.IntrospectRequest{
					Issuer: "https://honest.as.example.com",
					Client: &clientv1.Client{
						ClientId: "s6BhdRkqt3",
					},
					Token: "cwE.HcbVtkyQCyCUfjxYvjHNODfTbVpSlmyo",
				},
			},
			prepare: func(clients *storagemock.MockClientReader, tokens *storagemock.MockToken) {
				clients.EXPECT().Get(gomock.Any(), "s6BhdRkqt3").Return(&clientv1.Client{}, nil)
				tokens.EXPECT().GetByValue(gomock.Any(), "https://honest.as.example.com", "cwE.HcbVtkyQCyCUfjxYvjHNODfTbVpSlmyo").Return(&tokenv1.Token{
					Issuer:  "https://honest.as.example.com",
					Status:  tokenv1.TokenStatus_TOKEN_STATUS_ACTIVE,
					TokenId: "123456789",
					Value:   "cwE.HcbVtkyQCyCUfjxYvjHNODfTbVpSlmyo",
					Metadata: &tokenv1.TokenMeta{
						ClientId:  "other-client",
						ExpiresAt: 50000,
					},
				}, nil)
				// The token owner registration cannot be resolved: fail
				// closed with the no-cause-distinction envelope.
				clients.EXPECT().Get(gomock.Any(), "other-client").Return(nil, fmt.Errorf("foo"))
			},
			wantErr: false,
			want: &tokenv1.IntrospectResponse{
				Token: &tokenv1.Token{
					Issuer: "https://honest.as.example.com",
					Value:  "cwE.HcbVtkyQCyCUfjxYvjHNODfTbVpSlmyo",
					Status: tokenv1.TokenStatus_TOKEN_STATUS_UNKNOWN,
				},
			},
		},
		{
			name: "expired token from another client stays EXPIRED",
			args: args{
				ctx: context.Background(),
				req: &tokenv1.IntrospectRequest{
					Issuer: "https://honest.as.example.com",
					Client: &clientv1.Client{
						ClientId: "s6BhdRkqt3",
					},
					Token: "cwE.HcbVtkyQCyCUfjxYvjHNODfTbVpSlmyo",
				},
			},
			prepare: func(clients *storagemock.MockClientReader, tokens *storagemock.MockToken) {
				old := timeFunc
				timeFunc = func() time.Time { return time.Unix(10000, 0) }
				t.Cleanup(func() { timeFunc = old })
				clients.EXPECT().Get(gomock.Any(), "s6BhdRkqt3").Return(&clientv1.Client{}, nil)
				tokens.EXPECT().GetByValue(gomock.Any(), "https://honest.as.example.com", "cwE.HcbVtkyQCyCUfjxYvjHNODfTbVpSlmyo").Return(&tokenv1.Token{
					Issuer:  "https://honest.as.example.com",
					Status:  tokenv1.TokenStatus_TOKEN_STATUS_ACTIVE,
					TokenId: "123456789",
					Value:   "cwE.HcbVtkyQCyCUfjxYvjHNODfTbVpSlmyo",
					Metadata: &tokenv1.TokenMeta{
						ClientId:  "other-client",
						ExpiresAt: 5000,
					},
				}, nil)
			},
			wantErr: false,
			want: &tokenv1.IntrospectResponse{
				Token: &tokenv1.Token{
					Issuer: "https://honest.as.example.com",
					Value:  "cwE.HcbVtkyQCyCUfjxYvjHNODfTbVpSlmyo",
					Status: tokenv1.TokenStatus_TOKEN_STATUS_EXPIRED,
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			// Arm mocks
			clients := storagemock.NewMockClientReader(ctrl)
			accessTokens := tokenmock.NewMockGenerator(ctrl)
			refreshTokens := tokenmock.NewMockGenerator(ctrl)
			tokens := storagemock.NewMockToken(ctrl)
			authorizationCodeSessions := storagemock.NewMockAuthorizationCodeSession(ctrl)
			deviceCodeSessions := storagemock.NewMockDeviceCodeSession(ctrl)

			// Prepare them
			if tt.prepare != nil {
				tt.prepare(clients, tokens)
			}

			// instantiate service
			deps := &Deps{
				AccessTokenGen:            accessTokens,
				RefreshTokenGen:           refreshTokens,
				Clients:                   clients,
				Tokens:                    tokens,
				AuthorizationCodeSessions: authorizationCodeSessions,
				DeviceCodeSessions:        deviceCodeSessions,
			}
			underTest, err := New(deps, RefreshTokenGrant(deps))
			if err != nil {
				t.Fatalf("unable to assemble service: %v", err)
			}

			got, err := underTest.Introspect(tt.args.ctx, tt.args.req)
			if (err != nil) != tt.wantErr {
				t.Errorf("service.Introspect() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if diff := cmp.Diff(got, tt.want, cmpOpts...); diff != "" {
				t.Errorf("service.Introspect() res = %s", diff)
			}
		})
	}
}
