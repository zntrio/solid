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

package httpkit_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	clientv1 "zntr.io/solid/api/oidc/client/v1"
	flowv1 "zntr.io/solid/api/oidc/flow/v1"
	"zntr.io/solid/server/clientauthentication"
	"zntr.io/solid/server/httpkit"
	"zntr.io/solid/server/profile"
	"zntr.io/solid/server/services"
)

// fakePARAuthorization is a minimal services.Authorization capturing the
// RegistrationRequest it receives and returning a fixed request_uri: the
// PAR handler tests assert what reaches the service, not the storage
// behind it.
type fakePARAuthorization struct {
	reg *flowv1.RegistrationRequest
}

func (f *fakePARAuthorization) Register(_ context.Context, req *flowv1.RegistrationRequest) (*flowv1.RegistrationResponse, error) {
	f.reg = req
	return &flowv1.RegistrationResponse{
		Issuer:     "https://as.example.org",
		RequestUri: "urn:solid:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		ExpiresIn:  60,
	}, nil
}

func (f *fakePARAuthorization) Authorize(context.Context, *flowv1.AuthorizeRequest) (*flowv1.AuthorizeResponse, error) {
	return nil, nil
}

// compile-time interface conformance.
var _ services.Authorization = (*fakePARAuthorization)(nil)

// parRequest builds a PAR POST carrying the given form values with the
// client injected in the context (standing in for the client-auth
// middleware).
func parRequest(t *testing.T, client *clientv1.Client, form url.Values) *http.Request {
	t.Helper()

	req := httptest.NewRequest(http.MethodPost, "https://as.example.org/par", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return req.WithContext(clientauthentication.Inject(req.Context(), client))
}

// TestPARAcceptsPlainParameters asserts a PAR POST without the JAR request
// parameter is registered from the plain form fields (FAPI 2.0 default
// posture: JAR is optional, RFC 9126 section 2.1) and answers 201 with a
// request_uri. Client-authentication parameters are consumed upstream and
// must not be copied into the request.
func TestPARAcceptsPlainParameters(t *testing.T) {
	authz := &fakePARAuthorization{}
	client := &clientv1.Client{ClientId: "client-1"}

	form := url.Values{
		"client_id":             {"client-1"},
		"response_type":         {"code"},
		"redirect_uri":          {"https://client.example.org/cb"},
		"scope":                 {"openid profile"},
		"state":                 {"af0ifjsldkjoijaoijoijaoidja3456789012"},
		"nonce":                 {"n-0S6_WzA2Mj"},
		"code_challenge":        {"K2-ltc83acc4h0c9w6ESC_rEMTJ3bww-uCHaoeK1t8U"},
		"code_challenge_method": {"S256"},
		"audience":              {"urn:example:cooperation-context"},
		"response_mode":         {"query"},
		"prompt":                {"consent"},
		"max_age":               {"60"},
		"acr_values":            {"urn:solid:loa:1fa:any"},
		"dpop_jkt":              {"K2-ltc83acc4h0c9w6ESC_rEMTJ3bww-uCHaoeK1t8U"},
		"authorization_details": {`[{"type":"payment"}]`},
		"client_assertion":      {"some-assertion"},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
	}

	rec := httptest.NewRecorder()
	httpkit.PushedAuthorizationRequest("https://as.example.org", authz, nopDPoPVerifier{}, nil, profile.Strict()).
		ServeHTTP(rec, parRequest(t, client, form))

	require.Equal(t, http.StatusCreated, rec.Code)

	var body map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	require.Equal(t, "urn:solid:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", body["request_uri"])
	require.Equal(t, float64(60), body["expires_in"])

	// The service received the plain-parameter request.
	require.NotNil(t, authz.reg)
	ar := authz.reg.Request
	require.NotNil(t, ar)
	require.Equal(t, "code", ar.GetResponseType())
	require.Equal(t, "client-1", ar.GetClientId())
	require.Equal(t, "https://client.example.org/cb", ar.GetRedirectUri())
	require.Equal(t, "openid profile", ar.GetScope())
	require.Equal(t, "af0ifjsldkjoijaoijoijaoidja3456789012", ar.GetState())
	require.Equal(t, "n-0S6_WzA2Mj", ar.GetNonce())
	require.Equal(t, "K2-ltc83acc4h0c9w6ESC_rEMTJ3bww-uCHaoeK1t8U", ar.GetCodeChallenge())
	require.Equal(t, "S256", ar.GetCodeChallengeMethod())
	require.Equal(t, "urn:example:cooperation-context", ar.GetAudience())
	require.Equal(t, "query", ar.GetResponseMode())
	require.Equal(t, "consent", ar.GetPrompt())
	require.Equal(t, uint64(60), ar.GetMaxAge())
	require.Equal(t, "urn:solid:loa:1fa:any", ar.GetAcrValues())
	require.Equal(t, "K2-ltc83acc4h0c9w6ESC_rEMTJ3bww-uCHaoeK1t8U", ar.GetDpopJkt())
	require.Len(t, ar.GetAuthorizationDetails(), 1)
	require.Equal(t, "payment", ar.GetAuthorizationDetails()[0].GetType())

	// Client-authentication parameters are not copied into the request.
	require.Nil(t, ar.Request, "client_assertion must not become the JAR request field")
}

// TestPARAcceptsAbsentOptionalParameters asserts the optional parameters
// stay unset when the form omits them: an absent response_mode resolves to
// the plain-query default (nil), and an absent JAR request is not faked.
func TestPARAcceptsAbsentOptionalParameters(t *testing.T) {
	authz := &fakePARAuthorization{}
	client := &clientv1.Client{ClientId: "client-1"}

	form := url.Values{
		"client_id":             {"client-1"},
		"response_type":         {"code"},
		"redirect_uri":          {"https://client.example.org/cb"},
		"scope":                 {"openid profile"},
		"state":                 {"af0ifjsldkjoijaoijoijaoidja3456789012"},
		"nonce":                 {"n-0S6_WzA2Mj"},
		"code_challenge":        {"K2-ltc83acc4h0c9w6ESC_rEMTJ3bww-uCHaoeK1t8U"},
		"code_challenge_method": {"S256"},
		"audience":              {"urn:example:cooperation-context"},
	}

	rec := httptest.NewRecorder()
	httpkit.PushedAuthorizationRequest("https://as.example.org", authz, nopDPoPVerifier{}, nil, profile.Strict()).
		ServeHTTP(rec, parRequest(t, client, form))

	require.Equal(t, http.StatusCreated, rec.Code)
	require.NotNil(t, authz.reg)
	ar := authz.reg.Request
	require.Nil(t, ar.ResponseMode, "absent response_mode stays nil (plain-query default)")
	require.Nil(t, ar.Prompt)
	require.Nil(t, ar.MaxAge)
	require.Nil(t, ar.AcrValues)
	require.Nil(t, ar.DpopJkt)
	require.Empty(t, ar.GetAuthorizationDetails())
}

// TestPARRejectsMalformedMaxAge asserts a non-numeric max_age form value is
// rejected with 400 invalid_request before the service is reached.
func TestPARRejectsMalformedMaxAge(t *testing.T) {
	authz := &fakePARAuthorization{}
	client := &clientv1.Client{ClientId: "client-1"}

	form := url.Values{
		"client_id":             {"client-1"},
		"response_type":         {"code"},
		"redirect_uri":          {"https://client.example.org/cb"},
		"scope":                 {"openid profile"},
		"state":                 {"af0ifjsldkjoijaoijoijaoidja3456789012"},
		"nonce":                 {"n-0S6_WzA2Mj"},
		"code_challenge":        {"K2-ltc83acc4h0c9w6ESC_rEMTJ3bww-uCHaoeK1t8U"},
		"code_challenge_method": {"S256"},
		"audience":              {"urn:example:cooperation-context"},
		"max_age":               {"not-a-number"},
	}

	rec := httptest.NewRecorder()
	httpkit.PushedAuthorizationRequest("https://as.example.org", authz, nopDPoPVerifier{}, nil, profile.Strict()).
		ServeHTTP(rec, parRequest(t, client, form))

	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.Contains(t, rec.Body.String(), "invalid_request")
	require.Nil(t, authz.reg, "malformed request must not reach the service")
}

// TestPARRejectsMalformedAuthorizationDetails asserts a non-JSON-array
// authorization_details form value is rejected with 400 invalid_request.
func TestPARRejectsMalformedAuthorizationDetails(t *testing.T) {
	authz := &fakePARAuthorization{}
	client := &clientv1.Client{ClientId: "client-1"}

	form := url.Values{
		"client_id":             {"client-1"},
		"response_type":         {"code"},
		"redirect_uri":          {"https://client.example.org/cb"},
		"scope":                 {"openid profile"},
		"state":                 {"af0ifjsldkjoijaoijoijaoidja3456789012"},
		"nonce":                 {"n-0S6_WzA2Mj"},
		"code_challenge":        {"K2-ltc83acc4h0c9w6ESC_rEMTJ3bww-uCHaoeK1t8U"},
		"code_challenge_method": {"S256"},
		"audience":              {"urn:example:cooperation-context"},
		"authorization_details": {"not-json"},
	}

	rec := httptest.NewRecorder()
	httpkit.PushedAuthorizationRequest("https://as.example.org", authz, nopDPoPVerifier{}, nil, profile.Strict()).
		ServeHTTP(rec, parRequest(t, client, form))

	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.Contains(t, rec.Body.String(), "invalid_request")
	require.Nil(t, authz.reg, "malformed request must not reach the service")
}
