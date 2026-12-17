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

package httpkit

import (
	"fmt"
	"log"
	"net/http"
	"strconv"

	flowv1 "zntr.io/solid/api/oidc/flow/v1"
	tokenv1 "zntr.io/solid/api/oidc/token/v1"
	"zntr.io/solid/sdk/dpop"
	"zntr.io/solid/sdk/rfcerrors"
	"zntr.io/solid/server/clientauthentication"
	"zntr.io/solid/server/profile"
	"zntr.io/solid/server/services"
)

// PushedAuthorizationRequest handles PAR HTTP requests.
func PushedAuthorizationRequest(issuer string, authz services.Authorization, dpopVerifier dpop.Verifier, requestObjectAlgorithms []string, profiles profile.Server) http.Handler {
	type response struct {
		Issuer     string `json:"issuer"`
		RequestURI string `json:"request_uri"`
		ExpiresIn  uint64 `json:"expires_in"`
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Only POST verb
		if r.Method != http.MethodPost {
			WithError(w, r, http.StatusMethodNotAllowed, rfcerrors.InvalidRequest().Build())
			return
		}

		var (
			ctx        = r.Context()
			dpopProof  = r.Header.Get("DPoP")
			requestRaw = ""
		)

		// RFC 9126 section 2.1: the request parameter is carried in the
		// application/x-www-form-urlencoded POST body. Reading it from the
		// URL query would leak the signed request object (state, nonce,
		// code_challenge, dpop_jkt) into access logs and browser history —
		// the RFC 9700 section 2 exposure class.
		if err := r.ParseForm(); err == nil {
			requestRaw = r.PostFormValue("request")
		}

		// Retrieve client front context. An unauthenticated caller is
		// an invalid_client per RFC 9126 §2.3 (RFC 6749 §5.2): 401
		// with WWW-Authenticate and the JSON error body.
		client, ok := clientauthentication.FromContext(ctx)
		if client == nil || !ok {
			WithError(w, r, http.StatusUnauthorized, rfcerrors.InvalidClient().Build())
			return
		}

		// Check dpop proof
		jkt, err := dpopVerifier.Verify(ctx, r.Method, dpop.CleanURL(r), dpopProof)
		if err != nil {
			log.Printf("unable to validate dpop proof: %q", err)
			WithError(w, r, http.StatusBadRequest, rfcerrors.InvalidDPoPProof().Build())
			return
		}

		// Prepare client request decoder
		clientRequestDecoder := clientRequestDecoder(client, issuer, requestObjectAlgorithms)

		// Build the authorization request: the JAR `request` parameter is
		// the signed-request-object path (RFC 9126 section 3 makes it a
		// MAY); when absent, the request is carried as plain
		// application/x-www-form-urlencoded parameters (RFC 9126
		// section 2.1). Both paths flow through the same Register →
		// validate chain, so a plain request is validated identically to
		// a JAR one (FAPI 2.0 default posture: JAR is optional).
		var ar *flowv1.AuthorizationRequest
		if requestRaw != "" {
			ar, err = clientRequestDecoder.Decode(ctx, requestRaw)
			if err != nil {
				log.Printf("unable to decode request: %q", err)
				WithError(w, r, http.StatusBadRequest, rfcerrors.InvalidRequest().Build())
				return
			}
		} else {
			ar, err = authorizationRequestFromForm(r)
			if err != nil {
				log.Printf("unable to build request from form: %q", err)
				WithError(w, r, http.StatusBadRequest, rfcerrors.InvalidRequest().Build())
				return
			}
		}

		// Enforce the application-type profile, when the client carries a
		// known application type: response types outside the profile are
		// rejected with 400 invalid_request (RFC 9126 flow: the request
		// is never registered).
		if !profile.AllowsResponseType(profiles, client.ApplicationType, ar.ResponseType) {
			WithError(w, r, http.StatusBadRequest, rfcerrors.InvalidRequest().Build())
			return
		}

		// Send request to reactor
		res, err := authz.Register(ctx, &flowv1.RegistrationRequest{
			Issuer:  issuer,
			Client:  client,
			Request: ar,
			Confirmation: &tokenv1.TokenConfirmation{
				Jkt: jkt,
			},
		})
		if err != nil {
			log.Println("unable to register authorization request:", err)
			// res may be nil on infrastructure failure; WithError is
			// nil-safe.
			if res != nil {
				WithError(w, r, http.StatusBadRequest, res.Error)
			} else {
				WithError(w, r, http.StatusBadRequest, nil)
			}
			return
		}

		// Send json response
		WithJSON(w, http.StatusCreated, &response{
			Issuer:     res.Issuer,
			RequestURI: res.RequestUri,
			ExpiresIn:  res.ExpiresIn,
		})
	})
}

// authorizationRequestFromForm builds the authorization request from the
// plain application/x-www-form-urlencoded parameters of a PAR request
// (RFC 9126 section 2.1: without the JAR request parameter, the
// authorization request parameters are carried as form fields). The
// client authentication parameters (client_assertion,
// client_assertion_type) are consumed by the client-auth middleware
// upstream and are deliberately not copied into the request.
func authorizationRequestFromForm(r *http.Request) (*flowv1.AuthorizationRequest, error) {
	ar := &flowv1.AuthorizationRequest{
		ResponseType:        r.PostFormValue("response_type"),
		ClientId:            r.PostFormValue("client_id"),
		RedirectUri:         r.PostFormValue("redirect_uri"),
		Scope:               r.PostFormValue("scope"),
		State:               r.PostFormValue("state"),
		CodeChallenge:       r.PostFormValue("code_challenge"),
		CodeChallengeMethod: r.PostFormValue("code_challenge_method"),
		Nonce:               r.PostFormValue("nonce"),
		Audience:            r.PostFormValue("audience"),
		Resource:            r.PostForm["resource"],
	}
	if v := r.PostFormValue("response_mode"); v != "" {
		ar.ResponseMode = &v
	}
	if v := r.PostFormValue("prompt"); v != "" {
		ar.Prompt = &v
	}
	if v := r.PostFormValue("acr_values"); v != "" {
		ar.AcrValues = &v
	}
	if v := r.PostFormValue("dpop_jkt"); v != "" {
		ar.DpopJkt = &v
	}
	if v := r.PostFormValue("max_age"); v != "" {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("max_age must be a non-negative integer: %w", err)
		}
		ar.MaxAge = &n
	}
	if v := r.PostFormValue("authorization_details"); v != "" {
		details, err := parseAuthorizationDetails(v)
		if err != nil {
			return nil, err
		}
		ar.AuthorizationDetails = details
	}
	return ar, nil
}
