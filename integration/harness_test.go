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

// Package integration hosts adversarial tests derived from RFC 9700 (OAuth
// 2.0 Security Best Current Practice). Each test plays one of the RFC's
// attacker roles (A1 web attacker, A2 network attacker, A3 authorization code
// attacker, A4 request observer, A5 token attacker) against the real service
// stack wired with in-memory storage, and asserts the corresponding
// countermeasure fires.
package integration

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"
	jwxjwk "github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/stretchr/testify/require"

	clientv1 "zntr.io/solid/api/oidc/client/v1"
	flowv1 "zntr.io/solid/api/oidc/flow/v1"
	tokenv1 "zntr.io/solid/api/oidc/token/v1"
	"zntr.io/solid/oidc"
	"zntr.io/solid/sdk/authzdetails"
	"zntr.io/solid/sdk/compsig"
	"zntr.io/solid/sdk/dpop"
	"zntr.io/solid/sdk/generator"
	"zntr.io/solid/sdk/jwk"
	"zntr.io/solid/sdk/jwsreq"
	"zntr.io/solid/sdk/pkce"
	"zntr.io/solid/sdk/random"
	sdktoken "zntr.io/solid/sdk/token"
	"zntr.io/solid/sdk/token/jwt"
	"zntr.io/solid/sdk/token/verifiable"
	"zntr.io/solid/server/clientauthentication"
	"zntr.io/solid/server/services"
	"zntr.io/solid/server/services/authorization"
	backchannel "zntr.io/solid/server/services/backchannel"
	"zntr.io/solid/server/services/clientregistration"
	"zntr.io/solid/server/services/device"
	"zntr.io/solid/server/storage"
	"zntr.io/solid/server/storage/inmemory"
)

// -----------------------------------------------------------------------------

const (
	testIssuer        = "http://127.0.0.1:8080"
	testTokenEndpoint = testIssuer + "/token"
	testRedirectURI   = "https://client.example.org/cb"
)

// clientPrivateKey / clientJWKSWithSIG are ES256 P-256 fixtures shared with
// server/clientauthentication tests.
//
// dpopPrivateKey is a DPoP proof fixture key, DELIBERATELY distinct from the
// client-assertion key: DPoP proofs are verified against the key embedded in
// their own jwk header (RFC 9449 section 4.2), never against the client JWKS.
// A distinct key pins that wiring — a verifier mistakenly anchored on the
// client key set would reject every proof minted here.
var (
	clientPrivateKey  = []byte(`{"kty": "EC","d": "olYJLJ3aiTyP44YXs0R3g1qChRKnYnk7GDxffQhAgL8","use": "sig","crv": "P-256","x": "h6jud8ozOJ93MvHZCxvGZnOVHLeTX-3K9LkAvKy1RSs","y": "yY0UQDLFPM8OAgkOYfotwzXCGXtBYinBk1EURJQ7ONk","alg": "ES256"}`)
	clientJWKSWithSIG = []byte(`{"keys": [{"kty": "EC","use": "sig","crv": "P-256","x": "h6jud8ozOJ93MvHZCxvGZnOVHLeTX-3K9LkAvKy1RSs","y": "yY0UQDLFPM8OAgkOYfotwzXCGXtBYinBk1EURJQ7ONk","alg": "ES256"}]}`)
	dpopPrivateKey    = []byte(`{"kty": "EC","d": "vsm-iuysZa78KLD15gfAR4ue-vyUjLhvSSt79gjjYcs","use": "sig","crv": "P-256","x": "KppjNtlIsSmGCpZlZaOE82yTQv559C0zd5TU_KW_7Vg","y": "iZP1iw-e5EcQJ_KajZNnJtsiy8f49CI1MvKYYUPwxyk","alg": "ES256"}`)
)

// -----------------------------------------------------------------------------

// harness wires the real authorization and token services with in-memory
// storage, mirroring examples/authorizationserver/main.go.
type harness struct {
	issuer              string
	clients             storage.Client
	tokens              storage.Token
	resources           storage.ResourceReader
	proofs              storage.DPoP
	authRequests        storage.AuthorizationRequest
	authSessions        storage.AuthorizationCodeSession
	deviceSessions      storage.DeviceCodeSession
	backchannelSessions storage.BackchannelAuthenticationSession
	userCodeAttempts    storage.UserCodeAttempts
	authz               services.Authorization
	tokenz              services.Token
	devicez             services.Device
	backchannelz        services.BackchannelAuthentication
	clientAuth          clientauthentication.AuthenticationProcessor
	registrz            services.ClientRegistration
	sig                 sigProfile
}

// stopper is implemented by in-memory stores that own a background janitor.
type stopper interface{ Stop() }

// cleanupStores stops the given stores' janitor goroutines when the test or
// benchmark finishes, keeping the test binary goroutine-clean for goleak.
func cleanupStores(tb testing.TB, stores ...stopper) {
	tb.Cleanup(func() {
		for _, s := range stores {
			s.Stop()
		}
	})
}

// newHarness builds a fully wired service stack with the default ES256
// client signature profile (the adversarial-test fixtures).
func newHarness(t testing.TB) *harness {
	return newHarnessWithProfile(t, es256Profile{})
}

// newHarnessWithProfile builds a fully wired service stack with the given
// client signature profile (e.g. the composite benchmark profile).
func newHarnessWithProfile(t testing.TB, sig sigProfile) *harness {
	t.Helper()

	storageKey := []byte("integration-storage-key-0123456789ab")

	// Generators
	authorizationCodes := generator.DefaultAuthorizationCode()
	requestURIs := generator.DefaultRequestURI()

	// Storage
	clients := inmemory.Clients()
	tokens := inmemory.Tokens(storageKey)
	resources := inmemory.Resources()
	proofs := inmemory.DPoPProofs()
	authRequests := inmemory.AuthorizationRequests(storageKey)
	authSessions := inmemory.AuthorizationCodeSessions(storageKey)
	deviceSessions := inmemory.DeviceCodeSessions(storageKey)
	backchannelSessions := inmemory.BackchannelAuthenticationSessions(storageKey)
	userCodeAttempts := inmemory.UserCodeAttempts()
	cleanupStores(t, authRequests, authSessions, deviceSessions, backchannelSessions, proofs)

	// Token generators
	accessTokens := verifiable.Token(verifiable.UUIDv7Source(), []byte("integration-at-mac-key"))
	hintResolver := backchannel.HintResolverFunc(func(_ context.Context, req *flowv1.BackchannelAuthenticationRequest) (string, error) {
		if req.GetLoginHint() == "unknown-user" {
			return "", fmt.Errorf("unknown user")
		}
		return req.GetLoginHint(), nil
	})
	refreshTokens := verifiable.Token(verifiable.UUIDv7Source(), []byte("integration-rt-mac-key"))

	// Services
	alg := sig.algorithm()
	authz := authorization.New(clients, authRequests, authSessions, authorizationCodes, requestURIs,
		authzdetails.NewStaticValidator(map[string]struct{}{"payment_initiation": {}}))
	tokenz := newAllGrantsService(t, fullDeps(accessTokens, refreshTokens, clients, authSessions, deviceSessions, backchannelSessions, tokens, resources))
	backchannelz := backchannel.New(clients, backchannelSessions, generator.DefaultAuthReqID(), hintResolver, authzdetails.NewStaticValidator(map[string]struct{}{"payment_initiation": {}}), []string{alg})
	devicez := device.New(clients, deviceSessions, generator.DefaultDeviceCode(), generator.DefaultDeviceUserCode(), userCodeAttempts, authzdetails.NewStaticValidator(map[string]struct{}{"payment_initiation": {}}))
	clientAuth := clientauthentication.PrivateKeyJWT(clients, proofs, testIssuer, []string{alg})

	return &harness{
		issuer:              testIssuer,
		clients:             clients,
		tokens:              tokens,
		resources:           resources,
		proofs:              proofs,
		authRequests:        authRequests,
		authSessions:        authSessions,
		deviceSessions:      deviceSessions,
		backchannelSessions: backchannelSessions,
		userCodeAttempts:    userCodeAttempts,
		authz:               authz,
		tokenz:              tokenz,
		devicez:             devicez,
		backchannelz:        backchannelz,
		clientAuth:          clientAuth,
		registrz:            clientregistration.New(clients, tokens, allowAllRegistrationAuthorizer),
		sig:                 sig,
	}
}

// allowAllRegistrationAuthorizer opens dynamic client registration for the
// adversarial harness (RFC 7591 section 3.2.1 initial access token is a
// deployment decision; the tests exercise the open posture, the closed one
// is pinned by TestDCR_NilAuthorizerDeniesAll).
func allowAllRegistrationAuthorizer(context.Context, *clientv1.RegisterRequest) bool {
	return true
}

// -----------------------------------------------------------------------------

// sigProfile abstracts the client signature profile of a harness: the JOSE
// algorithm, its client key fixtures, and how client assertions are minted.
// The default ES256 profile pins the adversarial-test fixtures; benchmark
// harnesses may select the composite ML-DSA-44-Ed25519 profile (kty AKP,
// draft-ietf-jose-pq-composite-sigs) to measure the same flows under
// lattice+classical composite signatures.
type sigProfile interface {
	// algorithm returns the JOSE signing algorithm identifier.
	algorithm() string
	// clientJWKS returns the public JWKS registered for benchmark clients.
	clientJWKS() []byte
	// signAssertion signs the private_key_jwt claim set as a compact JWT.
	signAssertion(t testing.TB, claims *privateJWTClaims) string
	// signCIBARequestObject signs a CIBA request object claim set.
	signCIBARequestObject(t testing.TB, claims map[string]any) string
	// dpopSigner returns the DPoP proof signer of the profile.
	dpopSigner() dpop.Prover
}

// -----------------------------------------------------------------------------

// es256Profile is the classic elliptic-curve profile: the shared ES256
// P-256 fixtures and gojwt signing path used across the adversarial suite.
type es256Profile struct{}

func (es256Profile) algorithm() string { return "ES256" }

func (es256Profile) clientJWKS() []byte { return clientJWKSWithSIG }

func (es256Profile) signAssertion(t testing.TB, claims *privateJWTClaims) string {
	t.Helper()

	privateKey, err := jwxjwk.ParseKey(clientPrivateKey)
	if err != nil {
		t.Fatalf("unable to decode client private key: %v", err)
	}
	var rawKey any
	if err := jwxjwk.Export(privateKey, &rawKey); err != nil {
		t.Fatalf("unable to materialize client private key: %v", err)
	}

	claimsMap := gojwt.MapClaims{
		"jti": claims.JTI,
		"sub": claims.Subject,
		"iss": claims.Issuer,
		"aud": claims.Audience,
		"exp": claims.Expires,
		"iat": claims.IssuedAt,
	}
	if claims.NotBefore > 0 {
		claimsMap["nbf"] = claims.NotBefore
	}
	tok := gojwt.NewWithClaims(gojwt.SigningMethodES256, claimsMap)
	tok.Header["typ"] = "JWT"
	raw, err := tok.SignedString(rawKey)
	if err != nil {
		t.Fatalf("unable to serialize assertion: %v", err)
	}
	return raw
}

func (es256Profile) signCIBARequestObject(t testing.TB, claims map[string]any) string {
	t.Helper()

	privateKey, err := jwxjwk.ParseKey(clientPrivateKey)
	if err != nil {
		t.Fatalf("unable to decode client private key: %v", err)
	}
	var rawKey any
	if err := jwxjwk.Export(privateKey, &rawKey); err != nil {
		t.Fatalf("unable to materialize client private key: %v", err)
	}
	tok := gojwt.NewWithClaims(gojwt.SigningMethodES256, gojwt.MapClaims(claims))
	tok.Header["typ"] = "JWT"
	raw, err := tok.SignedString(rawKey)
	if err != nil {
		t.Fatalf("unable to serialize request object: %v", err)
	}
	return raw
}

func (es256Profile) dpopSigner() dpop.Prover {
	privateKey, err := jwxjwk.ParseKey(dpopPrivateKey)
	if err != nil {
		panic(err)
	}
	if err := privateKey.Set(jwxjwk.KeyIDKey, "integration-dpop-key"); err != nil {
		panic(err)
	}
	return dpop.DefaultProver(jwt.DPoPSigner("ES256", func(_ context.Context) (jwk.Key, error) {
		return privateKey, nil
	}))
}

// -----------------------------------------------------------------------------

// compsigMaterial holds the composite key pair and its public JWKS derived
// once from fixed seeds: deterministic, reproducible benchmarks. The seeds
// are public fixture data — the benchmarks measure the real composite
// sign/verify pipeline, not key generation.
var compsigMaterial = func() struct {
	priv   *compsig.Key
	pubJWK jwk.Key
	pubSet []byte
} {
	// Fixed composite private key: ML-DSA-44 seed || Ed25519 seed.
	privBytes := append([]byte{
		0x53, 0x4f, 0x4c, 0x49, 0x44, 0x2d, 0x4d, 0x4c,
		0x44, 0x53, 0x41, 0x2d, 0x34, 0x34, 0x2d, 0x42,
		0x45, 0x4e, 0x43, 0x48, 0x2d, 0x53, 0x45, 0x45,
		0x44, 0x2d, 0x30, 0x31, 0x00, 0x00, 0x00, 0x00,
	}, []byte{
		0x53, 0x4f, 0x4c, 0x49, 0x44, 0x2d, 0x43, 0x4f,
		0x4d, 0x50, 0x53, 0x49, 0x47, 0x2d, 0x45, 0x44,
		0x32, 0x35, 0x35, 0x31, 0x39, 0x2d, 0x53, 0x45,
		0x45, 0x44, 0x2d, 0x30, 0x31, 0x00, 0x00, 0x00,
	}...)
	priv, err := compsig.DeserializePrivateKey(compsig.MLDSA44Ed25519, privBytes)
	if err != nil {
		panic(err)
	}
	key, err := jwk.NewCompositeKey(priv)
	if err != nil {
		panic(err)
	}
	if err := key.Set(jwxjwk.KeyUsageKey, "sig"); err != nil {
		panic(err)
	}
	pub, err := key.PublicKey()
	if err != nil {
		panic(err)
	}
	pubSet, err := json.Marshal(map[string]any{"keys": []any{pub}})
	if err != nil {
		panic(err)
	}
	return struct {
		priv   *compsig.Key
		pubJWK jwk.Key
		pubSet []byte
	}{priv: priv, pubJWK: pub, pubSet: pubSet}
}()

// compsigProfile is the post-quantum benchmark profile: composite
// ML-DSA-44-Ed25519 (draft-ietf-jose-pq-composite-sigs) client keys and
// assertions, exercising the AKP key path (kty "AKP") through the same
// service stack.
type compsigProfile struct{}

func (compsigProfile) algorithm() string { return jwk.MLDSA44Ed25519 }

func (compsigProfile) clientJWKS() []byte { return compsigMaterial.pubSet }

func (compsigProfile) signAssertion(t testing.TB, claims *privateJWTClaims) string {
	t.Helper()

	claimsMap := gojwt.MapClaims{
		"jti": claims.JTI,
		"sub": claims.Subject,
		"iss": claims.Issuer,
		"aud": claims.Audience,
		"exp": claims.Expires,
		"iat": claims.IssuedAt,
	}
	if claims.NotBefore > 0 {
		claimsMap["nbf"] = claims.NotBefore
	}
	tok := gojwt.NewWithClaims(jwk.SigningMethodMLDSA44Ed25519, claimsMap)
	tok.Header["typ"] = "JWT"
	raw, err := tok.SignedString(compsigMaterial.priv)
	if err != nil {
		t.Fatalf("unable to serialize assertion: %v", err)
	}
	return raw
}

func (compsigProfile) signCIBARequestObject(t testing.TB, claims map[string]any) string {
	t.Helper()

	tok := gojwt.NewWithClaims(jwk.SigningMethodMLDSA44Ed25519, gojwt.MapClaims(claims))
	tok.Header["typ"] = "JWT"
	raw, err := tok.SignedString(compsigMaterial.priv)
	if err != nil {
		t.Fatalf("unable to serialize request object: %v", err)
	}
	return raw
}

func (compsigProfile) dpopSigner() dpop.Prover {
	return dpop.DefaultProver(jwt.DPoPSigner(jwk.MLDSA44Ed25519, func(_ context.Context) (jwk.Key, error) {
		key, err := jwk.NewCompositeKey(compsigMaterial.priv)
		if err != nil {
			return nil, err
		}
		if err := key.Set(jwxjwk.KeyIDKey, "compsig-dpop-key"); err != nil {
			return nil, err
		}
		return key, nil
	}))
}

// registerConfidentialClient registers a confidential client with the given
// redirect URIs and grant types, sharing the harness signature profile's
// JWKS.
func (h *harness) registerConfidentialClient(t testing.TB, redirectURIs, grantTypes []string) *clientv1.Client {
	t.Helper()

	c := &clientv1.Client{
		ClientName:              "adversarial-test-client",
		ClientType:              clientv1.ClientType_CLIENT_TYPE_CONFIDENTIAL,
		GrantTypes:              grantTypes,
		ResponseTypes:           []string{oidc.ResponseTypeCode},
		ResponseModes:           []string{oidc.ResponseModeQueryJWT},
		RedirectUris:            redirectURIs,
		TokenEndpointAuthMethod: oidc.AuthMethodPrivateKeyJWT,
		Jwks:                    h.sig.clientJWKS(),
	}

	if _, err := h.clients.Register(context.Background(), c); err != nil {
		t.Fatalf("unable to register client: %v", err)
	}
	return c
}

// registerKiddedClient registers a confidential client whose fixture
// JWKS publishes its key under the given kid (a kid-addressed key set, the
// addressing scheme the strict kid routing enforces).
func (h *harness) registerKiddedClient(t testing.TB, redirectURIs []string, kid string) *clientv1.Client {
	t.Helper()

	// Parse the fixture key, stamp the kid, re-serialize the JWKS.
	key, err := jwxjwk.ParseKey(clientPrivateKey)
	if err != nil {
		t.Fatalf("unable to parse fixture key: %v", err)
	}
	if err := key.Set(jwxjwk.KeyIDKey, kid); err != nil {
		t.Fatalf("unable to set kid: %v", err)
	}
	kidded, err := json.Marshal(map[string]any{"keys": []any{key}})
	if err != nil {
		t.Fatalf("unable to serialize kidded JWKS: %v", err)
	}

	c := &clientv1.Client{
		ClientName:              "kidded-adversarial-test-client",
		ClientType:              clientv1.ClientType_CLIENT_TYPE_CONFIDENTIAL,
		GrantTypes:              nil,
		ResponseTypes:           []string{oidc.ResponseTypeCode},
		ResponseModes:           []string{oidc.ResponseModeQueryJWT},
		RedirectUris:            redirectURIs,
		TokenEndpointAuthMethod: oidc.AuthMethodPrivateKeyJWT,
		Jwks:                    kidded,
	}
	if _, err := h.clients.Register(context.Background(), c); err != nil {
		t.Fatalf("unable to register kidded client: %v", err)
	}
	return c
}

// registerDeviceDPoPClient registers a confidential client restricted to the
// device_code grant whose access tokens must be DPoP-bound (RFC 10027
// section 6.1.12 sender-constrained tokens).
func (h *harness) registerDeviceDPoPClient(t testing.TB) *clientv1.Client {
	t.Helper()

	c := &clientv1.Client{
		ClientName:              "dpop-device-test-client",
		ClientType:              clientv1.ClientType_CLIENT_TYPE_CONFIDENTIAL,
		GrantTypes:              []string{oidc.GrantTypeDeviceCode},
		ResponseTypes:           []string{oidc.ResponseTypeCode},
		TokenEndpointAuthMethod: oidc.AuthMethodPrivateKeyJWT,
		Jwks:                    h.sig.clientJWKS(),
		DpopBoundAccessTokens:   true,
	}

	if _, err := h.clients.Register(context.Background(), c); err != nil {
		t.Fatalf("unable to register DPoP device client: %v", err)
	}
	return c
}

// validAuthorizationRequest assembles an AuthorizationRequest satisfying every
// mandatory field of authorization.validate, using S256(verifier) as challenge.
func validAuthorizationRequest(clientID, verifier, redirectURI string) *flowv1.AuthorizationRequest {
	return &flowv1.AuthorizationRequest{
		Scope:               "openid offline_access profile",
		ResponseType:        oidc.ResponseTypeCode,
		ClientId:            clientID,
		RedirectUri:         redirectURI,
		State:               "af0ifjsldkjoijaoijoijaoidja3456789012",
		Nonce:               "n-0S6_WzA2Mj",
		Prompt:              new(oidc.PromptConsent),
		Audience:            "urn:example:cooperation-context",
		CodeChallenge:       s256Challenge(verifier),
		CodeChallengeMethod: oidc.CodeChallengeMethodSha256,
		// JARM is optional under the FAPI 2.0 default posture; this
		// request uses a JWT response mode.
		ResponseMode: new(oidc.ResponseModeQueryJWT),
	}
}

// s256Challenge computes the RFC 7636 S256 code challenge of a verifier.
func s256Challenge(verifier string) string {
	h := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// seedAuthorization registers the request through the PAR-style endpoint then
// drives the real Authorize flow, returning the emitted authorization code.
func (h *harness) seedAuthorization(t testing.TB, client *clientv1.Client, req *flowv1.AuthorizationRequest) string {
	t.Helper()

	ctx := context.Background()

	// Register the authorization request (PAR-style) with a well-formed
	// request_uri, as produced by generator.DefaultRequestURI.
	requestURI := "urn:solid:" + random.String(32)
	if _, err := h.authRequests.Register(ctx, h.issuer, requestURI, req); err != nil {
		t.Fatalf("unable to register authorization request: %v", err)
	}
	req.RequestUri = new(string)
	*req.RequestUri = requestURI

	// Authorize
	res, err := h.authz.Authorize(ctx, &flowv1.AuthorizeRequest{
		Issuer:  h.issuer,
		Client:  client,
		Subject: "user-1",
		Request: req,
	})
	if err != nil {
		t.Fatalf("unable to authorize: %v", err)
	}
	if res.Error != nil {
		t.Fatalf("authorization failed: %s", res.Error.Error)
	}
	if res.Code == "" {
		t.Fatal("authorization response has no code")
	}
	return res.Code
}

// authenticate runs the private_key_jwt client authentication at the given
// receiving endpoint (draft-ietf-oauth-security-topics-update-03 section
// 2.1.2.2: the assertion audience must match the endpoint that actually
// received it, or the AS issuer identifier).
func (h *harness) authenticate(t testing.TB, endpoint, assertion string) (*clientv1.AuthenticateResponse, error) {
	t.Helper()

	assertionType := oidc.AssertionTypeJWTBearer
	return h.clientAuth.Authenticate(context.Background(), &clientv1.AuthenticateRequest{
		ClientAssertionType: &assertionType,
		ClientAssertion:     &assertion,
		Endpoint:            &endpoint,
	})
}

// codeGrantRequest builds a TokenRequest for the authorization_code grant.
func codeGrantRequest(issuer, clientID, code, verifier, redirectURI string) *flowv1.TokenRequest {
	return &flowv1.TokenRequest{
		Issuer:    issuer,
		GrantType: oidc.GrantTypeAuthorizationCode,
		Client:    &clientv1.Client{ClientId: clientID},
		Grant: &flowv1.TokenRequest_AuthorizationCode{
			AuthorizationCode: &flowv1.GrantAuthorizationCode{
				Code:         code,
				CodeVerifier: verifier,
				RedirectUri:  redirectURI,
			},
		},
		// DPoP enforcement: code redemption always presents a confirmation
		// (RFC 9449 section 10).
		TokenConfirmation: &tokenv1.TokenConfirmation{Jkt: integrationDPoPJkt},
	}
}

// integrationDPoPJkt is the fixture DPoP key thumbprint used by harness
// redemptions: a syntactically valid 43-char base64url value.
const integrationDPoPJkt = "0ZCat6lh5RWAddz9W0j43PFtzl6Ph2K54NfLxQXT2M8"

// refreshGrantRequest builds a TokenRequest for the refresh_token grant.
func refreshGrantRequest(issuer, clientID, refreshToken string) *flowv1.TokenRequest {
	return &flowv1.TokenRequest{
		Issuer:    issuer,
		GrantType: oidc.GrantTypeRefreshToken,
		Client:    &clientv1.Client{ClientId: clientID},
		Grant: &flowv1.TokenRequest_RefreshToken{
			RefreshToken: &flowv1.GrantRefreshToken{
				RefreshToken: refreshToken,
			},
		},
		// RFC 9449 section 8 key continuity: a DPoP-bound refresh token
		// (code-flow minted, always jkt-bound in this harness) is refreshed
		// under the same key that redeemed the code.
		TokenConfirmation: &tokenv1.TokenConfirmation{Jkt: integrationDPoPJkt},
	}
}

// clientCredentialsRequest builds a TokenRequest for the
// client_credentials grant with an audience parameter.
func clientCredentialsRequest(issuer, clientID, audience string) *flowv1.TokenRequest {
	return &flowv1.TokenRequest{
		Issuer:    issuer,
		GrantType: oidc.GrantTypeClientCredentials,
		Client:    &clientv1.Client{ClientId: clientID},
		Audience:  &audience,
		Grant:     &flowv1.TokenRequest_ClientCredentials{ClientCredentials: &flowv1.GrantClientCredentials{}},
	}
}

// -----------------------------------------------------------------------------

// privateJWTClaims mirrors server/clientauthentication.privateJWTClaims.
type privateJWTClaims struct {
	JTI       string `json:"jti"`
	Subject   string `json:"sub"`
	Issuer    string `json:"iss"`
	Audience  string `json:"aud"`
	Expires   uint64 `json:"exp"`
	IssuedAt  uint64 `json:"iat"`
	NotBefore uint64 `json:"nbf,omitempty"`
}

// generateClientAssertion signs a private_key_jwt client assertion with the
// shared ES256 fixture key.
func generateClientAssertion(t testing.TB, claims *privateJWTClaims) string {
	t.Helper()

	return es256Profile{}.signAssertion(t, claims)
}

// generateCompositeClientAssertion signs a private_key_jwt client assertion
// with the composite benchmark key.
func generateCompositeClientAssertion(t testing.TB, claims *privateJWTClaims) string {
	t.Helper()

	return compsigProfile{}.signAssertion(t, claims)
}

// validClientAssertion mints a well-formed assertion for the given client id,
// with aud bound to the AS issuer identifier
// (draft-ietf-oauth-security-topics-update-03 section 2.1.2.1).
func validClientAssertion(t testing.TB, clientID string) string {
	t.Helper()

	return es256Profile{}.signAssertion(t, validAssertionClaims(clientID))
}

// validAssertionClaims assembles the well-formed private_key_jwt claim set
// for the given client id, with aud bound to the AS issuer identifier
// (draft-ietf-oauth-security-topics-update-03 section 2.1.2.1).
func validAssertionClaims(clientID string) *privateJWTClaims {
	now := uint64(time.Now().Unix())
	return &privateJWTClaims{
		JTI:       random.String(16),
		Subject:   clientID,
		Issuer:    clientID,
		Audience:  testIssuer,
		Expires:   now + 300,
		IssuedAt:  now,
		NotBefore: now,
	}
}

// validCompositeClientAssertion mints a well-formed composite assertion for
// the given client id.
func validCompositeClientAssertion(t testing.TB, clientID string) string {
	t.Helper()

	return compsigProfile{}.signAssertion(t, validAssertionClaims(clientID))
}

// authenticateClient resolves a full client through private_key_jwt auth.
func (h *harness) authenticateClient(t testing.TB, clientID string) *clientv1.Client {
	t.Helper()

	res, err := h.authenticate(t, testTokenEndpoint, h.validClientAssertionFor(t, clientID))
	require.NoError(t, err, "client authentication must succeed with valid assertion")
	require.NotNil(t, res, "authentication response must not be nil")
	require.NotNil(t, res.Client, "authenticated client must not be nil")
	return res.Client
}

// validClientAssertionFor mints a well-formed assertion with the harness
// signature profile.
func (h *harness) validClientAssertionFor(t testing.TB, clientID string) string {
	t.Helper()

	return h.sig.signAssertion(t, validAssertionClaims(clientID))
}

// redeemCode authenticates the client then redeems the code at the token
// service, returning the token response.
func (h *harness) redeemCode(t testing.TB, clientID, code, verifier, redirectURI string) (*flowv1.TokenResponse, error) {
	t.Helper()

	h.authenticateClient(t, clientID)
	return h.tokenz.Token(context.Background(), codeGrantRequest(h.issuer, clientID, code, verifier, redirectURI))
}

// refresh authenticates the client then exercises the refresh grant.
func (h *harness) refresh(t testing.TB, clientID, refreshToken string) (*flowv1.TokenResponse, error) {
	t.Helper()

	h.authenticateClient(t, clientID)
	return h.tokenz.Token(context.Background(), refreshGrantRequest(h.issuer, clientID, refreshToken))
}

// newPKCEPair returns a fresh verifier and its S256 challenge.
func newPKCEPair(t testing.TB) (verifier, challenge string) {
	t.Helper()

	v, c, err := pkce.CodeVerifier()
	if err != nil {
		t.Fatalf("unable to generate PKCE verifier: %v", err)
	}
	return v, c
}

func buildDPoPProver(t testing.TB) dpop.Prover {
	t.Helper()
	return es256Profile{}.dpopSigner()
}

func buildDPoPVerifier(t testing.TB) dpop.Verifier {
	t.Helper()

	proofs := inmemory.DPoPProofs()
	cleanupStores(t, proofs)

	// RFC 9449 section 4.2: DPoP proofs are self-asserted — verified
	// against the public key embedded in the proof's own jwk header, not
	// against any server-side key set. The ES256 allowlist matches the
	// harness signature profile.
	return dpop.DefaultVerifier(proofs, jwt.EmbeddedKeyVerifier([]string{"ES256"}))
}

// -----------------------------------------------------------------------------

// startDeviceAuthorization drives the device authorization service and returns
// the device_code / user_code pair (RFC 8628 section 3.2).
func (h *harness) startDeviceAuthorization(t testing.TB, client *clientv1.Client, scopes []string) (deviceCode, userCode string) {
	t.Helper()

	scope := strings.Join(scopes, " ")
	res, err := h.devicez.Authorize(context.Background(), &flowv1.DeviceAuthorizationRequest{
		Issuer:   h.issuer,
		ClientId: client.ClientId,
		Scope:    &scope,
	})
	if err != nil {
		t.Fatalf("unable to start device authorization: %v", err)
	}
	if res.Error != nil {
		t.Fatalf("device authorization failed: %s", res.Error.Error)
	}
	return res.DeviceCode, res.UserCode
}

// approveDevice validates the user code, completing the end-user interaction
// step of the device flow (RFC 8628 section 3.3).
func (h *harness) approveDevice(t testing.TB, userCode, subject string) {
	t.Helper()

	res, err := h.devicez.Validate(context.Background(), &flowv1.DeviceCodeValidationRequest{
		Issuer:   h.issuer,
		UserCode: userCode,
		Subject:  subject,
	})
	if err != nil {
		t.Fatalf("unable to approve device authorization: %v", err)
	}
	if res.Error != nil {
		t.Fatalf("device approval failed: %s", res.Error.Error)
	}
}

// deviceTokenRequest builds a TokenRequest for the device_code grant.
func deviceTokenRequest(issuer, clientID, deviceCode string) *flowv1.TokenRequest {
	return &flowv1.TokenRequest{
		Issuer:    issuer,
		GrantType: oidc.GrantTypeDeviceCode,
		Client:    &clientv1.Client{ClientId: clientID},
		Grant: &flowv1.TokenRequest_DeviceCode{
			DeviceCode: &flowv1.GrantDeviceCode{
				DeviceCode: deviceCode,
				ClientId:   clientID,
			},
		},
	}
}

// pollDeviceToken authenticates the client then polls the token endpoint with
// the device_code grant.
func (h *harness) pollDeviceToken(t testing.TB, clientID, deviceCode string) (*flowv1.TokenResponse, error) {
	t.Helper()

	h.authenticateClient(t, clientID)
	return h.tokenz.Token(context.Background(), deviceTokenRequest(h.issuer, clientID, deviceCode))
}

// pollDeviceTokenWithConfirmation polls the device_code grant carrying an
// explicit token confirmation (DPoP proof thumbprint).
func (h *harness) pollDeviceTokenWithConfirmation(t testing.TB, clientID, deviceCode string, cnf *tokenv1.TokenConfirmation) (*flowv1.TokenResponse, error) {
	t.Helper()

	req := deviceTokenRequest(h.issuer, clientID, deviceCode)
	req.TokenConfirmation = cnf
	h.authenticateClient(t, clientID)
	return h.tokenz.Token(context.Background(), req)
}

// startBackchannelAuth drives the backchannel authentication service and
// returns the auth_req_id (OpenID CIBA Core 1.0 section 7).
func (h *harness) startBackchannelAuth(t testing.TB, client *clientv1.Client, opts ...func(*flowv1.BackchannelAuthenticationRequest)) string {
	t.Helper()

	req := &flowv1.BackchannelAuthenticationRequest{
		Issuer:         h.issuer,
		ClientId:       client.ClientId,
		Scope:          new("openid profile"),
		LoginHint:      new("hello"),
		BindingMessage: new("W4SCT"),
	}
	for _, opt := range opts {
		opt(req)
	}
	res, err := h.backchannelz.Authorize(context.Background(), req)
	if err != nil {
		t.Fatalf("unable to start backchannel authentication: %v", err)
	}
	if res.Error != nil {
		t.Fatalf("backchannel authentication failed: %s", res.Error.Error)
	}
	return res.AuthReqId
}

// approveBackchannel validates the auth_req_id, completing the end-user
// approval on the authentication device (CIBA section 8).
func (h *harness) approveBackchannel(t testing.TB, authReqID, subject string) {
	t.Helper()

	res, err := h.backchannelz.Validate(context.Background(), &flowv1.BackchannelAuthenticationValidationRequest{
		Issuer:    h.issuer,
		AuthReqId: authReqID,
		Subject:   subject,
	})
	if err != nil {
		t.Fatalf("unable to approve backchannel authentication: %v", err)
	}
	if res.Error != nil {
		t.Fatalf("backchannel approval failed: %s", res.Error.Error)
	}
}

// denyBackchannel refuses the auth_req_id on the authentication device
// (CIBA section 11: access_denied).
func (h *harness) denyBackchannel(t testing.TB, authReqID, subject string) {
	t.Helper()

	res, err := h.backchannelz.Deny(context.Background(), &flowv1.BackchannelAuthenticationValidationRequest{
		Issuer:    h.issuer,
		AuthReqId: authReqID,
		Subject:   subject,
	})
	if err != nil {
		t.Fatalf("unable to deny backchannel authentication: %v", err)
	}
	if res.Error != nil {
		t.Fatalf("backchannel denial failed: %s", res.Error.Error)
	}
}

// cibaTokenRequest builds a TokenRequest for the CIBA grant
// (CIBA section 10.1).
func cibaTokenRequest(issuer, clientID, authReqID string) *flowv1.TokenRequest {
	return &flowv1.TokenRequest{
		Issuer:    issuer,
		GrantType: oidc.GrantTypeCIBA,
		Client:    &clientv1.Client{ClientId: clientID},
		Grant: &flowv1.TokenRequest_Ciba{
			Ciba: &flowv1.GrantCIBA{
				AuthReqId: authReqID,
				ClientId:  clientID,
			},
		},
	}
}

// pollCIBAToken authenticates the client then polls the token endpoint with
// the CIBA grant.
func (h *harness) pollCIBAToken(t testing.TB, clientID, authReqID string) (*flowv1.TokenResponse, error) {
	t.Helper()

	h.authenticateClient(t, clientID)
	return h.tokenz.Token(context.Background(), cibaTokenRequest(h.issuer, clientID, authReqID))
}

// pollCIBATokenWithConfirmation polls the CIBA grant carrying an explicit
// token confirmation (DPoP proof thumbprint, RFC 9449 section 10).
func (h *harness) pollCIBATokenWithConfirmation(t testing.TB, clientID, authReqID string, cnf *tokenv1.TokenConfirmation) (*flowv1.TokenResponse, error) {
	t.Helper()

	req := cibaTokenRequest(h.issuer, clientID, authReqID)
	req.TokenConfirmation = cnf
	h.authenticateClient(t, clientID)
	return h.tokenz.Token(context.Background(), req)
}

// signedCIBARequestObject signs a CIBA request object claim set with the
// client fixture ES256 key (CIBA section 7.1.1).
func signedCIBARequestObject(t testing.TB, claims map[string]any) string {
	t.Helper()

	privateKey, err := jwxjwk.ParseKey(clientPrivateKey)
	if err != nil {
		t.Fatalf("unable to decode client private key: %v", err)
	}
	var rawKey any
	if err := jwxjwk.Export(privateKey, &rawKey); err != nil {
		t.Fatalf("unable to materialize client private key: %v", err)
	}

	tok := gojwt.NewWithClaims(gojwt.SigningMethodES256, gojwt.MapClaims(claims))
	tok.Header["typ"] = "JWT"
	raw, err := tok.SignedString(rawKey)
	if err != nil {
		t.Fatalf("unable to serialize request object: %v", err)
	}
	return raw
}

// otherClientKey is a distinct ES256 P-256 fixture used to forge CIBA
// request-object signatures in adversarial tests.
var otherClientKey = func() jwk.Key {
	pk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	key, err := jwxjwk.Import(pk)
	if err != nil {
		panic(err)
	}
	if err := key.Set(jwxjwk.AlgorithmKey, "ES256"); err != nil {
		panic(err)
	}
	return key
}()

// forgedCIBARequestObject signs the claims with a key NOT registered to the
// client (adversarial signature test).
func forgedCIBARequestObject(t testing.TB, claims map[string]any) string {
	t.Helper()

	var rawKey any
	if err := jwxjwk.Export(otherClientKey, &rawKey); err != nil {
		t.Fatalf("unable to materialize forged signing key: %v", err)
	}
	tok := gojwt.NewWithClaims(gojwt.SigningMethodES256, gojwt.MapClaims(claims))
	tok.Header["typ"] = "JWT"
	raw, err := tok.SignedString(rawKey)
	if err != nil {
		t.Fatalf("unable to serialize request object: %v", err)
	}
	return raw
}

// revoke authenticates the client then exercises the revocation endpoint.
func (h *harness) revoke(t testing.TB, clientID, tokenValue string) (*tokenv1.RevokeResponse, error) {
	t.Helper()

	h.authenticateClient(t, clientID)
	return h.tokenz.Revoke(context.Background(), &tokenv1.RevokeRequest{
		Issuer: h.issuer,
		Client: &clientv1.Client{ClientId: clientID},
		Token:  tokenValue,
	})
}

// introspect authenticates the client then exercises the introspection
// endpoint.
func (h *harness) introspect(t testing.TB, clientID, tokenValue string) (*tokenv1.IntrospectResponse, error) {
	t.Helper()

	h.authenticateClient(t, clientID)
	return h.tokenz.Introspect(context.Background(), &tokenv1.IntrospectRequest{
		Issuer: h.issuer,
		Client: &clientv1.Client{ClientId: clientID},
		Token:  tokenValue,
	})
}

// asSigningKey is the ES384 P-384 fixture used to sign JAR request objects
// in the integration tests; the authorization server verifies them with the
// matching public key.
var asSigningKey = func() jwk.Key {
	pk, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		panic(err)
	}
	key, err := jwxjwk.Import(pk)
	if err != nil {
		panic(err)
	}
	if err := key.Set(jwxjwk.KeyIDKey, "as-jar-key"); err != nil {
		panic(err)
	}
	if err := key.Set(jwxjwk.AlgorithmKey, "ES384"); err != nil {
		panic(err)
	}
	return key
}()

// jarVerifier assembles the JAR request-object verifier: ES384 signatures
// checked against the fixture AS signing key.
func jarVerifier() sdktoken.Verifier {
	pub, err := jwxjwk.PublicKeyOf(asSigningKey)
	if err != nil {
		panic(err)
	}
	set := jwxjwk.NewSet()
	if err := set.AddKey(pub); err != nil {
		panic(err)
	}
	return jwt.DefaultVerifier(func(_ context.Context) (jwk.Set, error) {
		return set, nil
	}, []string{"ES384"})
}

// jarDecoder builds the JAR request-object decoder bound to the test issuer.
func jarDecoder() jwsreq.AuthorizationDecoder {
	return jwsreq.AuthorizationRequestDecoder(jarVerifier(), testIssuer)
}

// signedRequestObject signs an arbitrary claim set with the AS fixture key as
// a JAR request object.
func signedRequestObject(t testing.TB, claims map[string]any) string {
	t.Helper()

	var rawKey any
	if err := jwxjwk.Export(asSigningKey, &rawKey); err != nil {
		t.Fatalf("unable to materialize AS signing key: %v", err)
	}

	tok := gojwt.NewWithClaims(gojwt.SigningMethodES384, gojwt.MapClaims(claims))
	// RFC 9101 section 5: the request object typ is 'oauth-authz-req+jwt'.
	tok.Header["typ"] = "oauth-authz-req+jwt"
	raw, err := tok.SignedString(rawKey)
	if err != nil {
		t.Fatalf("unable to serialize request object: %v", err)
	}
	return raw
}
