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

package integration

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"maps"
	"strings"
	"testing"

	jwxjwk "github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	flowv1 "zntr.io/solid/api/oidc/flow/v1"
	tokenv1 "zntr.io/solid/api/oidc/token/v1"
	"zntr.io/solid/oidc"
	"zntr.io/solid/sdk/authzdetails"
	"zntr.io/solid/sdk/generator"
	mech "zntr.io/solid/sdk/hpke"
	"zntr.io/solid/sdk/jwk"
	sdktoken "zntr.io/solid/sdk/token"
	"zntr.io/solid/sdk/token/hpke"
	"zntr.io/solid/sdk/token/jwt"
	"zntr.io/solid/server/clientauthentication"
	"zntr.io/solid/server/services/authorization"
	"zntr.io/solid/server/services/backchannel"
	"zntr.io/solid/server/services/device"
	"zntr.io/solid/server/storage/inmemory"
)

// PQ/PQ-T HPKE coverage (draft-ietf-jose-hpke-pq-pqt): the token service
// issues access and refresh tokens encrypted under post-quantum suites —
// a PQ/T hybrid (HPKE-8, Integrated) and a pure ML-KEM suite (HPKE-12-KE,
// Key Encryption) — with AKP JWK recipient keys carrying the raw KEM key
// material (draft section 5). The adversarial cases mirror the classical
// HPKE harness attacks on the PQ format.

// hpkePQSuite is one adversarial suite configuration.
type hpkePQSuite struct {
	name string
	alg  string
	ke   bool
}

// hpkePQSuites are the two adversarial suite configurations: a PQ/T
// hybrid (Integrated) and a pure PQ suite (Key Encryption).
var hpkePQSuites = []hpkePQSuite{
	{name: "HPKE-8", alg: hpke.HPKE8, ke: false},
	{name: "HPKE-12-KE", alg: hpke.HPKE12KE, ke: true},
}

// hpkePQHarness is the harness variant whose access and refresh token
// generators emit PQ/PQ-T HPKE-encrypted JWTs (draft-ietf-jose-hpke-pq-pqt),
// mirroring the reference example assembly with a post-quantum suite.
type hpkePQHarness struct {
	harness

	// signingPrivateKey is the AS signing key (ES256) backing the inner
	// JWS of the encrypted tokens.
	signingPrivateKey jwk.Key
	// signingSet holds the AS signing public key.
	signingSet jwk.Set
	// encryptionPrivateKey is the AS PQ recipient key (AKP JWK).
	encryptionPrivateKey jwk.Key
	// encryptionSet holds the AS PQ decryption key set.
	encryptionSet jwk.Set
}

// newHPKEPQHarness builds a service stack whose token service issues
// PQ/PQ-T HPKE-encrypted JWT access and refresh tokens for the given suite.
func newHPKEPQHarness(t testing.TB, alg string) *hpkePQHarness {
	t.Helper()

	// Resolve the suite and generate its recipient key: raw KEM key
	// material carried as an AKP JWK (draft section 5).
	s, err := mech.LookupLabel(alg)
	require.NoError(t, err, "suite %s must resolve", alg)
	kemPriv, err := s.KEM.GenerateKey()
	require.NoError(t, err, "unable to generate PQ encryption key")
	privBytes, err := kemPriv.Bytes()
	require.NoError(t, err, "unable to serialize PQ encryption key")
	encryptionPrivateKey, err := jwk.NewHPKEKey(s.Label, kemPriv.PublicKey().Bytes(), privBytes)
	require.NoError(t, err, "unable to build PQ encryption JWK")
	require.NoError(t, encryptionPrivateKey.Set(jwk.KeyIDKey, "hpke-pq-as-encryption-key"))
	require.NoError(t, encryptionPrivateKey.Set(jwk.KeyUsageKey, "enc"))
	encryptionSet := jwk.NewSet()
	require.NoError(t, encryptionSet.AddKey(encryptionPrivateKey))

	// AS signing key (ES256, P-256).
	signEC, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err, "unable to generate AS signing key")
	signingPrivateKey, err := jwxjwk.Import(signEC)
	require.NoError(t, err, "unable to import AS signing key")
	require.NoError(t, signingPrivateKey.Set(jwk.KeyIDKey, "hpke-pq-as-signing-key"))
	signingPub, err := signingPrivateKey.PublicKey()
	require.NoError(t, err, "unable to derive AS signing public key")
	signingSet := jwk.NewSet()
	require.NoError(t, signingSet.AddKey(signingPub))

	keyProvider := func(context.Context) (jwk.Key, error) {
		return signingPrivateKey, nil
	}
	encKeyProvider := func(context.Context) (jwk.Key, error) {
		return encryptionPrivateKey, nil
	}

	// Token generators: sign-then-encrypt JWTs, the encrypter chosen by
	// the suite operating mode.
	newEncrypter := func() sdktoken.Encrypter {
		if s.KeyEncryption {
			return hpke.KeyEncryptionEncrypter(alg, hpke.EncA256GCM, encKeyProvider)
		}
		return hpke.Encrypter(alg, encKeyProvider)
	}
	atSerializer := sdktoken.Encryption(jwt.AccessTokenSigner("ES256", keyProvider), newEncrypter())
	rtSerializer := sdktoken.Encryption(jwt.RefreshTokenSigner("ES256", keyProvider), newEncrypter())
	accessTokens := sdktoken.AccessToken(atSerializer)
	refreshTokens := sdktoken.RefreshToken(rtSerializer)

	// Storage
	storageKey := []byte("hpke-pq-integration-storage-key-01")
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

	// Services
	authz := authorization.New(clients, authRequests, authSessions, generator.DefaultAuthorizationCode(), generator.DefaultRequestURI(),
		authzdetails.NewStaticValidator(map[string]struct{}{"payment_initiation": {}}))
	tokenz := newAllGrantsService(t, fullDeps(accessTokens, refreshTokens, clients, authSessions, deviceSessions, backchannelSessions, tokens, resources))
	backchannelz := backchannel.New(clients, backchannelSessions, generator.DefaultAuthReqID(), backchannel.LoginHintResolver(), authzdetails.NewStaticValidator(map[string]struct{}{"payment_initiation": {}}), []string{"ES256"})
	devicez := device.New(clients, deviceSessions, generator.DefaultDeviceCode(), generator.DefaultDeviceUserCode(), userCodeAttempts, authzdetails.NewStaticValidator(map[string]struct{}{"payment_initiation": {}}))
	clientAuth := clientauthentication.PrivateKeyJWT(clients, proofs, testIssuer, []string{"ES256"})

	return &hpkePQHarness{
		issuer:               testIssuer,
		clients:              clients,
		tokens:               tokens,
		resources:            resources,
		proofs:               proofs,
		authRequests:         authRequests,
		authSessions:         authSessions,
		deviceSessions:       deviceSessions,
		backchannelSessions:  backchannelSessions,
		userCodeAttempts:     userCodeAttempts,
		authz:                authz,
		tokenz:               tokenz,
		devicez:              devicez,
		backchannelz:         backchannelz,
		clientAuth:           clientAuth,
		sig:                  es256Profile{},
		signingPrivateKey:    signingPrivateKey,
		signingSet:           signingSet,
		encryptionPrivateKey: encryptionPrivateKey,
		encryptionSet:        encryptionSet,
	}
}

// hpkePQVerifier assembles the AS-side decrypting verifier: PQ HPKE outer
// JWE, ES256 inner JWT.
func (h *hpkePQHarness) hpkePQVerifier() sdktoken.Verifier {
	return hpke.Verifier(func(context.Context) (jwk.Set, error) {
		return h.encryptionSet, nil
	}, jwt.DefaultVerifier(func(context.Context) (jwk.Set, error) {
		return h.signingSet, nil
	}, []string{"ES256"}))
}

// isPQJWE asserts the raw token is a 5-segment JWE carrying the PQ suite
// alg, with the mode-appropriate header members: Integrated carries no
// enc; Key Encryption carries enc=A256GCM and the ek member.
func isPQJWE(t *testing.T, raw, alg string, keyEncryption bool) {
	t.Helper()

	parts := strings.Split(raw, ".")
	require.Len(t, parts, 5, "HPKE-encrypted token must be a 5-segment JWE")

	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	require.NoError(t, err, "JWE header must be valid base64url")
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
		Enc string `json:"enc"`
		Ek  string `json:"ek"`
	}
	require.NoError(t, json.Unmarshal(headerJSON, &header), "JWE header must be JSON")
	assert.Equal(t, alg, header.Alg, "JWE alg must be the PQ suite")
	if keyEncryption {
		assert.Equal(t, hpke.EncA256GCM, header.Enc, "Key Encryption JWE must carry enc=A256GCM")
		assert.NotEmpty(t, header.Ek, "Key Encryption JWE must carry the ek member")
	} else {
		assert.Empty(t, header.Enc, "Integrated Encryption JWE must not carry an enc member")
	}
	assert.NotEmpty(t, header.Kid, "JWE header carries the encryption key id")
}

// codeGrantPQ drives a full authorization code grant (PAR-style seed,
// authorize, PKCE redemption) and returns the token response.
func (h *hpkePQHarness) codeGrantPQ(t *testing.T) (*flowv1.TokenResponse, string) {
	t.Helper()

	client := h.registerConfidentialClient(t, []string{testRedirectURI}, []string{oidc.GrantTypeAuthorizationCode, oidc.GrantTypeRefreshToken})
	verifier, challenge := newPKCEPair(t)
	_ = challenge

	req := validAuthorizationRequest(client.ClientId, verifier, testRedirectURI)
	code := h.seedAuthorization(t, client, req)

	res, err := h.redeemCode(t, client.ClientId, code, verifier, testRedirectURI)
	require.NoError(t, err, "authorization code grant must succeed")
	require.NotNil(t, res, "token response must not be nil")

	return res, client.ClientId
}

// TestHPKEPQAccessTokenRoundTrip issues an access token through the full
// code grant with a PQ/PQ-T suite (draft-ietf-jose-hpke-pq-pqt section 5;
// RFC 9180 Base mode) and verifies the encrypted JWT decrypts and the inner
// JWS verifies with the expected claims.
func TestHPKEPQAccessTokenRoundTrip(t *testing.T) {
	for _, suite := range hpkePQSuites {
		t.Run(suite.name, func(t *testing.T) {
			h := newHPKEPQHarness(t, suite.alg)

			res, clientID := h.codeGrantPQ(t)
			require.NotEmpty(t, res.AccessToken.Value, "token response must carry an access token")
			isPQJWE(t, res.AccessToken.Value, suite.alg, suite.ke)

			// Decrypt + inner-verify + extract claims.
			verifier := h.hpkePQVerifier()
			claims := struct {
				Iss      string `json:"iss"`
				Sub      string `json:"sub"`
				ClientID string `json:"client_id"`
				JTI      string `json:"jti"`
			}{}
			require.NoError(t, verifier.Claims(context.Background(), res.AccessToken.Value, &claims), "PQ-encrypted access token must decrypt and verify")

			assert.Equal(t, testIssuer, claims.Iss, "issuer claim must match the AS issuer")
			assert.Equal(t, clientID, claims.ClientID, "client_id claim must match the authenticated client")
			assert.NotEmpty(t, claims.Sub, "subject claim must be present")
			assert.NotEmpty(t, claims.JTI, "jti claim must be present")
		})
	}
}

// TestHPKEPQRefreshGrantSurvivesEncryption redeems a code, refreshes with
// the encrypted refresh token, and asserts the new access token is also a
// PQ JWE — proving the value-indexed storage path survives the PQ format.
// The refresh token is reusable (FAPI 2.0 section 5.3.2.1(9)): the response
// carries no rotated refresh token.
func TestHPKEPQRefreshGrantSurvivesEncryption(t *testing.T) {
	for _, suite := range hpkePQSuites {
		t.Run(suite.name, func(t *testing.T) {
			h := newHPKEPQHarness(t, suite.alg)

			res, clientID := h.codeGrantPQ(t)
			require.NotEmpty(t, res.RefreshToken.Value, "token response must carry a refresh token")
			isPQJWE(t, res.RefreshToken.Value, suite.alg, suite.ke)

			// Refresh grant with the encrypted refresh token. The refresh
			// token is reusable (FAPI 2.0 section 5.3.2.1(9)): the response
			// carries the access token only, no rotated refresh token.
			refreshed, err := h.refresh(t, clientID, res.RefreshToken.Value)
			require.NoError(t, err, "refresh grant must succeed with the encrypted refresh token")
			require.NotNil(t, refreshed, "refresh response must not be nil")
			require.NotEmpty(t, refreshed.AccessToken.Value, "refresh response must carry a new access token")
			require.Nil(t, refreshed.RefreshToken, "the refresh response must not carry a refresh token")

			// New tokens are PQ JWEs too, and decrypt+verify.
			isPQJWE(t, refreshed.AccessToken.Value, suite.alg, suite.ke)
			verifier := h.hpkePQVerifier()
			claims := struct {
				Iss      string `json:"iss"`
				ClientID string `json:"client_id"`
			}{}
			require.NoError(t, verifier.Claims(context.Background(), refreshed.AccessToken.Value, &claims), "refreshed access token must decrypt and verify")
			assert.Equal(t, clientID, claims.ClientID, "refreshed token client_id must match")
		})
	}
}

// TestHPKEPQIntrospectionOfEncryptedToken introspects the PQ-encrypted
// access token: the value-indexed storage path must resolve it as active
// with the correct client (RFC 7662).
func TestHPKEPQIntrospectionOfEncryptedToken(t *testing.T) {
	for _, suite := range hpkePQSuites {
		t.Run(suite.name, func(t *testing.T) {
			h := newHPKEPQHarness(t, suite.alg)

			res, clientID := h.codeGrantPQ(t)

			introspected, err := h.introspect(t, clientID, res.AccessToken.Value)
			require.NoError(t, err, "introspection of the PQ-encrypted access token must succeed")
			require.NotNil(t, introspected, "introspection response must not be nil")
			assert.Equal(t, tokenv1.TokenStatus_TOKEN_STATUS_ACTIVE, introspected.Token.Status, "PQ-encrypted access token must introspect as active")
			assert.Equal(t, clientID, introspected.Token.Metadata.ClientId, "introspected client_id must match")
		})
	}
}

// TestHPKEPQTamperedCiphertextRejected plays the RFC 9700 A5 token attacker
// on a PQ token: flip one ciphertext character; the decrypting verifier must
// reject it (AEAD tag failure).
func TestHPKEPQTamperedCiphertextRejected(t *testing.T) {
	for _, suite := range hpkePQSuites {
		t.Run(suite.name, func(t *testing.T) {
			h := newHPKEPQHarness(t, suite.alg)

			res, _ := h.codeGrantPQ(t)

			parts := strings.Split(res.AccessToken.Value, ".")
			ct := []byte(parts[3])
			ct[len(ct)-1] ^= 1
			parts[3] = string(ct)
			tampered := strings.Join(parts, ".")

			verifier := h.hpkePQVerifier()
			require.Error(t, verifier.Verify(tampered), "tampered PQ access token must be rejected")

			var claims map[string]any
			require.Error(t, verifier.Claims(context.Background(), tampered, &claims), "tampered token must not yield claims")
		})
	}
}

// TestHPKEPQAlgSwapRejected plays the RFC 8725 section 3.4 algorithm
// substitution on a PQ token: rewrite the JWE alg header to a foreign suite,
// keep the ciphertext; the header is AEAD-bound (Integrated) and
// Recipient_structure-bound (Key Encryption), the swap must fail.
func TestHPKEPQAlgSwapRejected(t *testing.T) {
	// The swap targets: the Integrated suite is substituted by the
	// classical HPKE-0; the Key Encryption suite by the pure-PQ suite of
	// the same mode (a foreign KEM — the Recipient_structure alg binding
	// and the KEM key-size binding both reject it).
	for _, suite := range []struct {
		name    string
		alg     string
		swapped string
		ke      bool
	}{
		{name: "HPKE-8", alg: hpke.HPKE8, swapped: hpke.HPKE0, ke: false},
		{name: "HPKE-12-KE", alg: hpke.HPKE12KE, swapped: hpke.HPKE13KE, ke: true},
	} {
		t.Run(suite.name, func(t *testing.T) {
			h := newHPKEPQHarness(t, suite.alg)

			res, _ := h.codeGrantPQ(t)

			parts := strings.Split(res.AccessToken.Value, ".")
			headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
			require.NoError(t, err, "JWE header must decode")

			swapped := strings.Replace(string(headerJSON), `"alg":"`+suite.alg+`"`, `"alg":"`+suite.swapped+`"`, 1)
			require.NotEqual(t, string(headerJSON), swapped, "alg substitution must apply")
			parts[0] = base64.RawURLEncoding.EncodeToString([]byte(swapped))
			tampered := strings.Join(parts, ".")

			verifier := h.hpkePQVerifier()
			require.Error(t, verifier.Verify(tampered), "alg-swapped PQ token must be rejected")
		})
	}
}

// TestHPKEPQWrongKeyRejected decrypts a PQ token under a foreign PQ key of
// the same suite: the encapsulation must not open (draft section 5 key
// dedication; RFC 9700 A5).
func TestHPKEPQWrongKeyRejected(t *testing.T) {
	for _, suite := range hpkePQSuites {
		t.Run(suite.name, func(t *testing.T) {
			h := newHPKEPQHarness(t, suite.alg)

			res, _ := h.codeGrantPQ(t)

			// A second key of the same suite, carrying the same kid: the
			// verifier resolves it and the decapsulation must fail.
			s, err := mech.LookupLabel(suite.alg)
			require.NoError(t, err)
			kemPriv, err := s.KEM.GenerateKey()
			require.NoError(t, err)
			privBytes, err := kemPriv.Bytes()
			require.NoError(t, err)
			otherKey, err := jwk.NewHPKEKey(s.Label, kemPriv.PublicKey().Bytes(), privBytes)
			require.NoError(t, err)
			require.NoError(t, otherKey.Set(jwk.KeyIDKey, "hpke-pq-as-encryption-key"))
			require.NoError(t, otherKey.Set(jwk.KeyUsageKey, "enc"))
			otherSet := jwk.NewSet()
			require.NoError(t, otherSet.AddKey(otherKey))

			foreignVerifier := hpke.Verifier(func(context.Context) (jwk.Set, error) {
				return otherSet, nil
			}, jwt.DefaultVerifier(func(context.Context) (jwk.Set, error) {
				return h.signingSet, nil
			}, []string{"ES256"}))
			require.Error(t, foreignVerifier.Verify(res.AccessToken.Value), "decryption under a foreign PQ key must fail")
		})
	}
}

// TestHPKEPQKeyConfusionRejected asserts the component-level key/suite
// bindings (draft section 5 key dedication): an EC JWK cannot serve a PQ
// suite (AKP required), an AKP HPKE key cannot serve a classical suite, and
// foreign KEM key material is rejected by the KEM itself.
func TestHPKEPQKeyConfusionRejected(t *testing.T) {
	// EC JWK + PQ suite encrypter: rejected (AKP required).
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ecJWK, err := jwxjwk.Import(ecPriv)
	require.NoError(t, err)
	require.NoError(t, ecJWK.Set(jwk.KeyUsageKey, "enc"))
	_, err = hpke.Encrypter(hpke.HPKE8, func(context.Context) (jwk.Key, error) {
		return ecJWK, nil
	}).Encrypt(context.Background(), "JWT", "payload", nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "AKP")

	// AKP HPKE key + classical suite encrypter: rejected (EC/OKP required).
	s, err := mech.LookupLabel(hpke.HPKE8)
	require.NoError(t, err)
	kemPriv, err := s.KEM.GenerateKey()
	require.NoError(t, err)
	privBytes, err := kemPriv.Bytes()
	require.NoError(t, err)
	akpJWK, err := jwk.NewHPKEKey(s.Label, kemPriv.PublicKey().Bytes(), privBytes)
	require.NoError(t, err)
	require.NoError(t, akpJWK.Set(jwk.KeyUsageKey, "enc"))
	_, err = hpke.Encrypter(hpke.HPKE0, func(context.Context) (jwk.Key, error) {
		return akpJWK, nil
	}).Encrypt(context.Background(), "JWT", "payload", nil)
	require.Error(t, err)

	// HPKE-8 key material against the HPKE-9 suite: rejected (the KEM
	// key-size binding — the hybrid public keys differ, 1249 vs 1216
	// bytes).
	_, err = hpke.Encrypter(hpke.HPKE9, func(context.Context) (jwk.Key, error) {
		return akpJWK, nil
	}).Encrypt(context.Background(), "JWT", "payload", nil)
	require.Error(t, err)
}

// TestHPKEPQMLKEM512Rejected asserts the ML-KEM-512-based suites (HPKE-11,
// HPKE-11-KE) are rejected at encrypter construction and at verifier
// decryption of an alg: HPKE-11 token, each error naming the standard
// library crypto/mlkem limitation (draft section 5).
func TestHPKEPQMLKEM512Rejected(t *testing.T) {
	h := newHPKEPQHarness(t, hpke.HPKE8)
	res, _ := h.codeGrantPQ(t)

	// Encrypter construction paths: a real key provider is required (the
	// nil-provider check precedes suite resolution).
	_, err := hpke.Encrypter("HPKE-11", func(context.Context) (jwk.Key, error) {
		return h.encryptionPrivateKey, nil
	}).Encrypt(context.Background(), "JWT", "payload", nil)
	require.Error(t, err, "HPKE-11 must be rejected")
	assert.Contains(t, err.Error(), "ML-KEM-512")

	_, err = hpke.KeyEncryptionEncrypter("HPKE-11-KE", hpke.EncA256GCM, func(context.Context) (jwk.Key, error) {
		return h.encryptionPrivateKey, nil
	}).Encrypt(context.Background(), "JWT", "payload", nil)
	require.Error(t, err, "HPKE-11-KE must be rejected")
	assert.Contains(t, err.Error(), "ML-KEM-512")

	// Verifier path: a genuine PQ token with its alg rewritten to HPKE-11
	// must be rejected naming the limitation.
	parts := strings.Split(res.AccessToken.Value, ".")
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	require.NoError(t, err, "JWE header must decode")
	swapped := strings.Replace(string(headerJSON), `"alg":"HPKE-8"`, `"alg":"HPKE-11"`, 1)
	require.NotEqual(t, string(headerJSON), swapped, "alg substitution must apply")
	parts[0] = base64.RawURLEncoding.EncodeToString([]byte(swapped))

	verifier := h.hpkePQVerifier()
	err = verifier.Verify(strings.Join(parts, "."))
	require.Error(t, err, "HPKE-11 token must be rejected")
	assert.Contains(t, err.Error(), "ML-KEM-512")
}

// TestHPKEPQMalformedJWEsRejected crafts malformed JWEs by raw string
// surgery on a genuine PQ token and asserts the verifier fails closed on
// every draft header rule (mode-specific enc/ek constraints, crit, zip,
// psk_id, segment count, padding), never emitting partial plaintext.
func TestHPKEPQMalformedJWEsRejected(t *testing.T) {
	for _, suite := range hpkePQSuites {
		t.Run(suite.name, func(t *testing.T) {
			h := newHPKEPQHarness(t, suite.alg)

			res, _ := h.codeGrantPQ(t)
			parts := strings.Split(res.AccessToken.Value, ".")
			headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
			require.NoError(t, err, "JWE header must decode")
			var header map[string]any
			require.NoError(t, json.Unmarshal(headerJSON, &header))

			rewrite := func(mutate func(map[string]any)) string {
				h := map[string]any{}
				maps.Copy(h, header)
				mutate(h)
				encoded, err := json.Marshal(h)
				require.NoError(t, err)
				p := append([]string{}, parts...)
				p[0] = base64.RawURLEncoding.EncodeToString(encoded)
				return strings.Join(p, ".")
			}

			malformed := map[string]string{
				"4-segment": strings.Join(parts[:4], "."),
				"padded segment": func() string {
					p := append([]string{}, parts...)
					p[3] = p[3] + "="
					return strings.Join(p, ".")
				}(),
			}
			if suite.ke {
				malformed["missing ek"] = rewrite(func(m map[string]any) { delete(m, "ek") })
				malformed["missing enc"] = rewrite(func(m map[string]any) { delete(m, "enc") })
			} else {
				malformed["enc header on Integrated"] = rewrite(func(m map[string]any) { m["enc"] = hpke.EncA256GCM })
				malformed["ek header on Integrated"] = rewrite(func(m map[string]any) { m["ek"] = "AAAA" })
				malformed["iv segment"] = func() string {
					p := append([]string{}, parts...)
					p[2] = "AAAAAAAAAAAAAAAA"
					return strings.Join(p, ".")
				}()
				malformed["tag segment"] = func() string {
					p := append([]string{}, parts...)
					p[4] = "AAAAAAAAAAAAAAAAAAAAAA"
					return strings.Join(p, ".")
				}()
				malformed["crit header"] = rewrite(func(m map[string]any) { m["crit"] = []string{"typ"} })
				malformed["zip header"] = rewrite(func(m map[string]any) { m["zip"] = "DEF" })
				malformed["psk_id header"] = rewrite(func(m map[string]any) { m["psk_id"] = "psk" })
			}

			verifier := h.hpkePQVerifier()
			for name, raw := range malformed {
				t.Run(name, func(t *testing.T) {
					require.Error(t, verifier.Verify(raw), "malformed JWE must be rejected")
					var claims map[string]any
					require.Error(t, verifier.Claims(context.Background(), raw, &claims), "malformed JWE must not yield claims")
				})
			}
		})
	}
}
