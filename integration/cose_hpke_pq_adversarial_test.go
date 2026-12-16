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
	"testing"

	cbor "github.com/fxamacker/cbor/v2"
	jwxjwk "github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/veraison/go-cose"

	flowv1 "zntr.io/solid/api/oidc/flow/v1"
	tokenv1 "zntr.io/solid/api/oidc/token/v1"
	"zntr.io/solid/oidc"
	"zntr.io/solid/sdk/authzdetails"
	"zntr.io/solid/sdk/generator"
	mech "zntr.io/solid/sdk/hpke"
	"zntr.io/solid/sdk/jwk"
	sdktoken "zntr.io/solid/sdk/token"
	"zntr.io/solid/sdk/token/cwt"
	"zntr.io/solid/server/clientauthentication"
	"zntr.io/solid/server/services/authorization"
	"zntr.io/solid/server/services/backchannel"
	"zntr.io/solid/server/services/device"
	"zntr.io/solid/server/storage/inmemory"
)

// COSE-HPKE PQ/PQ-T coverage (draft-ietf-cose-hpke-pq-pqt): the token
// service issues access and refresh tokens as PQ-encrypted CWTs — a PQ/T
// hybrid (AlgHPKE8, Integrated) and a pure ML-KEM suite (AlgHPKE12KE, Key
// Encryption, A256GCM content) — with AKP JWK recipient keys carrying the
// raw KEM key material (draft section 4). The adversarial cases mirror the
// classical COSE-HPKE verifier rules on the PQ format.

// cosePQSuite is one adversarial suite configuration.
type cosePQSuite struct {
	name string
	alg  int64
	ke   bool
}

// cosePQSuites are the two adversarial suite configurations.
var cosePQSuites = []cosePQSuite{
	{name: "HPKE-8", alg: cwt.AlgHPKE8, ke: false},
	{name: "HPKE-12-KE", alg: cwt.AlgHPKE12KE, ke: true},
}

// cosePQHarness is the harness variant whose access and refresh token
// generators emit PQ/PQ-T HPKE-encrypted CWTs (draft-ietf-cose-hpke-pq-pqt),
// mirroring the reference example assembly with a post-quantum suite.
type cosePQHarness struct {
	harness

	// signingPrivateKey is the AS signing key (ES256) backing the inner
	// COSE_Sign1 of the encrypted tokens.
	signingPrivateKey jwk.Key
	// signingSet holds the AS signing public key.
	signingSet jwk.Set
	// encryptionPrivateKey is the AS PQ recipient key (AKP JWK).
	encryptionPrivateKey jwk.Key
	// encryptionSet holds the AS PQ decryption key set.
	encryptionSet jwk.Set
}

// newCosePQHarness builds a service stack whose token service issues
// PQ/PQ-T HPKE-encrypted CWT access and refresh tokens for the given suite.
func newCosePQHarness(t testing.TB, alg int64) *cosePQHarness {
	t.Helper()

	// Resolve the suite and generate its recipient key: raw KEM key
	// material carried as an AKP JWK (draft section 4).
	s, err := mech.LookupCOSE(alg)
	require.NoError(t, err, "COSE algorithm %d must resolve", alg)
	kemPriv, err := s.KEM.GenerateKey()
	require.NoError(t, err, "unable to generate PQ encryption key")
	privBytes, err := kemPriv.Bytes()
	require.NoError(t, err, "unable to serialize PQ encryption key")
	encryptionPrivateKey, err := jwk.NewHPKEKey(s.Label, kemPriv.PublicKey().Bytes(), privBytes)
	require.NoError(t, err, "unable to build PQ encryption JWK")
	require.NoError(t, encryptionPrivateKey.Set(jwk.KeyIDKey, "cose-pq-as-encryption-key"))
	require.NoError(t, encryptionPrivateKey.Set(jwk.KeyUsageKey, "enc"))
	encryptionSet := jwk.NewSet()
	require.NoError(t, encryptionSet.AddKey(encryptionPrivateKey))

	// AS signing key (ES256, P-256).
	signEC, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err, "unable to generate AS signing key")
	signingPrivateKey, err := jwxjwk.Import(signEC)
	require.NoError(t, err, "unable to import AS signing key")
	require.NoError(t, signingPrivateKey.Set(jwk.KeyIDKey, "cose-pq-as-signing-key"))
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

	// Token generators: sign-then-encrypt CWTs, the encrypter chosen by
	// the suite operating mode.
	newEncrypter := func() sdktoken.Encrypter {
		if s.KeyEncryption {
			return cwt.CoseHPKEKeyEncryptionEncrypter(alg, cwt.CoseAlgA256GCM, encKeyProvider)
		}
		return cwt.CoseHPKEEncrypter(alg, encKeyProvider)
	}
	atSerializer := sdktoken.Encryption(cwt.AccessTokenSigner(cose.AlgorithmES256, keyProvider), newEncrypter())
	rtSerializer := sdktoken.Encryption(cwt.RefreshTokenSigner(cose.AlgorithmES256, keyProvider), newEncrypter())
	accessTokens := sdktoken.AccessToken(atSerializer)
	refreshTokens := sdktoken.RefreshToken(rtSerializer)

	// Storage
	storageKey := []byte("cose-pq-integration-storage-key-01")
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

	return &cosePQHarness{
		harness: harness{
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
			sig:                 es256Profile{},
		},
		signingPrivateKey:    signingPrivateKey,
		signingSet:           signingSet,
		encryptionPrivateKey: encryptionPrivateKey,
		encryptionSet:        encryptionSet,
	}
}

// cosePQVerifier assembles the AS-side decrypting verifier: COSE-HPKE
// outer structure, ES256 inner COSE_Sign1.
func (h *cosePQHarness) cosePQVerifier() sdktoken.Verifier {
	return cwt.CoseHPKEVerifier(func(context.Context) (jwk.Set, error) {
		return h.encryptionSet, nil
	}, cwt.DefaultVerifier(func(context.Context) (jwk.Set, error) {
		return h.signingSet, nil
	}, []cose.Algorithm{cose.AlgorithmES256}))
}

// isPQCBOR asserts the raw token is a tagged CBOR COSE encryption
// structure: tag 16 (COSE_Encrypt0, Integrated) or tag 96 (COSE_Encrypt,
// Key Encryption).
func isPQCBOR(t *testing.T, raw string, keyEncryption bool) {
	t.Helper()

	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	require.NoError(t, err, "token must be valid base64url")
	var tag cbor.Tag
	require.NoError(t, cbor.Unmarshal(decoded, &tag), "token must be tagged CBOR")
	if keyEncryption {
		assert.EqualValues(t, 96, tag.Number, "Key Encryption token must be a COSE_Encrypt")
	} else {
		assert.EqualValues(t, 16, tag.Number, "Integrated token must be a COSE_Encrypt0")
	}
}

// codeGrantCosePQ drives a full authorization code grant (PAR-style seed,
// authorize, PKCE redemption) and returns the token response.
func (h *cosePQHarness) codeGrantCosePQ(t *testing.T) (*flowv1.TokenResponse, string) {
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

// coseHeaderVal returns the header value at the given label of a decoded
// CBOR header map: labels decode as uint64 for positive and int64 for
// negative values.
func coseHeaderVal(t *testing.T, h map[any]any, label int64) any {
	t.Helper()
	for k, v := range h {
		switch x := k.(type) {
		case int64:
			if x == label {
				return v
			}
		case uint64:
			if int64(x) == label {
				return v
			}
		}
	}
	return nil
}

// coseEncrypt0EKCT extracts the ek and ciphertext of a COSE_Encrypt0 wire
// form: the ek rides the unprotected header (label -4), the ciphertext is
// the third field.
func coseEncrypt0EKCT(t *testing.T, raw string) (ek, ct []byte) {
	t.Helper()

	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	require.NoError(t, err)
	var tag cbor.Tag
	require.NoError(t, cbor.Unmarshal(decoded, &tag))
	require.EqualValues(t, 16, tag.Number)
	fields, ok := tag.Content.([]any)
	require.True(t, ok)
	require.Len(t, fields, 3)
	unprotected, ok := fields[1].(map[any]any)
	require.True(t, ok)
	ekVal := coseHeaderVal(t, unprotected, -4)
	require.NotNil(t, ekVal, "ek header must be present")
	ek, ok = ekVal.([]byte)
	require.True(t, ok)
	ct, ok = fields[2].([]byte)
	require.True(t, ok)
	return ek, ct
}

// coseEncryptRecipient extracts the fields of a COSE_Encrypt wire form: the
// layer-0 protected header, IV, ciphertext and the single recipient's
// protected header, ek and ciphertext.
func coseEncryptRecipient(t *testing.T, raw string) (layer0Protected, iv, ct, rProtected, rEK, rCT []byte) {
	t.Helper()

	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	require.NoError(t, err)
	var tag cbor.Tag
	require.NoError(t, cbor.Unmarshal(decoded, &tag))
	require.EqualValues(t, 96, tag.Number)
	fields, ok := tag.Content.([]any)
	require.True(t, ok)
	require.Len(t, fields, 4)
	layer0Protected, ok = fields[0].([]byte)
	require.True(t, ok)
	unprotected, ok := fields[1].(map[any]any)
	require.True(t, ok)
	ivVal := coseHeaderVal(t, unprotected, 5)
	require.NotNil(t, ivVal, "iv header must be present")
	iv, ok = ivVal.([]byte)
	require.True(t, ok)
	ct, ok = fields[2].([]byte)
	require.True(t, ok)
	recipients, ok := fields[3].([]any)
	require.True(t, ok)
	require.Len(t, recipients, 1)
	rFields, ok := recipients[0].([]any)
	require.True(t, ok)
	require.Len(t, rFields, 3)
	rProtected, ok = rFields[0].([]byte)
	require.True(t, ok)
	rUnprotected, ok := rFields[1].(map[any]any)
	require.True(t, ok)
	rEKVal := coseHeaderVal(t, rUnprotected, -4)
	require.NotNil(t, rEKVal, "recipient ek header must be present")
	rEK, ok = rEKVal.([]byte)
	require.True(t, ok)
	rCT, ok = rFields[2].([]byte)
	require.True(t, ok)
	return
}

// TestCoseHPKEPQRoundTripThroughTokenService mints access and refresh
// tokens through the real token service wired with PQ/PQ-T COSE-HPKE
// generators: the wire form is a tagged CBOR COSE encryption structure and
// the SDK verifier decrypts and verifies the issued claims (draft
// sections 3.2, 3.3).
func TestCoseHPKEPQRoundTripThroughTokenService(t *testing.T) {
	for _, suite := range cosePQSuites {
		t.Run(suite.name, func(t *testing.T) {
			h := newCosePQHarness(t, suite.alg)

			res, clientID := h.codeGrantCosePQ(t)
			require.NotEmpty(t, res.AccessToken.Value, "token response must carry an access token")
			isPQCBOR(t, res.AccessToken.Value, suite.ke)

			verifier := h.cosePQVerifier()
			var claims struct {
				Iss      string `cbor:"1,keyasint"`
				JTI      string `cbor:"7,keyasint"`
				ClientID string `cbor:"100,keyasint"`
			}
			require.NoError(t, verifier.Claims(context.Background(), res.AccessToken.Value, &claims), "PQ-encrypted CWT must decrypt and verify")
			assert.Equal(t, testIssuer, claims.Iss, "issuer claim must match the AS issuer")
			assert.Equal(t, clientID, claims.ClientID, "client_id claim must match the authenticated client")
			assert.NotEmpty(t, claims.JTI, "jti claim must be present")
		})
	}
}

// TestCoseHPKEPQRefreshSurvivesEncryption redeems a code, refreshes with
// the encrypted CWT refresh token, and asserts the new tokens are also PQ
// encrypted and decrypt+verify — proving the value-indexed storage path
// survives the PQ format.
func TestCoseHPKEPQRefreshSurvivesEncryption(t *testing.T) {
	for _, suite := range cosePQSuites {
		t.Run(suite.name, func(t *testing.T) {
			h := newCosePQHarness(t, suite.alg)

			res, clientID := h.codeGrantCosePQ(t)
			require.NotEmpty(t, res.RefreshToken.Value, "token response must carry a refresh token")
			isPQCBOR(t, res.RefreshToken.Value, suite.ke)

			refreshed, err := h.refresh(t, clientID, res.RefreshToken.Value)
			require.NoError(t, err, "refresh grant must succeed with the encrypted refresh token")
			require.NotNil(t, refreshed, "refresh response must not be nil")
			require.NotEmpty(t, refreshed.AccessToken.Value, "refresh response must carry a new access token")

			isPQCBOR(t, refreshed.AccessToken.Value, suite.ke)
			verifier := h.cosePQVerifier()
			var claims struct {
				ClientID string `cbor:"100,keyasint"`
			}
			require.NoError(t, verifier.Claims(context.Background(), refreshed.AccessToken.Value, &claims), "refreshed CWT must decrypt and verify")
			assert.Equal(t, clientID, claims.ClientID, "refreshed token client_id must match")
		})
	}
}

// TestCoseHPKEPQIntrospectionOfEncryptedToken introspects the PQ-encrypted
// access token: the value-indexed storage path must resolve it as active
// with the correct client (RFC 7662).
func TestCoseHPKEPQIntrospectionOfEncryptedToken(t *testing.T) {
	for _, suite := range cosePQSuites {
		t.Run(suite.name, func(t *testing.T) {
			h := newCosePQHarness(t, suite.alg)

			res, clientID := h.codeGrantCosePQ(t)

			introspected, err := h.introspect(t, clientID, res.AccessToken.Value)
			require.NoError(t, err, "introspection of the PQ-encrypted access token must succeed")
			require.NotNil(t, introspected, "introspection response must not be nil")
			assert.Equal(t, tokenv1.TokenStatus_TOKEN_STATUS_ACTIVE, introspected.Token.Status, "PQ-encrypted access token must introspect as active")
			assert.Equal(t, clientID, introspected.Token.Metadata.ClientId, "introspected client_id must match")
		})
	}
}

// TestCoseHPKEPQTamperedCiphertextRejected plays the RFC 9700 A5 token
// attacker on a PQ CWT: flip one ciphertext byte; the AEAD tag check must
// fail.
func TestCoseHPKEPQTamperedCiphertextRejected(t *testing.T) {
	for _, suite := range cosePQSuites {
		t.Run(suite.name, func(t *testing.T) {
			h := newCosePQHarness(t, suite.alg)

			res, _ := h.codeGrantCosePQ(t)

			decoded, err := base64.RawURLEncoding.DecodeString(res.AccessToken.Value)
			require.NoError(t, err)
			decoded[len(decoded)-1] ^= 1
			tampered := base64.RawURLEncoding.EncodeToString(decoded)

			verifier := h.cosePQVerifier()
			require.Error(t, verifier.Verify(tampered), "tampered PQ CWT must be rejected")
		})
	}
}

// TestCoseHPKEPQAlgSwapRejected plays the algorithm substitution on a PQ
// CWT: rewrite the alg of the protected header (the Enc_structure aad for
// Integrated, the Recipient_structure info for Key Encryption), keep the
// ciphertext; the swap must fail (RFC 8725 section 3.4).
func TestCoseHPKEPQAlgSwapRejected(t *testing.T) {
	t.Run("HPKE-8", func(t *testing.T) {
		h := newCosePQHarness(t, cwt.AlgHPKE8)

		res, _ := h.codeGrantCosePQ(t)
		ek, ct := coseEncrypt0EKCT(t, res.AccessToken.Value)

		// Swap the alg 54 (HPKE-8) for 35 (HPKE-0): the protected header
		// bytes feed the Enc_structure aad, the swap changes them.
		protected, err := cbor.Marshal(map[int64]any{1: int64(cwt.AlgHPKE0)})
		require.NoError(t, err)
		tagged, err := cbor.Marshal(cbor.Tag{Number: 16, Content: []any{protected, map[int64]any{-4: ek}, ct}})
		require.NoError(t, err)

		verifier := h.cosePQVerifier()
		require.Error(t, verifier.Verify(base64.RawURLEncoding.EncodeToString(tagged)), "alg-swapped PQ CWT must be rejected")
	})

	t.Run("HPKE-12-KE", func(t *testing.T) {
		h := newCosePQHarness(t, cwt.AlgHPKE12KE)

		res, _ := h.codeGrantCosePQ(t)
		layer0Protected, iv, ct, _, rEK, rCT := coseEncryptRecipient(t, res.AccessToken.Value)

		// Swap the recipient alg 55 (HPKE-12-KE) for 54 (HPKE-8, the
		// Integrated sibling — a mode + algorithm substitution): the
		// recipient protected header feeds the Recipient_structure info.
		rProtected, err := cbor.Marshal(map[int64]any{1: int64(cwt.AlgHPKE8), 4: []byte("cose-pq-as-encryption-key")})
		require.NoError(t, err)
		tagged, err := cbor.Marshal(cbor.Tag{Number: 96, Content: []any{
			layer0Protected,
			map[int64]any{5: iv},
			ct,
			[]any{rProtected, map[int64]any{-4: rEK}, rCT},
		}})
		require.NoError(t, err)

		verifier := h.cosePQVerifier()
		require.Error(t, verifier.Verify(base64.RawURLEncoding.EncodeToString(tagged)), "alg-swapped PQ CWT must be rejected")
	})
}

// TestCoseHPKEPQWrongKeyRejected decrypts a PQ CWT under a foreign PQ key
// set of the same suite: the decryption must fail (draft section 4 key
// dedication; RFC 9700 A5).
func TestCoseHPKEPQWrongKeyRejected(t *testing.T) {
	for _, suite := range cosePQSuites {
		t.Run(suite.name, func(t *testing.T) {
			h := newCosePQHarness(t, suite.alg)

			res, _ := h.codeGrantCosePQ(t)

			// A foreign PQ key set: a second key of the same suite.
			s, err := mech.LookupCOSE(suite.alg)
			require.NoError(t, err)
			kemPriv, err := s.KEM.GenerateKey()
			require.NoError(t, err)
			privBytes, err := kemPriv.Bytes()
			require.NoError(t, err)
			otherKey, err := jwk.NewHPKEKey(s.Label, kemPriv.PublicKey().Bytes(), privBytes)
			require.NoError(t, err)
			require.NoError(t, otherKey.Set(jwk.KeyUsageKey, "enc"))
			otherSet := jwk.NewSet()
			require.NoError(t, otherSet.AddKey(otherKey))

			foreignVerifier := cwt.CoseHPKEVerifier(func(context.Context) (jwk.Set, error) {
				return otherSet, nil
			}, cwt.DefaultVerifier(func(context.Context) (jwk.Set, error) {
				return h.signingSet, nil
			}, []cose.Algorithm{cose.AlgorithmES256}))
			require.Error(t, foreignVerifier.Verify(res.AccessToken.Value), "decryption under a foreign PQ key must fail")
		})
	}
}

// TestCoseHPKEPQMLKEM512Rejected asserts the ML-KEM-512-based COSE
// identifiers (60, 61) are rejected at encrypter construction and at
// verifier decryption of a hand-crafted alg: 60 structure, each error
// naming the standard library crypto/mlkem limitation (draft section 7).
func TestCoseHPKEPQMLKEM512Rejected(t *testing.T) {
	h := newCosePQHarness(t, cwt.AlgHPKE8)
	res, _ := h.codeGrantCosePQ(t)

	// Encrypter construction paths: a real key provider is required (the
	// nil-provider check precedes suite resolution).
	_, err := cwt.CoseHPKEEncrypter(60, func(context.Context) (jwk.Key, error) {
		return h.encryptionPrivateKey, nil
	}).Encrypt(context.Background(), "CWT", "payload", nil)
	require.Error(t, err, "COSE algorithm 60 must be rejected")
	assert.Contains(t, err.Error(), "ML-KEM-512")

	_, err = cwt.CoseHPKEKeyEncryptionEncrypter(61, cwt.CoseAlgA256GCM, func(context.Context) (jwk.Key, error) {
		return h.encryptionPrivateKey, nil
	}).Encrypt(context.Background(), "CWT", "payload", nil)
	require.Error(t, err, "COSE algorithm 61 must be rejected")
	assert.Contains(t, err.Error(), "ML-KEM-512")

	// Verifier path: a hand-crafted alg: 60 structure must be rejected
	// naming the limitation.
	ek, ct := coseEncrypt0EKCT(t, res.AccessToken.Value)
	protected, err := cbor.Marshal(map[int64]any{1: int64(60)})
	require.NoError(t, err)
	tagged, err := cbor.Marshal(cbor.Tag{Number: 16, Content: []any{protected, map[int64]any{-4: ek}, ct}})
	require.NoError(t, err)

	verifier := h.cosePQVerifier()
	err = verifier.Verify(base64.RawURLEncoding.EncodeToString(tagged))
	require.Error(t, err, "alg: 60 structure must be rejected")
	assert.Contains(t, err.Error(), "ML-KEM-512")
}

// TestCoseHPKEPQMalformedTokensRejected crafts malformed structures by
// CBOR surgery on a genuine PQ token and asserts the verifier fails closed
// on the draft's structural rules (psk_id rejected — Base mode only;
// empty ciphertext; wrong tag; untagged structure).
func TestCoseHPKEPQMalformedTokensRejected(t *testing.T) {
	h := newCosePQHarness(t, cwt.AlgHPKE8)

	res, _ := h.codeGrantCosePQ(t)
	ek, ct := coseEncrypt0EKCT(t, res.AccessToken.Value)

	build := func(protected map[int64]any, unprotected map[int64]any, ciphertext []byte, tagNumber uint64) string {
		p, err := cbor.Marshal(protected)
		require.NoError(t, err)
		tagged, err := cbor.Marshal(cbor.Tag{Number: tagNumber, Content: []any{p, unprotected, ciphertext}})
		require.NoError(t, err)
		return base64.RawURLEncoding.EncodeToString(tagged)
	}

	algProtected := map[int64]any{1: int64(cwt.AlgHPKE8)}
	ekUnprotected := map[int64]any{-4: ek}

	malformed := map[string]string{
		"psk_id header": build(
			map[int64]any{1: int64(cwt.AlgHPKE8), -5: []byte("psk")}, ekUnprotected, ct, 16),
		"empty ciphertext": build(algProtected, ekUnprotected, nil, 16),
		"wrong tag 18":     build(algProtected, ekUnprotected, ct, 18),
		"untagged structure": func() string {
			p, err := cbor.Marshal(algProtected)
			require.NoError(t, err)
			untagged, err := cbor.Marshal([]any{p, ekUnprotected, ct})
			require.NoError(t, err)
			return base64.RawURLEncoding.EncodeToString(untagged)
		}(),
	}

	verifier := h.cosePQVerifier()
	for name, raw := range malformed {
		t.Run(name, func(t *testing.T) {
			require.Error(t, verifier.Verify(raw), "malformed token must be rejected")
		})
	}
}
