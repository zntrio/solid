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
// software distributed under the License is distributed on
// an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.

// Adversarial tests for PQ/T composite ML-DSA signatures
// (draft-ietf-jose-pq-composite-sigs-07 + RFC 10073): each test names the
// spec section it exercises. Component-level rejections drive the exported
// compsig/jwk/cimd APIs; the end-to-end cases drive the real client
// authentication and token service stacks over composite-signed
// credentials.

package integration

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	clientv1 "zntr.io/solid/api/oidc/client/v1"
	"zntr.io/solid/oidc"
	"zntr.io/solid/sdk/cimd"
	"zntr.io/solid/sdk/compsig"
	"zntr.io/solid/sdk/jwk"
	sdktoken "zntr.io/solid/sdk/token"
	"zntr.io/solid/sdk/token/jwt"
	"zntr.io/solid/server/storage/inmemory"
)

// TestComposite_Adversarial_SignatureComponents drives RFC 10073 §3.3
// (verify): the composite verifier requires BOTH components — a tampered
// byte in either one, a single-component signature, a truncated or an
// extended signature is rejected.
func TestComposite_Adversarial_SignatureComponents(t *testing.T) {
	k, err := compsig.GenerateKey(compsig.MLDSA44Ed25519)
	require.NoError(t, err)
	msg := []byte("composite adversarial message")
	sig, err := k.Sign(msg)
	require.NoError(t, err)

	// Positive control: the honest signature verifies.
	require.NoError(t, compsig.Verify(compsig.MLDSA44Ed25519, k, msg, sig))

	a, ok := compsig.Lookup(compsig.MLDSA44Ed25519)
	require.True(t, ok)
	mldsaLen := a.Mldsa.SignatureSize()

	flip := func(i int) []byte {
		bad := append([]byte(nil), sig...)
		bad[i] ^= 0x01
		return bad
	}
	cases := []struct {
		name string
		sig  []byte
	}{
		{"bit flip in ML-DSA component", flip(0)},
		{"bit flip in traditional component", flip(mldsaLen)},
		{"bit flip in last byte", flip(len(sig) - 1)},
		{"ML-DSA component only", sig[:mldsaLen]},
		{"Ed25519 component only", sig[mldsaLen:]},
		{"truncated below ML-DSA size", sig[:mldsaLen-1]},
		{"extended past traditional component", append(append([]byte(nil), sig...), 0x30)},
	}
	for _, tc := range cases {
		require.Error(t, compsig.Verify(compsig.MLDSA44Ed25519, k, msg, tc.sig), tc.name)
	}
}

// TestComposite_Adversarial_WrongAlgorithmLabel drives draft §4.1/§4.3 +
// RFC 10073 §2.1: the label binds the message representative, so a
// signature produced under one composite algorithm is not accepted by a
// verifier of another.
func TestComposite_Adversarial_WrongAlgorithmLabel(t *testing.T) {
	k, err := compsig.GenerateKey(compsig.MLDSA44ES256)
	require.NoError(t, err)
	msg := []byte("label binding adversarial message")
	sig, err := k.Sign(msg)
	require.NoError(t, err)

	// Same ML-DSA set (44), different label / pre-hash / traditional
	// component: the signature must not cross the algorithm boundary.
	require.Error(t, compsig.Verify(compsig.MLDSA44Ed25519, k, msg, sig))
}

// TestComposite_Adversarial_MalformedComponents drives draft §4.2 (strict
// component encodings): a non-canonical Ecdsa-Sig-Value and an
// ECPrivateKey carrying a publicKey field are rejected.
func TestComposite_Adversarial_MalformedComponents(t *testing.T) {
	k, err := compsig.GenerateKey(compsig.MLDSA44ES256)
	require.NoError(t, err)
	msg := []byte("strict parsing adversarial message")
	sig, err := k.Sign(msg)
	require.NoError(t, err)

	a, ok := compsig.Lookup(compsig.MLDSA44ES256)
	require.True(t, ok)
	mldsaLen := a.Mldsa.SignatureSize()

	// Non-canonical Ecdsa-Sig-Value: r carries an unnecessary 0x00 prepend
	// (r's high bit is clear). The ML-DSA component is the honest one, so
	// the rejection isolates the traditional component's strict parser.
	r := make([]byte, 32)
	r[31] = 0x01 // high bit clear: a prepend here is non-canonical
	s := make([]byte, 32)
	s[31] = 0x02
	nonCanonical := append(append([]byte(nil), sig[:mldsaLen]...),
		0x30, 0x45,
		0x02, 0x21, 0x00,
	)
	nonCanonical = append(nonCanonical, r...)
	nonCanonical = append(nonCanonical, 0x02, 0x20)
	nonCanonical = append(nonCanonical, s...)
	require.Error(t, compsig.Verify(compsig.MLDSA44ES256, k, msg, nonCanonical),
		"non-canonical Ecdsa-Sig-Value must be rejected")

	// ECPrivateKey with a publicKey field: the Table 3 form without it is
	// the only accepted private encoding.
	privBytes, err := compsig.SerializePrivateKey(k)
	require.NoError(t, err)
	withPublicKey := append(append([]byte(nil), privBytes...), 0xA1, 0x03, 0x01, 0x01)
	_, err = compsig.DeserializePrivateKey(compsig.MLDSA44ES256, withPublicKey)
	require.Error(t, err, "ECPrivateKey with a publicKey field must be rejected")
}

// compositeJWKJSON materializes the fixture composite AKP JWK (pub + priv)
// as a JSON object for adversarial mutation.
func compositeJWKJSON(t testing.TB) map[string]any {
	t.Helper()

	pub, err := compsigMaterial.priv.PublicKey()
	require.NoError(t, err)
	pubBytes, err := compsig.SerializePublicKey(pub)
	require.NoError(t, err)
	privBytes, err := compsig.SerializePrivateKey(compsigMaterial.priv)
	require.NoError(t, err)

	raw := `{"kty":"AKP","alg":"` + compsig.MLDSA44Ed25519 + `","pub":"` +
		base64.RawURLEncoding.EncodeToString(pubBytes) + `","priv":"` +
		base64.RawURLEncoding.EncodeToString(privBytes) + `"}`
	var m map[string]any
	require.NoError(t, json.Unmarshal([]byte(raw), &m))
	return m
}

// TestComposite_Adversarial_MalformedJWK drives draft §4.1 (JWK
// representation): pub required, strict sizes, seed/pub cross-check, and
// composite algs only — a pure-ML-DSA or unknown alg, a wrong-size
// pub/priv, a seed/pub mismatch, or a missing pub is rejected.
func TestComposite_Adversarial_MalformedJWK(t *testing.T) {
	base := compositeJWKJSON(t)

	withMember := func(mutate func(m map[string]any)) []byte {
		m := map[string]any{}
		for k, v := range base {
			m[k] = v
		}
		mutate(m)
		data, err := json.Marshal(m)
		require.NoError(t, err)
		return data
	}
	truncate := func(v string, n int) string {
		require.Greater(t, len(v), n)
		return v[:len(v)-n]
	}

	cases := []struct {
		name string
		data []byte
	}{
		{"pure ML-DSA alg", withMember(func(m map[string]any) { m["alg"] = "ML-DSA-44" })},
		{"unknown alg", withMember(func(m map[string]any) { m["alg"] = "ML-DSA-99-ES256" })},
		{"missing pub", withMember(func(m map[string]any) { delete(m, "pub") })},
		{"wrong-size pub", withMember(func(m map[string]any) { m["pub"] = truncate(m["pub"].(string), 8) })},
		{"wrong-size priv", withMember(func(m map[string]any) { m["priv"] = truncate(m["priv"].(string), 8) })},
		{"seed/pub mismatch", withMember(func(m map[string]any) {
			// Same traditional component, different ML-DSA seed.
			privBytes, err := base64.RawURLEncoding.DecodeString(m["priv"].(string))
			require.NoError(t, err)
			mismatch := append(make([]byte, 32), privBytes[32:]...)
			m["priv"] = base64.RawURLEncoding.EncodeToString(mismatch)
		})},
	}
	for _, tc := range cases {
		_, err := jwk.ParseCompositeJWK(tc.data)
		require.Error(t, err, tc.name)
	}
}

// TestComposite_Adversarial_CIMDPrivateJWK drives draft §4.1 + the CIMD
// private-material rule: a client id metadata document publishing an AKP
// key with the priv member is rejected — private material MUST NOT be
// published.
func TestComposite_Adversarial_CIMDPrivateJWK(t *testing.T) {
	base := compositeJWKJSON(t)
	jwks, err := json.Marshal(map[string]any{"keys": []any{base}})
	require.NoError(t, err)

	doc, err := json.Marshal(map[string]any{
		"client_id":                  "https://client.example.org/cimd.json",
		"token_endpoint_auth_method": oidc.AuthMethodPrivateKeyJWT,
		"grant_types":                []string{oidc.GrantTypeClientCredentials},
		"redirect_uris":              []string{testRedirectURI},
		"jwks":                       jwks,
	})
	require.NoError(t, err)

	decoded, err := cimd.DecodeDocument(doc)
	require.NoError(t, err)
	_, err = decoded.ToClient()
	require.Error(t, err, "a CIMD document publishing an AKP priv member must be rejected")
}

// TestComposite_Adversarial_ClientAssertion drives private_key_jwt client
// authentication over the composite profile: the registered composite
// client key verifies a well-formed assertion; a tampered signature byte
// is rejected.
func TestComposite_Adversarial_ClientAssertion(t *testing.T) {
	h := newHarnessWithProfile(t, compsigProfile{})
	client := h.registerConfidentialClient(t, []string{testRedirectURI}, []string{oidc.GrantTypeClientCredentials})

	claims := validAssertionClaims(client.ClientId)
	raw := generateCompositeClientAssertion(t, claims)

	res, err := h.authenticate(t, testTokenEndpoint, raw)
	require.NoError(t, err)
	require.NotNil(t, res.Client)

	// Tamper: flip a byte in the assertion's signature segment.
	parts := strings.Split(raw, ".")
	require.Len(t, parts, 3)
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	require.NoError(t, err)
	sigBytes[0] ^= 0x01
	parts[2] = base64.RawURLEncoding.EncodeToString(sigBytes)
	tampered := strings.Join(parts, ".")

	res, err = h.authenticate(t, testTokenEndpoint, tampered)
	require.Error(t, err, "a tampered composite assertion must be rejected")
	require.NotNil(t, res.Error)
	require.Nil(t, res.Client, "no client may be resolved from a tampered assertion")
}

// TestComposite_Adversarial_TokenEndToEnd drives the token service end to
// end: the assembler mints composite-signed access tokens, the SDK JWT
// verifier accepts the honest token, and the same token with a tampered
// signature byte is rejected.
func TestComposite_Adversarial_TokenEndToEnd(t *testing.T) {
	ctx := context.Background()
	storageKey := []byte("composite-integration-storage-key-01")

	signingKey, err := jwk.NewCompositeKey(compsigMaterial.priv)
	require.NoError(t, err)
	require.NoError(t, jwk.AssignKeyID(signingKey))
	keyProvider := jwk.KeyProviderFunc(func(context.Context) (jwk.Key, error) {
		return signingKey, nil
	})

	accessTokens := sdktoken.AccessToken(jwt.AccessTokenSigner(jwk.MLDSA44Ed25519, keyProvider))
	refreshTokens := sdktoken.RefreshToken(jwt.RefreshTokenSigner(jwk.MLDSA44Ed25519, keyProvider))

	clients := inmemory.Clients()
	tokens := inmemory.Tokens(storageKey)
	resources := inmemory.Resources()
	authSessions := inmemory.AuthorizationCodeSessions(storageKey)
	deviceSessions := inmemory.DeviceCodeSessions(storageKey)
	backchannelSessions := inmemory.BackchannelAuthenticationSessions(storageKey)
	cleanupStores(t, authSessions, deviceSessions, backchannelSessions)
	tokenz := newAllGrantsService(t, fullDeps(accessTokens, refreshTokens, clients, authSessions, deviceSessions, backchannelSessions, tokens, resources))

	clientID, err := clients.Register(ctx, &clientv1.Client{
		ClientType:              clientv1.ClientType_CLIENT_TYPE_CONFIDENTIAL,
		ClientName:              "composite-integration-client",
		GrantTypes:              []string{oidc.GrantTypeClientCredentials},
		TokenEndpointAuthMethod: oidc.AuthMethodPrivateKeyJWT,
		Jwks:                    compsigMaterial.pubSet,
	})
	require.NoError(t, err)

	req := clientCredentialsRequest(testIssuer, clientID, "https://rs.example.org")
	req.Scope = new("temperature:read")
	res, err := tokenz.Token(ctx, req)
	require.NoError(t, err)
	require.NotEmpty(t, res.AccessToken.Value, "composite-signed access token value must be emitted")

	// The honest token verifies through the SDK JWT verifier.
	pubSet, err := jwk.Parse(compsigMaterial.pubSet)
	require.NoError(t, err)
	verifier := jwt.DefaultVerifier(
		jwk.KeySetProviderFunc(func(context.Context) (jwk.Set, error) { return pubSet, nil }),
		[]string{jwk.MLDSA44Ed25519},
	)
	var claims struct {
		Iss string `json:"iss"`
		Sub string `json:"sub"`
		Aud string `json:"aud"`
		Exp uint64 `json:"exp"`
		JTI string `json:"jti"`
	}
	require.NoError(t, verifier.Claims(ctx, res.AccessToken.Value, &claims))
	require.NotEmpty(t, claims.JTI)

	// Tamper: flip a byte in the token's signature segment.
	parts := strings.Split(res.AccessToken.Value, ".")
	require.Len(t, parts, 3)
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	require.NoError(t, err)
	sigBytes[0] ^= 0x01
	parts[2] = base64.RawURLEncoding.EncodeToString(sigBytes)
	tampered := strings.Join(parts, ".")

	require.Error(t, verifier.Claims(ctx, tampered, &claims),
		"a tampered composite signature byte must be rejected")
}
