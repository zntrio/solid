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

// Package preset provides ready-made assemblies for evaluating the SDK.
// The dev preset wires the strict seven-grant profile on ephemeral,
// in-memory everything: it is the fastest path to a running authorization
// server and is deliberately NOT a production posture — every ephemeral
// choice is announced loudly at construction.
package preset

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"log"
	"net/http"
	"time"

	jwxjwk "github.com/lestrrat-go/jwx/v3/jwk"

	"zntr.io/solid/sdk/authzdetails"
	"zntr.io/solid/sdk/compsig"
	"zntr.io/solid/sdk/dpop"
	"zntr.io/solid/sdk/generator"
	"zntr.io/solid/sdk/jarm"
	"zntr.io/solid/sdk/jwk"
	"zntr.io/solid/sdk/pairwise"
	sdktoken "zntr.io/solid/sdk/token"
	"zntr.io/solid/sdk/token/hpke"
	"zntr.io/solid/sdk/token/jwt"
	"zntr.io/solid/server/assembly"
	"zntr.io/solid/server/assembly/features"
	"zntr.io/solid/server/assembly/httpderive"
	"zntr.io/solid/server/assembly/metadata"
	"zntr.io/solid/server/assembly/paths"
	"zntr.io/solid/server/httpkit"
	"zntr.io/solid/server/profile"
	"zntr.io/solid/server/services/authorization"
	"zntr.io/solid/server/services/backchannel"
	"zntr.io/solid/server/services/device"
	"zntr.io/solid/server/storage"
	"zntr.io/solid/server/storage/inmemory"
)

// WarningSink receives the preset's loud posture warnings. The default sink
// logs to the standard logger; tests capture through WithWarningSink.
type WarningSink func(msg string)

// Option configures the dev preset (warning-sink control; dependency
// overrides go through assembly.Option appended after the defaults).
type Option func(*presetConfig)

type presetConfig struct {
	warn WarningSink
}

func (p *presetConfig) warnf(format string, args ...any) {
	if p.warn == nil {
		return
	}
	p.warn(fmt.Sprintf(format, args...))
}

// WithWarningSink redirects the preset's loud posture warnings (nil mutes).
func WithWarningSink(sink WarningSink) Option {
	return func(p *presetConfig) {
		p.warn = sink
	}
}

// devAuthDetailsTypes are the RFC 9396 authorization-details types the dev
// preset registers and validates (the reference demo set).
var devAuthDetailsTypes = []string{"payment_initiation", "mcp_tools"}

// Dev assembles the evaluation preset: the strict seven-grant profile on
// ephemeral in-memory storage. It returns an http.Handler serving the
// discovery document, the JWKS endpoint and every protocol route the
// enabled features derive — the advertised metadata cannot drift from the
// mounted endpoints.
//
// Ephemeral by design, each announced loudly at construction: the composite
// signing key, the token encryption key, the pairwise salt and every store
// are regenerated at boot; nothing survives a restart. The demo Basic
// login accepts hello/world. This is a development posture: NOT for
// production.
//
// Caller-supplied assembly options are appended after the preset defaults,
// so they override any preset slot (last write wins).
func Dev(issuer string, opts ...assembly.Option) (http.Handler, error) {
	return DevWithOptions(issuer, nil, opts...)
}

// DevWithOptions is Dev with preset-level configuration (warning sink).
func DevWithOptions(issuer string, presetOpts []Option, opts ...assembly.Option) (http.Handler, error) {
	cfgp := &presetConfig{warn: func(msg string) { log.Println("WARNING:", msg) }}
	for _, o := range presetOpts {
		if o != nil {
			o(cfgp)
		}
	}

	// Loud posture: every ephemeral choice is announced.
	cfgp.warnf("dev preset: ephemeral signing key — tokens will not survive a restart; NOT for production")
	cfgp.warnf("dev preset: ephemeral pairwise salt — subject identifiers will not survive a restart; NOT for production")
	cfgp.warnf("dev preset: in-memory storage — all state is lost on restart; NOT for production")

	// Ephemeral material, per instance (no package-level state).
	mat, err := newEphemeralMaterial()
	if err != nil {
		return nil, fmt.Errorf("preset: %w", err)
	}
	storageKey, signingKey, encryptionKey := mat.storageKey, mat.signingKey, mat.encryptionKey
	pairwiseEncoder := pairwise.Hash(mat.pairwiseSalt)

	// Storage (in-memory, ephemeral).
	clients := inmemory.Clients()
	resources := inmemory.Resources()
	tokens := inmemory.Tokens(storageKey)
	proofs := inmemory.DPoPProofs()
	authRequests := inmemory.AuthorizationRequests(storageKey)
	authSessions := inmemory.AuthorizationCodeSessions(storageKey)
	deviceSessions := inmemory.DeviceCodeSessions(storageKey)
	backchannelSessions := inmemory.BackchannelAuthenticationSessions(storageKey)
	userCodeAttempts := inmemory.UserCodeAttempts()

	// Token serialization: HPKE-encrypted JWTs (sign-then-encrypt) over the
	// composite signed inner tokens, mirroring the reference assembly.
	keyProvider := jwk.KeyProviderFunc(func(context.Context) (jwk.Key, error) { return signingKey, nil })
	encryptionKeyProvider := jwk.KeyProviderFunc(func(context.Context) (jwk.Key, error) { return encryptionKey, nil })
	atSerializer := sdktoken.Encryption(
		jwt.AccessTokenSigner(jwk.MLDSA44Ed25519, keyProvider),
		hpke.Encrypter(hpke.HPKE7, encryptionKeyProvider),
	)
	rtSerializer := sdktoken.Encryption(
		jwt.RefreshTokenSigner(jwk.MLDSA44Ed25519, keyProvider),
		hpke.Encrypter(hpke.HPKE7, encryptionKeyProvider),
	)
	accessTokens := sdktoken.AccessToken(atSerializer)
	refreshTokens := sdktoken.RefreshToken(rtSerializer)

	// Services for the user-facing surfaces.
	authDetailsValidator := authzdetails.NewStaticValidator(authzDetailsTypeSet(devAuthDetailsTypes))
	authz := authorization.New(clients, authRequests, authSessions,
		generator.DefaultAuthorizationCode(), generator.DefaultRequestURI(), authDetailsValidator)
	devicez := device.New(clients, deviceSessions, generator.DefaultDeviceCode(),
		generator.DefaultDeviceUserCode(), userCodeAttempts, authDetailsValidator)
	backchannelz := backchannel.New(clients, backchannelSessions, generator.DefaultAuthReqID(),
		backchannel.LoginHintResolver(), authDetailsValidator, []string{"ES256", jwk.MLDSA44Ed25519})

	// Assemble: strict seven-grant profile, preset defaults then caller
	// overrides (last write wins).
	assembler := assembly.NewAuthorizationServer(issuer,
		assembly.WithClients(clients),
		assembly.WithAuthorizationRequests(authRequests),
		assembly.WithAuthorizationCodeSessions(authSessions),
		assembly.WithDeviceCodeSessions(deviceSessions),
		assembly.WithBackchannelSessions(backchannelSessions),
		assembly.WithTokens(tokens),
		assembly.WithResources(resources),
		assembly.WithDPoPProofs(proofs),
		assembly.WithUserCodeAttempts(userCodeAttempts),
		assembly.WithAccessTokens(accessTokens),
		assembly.WithRefreshTokens(refreshTokens),
	).Enable(
		features.AuthorizationCodeGrant(),
		features.RefreshTokenGrant(),
		features.ClientCredentialsGrant(),
		features.DeviceCodeGrant(),
		features.TokenExchangeGrant(),
		features.JWTBearerGrant(),
		features.CIBAGrant(),
	).WithOptions(opts...)
	cfg, err := assembler.Build()
	if err != nil {
		return nil, fmt.Errorf("preset: assembly failed: %w", err)
	}

	// Presentation inputs.
	pres := newPresentationInputs(issuer, clients, proofs, keyProvider, signingKey)

	// Derived discovery document (default operator overrides) + protocol
	// routes from the enabled features.
	md := metadata.Derive(cfg, metadata.Overrides{})
	mux := http.NewServeMux()
	mux.Handle("/.well-known/oauth-authorization-server", httpkit.Metadata(md, jwt.ServerMetadata(jwk.MLDSA44Ed25519, pres.keys)))
	mux.Handle("/.well-known/openid-configuration", httpkit.Metadata(md, jwt.ServerMetadata(jwk.MLDSA44Ed25519, pres.keys)))
	mux.Handle(paths.JWKS, httpkit.JWKS(pres.keySet))
	if err := httpderive.Routes(cfg, httpderive.Deps{
		Authorization:           authz,
		Device:                  devicez,
		Backchannel:             backchannelz,
		ClientAuth:              pres.clientAuth,
		Login:                   pres.login,
		DPoPVerifier:            pres.dpopVerifier,
		Profiles:                pres.profiles,
		JARMEncoder:             pres.jarmEncoder,
		PairwiseEncoder:         pairwiseEncoder,
		RequestObjectAlgorithms: pres.requestObjectAlgorithms,
	}, mux); err != nil {
		return nil, fmt.Errorf("preset: route derivation failed: %w", err)
	}

	return mux, nil
}

// presentationInputs bundles the HTTP-surface wiring inputs: profiles,
// verifiers, encoders, the demo login seam and the client-authentication
// middleware.
type presentationInputs struct {
	profiles                profile.Server
	keys                    jwk.KeyProviderFunc
	keySet                  jwk.KeySetProviderFunc
	dpopVerifier            dpop.Verifier
	jarmEncoder             jarm.ResponseEncoder
	login                   func(http.Handler) http.Handler
	clientAuth              httpkit.Adapter
	requestObjectAlgorithms []string
}

func newPresentationInputs(issuer string, clients storage.ClientReader, proofs storage.DPoP, keyProvider jwk.KeyProviderFunc, signingKey jwk.Key) presentationInputs {
	profiles := profile.Strict()
	clientAssertionAlgorithms := []string{"ES256", jwk.MLDSA44Ed25519}
	keySet := jwk.KeySetProviderFunc(func(context.Context) (jwk.Set, error) {
		set := jwk.NewSet()
		if err := set.Set("keys", []jwk.Key{signingKey}); err != nil {
			return nil, err
		}
		return set, nil
	})
	login := httpkit.BasicAuthentication(func(u, p string) (string, *httpkit.AuthenticationEvent, bool) {
		// Demo credentials for the resource-owner login surface.
		if u == "hello" && p == "world" {
			return u, &httpkit.AuthenticationEvent{
				ACR:      "urn:solid:loa:1fa:any",
				AuthTime: uint64(time.Now().Unix()), //nolint:gosec // unix time is non-negative
			}, true
		}
		return "", nil, false
	})
	return presentationInputs{
		profiles:                profiles,
		keys:                    keyProvider,
		keySet:                  keySet,
		dpopVerifier:            dpop.DefaultVerifier(proofs, jwt.EmbeddedKeyVerifier(clientAssertionAlgorithms)),
		jarmEncoder:             jarm.Encoder(jwt.JARMSigner(jwk.MLDSA44Ed25519, keyProvider)),
		login:                   login,
		clientAuth:              httpkit.ClientAuthentication(clients, issuer, clientAssertionAlgorithms, nil, proofs, profiles),
		requestObjectAlgorithms: []string{jwk.MLDSA44Ed25519},
	}
}

// authzDetailsTypeSet converts a slice to the set NewStaticValidator takes.
func authzDetailsTypeSet(types []string) map[string]struct{} {
	out := make(map[string]struct{}, len(types))
	for _, t := range types {
		out[t] = struct{}{}
	}
	return out
}

// ephemeralSigningKey generates a fresh composite signing key (per
// instance: no package-level state, distinct keys per Dev() call).
func ephemeralSigningKey() (jwk.Key, error) {
	ck, err := compsig.GenerateKey(compsig.MLDSA44Ed25519)
	if err != nil {
		return nil, err
	}
	signingKey, err := jwk.NewCompositeKey(ck)
	if err != nil {
		return nil, err
	}
	if err := signingKey.Set(jwk.AlgorithmKey, jwk.MLDSA44Ed25519); err != nil {
		return nil, err
	}
	if err := signingKey.Set(jwk.KeyUsageKey, "sig"); err != nil {
		return nil, err
	}
	// Derive a stable kid (RFC 7638 thumbprint) so JWKS lookups and token
	// headers match.
	if err := jwk.AssignKeyID(signingKey); err != nil {
		return nil, err
	}
	return signingKey, nil
}

// ephemeralEncryptionKey generates a fresh P-256 key for HPKE token
// encryption (alg deliberately unset — the suite is selected by the
// hpke.Encrypter constructor, mirroring the reference assembly).
func ephemeralEncryptionKey() (jwk.Key, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	encryptionKey, err := jwxjwk.Import(priv)
	if err != nil {
		return nil, err
	}
	if err := encryptionKey.Set(jwk.KeyUsageKey, "enc"); err != nil {
		return nil, err
	}
	if err := jwk.AssignKeyID(encryptionKey); err != nil {
		return nil, err
	}
	return encryptionKey, nil
}

// ephemeralMaterial is the per-instance secret material of a dev preset:
// regenerated at every Dev() call, never shared (two presets hold
// distinct keys — asserted by test).
type ephemeralMaterial struct {
	storageKey    []byte
	signingKey    jwk.Key
	encryptionKey jwk.Key
	pairwiseSalt  []byte
}

func newEphemeralMaterial() (ephemeralMaterial, error) {
	storageKey := make([]byte, 32)
	if _, err := rand.Read(storageKey); err != nil {
		return ephemeralMaterial{}, fmt.Errorf("unable to generate storage key: %w", err)
	}
	signingKey, err := ephemeralSigningKey()
	if err != nil {
		return ephemeralMaterial{}, fmt.Errorf("unable to generate signing key: %w", err)
	}
	encryptionKey, err := ephemeralEncryptionKey()
	if err != nil {
		return ephemeralMaterial{}, fmt.Errorf("unable to generate encryption key: %w", err)
	}
	pairwiseSalt := make([]byte, 32)
	if _, err := rand.Read(pairwiseSalt); err != nil {
		return ephemeralMaterial{}, fmt.Errorf("unable to generate pairwise salt: %w", err)
	}
	return ephemeralMaterial{
		storageKey:    storageKey,
		signingKey:    signingKey,
		encryptionKey: encryptionKey,
		pairwiseSalt:  pairwiseSalt,
	}, nil
}
