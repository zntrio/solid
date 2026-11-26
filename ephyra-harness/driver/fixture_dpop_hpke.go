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
// KIND, either express or implied. See the License for the
// specific language governing permissions and limitations
// under the License.

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"sync"

	jwxjwk "github.com/lestrrat-go/jwx/v3/jwk"

	"zntr.io/solid/sdk/dpop"
	"zntr.io/solid/sdk/jwk"
	"zntr.io/solid/sdk/token"
	tokenhpke "zntr.io/solid/sdk/token/hpke"
	jwttoken "zntr.io/solid/sdk/token/jwt"
)

// inMemoryProofStore is a single-process RFC 9449 jti one-time store.
type inMemoryProofStore struct {
	mu     sync.Mutex
	burned map[string]struct{}
}

func newInMemoryProofStore() *inMemoryProofStore {
	return &inMemoryProofStore{burned: map[string]struct{}{}}
}

func (s *inMemoryProofStore) Register(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.burned[id] = struct{}{}
	return nil
}

func (s *inMemoryProofStore) Exists(_ context.Context, id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.burned[id]
	return ok, nil
}

func (s *inMemoryProofStore) RegisterIfAbsent(_ context.Context, id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.burned[id]; ok {
		return false, nil
	}
	s.burned[id] = struct{}{}
	return true, nil
}

// newDPoPHpkeFixture wires the dpop and hpke members of f using the main
// fixture's signing key (proof + inner JWT) and verifier.
func newDPoPHpkeFixture(f *tokenFixture, signingKey jwk.Key, jwtVerifier token.Verifier) error {
	proofKP := func(context.Context) (jwk.Key, error) { return signingKey, nil }

	// DPoP: RFC 9449 prover/verifier over the fixture ES256 key.
	f.dpopProver = dpop.DefaultProver(jwttoken.DPoPSigner("ES256", proofKP))
	f.dpopVerifier = dpop.DefaultVerifier(newInMemoryProofStore(), jwtVerifier)

	// Inner signer for the HPKE round trip (at+jwt access token shape).
	f.innerSigner = jwttoken.AccessTokenSigner("ES256", proofKP)

	// HPKE: a fresh EC P-256 key pair reserved for encryption (use=enc),
	// valid for HPKE-0 / HPKE-7 (P-256 KEM suites).
	encPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	encPrivKey, err := jwxjwk.Import(encPriv)
	if err != nil {
		return err
	}
	if err := encPrivKey.Set(jwxjwk.KeyUsageKey, "enc"); err != nil {
		return err
	}
	if err := encPrivKey.Set(jwxjwk.KeyIDKey, "ephyra-enc-key"); err != nil {
		return err
	}
	// The decrypt-side key set carries the PRIVATE key (the verifier is
	// the decapsulation-key holder, mirroring sdk/token/hpke/hpke_test.go
	// section "the decrypt-side key set carries the private key").
	encSet := jwxjwk.NewSet()
	if err := encSet.AddKey(encPrivKey); err != nil {
		return err
	}

	f.encPrivJWK = encPrivKey
	f.encPubSetP = func(context.Context) (jwk.Set, error) { return encSet, nil }
	f.hpkeVerifier = tokenhpke.Verifier(f.encPubSetP, jwtVerifier)

	return nil
}
