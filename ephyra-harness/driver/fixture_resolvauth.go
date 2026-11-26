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
	"encoding/json"
	"fmt"
	"sync"

	clientv1 "zntr.io/solid/api/oidc/client/v1"
	"zntr.io/solid/sdk/cimd"
	"zntr.io/solid/server/clientauthentication"
	"zntr.io/solid/server/storage"
)

// cimdFetcher serves documents from a static map.
type cimdFetcher struct {
	mu   sync.Mutex
	docs map[string][]byte
}

func (f *cimdFetcher) Fetch(_ context.Context, clientID string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	doc, ok := f.docs[clientID]
	if !ok {
		return nil, fmt.Errorf("fetch: no document for %q", clientID)
	}
	return doc, nil
}

func (f *cimdFetcher) put(clientID string, doc []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.docs[clientID] = doc
}

// memClientReader is a static storage.ClientReader.
type memClientReader struct {
	mu      sync.Mutex
	clients map[string]*clientv1.Client
}

func (r *memClientReader) Get(_ context.Context, id string) (*clientv1.Client, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.clients[id]
	if !ok {
		return nil, storage.ErrNotFound
	}
	return c, nil
}

func (r *memClientReader) GetByName(_ context.Context, name string) (*clientv1.Client, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.clients {
		if c.ClientName == name {
			return c, nil
		}
	}
	return nil, storage.ErrNotFound
}

// memDPoP is a single-use jti store for client assertion replay checks.
type memDPoP struct {
	mu     sync.Mutex
	burned map[string]struct{}
}

func (s *memDPoP) Register(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.burned[id] = struct{}{}
	return nil
}

func (s *memDPoP) Exists(_ context.Context, id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.burned[id]
	return ok, nil
}

func (s *memDPoP) RegisterIfAbsent(_ context.Context, id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.burned[id]; ok {
		return false, nil
	}
	s.burned[id] = struct{}{}
	return true, nil
}

const authClientID = "ephyra-auth-client"

// rawAdd is the policy add operator value for the fixture policy.
var rawAdd = json.RawMessage(`["security@example.org"]`)

// newResolvAuthFixture wires the CIMD resolver and clientauthentication
// members of f.
func newResolvAuthFixture(f *tokenFixture) error {
	// --- CIMD resolvers: plain and policy-applied ---
	f.cimdFetch = &cimdFetcher{docs: map[string][]byte{}}
	f.cimdResolve = cimd.NewResolver(f.cimdFetch)
	f.cimdPolicyResolve = cimd.NewPolicyResolver(f.cimdFetch, cimd.Policy{
		"contacts": cimd.PolicyEntry{Add: &rawAdd},
	})

	// --- clientauthentication: private_key_jwt over a registered client ---
	// The client's JWKS is the main fixture's public key set.
	jwksJSON, err := json.Marshal(f.mainKeySet)
	if err != nil {
		return err
	}
	f.authClients = &memClientReader{clients: map[string]*clientv1.Client{
		authClientID: {
			ClientId:                authClientID,
			Jwks:                    jwksJSON,
			TokenEndpointAuthMethod: "private_key_jwt",
		},
	}}
	f.authProofs = &memDPoP{burned: map[string]struct{}{}}
	f.authProcessor = clientauthentication.PrivateKeyJWT(f.authClients, f.authProofs, fixtureIssuer, []string{"ES256"})

	return nil
}
