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

package inmemory

import (
	"context"
	"fmt"
	"sync"

	tokenv1 "zntr.io/solid/api/oidc/token/v1"
	"zntr.io/solid/server/storage"
)

type tokenStorage struct {
	idIndex    sync.Map
	valueIndex sync.Map
	derive     *deriveHasher
	consumeMu  sync.Mutex
}

// Tokens returns a token manager.
// Tokens returns an in-memory token storage keyed by the given secret key.
// This implementation is intended for examples and tests only.
func Tokens(secretKey []byte) storage.Token {
	return &tokenStorage{
		idIndex:    sync.Map{},
		valueIndex: sync.Map{},
		derive:     newDeriveHasher(secretKey),
	}
}

// -----------------------------------------------------------------------------

func (s *tokenStorage) Create(ctx context.Context, issuer string, t *tokenv1.Token) error {
	// Check parameters
	if t == nil {
		return fmt.Errorf("unable to store nil token")
	}

	// Clone the token object
	tCopy := t.CloneVT()

	// Compute token value hash
	tCopy.Value = s.deriveValue(issuer, tCopy.Value)

	s.idIndex.Store(tCopy.TokenId, tCopy)
	s.valueIndex.Store(tCopy.Value, tCopy)

	// No error
	return nil
}

func (s *tokenStorage) GetByValue(ctx context.Context, issuer, value string) (*tokenv1.Token, error) {
	// Check is client exists
	client, ok := s.valueIndex.Load(s.deriveValue(issuer, value))
	if !ok {
		return nil, storage.ErrNotFound
	}

	// No error
	return client.(*tokenv1.Token), nil
}

func (s *tokenStorage) GetByGrantID(ctx context.Context, issuer, grantID string) []*tokenv1.Token {
	// Collect every token bound to the grant family.
	result := []*tokenv1.Token{}
	s.idIndex.Range(func(_, v any) bool {
		t, ok := v.(*tokenv1.Token)
		if !ok || t.Metadata == nil || t.Metadata.GrantId != grantID {
			return true
		}
		result = append(result, t)
		return true
	})

	// No error
	return result
}

func (s *tokenStorage) GetByClientID(ctx context.Context, clientID string) []*tokenv1.Token {
	// Collect every token issued to the client.
	result := []*tokenv1.Token{}
	s.idIndex.Range(func(_, v any) bool {
		t, ok := v.(*tokenv1.Token)
		if !ok || t.Metadata == nil || t.Metadata.ClientId != clientID {
			return true
		}
		result = append(result, t)
		return true
	})

	// No error
	return result
}

// Revoke marks the token addressed by id as REVOKED. Stored tokens are
// immutable: the transition stores a fresh clone, never a mutation of the
// shared object (concurrent readers clone stored values without a lock).
func (s *tokenStorage) Revoke(ctx context.Context, issuer, id string) error {
	s.consumeMu.Lock()
	defer s.consumeMu.Unlock()

	// Retrieve token
	x, ok := s.idIndex.Load(id)
	if !ok {
		return storage.ErrNotFound
	}
	t, ok := x.(*tokenv1.Token)
	if !ok {
		return storage.ErrNotFound
	}

	// Set as revoked on a detached copy
	revoked := t.CloneVT()
	revoked.Status = tokenv1.TokenStatus_TOKEN_STATUS_REVOKED

	// Update maps
	s.idIndex.Store(revoked.TokenId, revoked)
	s.valueIndex.Store(revoked.Value, revoked)

	// No error
	return nil
}

// -----------------------------------------------------------------------------

func (s *tokenStorage) deriveValue(issuer, value string) string {
	return s.derive.deriveHex("solid:token:v1", issuer, value)
}
