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

package jwt

import (
	"fmt"

	jwxjwk "github.com/lestrrat-go/jwx/v3/jwk"

	"zntr.io/solid/sdk/jwk"
)

// PQ/T composite signature signing support (draft-ietf-jose-pq-composite-
// sigs) is implemented in sdk/jwk: the AKP key type, its JWK parser, and
// the golang-jwt signing-method registrations (the five composite
// algorithms). Importing sdk/jwk registers the methods with the golang-jwt
// registry.

// MaterializeSigningKey resolves the raw Go key suitable for golang-jwt
// signing/verification from a jwk.Key. Composite AKP keys are unwrapped to
// their raw compsig key; every other key type is materialized via
// jwk.Export. The returned value is the key to pass to
// gojwt.Token.SignedString or SigningMethod.Verify.
func MaterializeSigningKey(key jwk.Key) (any, error) {
	// Composite AKP keys are not supported by jwx; unwrap them to the
	// raw composite key (private or public).
	if ck, ok := key.(*jwk.CompositeKey); ok {
		if priv := ck.PrivateKey(); priv != nil {
			return priv, nil
		}
		if pub := ck.CompositePublicKey(); pub != nil {
			return pub, nil
		}
		return nil, fmt.Errorf("composite key has no key material")
	}

	var raw any
	if err := jwxjwk.Export(key, &raw); err != nil {
		return nil, fmt.Errorf("unable to materialize key: %w", err)
	}
	return raw, nil
}
