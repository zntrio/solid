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

package clientauthentication

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// fakeAssertionClaims is a minimal assertionClaims driving
// validateAssertionTemporal directly.
type fakeAssertionClaims struct {
	iat uint64
	exp uint64
	nbf uint64
}

func (f fakeAssertionClaims) issuedAt() uint64  { return f.iat }
func (f fakeAssertionClaims) expiresAt() uint64 { return f.exp }
func (f fakeAssertionClaims) notBefore() uint64 { return f.nbf }

// Test_validateAssertionTemporal_clockSkewWindow pins the FAPI 2.0
// section 5.3.2.1(13) temporal window: iat and nbf are accepted up to the
// clock-skew tolerance into the future and rejected beyond it.
func Test_validateAssertionTemporal_clockSkewWindow(t *testing.T) {
	now := uint64(time.Now().Unix()) //nolint:gosec // unix time is non-negative
	skew := uint64(assertionClockSkew.Seconds())

	tests := []struct {
		name   string
		claims fakeAssertionClaims
		want   error
	}{
		{
			name:   "iat within the skew window is accepted",
			claims: fakeAssertionClaims{iat: now + skew - 1, exp: now + 300},
			want:   nil,
		},
		{
			name:   "iat beyond the skew window is rejected",
			claims: fakeAssertionClaims{iat: now + skew + 30, exp: now + 300},
			want:   errAssertionIAFuture,
		},
		{
			name:   "nbf within the skew window is accepted",
			claims: fakeAssertionClaims{iat: now, exp: now + 300, nbf: now + skew - 1},
			want:   nil,
		},
		{
			name:   "nbf beyond the skew window is rejected",
			claims: fakeAssertionClaims{iat: now, exp: now + 300, nbf: now + skew + 30},
			want:   errAssertionNBFFuture,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateAssertionTemporal(tt.claims)
			if tt.want == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, tt.want)
			}
		})
	}
}
