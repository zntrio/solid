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

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"zntr.io/solid/client"
	exampleenv "zntr.io/solid/examples/internal/exampleenv"
	"zntr.io/solid/examples/internal/flowlog"
	"zntr.io/solid/sdk/dpop"
	"zntr.io/solid/sdk/jwk"
	"zntr.io/solid/sdk/token/jwt"
)

// flowlogClient is the shared HTTP client printing the protocol flow
// (request and response) to stdout for every exchange in the demo.
var flowlogClient = flowlog.New()

func main() {
	ctx := context.Background()

	// AS issuer identifier, overridable with SOLID_EXAMPLE_ISSUER.
	issuer := exampleenv.Or("SOLID_EXAMPLE_ISSUER", "http://127.0.0.1:8080")

	// Create OIDC client instance
	oidcClient, err := client.HTTP(ctx, issuer, &client.Options{
		ClientID:   "t8p9duw4n2klximkv3kagaud796ul67g",
		JWK:        []byte(`{"alg":"ML-DSA-44-Ed25519","priv":"c29saWQtZGV2Y2wtc2VlZC0wMDAwMDAwMDAwMDAwMTFzb2xpZC1kZXZjbC1lZDI1NTE5LXNlZWQtMDAwMDAwMQ","kid":"t8p9duw4n2klximkv3kagaud796ul67g","kty":"AKP","pub":"YqUxcCCeH5ebaagD6LG827D34ImGQNOaGX-C1aIDPGYLqYbUSczC6cwL_nIqr95XKBO8Mmczgmjd3TnWclerRnZbq6NJSFgaETNdqKbXiDJYV-HNsIn0UnWKVdi2z-vjLE2gD3bq3sVEouUh4RGd0Fmjq5zsVKWT52xEzzKh4uM6ALqMbaXZq1x7oCaEVFlFyXxsFmq_beJY1Nv71y6159GxyfzxsCg6Haf8fue9lICwF8pl_AHxcypR1uQdZ7URhAku8dt1WFJwSyq_aEfhrmOAXOO44X2rNH7cEke-uuHZ3CVxxERiKvA-ilVlQMQlJnyM081LemqN-I8gahPHywllB5QGFQkAV1QHyMYh_6lN9aLLEc6Yk0Q2x9xsceetp-qxtJa7HkE5NDF7hHErtJ8PkXsEqXNjHFogO7YjGPALOSQos0_AkmNhm1cEZDrAzzrRznhHNQnMHWq8wqQ7WpX0Vgaf3s3_FIEobX_tu4hvRrmVFfMqKlijqLNJE_2VjBKcy51tm3LNiq07X-XduRfhx0VRYFty6zWbfFTBzY1YkuEPy8TuG2_l5g39vsdwMu_dy_fRbcS6ReaSJSYZWlKcEloFxJuhoOlU2d5zgbEngjp52K0b96LuTwpk_8XVtFjR_RXSxWukAKQSbk72viRCujjVIP8DCla1GWL2m4QKPCSa35-KHAGLZ7mxw5VRrA-cqh9SDSiHO5gKiCRTM9yvqKDOBLy_DeIOVoe9EGIsUHshCEXFmJ9d6x_14tOPZmYqmi3jlB7DaatfEeBKjrl582E_gy7bg-PW3HrBxigp17JpRteDtiHmhx5YxuH7oaqufLZlE5C2AcGpfUvbsUsS51qa4CbkBsbcOa973gffWkckqiLxuLvnOjAgRZUQF5kEpAjd9FVi3cldN7WdiU1X3LzSsoVs9Y1yS-hdp0bMPLElFngvYE8w63zGB1OoEXoDgArhrDQH41O1IzzsMTvkaG5RdJAMnHs5baNQURbmhSL0atzXcdDFPoUQkn_pNbDDTzl5nhl8sMSeoqnwy8pE83PJx-1_kywhi5IbRtc69AKHhYh5YJ-um2e1dN3_2Wwaz2mpRZyHA5pMR1mJSu36MjfaBDL4tEMIf8XR9zJwfmfTsZp6KhC8OyiLwCc3TkcWkLzd_F6R1o9asWR0Huzu9U1Lds2hpi-O5YSbnGXXlcXmoco47zwAY0E0s3XPzapdfdsVCdLxfsDdV7VBB4k3k9ROjENiEYa4cQ-R84iWwnaKJpiOsJzyyr47Lxc1OPQsT4TDOkYpE_-ncqiPXEdS8DmVeCuqSkMA4KhMaYm27-UX2TmPiQk8164gGHXF-rnBv2QZsKFlKhHow250UScDnizoeSznyEeTigEEIaE1NI4wpN4EbdTqscQA5hPAMY1Y_s9sAEkX7nedKId69dVdIRCInFiPE0YHDYOxg9kVCrr4DurSrfh4b9InAmc3bkA_HaHGP8LTw1LD_dqM6kGuxGTG0bzfmBmIWBNcKIc0pAjVJvt_S0Yk4gv1T9OSf-9pIIs59ORiC42kM-2dVHc1jYroVpIDgesCGWbfClr-RvowX0dF34zjgYeIT8pE_JmVjT1it6lVwyeTJ1zOh0Uufr9vinBuNozOs5YHM_HUqmw5xxZzYY2WB9C7D5rAF9471G4TDDaa8JEKH09BBVXdWjQmrmxiXdijNAqBHdxIzDpv7rOmxTQslJqlinn4mj4xw5dnJKZzAHUL6y6z7I0AYq5z2fxsM7huRga3wLqn8G_ZLdDFQzKLP72sRmx_","use":"sig"}`),
		HTTPClient: flowlog.New(),
	})
	if err != nil {
		panic(err)
	}

	// Create client assertion
	assertion, err := oidcClient.Assertion()
	if err != nil {
		panic(err)
	}

	// The fixture client requires DPoP-bound access tokens: mint a proof
	// with the client's ML-DSA key and drive the token request manually.
	dpopKeySet, err := jwk.Parse([]byte(`{"kty":"AKP","alg":"ML-DSA-44-Ed25519","kid":"t8p9duw4n2klximkv3kagaud796ul67g","use":"sig","pub":"YqUxcCCeH5ebaagD6LG827D34ImGQNOaGX-C1aIDPGYLqYbUSczC6cwL_nIqr95XKBO8Mmczgmjd3TnWclerRnZbq6NJSFgaETNdqKbXiDJYV-HNsIn0UnWKVdi2z-vjLE2gD3bq3sVEouUh4RGd0Fmjq5zsVKWT52xEzzKh4uM6ALqMbaXZq1x7oCaEVFlFyXxsFmq_beJY1Nv71y6159GxyfzxsCg6Haf8fue9lICwF8pl_AHxcypR1uQdZ7URhAku8dt1WFJwSyq_aEfhrmOAXOO44X2rNH7cEke-uuHZ3CVxxERiKvA-ilVlQMQlJnyM081LemqN-I8gahPHywllB5QGFQkAV1QHyMYh_6lN9aLLEc6Yk0Q2x9xsceetp-qxtJa7HkE5NDF7hHErtJ8PkXsEqXNjHFogO7YjGPALOSQos0_AkmNhm1cEZDrAzzrRznhHNQnMHWq8wqQ7WpX0Vgaf3s3_FIEobX_tu4hvRrmVFfMqKlijqLNJE_2VjBKcy51tm3LNiq07X-XduRfhx0VRYFty6zWbfFTBzY1YkuEPy8TuG2_l5g39vsdwMu_dy_fRbcS6ReaSJSYZWlKcEloFxJuhoOlU2d5zgbEngjp52K0b96LuTwpk_8XVtFjR_RXSxWukAKQSbk72viRCujjVIP8DCla1GWL2m4QKPCSa35-KHAGLZ7mxw5VRrA-cqh9SDSiHO5gKiCRTM9yvqKDOBLy_DeIOVoe9EGIsUHshCEXFmJ9d6x_14tOPZmYqmi3jlB7DaatfEeBKjrl582E_gy7bg-PW3HrBxigp17JpRteDtiHmhx5YxuH7oaqufLZlE5C2AcGpfUvbsUsS51qa4CbkBsbcOa973gffWkckqiLxuLvnOjAgRZUQF5kEpAjd9FVi3cldN7WdiU1X3LzSsoVs9Y1yS-hdp0bMPLElFngvYE8w63zGB1OoEXoDgArhrDQH41O1IzzsMTvkaG5RdJAMnHs5baNQURbmhSL0atzXcdDFPoUQkn_pNbDDTzl5nhl8sMSeoqnwy8pE83PJx-1_kywhi5IbRtc69AKHhYh5YJ-um2e1dN3_2Wwaz2mpRZyHA5pMR1mJSu36MjfaBDL4tEMIf8XR9zJwfmfTsZp6KhC8OyiLwCc3TkcWkLzd_F6R1o9asWR0Huzu9U1Lds2hpi-O5YSbnGXXlcXmoco47zwAY0E0s3XPzapdfdsVCdLxfsDdV7VBB4k3k9ROjENiEYa4cQ-R84iWwnaKJpiOsJzyyr47Lxc1OPQsT4TDOkYpE_-ncqiPXEdS8DmVeCuqSkMA4KhMaYm27-UX2TmPiQk8164gGHXF-rnBv2QZsKFlKhHow250UScDnizoeSznyEeTigEEIaE1NI4wpN4EbdTqscQA5hPAMY1Y_s9sAEkX7nedKId69dVdIRCInFiPE0YHDYOxg9kVCrr4DurSrfh4b9InAmc3bkA_HaHGP8LTw1LD_dqM6kGuxGTG0bzfmBmIWBNcKIc0pAjVJvt_S0Yk4gv1T9OSf-9pIIs59ORiC42kM-2dVHc1jYroVpIDgesCGWbfClr-RvowX0dF34zjgYeIT8pE_JmVjT1it6lVwyeTJ1zOh0Uufr9vinBuNozOs5YHM_HUqmw5xxZzYY2WB9C7D5rAF9471G4TDDaa8JEKH09BBVXdWjQmrmxiXdijNAqBHdxIzDpv7rOmxTQslJqlinn4mj4xw5dnJKZzAHUL6y6z7I0AYq5z2fxsM7huRga3wLqn8G_ZLdDFQzKLP72sRmx_","priv":"c29saWQtZGV2Y2wtc2VlZC0wMDAwMDAwMDAwMDAwMTFzb2xpZC1kZXZjbC1lZDI1NTE5LXNlZWQtMDAwMDAwMQ"}`))
	if err != nil {
		panic(err)
	}
	prover := dpopProver(dpopKeySet)
	proof, err := prover.Prove("POST", issuer+"/token")
	if err != nil {
		panic(err)
	}

	// Retrieve an access token (client_credentials with a DPoP proof).
	t := fetchAccessToken(ctx, assertion, proof)

	// Let some time to persistence to sync.
	time.Sleep(1000 * time.Millisecond)

	// The access token is DPoP-bound: mint a fresh proof carrying the token
	// value and present it with the DPoP authorization scheme.
	resourceProof, err := prover.Prove("POST", "http://127.0.0.1:8085/machine", dpop.WithTokenValue(t.AccessToken))
	if err != nil {
		panic(err)
	}

	// Call the timestamp service
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://127.0.0.1:8085/machine", http.NoBody)
	if err != nil {
		panic(err)
	}

	// Set the access token value.
	req.Header.Set("Authorization", fmt.Sprintf("DPoP %s", t.AccessToken))
	req.Header.Set("DPoP", resourceProof)

	// Use OAuth2 client
	resp, err := flowlogClient.Do(req)
	if err != nil {
		panic(err)
	}

	defer func() { _ = resp.Body.Close() }()
	timestampRaw, err := io.ReadAll(resp.Body)
	if err != nil {
		panic(err)
	}

	fmt.Println(string(timestampRaw))
}

// dpopProver prepares the DPoP prover backed by the client ML-DSA key.
func dpopProver(keySet jwk.Set) dpop.Prover {
	key, _ := keySet.Key(0)
	return dpop.DefaultProver(jwt.DPoPSigner("ML-DSA-44-Ed25519", func(context.Context) (jwk.Key, error) {
		return key, nil
	}))
}

// fetchAccessToken drives the token endpoint with the client assertion and
// the DPoP proof, and decodes the issued access token.
func fetchAccessToken(ctx context.Context, assertion, proof string) client.Token {
	params := url.Values{}
	params.Add("grant_type", "client_credentials")
	params.Add("resource", "http://127.0.0.1:8085") // RFC 8707 resource indicator: the timestamp service (registered as such in inmemory.Resources)
	params.Add("scope", "timestamp:read openid")
	params.Add("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
	params.Add("client_assertion", assertion)
	tokenReq, err := http.NewRequestWithContext(ctx, http.MethodPost, exampleenv.Or("SOLID_EXAMPLE_ISSUER", "http://127.0.0.1:8080")+"/token", strings.NewReader(params.Encode()))
	if err != nil {
		panic(err)
	}
	tokenReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokenReq.Header.Set("DPoP", proof)
	tokenResp, err := flowlogClient.Do(tokenReq)
	if err != nil {
		panic(err)
	}
	defer func() { _ = tokenResp.Body.Close() }()
	var t client.Token
	if err := json.NewDecoder(tokenResp.Body).Decode(&t); err != nil {
		panic(err)
	}
	if t.AccessToken == "" {
		panic("no access token in token response")
	}
	return t
}
