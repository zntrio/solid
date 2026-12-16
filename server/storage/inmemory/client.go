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
	"strings"
	"sync"

	clientv1 "zntr.io/solid/api/oidc/client/v1"
	"zntr.io/solid/oidc"
	random "zntr.io/solid/sdk/random"
	"zntr.io/solid/server/storage"
)

type clientStorage struct {
	mu      sync.RWMutex
	backend map[string]*clientv1.Client
}

// Clients returns a client manager pre-seeded with reference fixtures for
// the example assemblies. This implementation is intended for examples and
// tests only.
func Clients() storage.Client {
	return &clientStorage{
		backend: defaultClients,
	}
}

// defaultClients holds the reference client fixtures used by the example
// assemblies.

// Reference fixture values shared across the example clients.
const (
	fixtureIntrospectionClientID = "https://rs.example.org/timestamp"
	fixtureSectorIdentifier      = "http://127.0.0.1:8085"
	fixtureContactEmail          = "foo@bar.com"
	spiffeMyOAuthClientID        = "spiffe://example.org/my-oauth-client"
	spiffeX509WorkloadID         = "spiffe://example.org/x509-workload"
	spiffeWITWorkloadID          = "spiffe://example.org/wit-workload"
	cibaClientID                 = "ciba-fixture-client"
	// ES256 P-256 signing key shared with the CIBA example client
	// (integration test fixture key, client authentication + signed
	// request objects).
	cibaClientPrivateKey = `{"kty":"EC","d":"olYJLJ3aiTyP44YXs0R3g1qChRKnYnk7GDxffQhAgL8","use":"sig","crv":"P-256","x":"h6jud8ozOJ93MvHZCxvGZnOVHLeTX-3K9LkAvKy1RSs","y":"yY0UQDLFPM8OAgkOYfotwzXCGXtBYinBk1EURJQ7ONk","alg":"ES256"}`
	cibaClientJWKS       = `{"keys": [{"kty": "EC","use": "sig","crv": "P-256","x": "h6jud8ozOJ93MvHZCxvGZnOVHLeTX-3K9LkAvKy1RSs","y": "yY0UQDLFPM8OAgkOYfotwzXCGXtBYinBk1EURJQ7ONk","alg": "ES256"}]}`
)

var defaultClients = map[string]*clientv1.Client{
	"t8p9duw4n2klximkv3kagaud796ul67g": {
		ClientId:   "t8p9duw4n2klximkv3kagaud796ul67g",
		ClientType: clientv1.ClientType_CLIENT_TYPE_CONFIDENTIAL,
		ClientName: "test-client",
		Jwks: []byte(`{"keys":[
					{
						"kid":"t8p9duw4n2klximkv3kagaud796ul67g",
						"kty":"AKP",
						"alg":"ML-DSA-44-Ed25519",
						"use":"sig",
						"pub":"YqUxcCCeH5ebaagD6LG827D34ImGQNOaGX-C1aIDPGYLqYbUSczC6cwL_nIqr95XKBO8Mmczgmjd3TnWclerRnZbq6NJSFgaETNdqKbXiDJYV-HNsIn0UnWKVdi2z-vjLE2gD3bq3sVEouUh4RGd0Fmjq5zsVKWT52xEzzKh4uM6ALqMbaXZq1x7oCaEVFlFyXxsFmq_beJY1Nv71y6159GxyfzxsCg6Haf8fue9lICwF8pl_AHxcypR1uQdZ7URhAku8dt1WFJwSyq_aEfhrmOAXOO44X2rNH7cEke-uuHZ3CVxxERiKvA-ilVlQMQlJnyM081LemqN-I8gahPHywllB5QGFQkAV1QHyMYh_6lN9aLLEc6Yk0Q2x9xsceetp-qxtJa7HkE5NDF7hHErtJ8PkXsEqXNjHFogO7YjGPALOSQos0_AkmNhm1cEZDrAzzrRznhHNQnMHWq8wqQ7WpX0Vgaf3s3_FIEobX_tu4hvRrmVFfMqKlijqLNJE_2VjBKcy51tm3LNiq07X-XduRfhx0VRYFty6zWbfFTBzY1YkuEPy8TuG2_l5g39vsdwMu_dy_fRbcS6ReaSJSYZWlKcEloFxJuhoOlU2d5zgbEngjp52K0b96LuTwpk_8XVtFjR_RXSxWukAKQSbk72viRCujjVIP8DCla1GWL2m4QKPCSa35-KHAGLZ7mxw5VRrA-cqh9SDSiHO5gKiCRTM9yvqKDOBLy_DeIOVoe9EGIsUHshCEXFmJ9d6x_14tOPZmYqmi3jlB7DaatfEeBKjrl582E_gy7bg-PW3HrBxigp17JpRteDtiHmhx5YxuH7oaqufLZlE5C2AcGpfUvbsUsS51qa4CbkBsbcOa973gffWkckqiLxuLvnOjAgRZUQF5kEpAjd9FVi3cldN7WdiU1X3LzSsoVs9Y1yS-hdp0bMPLElFngvYE8w63zGB1OoEXoDgArhrDQH41O1IzzsMTvkaG5RdJAMnHs5baNQURbmhSL0atzXcdDFPoUQkn_pNbDDTzl5nhl8sMSeoqnwy8pE83PJx-1_kywhi5IbRtc69AKHhYh5YJ-um2e1dN3_2Wwaz2mpRZyHA5pMR1mJSu36MjfaBDL4tEMIf8XR9zJwfmfTsZp6KhC8OyiLwCc3TkcWkLzd_F6R1o9asWR0Huzu9U1Lds2hpi-O5YSbnGXXlcXmoco47zwAY0E0s3XPzapdfdsVCdLxfsDdV7VBB4k3k9ROjENiEYa4cQ-R84iWwnaKJpiOsJzyyr47Lxc1OPQsT4TDOkYpE_-ncqiPXEdS8DmVeCuqSkMA4KhMaYm27-UX2TmPiQk8164gGHXF-rnBv2QZsKFlKhHow250UScDnizoeSznyEeTigEEIaE1NI4wpN4EbdTqscQA5hPAMY1Y_s9sAEkX7nedKId69dVdIRCInFiPE0YHDYOxg9kVCrr4DurSrfh4b9InAmc3bkA_HaHGP8LTw1LD_dqM6kGuxGTG0bzfmBmIWBNcKIc0pAjVJvt_S0Yk4gv1T9OSf-9pIIs59ORiC42kM-2dVHc1jYroVpIDgesCGWbfClr-RvowX0dF34zjgYeIT8pE_JmVjT1it6lVwyeTJ1zOh0Uufr9vinBuNozOs5YHM_HUqmw5xxZzYY2WB9C7D5rAF9471G4TDDaa8JEKH09BBVXdWjQmrmxiXdijNAqBHdxIzDpv7rOmxTQslJqlinn4mj4xw5dnJKZzAHUL6y6z7I0AYq5z2fxsM7huRga3wLqn8G_ZLdDFQzKLP72sRmx_"
					}
				]}`),
		GrantTypes: []string{
			oidc.GrantTypeClientCredentials, // Machine-to-machine
		},
		TokenEndpointAuthMethod: oidc.AuthMethodPrivateKeyJWT,
		DpopBoundAccessTokens:   true,
		// RFC 7662 section 2.1: the example resource server introspects
		// this client's tokens at the timestamp endpoint.
		AuthorizedIntrospectionClients: []string{fixtureIntrospectionClientID},
		// Pairwise sector identitier
		SubjectType:      oidc.SubjectTypePairwise,
		SectorIdentifier: fixtureSectorIdentifier,
	},
	"6779ef20e75817b79602": {
		ClientId:        "6779ef20e75817b79602",
		ClientType:      clientv1.ClientType_CLIENT_TYPE_CONFIDENTIAL,
		ApplicationType: oidc.ApplicationTypeNative,
		ClientName:      "foo-test-client",
		GrantTypes: []string{
			// Native application profile (server/profile): PKCE
			// authorization code + refresh.
			oidc.GrantTypeAuthorizationCode, // User interaction
			oidc.GrantTypeRefreshToken,      // Act as user
		},
		ResponseTypes: []string{
			"code",
		},
		ResponseModes: []string{
			oidc.ResponseModeQueryJWT,
		},
		RedirectUris: []string{
			"http://127.0.0.1:8085/oidc/as/127.0.0.1",
		},
		Contacts: []string{
			fixtureContactEmail,
		},
		// Authentication RSA public key
		Jwks: []byte(`{
					"keys": [
						{
							"kid": "6779ef20e75817b79602",
							"kty": "AKP",
							"use": "sig",
							"alg": "ML-DSA-44-Ed25519",
							"pub": "JcIStVZdXjKVdc_0cdgGiaS9DKu1rAdBKonatVykZYPxqzwJEVcyi6fgivY0a58jnZJ3WsfxMfmiydHSRHNqfxwAhE3GPlb38Ce6n6VpzOr0buJvyOXpLqCesSEvmm4u9AJ3VHXExR_WjQbApUuzCAZOTewPd4b4IqYPyrtq0EzR82hZSAQ4_yryEe2vP_Cy8mNlOQEek-iHo6B-vVNppTu1OGlou36zElun3GsmZuVowmy5cpadoObqmu1l8os5dyUpfF7VFkBm3HL6oS2N3zFu5eTXic3RjWqEdT7wJ1pC7a5X0Swp4MV-htjj6YbVA51MhPVZrOM9JdhAuZjr_0WIZLhYzq28_e9ckesPQpm4a4HYzQAFjL2FPCS0GixJ0JJ6RALYt-yksmxuOqp7WVnEW7yTYlJfK3EvN71Z-Lw3Xh9j6XbaFsmE4pA1O6qBdo69E7DRAkddETnl8mUN9bGHjDegMh63mmVHyUN110GQB9jv1b_iI1-sJtUknYWqA7WoeUHSyOJ3EG2Py9KzTD1B_Q3gx1Q5MIYdT0J4SCOuZKTGIK-S6b0gOOa7PGMrWa3UdkpFCaXEuhOOW7X8MZqxsSmtbF8trRLmeKQDhumzbIqJ8UQBfHoJd7cedVT5HH6uJnI3b9EOmYv1AYlzAVLQT5IkSANQWnw8fxXHnCtkyioxv6WoxeP-j2_okjvEfptBUjY5pW2dgJtDh5kNT6vnwjoWQhV0b0IJhjrSyankFrneyckUORFYDTZJZRmlF0wyEFpCIHhYk-5m-r7B6QO3EdJukOvCD3uVcjp12E9F3Hs4CTfArdTvb7JqLOeXIl1EWRWJexSvMdlmjyx5Wf0bxye6Qt28jq_p7MuUGbEQl91yOC1ms4LOX9xSnwH_P54ZohymyuE4B5o75prGN-zaB-pMHGgpeIhGFoKX4f59drGtAO0Z0KgOpt7Fam6MSx8TCCpPVmSUw1q1VFCrMhukeXpf2ZgJjEJae6ROi1t7DxTcHtsq7FjO6F4fTD8W03fmY3vFYZTbywzaLPtZ2g-O4mKf76R5cWuvKV2eTKGocTsoepXCbfk-voNro_fsTn61JRfTAIOpIed_9PMAjPCoQ6CiQBlyR9EunNKSaT9dvGt3ppj_z6kI6U-yKUxxLpRwelHYd4rGIRYL6A7ugwMf-CFbb77CLvo4LP2Fe0y8RQ7g25MCnziv91CRQpBz5722yyUD8VhxgYThMXnO1BnAAk47Jk2PJXN7L0bn8Z6F-1DnCkViv6bvgz1C3wgZvzsmvXHHbj3KQzxz2nSAvHlR6MOKIBTZ6jmEkYGvoktvsIjpXLEENRO5IMAiWfEqbebCaFU1MUeJ77eMvNyTA4M_xDufycyYwqVleJV2rgQtZ9i96wRm1vah7Gp4wrEfjds1_zz-lUqZdR8T3lOwPRNzaxgXvKvBDvbkAjcOLq8H_Vb9KEFCV7F3bvDEI4XfKaL3J8T-rkv-g-rW2ejIxWmY7dgsemV_6xtrqGvWRkzZYd4RBOJRKKbV8B7j6zDF0VhpgSX5UB8nUxFZXn3GvoitXoZ3DEzp1LjwTSEqx-qro5SSOMhFpW1r9xpSlnhYEA8mw6Hyd0GYySpft_fYb5IDdL-DB_mrvfqEt2MXgLWFpRsUpN1TsRQb2AOlaL2rVfG5BZqC41rwyVJ6pEdkp5KgGHWeYO2HzYOLnqXYJiMufPRVdRN49YpoZvfrv2pvzBLgEU_WstjG2eH_ao5ycP4k8-hnqJI7qIH-7r5kdifslrhCQRj7wM1a5uMW-3Hv"
						}
					]
				}`),
		// Pairwise sector identitier
		SubjectType:      oidc.SubjectTypePairwise,
		SectorIdentifier: fixtureSectorIdentifier,
	},
	"public-client": {
		ClientId:        "public-client",
		ClientType:      clientv1.ClientType_CLIENT_TYPE_PUBLIC,
		ApplicationType: "cli",
		ClientName:      "cli-public-client",
		GrantTypes: []string{
			oidc.GrantTypeDeviceCode,   // Device-to-service
			oidc.GrantTypeRefreshToken, // Act as user
		},
		Contacts: []string{
			fixtureContactEmail,
		},
		// Pairwise sector identitier
		SubjectType:      oidc.SubjectTypePairwise,
		SectorIdentifier: fixtureSectorIdentifier,
	},
	"attestation-client": {
		ClientId:        "attestation-client",
		ClientType:      clientv1.ClientType_CLIENT_TYPE_CREDENTIALED,
		ApplicationType: "cli",
		ClientName:      "cli-public-client",
		GrantTypes: []string{
			oidc.GrantTypeClientCredentials,
		},
		Contacts: []string{
			fixtureContactEmail,
		},
		TokenEndpointAuthMethod: oidc.AuthMethodClientAttestationJWT,
		// RFC 7662 section 2.1: the example resource server introspects
		// this client's tokens at the timestamp endpoint.
		AuthorizedIntrospectionClients: []string{fixtureIntrospectionClientID},
	},
	// draft-ietf-oauth-spiffe-client-auth-02 reference workloads of the
	// example.org trust domain. No client Jwks: signing keys come from the
	// trust domain bundle (spiffe.BundleSource), proving the decoupling.
	spiffeMyOAuthClientID: {
		ClientId:                spiffeMyOAuthClientID,
		ClientType:              clientv1.ClientType_CLIENT_TYPE_CONFIDENTIAL,
		ClientName:              "spiffe-workload",
		GrantTypes:              []string{oidc.GrantTypeClientCredentials},
		TokenEndpointAuthMethod: oidc.AuthMethodSPIFFEJWT,
		SpiffeId:                spiffeMyOAuthClientID,
	},
	spiffeX509WorkloadID: {
		ClientId:                spiffeX509WorkloadID,
		ClientType:              clientv1.ClientType_CLIENT_TYPE_CONFIDENTIAL,
		ClientName:              "spiffe-x509-workload",
		GrantTypes:              []string{oidc.GrantTypeClientCredentials},
		TokenEndpointAuthMethod: oidc.AuthMethodSPIFFEX509,
		SpiffeId:                spiffeX509WorkloadID,
	},
	spiffeWITWorkloadID: {
		ClientId:                spiffeWITWorkloadID,
		ClientType:              clientv1.ClientType_CLIENT_TYPE_CONFIDENTIAL,
		ClientName:              "spiffe-wit-workload",
		GrantTypes:              []string{oidc.GrantTypeClientCredentials},
		TokenEndpointAuthMethod: oidc.AuthMethodSPIFFEWIT,
		SpiffeId:                spiffeWITWorkloadID,
	},
	"urn:solid:attestation-server": {
		ClientId:   "urn:solid:attestation-server",
		ClientType: clientv1.ClientType_CLIENT_TYPE_PUBLIC,
		ClientName: "Remote Attestation Server",
		Jwks: []byte(`{
					"keys": [
					  {
						"kty": "AKP",
						"alg": "ML-DSA-44-Ed25519",
						"pub": "kMfrpIT_8OG15qkknHfESwzxq1Lki6Kcgu-4v3F7b48V3GpTU1NiTe4opivZ9pXFpc7HPkivBG_qp8-gV2HVaANyVmCJcHTHVZLeqe7weGIfr01TR4Tu9-yjf4iRTMwjZt--NihS6OZrdZ4KZTh_0cRRwc1oeQjpdl2RHe5SlVTuiyv6S4hDl9QUdrH9mM58SjEHV4jDTX0Np1s6CUIAeZj5A5jAwIAFh2pZufUIFUGw8jCoJle480TktkSKBnnKLfwXt4Z-9Ps8U_gMxkbRvKS0k4bqCTXWmHHwpy5IPs9ihOJ9E8F6aXeiVBqF3KEO-Nc2vph_IKCzVkaZlsKp5IojD-eW0tE9tBs7BRN_vwjTaOaTQNJCnwEx3VuA53qH2G-QWncH1970u-bJkq0sqBGwg1krsBl6w9OdAzKirFbGAGZ1tn0b1PgPeTWDMaC6Cu-y7hF8x2Fgqnk_zmOsyJUj7LzxZN_uUNYCU73FT9awYOKDkyEaV8AhwPNOYDgJSxqrKKTks_xCnhLhhUNZQ7Wxu6Lr0bQNxqdYzrMFAKCluDtkxobkhA2IHm5TYC31shz649W0SJZ_fxkNe2PzE_q1XeHS5WxZ9ntCnPIThOyhdY9-ECpRmC10ht9iEkywd-ZiHNDX1vwVDEIYpaonb-fmoAF4GrreK-_0E8B8Ef7mSG9eKRM21Sm1P5mLtudDR_zFgsSuXkzeJozxlEpOOesJq7sbzJOlWFtpICihyvyvpZemwl47cc3XWSL1iHEPZbyELjnKXjoz7Fmp-okzHaNQDpmBxtNNgfM7_VhFA_9pD1CVCijvcVMNtluBenY89c86Eh1eYrukRUxrne2aJVJ2xR-6tYXNPjJZ6QT2PdmTl9253qCme8-N9LLw5BmBRkXV39Phl8cawOlx9tbFbN0o6WSTxOdUCiU40CJi1wXtDiwqVxIoJyYIyTF-h8ggQd4XlOHgioS6Ksb1ykJALdHlHojQ1sIwMRQN_mcHG89Acn0m9mWwCNU4VxJFmrODp3tbe-GTBGm1VVhR59hHVOmC2Gk50GAWZIHXu5iMYzsZ9gNOCwN2xVhXI8-4suPjfi0IShjy3BpMrAdUFBFlZXVDaJFFreCUB-n-368XEZVUpf5POW2EESFfQWWT5_JktVpcsQUrKpCLIhOF6izKNGJ_nF_YU3z9VOl6drmdvN7A4RU2h4QUz6cOWx1YkF-WgDq4zZ5mgxLirJYnBX4Dp0MituI5ri7i0IrF9iuQ6_ROJ0YQ_SyQz_ysqnN4qED6-ITc018YSsLmAKqUv8Jx-kCFzHvWL8ZztLgDxTBFLTvU2sSCBjeDjAalI_AQB-Skz41rbWB_FXlbOl-GEidwkJdCQX7rjDSNajRHfA6NteTQDcij1EaWE8smTvrmMr1MfWlyjdEXqx30Nn6gs4lrGtHLhRQnoxmC9MA7OJfdbQ7L-pBBr39MupmHqt2yQkrcdxx7P8G0GL1nt5l69_hY8K_l2O3tJpY3eCv-E_pTKHXYA30A3FLKUSKyQbg7NE1_HzkPueIpxtwEs_TvHNhFv8CuKdkah3VjUXWXs36RPLFVL69UwlfP3hpjCpkzrxO8y2TrUBV9csTjFHOarKKHSgk06d4JuI4hky9HzrCbHAwvdVIPh4ty8ZJ7UHniG9E1Qjg1mx9ZxkSSz4UHiIYSBEZL4bxA0FfONo9qQexYCkNYr3D3IwYpzcUywZPixx5QrImb5rHKHsCeZmghS3VMW7MtkxIpAqEqHIG1TvTeFjS5OGhpja68_GNQ-V5FkpWI"
					  }
					]
				  }`),
	},
	// OpenID CIBA reference client (examples/cibaclient): poll mode,
	// private_key_jwt authentication and ES256 signed request objects
	// against the shared fixture key above.
	cibaClientID: {
		ClientId:                cibaClientID,
		ClientType:              clientv1.ClientType_CLIENT_TYPE_CONFIDENTIAL,
		ClientName:              "ciba-fixture-client",
		GrantTypes:              []string{oidc.GrantTypeCIBA},
		TokenEndpointAuthMethod: oidc.AuthMethodPrivateKeyJWT,
		Jwks:                    []byte(cibaClientJWKS),
		// Pairwise sector identifier
		SubjectType:      oidc.SubjectTypePairwise,
		SectorIdentifier: fixtureSectorIdentifier,
	},
}

// -----------------------------------------------------------------------------

func (s *clientStorage) Get(ctx context.Context, id string) (*clientv1.Client, error) {
	s.mu.RLock()
	client, ok := s.backend[id]
	s.mu.RUnlock()
	if !ok {
		return nil, storage.ErrNotFound
	}

	// Return a deep copy: callers must not mutate the shared registration
	// record through the reader path.
	return client.CloneVT(), nil
}

func (s *clientStorage) GetByName(ctx context.Context, name string) (*clientv1.Client, error) {
	s.mu.RLock()
	var found *clientv1.Client
	for _, c := range s.backend {
		if strings.EqualFold(c.ClientName, name) {
			found = c
			break
		}
	}
	s.mu.RUnlock()
	if found == nil {
		return nil, storage.ErrNotFound
	}

	return found.CloneVT(), nil
}

// -----------------------------------------------------------------------------

func (s *clientStorage) Register(ctx context.Context, c *clientv1.Client) (string, error) {
	// Assign client id
	c.ClientId = random.String(16)

	// Assign to storage
	s.mu.Lock()
	s.backend[c.ClientId] = c
	s.mu.Unlock()

	// No error
	return c.ClientId, nil
}

func (s *clientStorage) Update(ctx context.Context, c *clientv1.Client) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Check the client exists
	if _, ok := s.backend[c.GetClientId()]; !ok {
		return storage.ErrNotFound
	}

	// Replace the registration record
	s.backend[c.GetClientId()] = c

	// No error
	return nil
}

func (s *clientStorage) Delete(ctx context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Check the client exists
	if _, ok := s.backend[id]; !ok {
		return storage.ErrNotFound
	}

	// Remove the registration record
	delete(s.backend, id)

	// No error
	return nil
}
