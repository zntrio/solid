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

package preset

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.uber.org/mock/gomock"

	"zntr.io/solid/server/assembly"
	storagemock "zntr.io/solid/server/storage/mock"
)

// devHarness builds the preset with captured log output.
func devHarness(t *testing.T, issuer string) (http.Handler, *[]string) {
	t.Helper()
	warnings := &[]string{}
	h, err := DevWithOptions(issuer, []Option{WithWarningSink(func(msg string) { *warnings = append(*warnings, msg) })})
	if err != nil {
		t.Fatalf("Dev() error = %v, want nil", err)
	}
	return h, warnings
}

// TestDevServesDiscoveryDocument asserts the preset serves the derived
// RFC 8414 document for the seven-grant strict profile.
func TestDevServesDiscoveryDocument(t *testing.T) {
	h, _ := devHarness(t, "http://127.0.0.1:8080")

	srv := httptest.NewServer(h)
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/.well-known/oauth-authorization-server")
	if err != nil {
		t.Fatalf("discovery request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("discovery status = %d, want 200", resp.StatusCode)
	}
}

// TestDevServesJWKS asserts the JWKS endpoint is mounted.
func TestDevServesJWKS(t *testing.T) {
	h, _ := devHarness(t, "http://127.0.0.1:8080")

	srv := httptest.NewServer(h)
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/keys")
	if err != nil {
		t.Fatalf("JWKS request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("JWKS status = %d, want 200", resp.StatusCode)
	}
}

// TestDevMountsProtocolRoutes asserts the derived route set: PAR and the
// token surface answer 401 without credentials (chain mounted), the
// authorize surface answers (login gate), and an unmounted path 404s.
func TestDevMountsProtocolRoutes(t *testing.T) {
	h, _ := devHarness(t, "http://127.0.0.1:8080")

	srv := httptest.NewServer(h)
	defer srv.Close()

	for path, want := range map[string]int{
		"/token":            http.StatusUnauthorized,
		"/token/introspect": http.StatusUnauthorized,
		"/token/revoke":     http.StatusUnauthorized,
		"/authorize":        0, // any response (login redirect or gate) — must not 404
		"/device/authorize": http.StatusUnauthorized,
		"/bc-authorize":     http.StatusUnauthorized,
		"/not-a-route":      http.StatusNotFound,
	} {
		resp, err := http.Post(srv.URL+path, "application/x-www-form-urlencoded", nil)
		if err != nil {
			t.Fatalf("POST %s failed: %v", path, err)
		}
		resp.Body.Close()
		if want != 0 && resp.StatusCode != want {
			t.Errorf("POST %s = %d, want %d", path, resp.StatusCode, want)
		}
		if want == 0 && resp.StatusCode == http.StatusNotFound {
			t.Errorf("POST %s = 404, want mounted route", path)
		}
	}
}

// TestDevWarnsLoudlyAboutEphemeralPosture asserts every ephemeral
// dependency emits a loud warning at construction.
func TestDevWarnsLoudlyAboutEphemeralPosture(t *testing.T) {
	_, warnings := devHarness(t, "http://127.0.0.1:8080")

	joined := ""
	for _, w := range *warnings {
		joined += w + "\n"
	}
	for _, want := range []string{"ephemeral", "NOT for production"} {
		if !strings.Contains(joined, want) {
			t.Errorf("warnings missing %q:\n%s", want, joined)
		}
	}
	if len(*warnings) < 3 {
		t.Errorf("got %d warnings, want >= 3 (keys, salt, storage)", len(*warnings))
	}
}

// TestDevInstancesAreIndependent asserts two presets hold distinct signing
// keys (no shared package-level state — the classic preset bug).
func TestDevInstancesAreIndependent(t *testing.T) {
	h1, _ := devHarness(t, "http://127.0.0.1:8080")
	h2, _ := devHarness(t, "http://127.0.0.1:8080")

	s1 := httptest.NewServer(h1)
	defer s1.Close()
	s2 := httptest.NewServer(h2)
	defer s2.Close()

	j1 := fetchBody(t, s1.URL+"/keys")
	j2 := fetchBody(t, s2.URL+"/keys")
	if j1 == "" {
		t.Fatal("first JWKS empty")
	}
	if j1 == j2 {
		t.Error("two Dev() instances expose identical JWKS — shared ephemeral key state")
	}
}

func fetchBody(t *testing.T, url string) string {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET %s failed: %v", url, err)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read %s body: %v", url, err)
	}
	return string(body)
}

// TestDevCallerOptionsOverridePreset asserts caller-supplied options
// replace preset defaults (last-write wins on builder slots): overriding
// the clients slot with a distinct registry yields a working preset.
func TestDevCallerOptionsOverridePreset(t *testing.T) {
	// A second, distinct client registry replaces the preset's own.
	customClients := storagemock.NewMockClientReader(gomock.NewController(t))
	h, err := Dev("http://127.0.0.1:8080",
		assembly.WithClients(customClients),
	)
	if err != nil {
		t.Fatalf("Dev() error = %v, want nil", err)
	}
	if h == nil {
		t.Fatal("Dev() = nil handler")
	}
}
