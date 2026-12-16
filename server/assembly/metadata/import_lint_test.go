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

package metadata

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// forbiddenImports are transport packages the metadata derivation must never
// depend on: this package emits the protobuf discovery document, the
// presentation layer (httpkit.Metadata) stays outside.
var forbiddenImports = []string{
	"net/http",
	"google.golang.org/grpc",
	"zntr.io/solid/server/httpkit",
	"zntr.io/solid/server/grpckit",
}

// TestPackageIsTransportFree parses every non-test Go file of this package
// and fails if any imports a transport package.
func TestPackageIsTransportFree(t *testing.T) {
	dir := "."
	if _, err := os.Stat("derive.go"); os.IsNotExist(err) {
		// Running from a different working directory (e.g. repo root).
		dir = "server/assembly/metadata"
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("unable to read package directory: %v", err)
	}

	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}

		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("unable to read %s: %v", name, err)
		}

		for _, forbidden := range forbiddenImports {
			if strings.Contains(string(raw), `"`+forbidden+`"`) {
				t.Errorf("%s imports forbidden transport package %q: the metadata derivation must stay transport-free", name, forbidden)
			}
		}
	}
}
