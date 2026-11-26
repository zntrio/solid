# Ephyra test harness for solid

Driver: `driver/main.go` (nested Go module, `replace zntr.io/solid => ../`).
Exposes pure functions of the SDK over JSON-lines stdio so ephyra properties
in `ephyra-tests/` (Rust) can call them without a per-input process spawn.

Run:
```sh
cd ephyra-harness && go build -o bin/driver ./driver
cd ephyra-tests && cargo test
EPHYRA_TESTS=20000 EPHYRA_FAILURES=10 cargo test
```

## Properties (oracle → source)

| # | Property | Oracle | Source |
|---|---|---|---|
| 1 | Format→Parse round trip for SD-JWT-Disclosures lists | Round trip | RFC 9651 §4.2.2 grammar in sdk/sdtoken/structuredfields.go |
| 2 | Key-binding sf-string escape round trip (quote/backslash) | Round trip | same |
| 3 | SF parsers never panic on arbitrary input | Crash | universal |
| 4 | PKCE generated pair valid; challenge == b64url(sha256(verifier)) recomputed in Rust | Reference model | RFC 7636 §4.6, sdk/pkce/verifier.go |
| 5 | PKCE mutated verifier (well-formed, different) never validates | Metamorphic | RFC 7636 §4.6 |
| 6 | PKCE malformed challenge rejected, never accepted nor panicking | Crash+spec | RFC 7636 §4.2 |
| 7 | Pairwise hash deterministic; TrimSpace-equivalent; errors on short salt/blank IDs | Invariant | sdk/pairwise/hash.go |
| 8 | Pairwise framing: (x, y‖z) vs (x‖y, z) never collide | Invariant | OIDC pairwise unlinkability |
| 9 | Valid CIMD doc → ToClient field mapping + client_type rule | Round trip+invariant | draft client-id-metadata §4.1 |
| 10 | CIMD security invariants: secret method / client_secret / private JWK / bad redirect_uri rejected | Invariant | sdk/cimd/document.go |
| 11 | DecodeDocument+ToClient never panic on arbitrary bytes | Crash | universal |
| 12 | SecureCompareString equals == | Reference model | sdk/types/compare.go |

Documented non-bugs: sf-strings containing a literal comma are rejected by
design (comment in structuredfields.go:37); do not report.

Triaged findings: appended as they appear.

## Findings

### BUG 1 (real): empty sf-string breaks Format/Parse round trip

- Where: `sdk/sdtoken/structuredfields.go` — `parseSFString` rejects
  zero-content sf-strings (`s == ""` → `ErrStructuredField`).
- Minimal input: `FormatDisclosuresField([]string{""})` → `"\"\""` →
  `ParseDisclosuresField(["\"\""])` → error `empty sf-string`.
  Same for `FormatKeyBindingField("")` → `ParseKeyBindingField("\"\"")`.
- Expected: RFC 9651 §4.2.2 `sf-string = DQUOTE *sf-quoted DQUOTE` — zero
  sf-quoted characters is a valid sf-string; the SDK's own formatter emits
  `""`, so its parser must accept it (round-trip invariant).
- Reproducers: `TestFormatDisclosuresFieldEmptyStringRoundTrip` and
  `TestFormatKeyBindingFieldEmptyStringRoundTrip` appended to
  `sdk/sdtoken/structuredfields_test.go` (fail on unmodified code).
- Found by: ephyra properties `sf_disclosures_round_trip`,
  `sf_keybinding_round_trip` in `ephyra-harness/ephyra-tests`.
- Not reported upstream (per STARTUP rules, only on user request).

### BUG 3 (real): WellKnownURL accepts empty-host identifiers

- Where: `sdk/resourcemetadata/url.go` — `WellKnownURL` checks scheme and
  fragment but never `u.Host != ""`.
- Minimal input: `WellKnownURL("https:///resource1", "")` returns
  `https:///.well-known/oauth-protected-resource/resource1` instead of an
  error. Also `https://`, `https://?q`.
- Expected: RFC 3986 §3.2 (authority requires a host) + RFC 9728 §1.2
  (valid https URL); compare `cimd.validRedirectURI`, which rejects
  `u.Host == ""` for the same reason.
- Reproducer: `TestWellKnownURLRejectsEmptyHost` appended to
  `sdk/resourcemetadata/url_test.go` (fails on unmodified code).
- Found by: ephyra `wellknown_url_inserts_between_host_and_path` /
  `wellknown_url_rejects_empty_host` (shrinker minimized `https:///x`).

### BUG 4 (real): StringArray.Remove matches case-insensitively

- Where: `sdk/types/string_array.go` — `Remove` used `strings.EqualFold`.
- Minimal input: `StringArray{"a","B"}.Remove("b")` deleted `"B"`, while
  `Contains("b")` is false and `AddIfNotContains` matches exactly.
- Expected: RFC 6749 §3.3 case-sensitive tokens; the type's own
  `Contains` doc and pinned test say exact. All callers remove the
  lowercase `oidc.ScopeOfflineAccess` constant, so exact matching is
  behavior-preserving for them.
- Reproducer: `TestStringArray_RemoveIsExact` (string_array_test.go).
- Fixed: exact-match scan; dropped the now-unused `strings` import.

### BUG 5 (real): IsClientIdentifierURL accepts empty host

- Where: `sdk/cimd/identifier.go` — no `u.Host == ""` check.
- Minimal input: `IsClientIdentifierURL("https:///issuer.example/client")`
  returned true.
- Expected: RFC 3986 §3.2 + draft §3 (valid https URL); same family as
  BUG 3.
- Reproducer: `TestIsClientIdentifierURLRejectsEmptyHost`
  (identifier_test.go).
- Fixed: reject `u.Host == ""` after the userinfo check.
### Test bugs (fixed in harness, not SDK)

- `pairwise hash deterministic`: compared full JSON responses including
  the auto-incremented `id` — now compares `str` only.
- `pairwise framing`: whitespace-only inputs collapse under the documented
  TrimSpace normalization — generator restricted to non-whitespace chars.
- Driver `omitempty` on `str` hid empty strings — `str` now always emitted.

### Documented non-bugs

- sf-strings containing a literal comma are rejected by design
  (structuredfields.go comment) — excluded from generators.
- `ParseKeyBindingField("")` (bare empty input, not `"\"\""`) rejection is
  intended (integration/sdat_adversarial_test.go:715).
- Documents lacking both `jwks` and `jwks_uri` are accepted by `ToClient`
  but fail later at client authentication (documented defense posture,
  document.go:95).

## Fixes (applied after failing-first validation)

- BUG 1: `sdk/sdtoken/structuredfields.go` — removed the `s == ""`
  rejection in `parseSFString`; zero-content sf-strings now parse. The
  pre-existing "empty inner string" test case, which pinned the old
  RFC-violating behavior, now asserts the valid round trip.
- BUG 2: `sdk/cimd/policy.go` `opAdd` — the absent-parameter path now
  dedups and routes `scope` through its space-form string
  (spec 6.1.3.1.8), the same shape `value` emits.
- BUG 3: `sdk/resourcemetadata/url.go` — `WellKnownURL` rejects
  empty-host identifiers (`u.Host == ""`), matching
  `cimd.validRedirectURI`'s posture.

Post-fix verification: all 22 ephyra properties pass (~30s run, 2
assume-discards); all 5 reproducer tests pass; `go test ./...` green
(44 packages with tests); ephyra oracles refined where they misread Go
URL re-encoding semantics (percent-encoding, empty-query re-rendering,
query position) and the policy `value`-operator interplay.

## Exploration round 3: JARM + SD-JWT (no new bugs)

Surfaces exercised through a persistent ES256 fixture in the driver
(`fixture.go`): real signers/verifiers, no mocks.

- JARM: encode/decode round trip (code/state/issuer), foreign-key
  signature confusion, wrong-audience rejection. Clean over ~12k inputs.
- SD-JWT (RFC 9901): issue → present → verify full chain; selective
  disclosure withholding (no leaked claims on empty/partial presentation);
  tampered issuer-JWT rejection; forged (non-issued) disclosure rejection;
  `DigestKey` injectivity. Clean over ~25k inputs.
- SD-JWT key binding: KeyBind → strict verifier (cnf.jwk routing,
  kb+jwt typ, sd_hash, nonce, audience, iat freshness). Round trip,
  wrong-audience, stale-iat, tampered-KB rejections all behave per
  RFC 9901 §4.3/§7.3. Clean over ~10k inputs.

Harness wiring notes (SDK behavior, not bugs): the SD-JWT verifier
defaults to `+sd-jwt` typ and requires key binding unless relaxed; the
real profile wires `WithExpectedTyp("at+jwt")` + KB options
(sdk/sdtoken/sdjwt/access_token.go:303), mirrored in the fixture. The
KB signer must be `RawTypedSigner("kb+jwt", ...)` (holder.go:35 comment).

Verdict: both surfaces held against every oracle; no SDK changes made.

## Exploration round 4: jwsreq (RFC 9101) + SD-CWT — BUG 6

- jwsreq: encode→decode round trip (client_id/state/nonce/scope),
  tampered-payload rejection, arbitrary-input crash oracle. Clean over
  ~11k inputs.
- SD-CWT (draft-ietf-spice-sd-cwt-08): full issue→present→keybind→verify
  chain, withholding, forged-disclosure rejection.

### BUG 6 (real): zero-disclosure SD-CWT is unpresentable

- Where: `sdk/sdtoken/sdcwt/issuer.go` — `Issue` set the unprotected
  sd_claims header to a nil `[][]byte` when no claims were disclosable,
  which CBOR-marshals as null (0xf6); `Present`'s `[]any` type
  assertion then failed ("sd-cwt carries no sd_claims header").
- Minimal input: `Issue({iss, sub})` (no Disclosable markers) →
  `Present(issued, nil)` → error.
- Expected: draft §7 — the holder must be able to present any issued
  SD-CWT; the issuer must not mint a token its own holder rejects.
- Reproducer: `TestSDCWT_ZeroDisclosuresPresentable` (sdcwt_test.go),
  fails on unmodified code.
- Fixed: issuer emits an empty array (`[][]byte{}`) for zero
  disclosures; `Present` tolerates an absent/null header when the
  selection is empty (interop hardening).
- Spec note (not a bug): the CREDENTIAL verifier (draft §9 step 2)
  rejects an empty sd_claims by spec; the access-token verifier
  relaxes it (`processSDCWTDisclosuresOpt` allowEmpty). The ephyra
  oracle now encodes both policies.

## Exploration round 5: DPoP (RFC 9449) + HPKE — no new bugs

Fixture additions (`fixture_dpop_hpke.go`): DPoP prover/verifier over
the ES256 proof key with an in-memory jti ProofStore; HPKE P-256
enc keypair; the decrypt-side key set carries the PRIVATE key
(mirroring sdk/token/hpke/hpke_test.go).

- DPoP: Prove/Verify round trip across 9 methods, 5 hosts, optional
  ports/paths/queries — verifier accepts case-folded htm and
  query-stripped htu, returns the thumbprint. Replay (jti burn),
  method mismatch, URL mismatch, nonce binding, ath binding all
  behave per RFC 9449 §4.3. Clean over ~35k inputs.
- Normalization edge probes: default-port stripping, case-insensitive
  scheme/host, empty path, non-default port preserved, path case
  sensitivity enforced — all RFC-conformant.
- HPKE: encrypt→decrypt(claims) round trip over integrated (HPKE-0,
  HPKE-7) and Key Encryption (HPKE-0-KE/HPKE-7-KE × A128GCM/A256GCM)
  modes; all claims survive; tampered ciphertext fails authentication.
  Clean over ~8k inputs.

Verdict: both surfaces held; no SDK changes made this round.

## Exploration round 6: ID-JAG + CWT token codec — no new bugs

Fixture additions (`fixture_idjag_cwt.go`): a dedicated upstream-IdP
ES256 key pair for ID-JAG (distinct from the local AS key so the
self-issued rejection is exercisable), a static issuer resolver, and
the at+cwt COSE_Sign1 signer/verifier over the main fixture key.

- ID-JAG (draft-ietf-oauth-id-jag): Serialize/Verify round trip
  (iss/sub/client_id survive), REQUIRED-claim enforcement at
  serialization, self-issued rejection (draft §9.3), wrong-audience
  rejection (draft §4.4.1), expired rejection (RFC 7523 §3). Clean
  over ~21k inputs.
- Edge probes: future iat passes (spec-conformant — RFC 7523 gives iat
  no temporal direction); string-encoded exp accepted (protojson form,
  documented); typed Serialize rejects array aud (the verifier's
  single-element-array acceptance is only reachable through foreign
  issuers, covered by SDK unit tests).
- CWT codec (RFC 8392, COSE_Sign1 at+cwt): sign → verify-claims round
  trip over strings/ints/floats/bools/nested objects/empty claims;
  tampered signature rejected. Clean over ~10k inputs.

Verdict: both surfaces held; no SDK changes made. One transient
suite failure observed once in 4 full runs (not reproducible in 3
subsequent full + 5 targeted reruns) — consistent with a wall-clock
boundary race in a time-sensitive property (dpop freshness / jarm
2-minute error lifetime) under load, not an SDK defect.

## Exploration round 7: CIMD resolver/policy + clientauthentication — no new bugs

Fixture additions (`fixture_resolvauth.go`): a static-fetcher CIMD
Resolver and PolicyResolver (policy: contacts add), and the
PrivateKeyJWT processor over an in-memory client store + jti store
(client registered with the fixture public JWKS).

- CIMD resolver: register-and-resolve round trip (client_id, name,
  redirect_uris survive); client_id mismatch rejected (draft §4
  simple-string-comparison invariant); unknown identifier fails;
  policy resolver unions contacts (add operator, spec 6.1.3.1.2).
  Clean over ~17k inputs.
- private_key_jwt: valid assertion authenticates; wrong aud, multi-aud
  array, iss≠sub, expired, over-lifetime (>10min), replay (jti burn)
  all rejected; endpoint-form aud accepted (security-topics 2.1.2.2);
  single-element array aud accepted (RFC 7519 form + exactly-one rule).
  Clean over ~11k inputs.

Harness issues fixed (not SDK bugs): (a) the doc generator emitted
`.`/`..` path segments — Client Identifier URLs forbid them (draft §3),
so resolution correctly failed; generator now stays in the valid
grammar; (b) a cross-case fetcher-map collision under concurrent
properties (same cid, different docs) caused a spurious client_name
mismatch once in 3 seed runs — cids now carry a unique nonce; verified
clean on the failing seed plus 3 fresh ones.

Verdict: both surfaces held; no SDK changes made.

## Exploration round 8: server/services authorization + token flows — no new bugs

Fixture additions (`fixture_services.go`): the integration-harness
analogue at service level — authorization.New + all-seven-grants
token.New + PrivateKeyJWT over inmemory stores, an ES256 client key
pair, PAR-style request seeding, and per-request assertion minting.

- Authorization code flow (register → authorize → redeem): round trip
  over jittered PKCE verifiers (43-128 chars, full unreserved charset)
  and 3 redirect URIs; access token client-bound, scope preserved,
  offline_access+consent mints a refresh token. Wrong verifier,
  tampered challenge, unregistered redirect_uri, code replay all
  rejected. Clean over ~5k inputs.
- Refresh chain: code → RT1 → refresh → RT2 → refresh (rotation works,
  old RTs dead — RFC 9700 §4.14.2 atomic consume + family revocation on
  replay).
- Direct probes: cross-client code injection rejected ("code was not
  issued to client"); refresh replay revokes ("not active").

Harness wiring notes (SDK behaviors, not bugs): Authorize requires the
registered Client in the request (request_uri client binding, RFC 9126
§2.2); code redemption requires a DPoP TokenConfirmation.Jkt (RFC 9449
§10); offline_access requires the consent prompt; AuthorizationRequest
protovalidate demands state ≥ 32 chars and non-empty audience.

Verdict: the service layer held against every oracle; no SDK changes
made. The ephyra campaign now covers 16 surfaces with 66 properties.
