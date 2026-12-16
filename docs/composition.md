# Composing an Authorization Server

The composition surface is the product-facing API of the `server/assembly`
packages: declare the grants you want, inject dependencies through `With*`
options, and the SDK resolves the closure, materializes the services,
derives the RFC 8414 metadata and mounts the HTTP routes — all from one
validated `Configuration`, so the server cannot advertise (or route) a
grant it did not wire. Module record: [`CAPABILITY-MAP.md`](../CAPABILITY-MAP.md).

## Evaluation: `preset.Dev(issuer)`

One call returns an `http.Handler` serving the strict seven-grant profile
on ephemeral, in-memory everything, each ephemeral choice announced loudly.
**Not production**: nothing survives a restart; the demo login accepts
`hello`/`world`.

```go
handler, err := preset.Dev("http://127.0.0.1:8080") // http.Handler
if err != nil {
    log.Fatal(err)
}
```

## Production assembly: the builder chain

Create with the issuer, inject dependencies via `With*` options, `Enable`
the grant features, `Build`. Boot-resolved options (e.g. the XAA trust
configuration) can be appended after creation via `WithOptions(...)`; the
chain mirrors `examples/authorizationserver/main.go`.

```go
assembler := assembly.NewAuthorizationServer(issuer,
    assembly.WithClients(clients),
    assembly.WithTokens(tokens),
    // ...session stores, token generators, delegation policy, id_token gen
).Enable(
    features.AuthorizationCodeGrant(),
    features.RefreshTokenGrant(),
    // ...client_credentials, device_code, token_exchange, jwt_bearer, ciba
)
cfg, err := assembler.Build()
```

`Build` is fail-fast: one aggregated error listing every missing dependency,
each line naming the feature, the missing interface and the `With*` fix.
The result is an immutable, transport-free `Configuration`:

```text
assembly: unresolved dependencies
	device_code: missing storage.DeviceCodeSession (provide via assembly.WithDeviceCodeSessions)
	token_exchange: missing storage.ResourceReader (provide via assembly.WithResources)
```

## Materializing services: `features.TokenService(cfg)`

Every enabled grant feature becomes a registered grant handler; grants
that are not enabled answer `unsupported_grant_type`. `httpderive.Routes`
calls this internally — use it directly for a non-HTTP transport or tests.

```go
tokenz, err := features.TokenService(cfg)
```

## Derived metadata: `metadata.Derive(cfg, Overrides)`

Grant types, endpoints and algorithm lists are derived from the enabled
features. Operator intent the wiring cannot know — scopes,
authorization-details types, ACR values, UI locales — is passed as
`Overrides` and lands verbatim; absent overrides fall back to the
strict-profile defaults.

```go
md := metadata.Derive(cfg, metadata.Overrides{
    AuthorizationDetailsTypes: []string{"payment_initiation", "mcp_tools"},
})
```

## Derived routes: `httpderive.Routes(cfg, Deps, mux)`

Enabled features become `httpkit` handlers under the shared path constants
(`server/assembly/paths`), middleware applied per-surface: client
authentication on client-facing endpoints (token family, PAR, device
authorization, `bc-authorize`), security headers plus the login seam on
user-facing surfaces. `Deps` carries the HTTP-surface inputs the
configuration does not hold, and fails fast if one is missing.

```go
err = httpderive.Routes(cfg, httpderive.Deps{
    Authorization:           authz,
    Device:                  devicez,
    Backchannel:             backchannelz,
    ClientAuth:              clientAuth,
    Login:                   basicAuth,
    DPoPVerifier:            dpopVerifier,
    Profiles:                profile.Strict(),
    JARMEncoder:             jarmEncoder,
    PairwiseEncoder:         pairwiseEncoder,
    RequestObjectAlgorithms: []string{jwk.MLDSA44Ed25519},
}, http.DefaultServeMux)
```

The caller keeps the non-derivable mounts: the RFC 8414 discovery
endpoints (fed by `metadata.Derive`), the JWKS endpoint (`/keys`) and
trust-bundle endpoints (e.g. `/spiffe/bundle.json`).

## Custom features

The extension seam is the `Feature` contract — a stable `ID`, a `Manifest`
declaring required features and dependency keys, a `Metadata` fragment —
registered with `Enable` like any built-in. Two constraints from the
extension spike (`SPEC-extension-spike.md`): `DepKey` is a **closed set**
(custom features reuse existing dependency classes, they do not invent
slots), and custom grants register their handlers through the token
service registry directly.

```go
type teaPot struct{}
func (teaPot) ID() assembly.FeatureID { return "tea_pot" }
func (teaPot) Manifest() assembly.Manifest {
    return assembly.Manifest{RequiresDeps: []assembly.DepKey{
        assembly.DepTokens, assembly.DepAccessTokens,
    }}
}
func (teaPot) Metadata() *discoveryv1.ServerMetadata { /* fragment */ }
```

## Reference

The worked example is [`examples/authorizationserver`](../examples/authorizationserver/README.md).
