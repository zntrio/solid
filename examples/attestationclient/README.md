# Attestation Client (client attestation JWT authentication)

Demonstrates the client-attestation authentication chain
(draft-ietf-oauth-attestation-based-client-auth-11): a fresh post-quantum
client instance key is generated, attested by the attestation server, proven
live via a signed proof-of-possession, and both are presented at the token
endpoint.

Prerequisites: `authorizationserver`, `attestationserver` and
`resourceserver` running (see [`../README.md`](../README.md)).

## Flow

```mermaid
sequenceDiagram
    autonumber
    participant C as attestationclient
    participant AS as Attestation server :8087
    participant T as AS /token
    participant R as Resource server :8085

    C->>C: generate instance keypair (composite ML-DSA)
    C->>AS: POST /attestations/sign (clientPublicKey, client_id)
    AS->>AS: sign attestation JWT (typ oauth-client-attestation+jwt, cnf.jwk = instance key)
    AS-->>C: client attestation JWT
    C->>C: sign PoP JWT (typ oauth-client-attestation-pop+jwt, aud = AS issuer)
    C->>T: POST grant=client_credentials, client_id = attestation sub
    T->>T: OAuth-Client-Attestation / OAuth-Client-Attestation-PoP headers
    T->>T: verify attestation signature + PoP signature vs cnf.jwk
    T->>T: mint access token (Bearer, introspection authorized)
    T-->>C: access_token
    C->>R: Authorization: Bearer <token> (POST /machine)
    R->>T: introspect (scope timestamp:read)
    R-->>C: signed timestamp response
```

## Sample run (captured live)

```text
→ POST http://127.0.0.1:8087/attestations/sign
  {"clientId":"attestation-client","clientPublicKey":{"alg":"ML-DSA-44-Ed25519","kty":"AKP","pub":"D9jZffOb…"}}
← HTTP 200
  Content-Type: application/client-attestation+jwt; charset=utf-8
  eyJhbGciOiJNTC1EU0EtNDQtRWQyNTUxOSIsImp3ayI6eyJhbGciOiJNTC1E…

→ POST http://127.0.0.1:8080/token
  Content-Type: application/x-www-form-urlencoded
  Oauth-Client-Attestation: eyJhbGciOiJNTC1EU0EtNDQtRWQyNTUxOSIsImp3ayI6ey…
  Oauth-Client-Attestation-Pop: eyJhbGciOiJNTC1EU0EtNDQtRWQyNTUxOSIsIm…
  client_id=attestation-client
  grant_type=client_credentials
  resource=http://127.0.0.1:8085
  scope=timestamp:read
← HTTP 200
  "access_token": "eyJhbGciOiJIUEtFLTciLCJraWQiOiJnLXZSSFdxdHVsb2J…(+6591 bytes)
  "expires_in": 3600
  "scope": "timestamp:read"
  "token_type": "Bearer"

→ POST http://127.0.0.1:8085/machine
  Authorization: Bearer eyJhbGciOiJIUEtFLTciLCJraWQiOiJnLXZSSFd…(+6596 bytes)
← HTTP 200
  SignedTimestamp JSON (issuer, timestamp, signature)
```

## What it proves

* Client identity derives from an attested key, not a registration secret:
  the instance key never leaves the client, only its attestation and
  short-lived proofs do.
* The AS verifies the full chain: attestation signature (attestation-server
  key set) → embedded `cnf.jwk` → PoP signature over the same key.
* The attestation JWT (`typ: oauth-client-attestation+jwt`) and the PoP JWT
  (`typ: oauth-client-attestation-pop+jwt`) ride the
  `OAuth-Client-Attestation` / `OAuth-Client-Attestation-PoP` headers
  (draft-ietf-oauth-attestation-based-client-auth-11, sections 4 and 5.1).


## Environment overrides

* `SOLID_EXAMPLE_ISSUER` — the authorization server issuer (default
  `http://127.0.0.1:8080`); the token endpoint is derived as
  `<issuer>/token` and doubles as the PoP `aud`.
* `SOLID_EXAMPLE_RESOURCE` — the timestamp resource server URL
  (default `http://127.0.0.1:8085/machine`, the client-credentials
  surface; `/` requires an end-user ACR per RFC 9470).
