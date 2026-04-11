# WBA Platform — Go Implementation

## Overview

A **dual-mode Web Bot Auth (WBA) platform** implementing:
- [draft-meunier-http-message-signatures-directory-05](https://datatracker.ietf.org/doc/html/draft-meunier-http-message-signatures-directory-05)
- [draft-meunier-web-bot-auth-architecture-05](https://datatracker.ietf.org/doc/html/draft-meunier-web-bot-auth-architecture-05)
- [RFC 9421 — HTTP Message Signatures](https://www.rfc-editor.org/rfc/rfc9421)
- [RFC 8941 — Structured Field Values](https://www.rfc-editor.org/rfc/rfc8941)
- [RFC 7638 — JWK Thumbprint](https://www.rfc-editor.org/rfc/rfc7638)

### Two Modes

1. **Hosted directory** — clients register their public keys via API with proof of possession; we host and serve their JWKS directory
2. **Federated lookup** — for agents that self-host their own directories, our gateway discovers and caches keys via `Signature-Agent`

Both modes feed into the **same verification gateway**.

---

## Architecture

```
                    ┌─────────────────────────────────────────────────────┐
                    │                YOUR PLATFORM                        │
                    │                                                     │
                    │  ┌──────────────┐    ┌──────────────────────────┐  │
                    │  │ Registration │    │ Directory Server          │  │
  Client registers  │  │ API          │───▶│ serves JWKS per tenant   │  │
  public key + PoP  │  │ /v1/agents/* │    │ *.keys.yourplatform.com  │  │
  ─────────────────▶│  └──────────────┘    └──────────────────────────┘  │
                    │                                                     │
                    │  ┌─────────────────────────────────────────────┐   │
  Agent sends       │  │            Verification Gateway             │   │
  signed request    │  │                                             │   │
  ─────────────────▶│  │  1. Parse Signature-Input (tag=web-bot-auth)│   │
                    │  │  2. Extract keyid                           │   │
                    │  │  3. Resolve key via:                        │   │
                    │  │     a. Local DB (hosted mode) ← fast path   │   │
                    │  │     b. Signature-Agent fetch (federated)    │   │
                    │  │  4. Verify signature (RFC 9421)             │   │
                    │  │  5. Forward to backend with identity headers│   │
                    │  │                                             │   │
                    │  └─────────────────────────────────────────────┘   │
                    │         │                                          │
                    │         ▼                                          │
                    │  ┌──────────────┐                                  │
                    │  │  Your APIs   │                                  │
                    │  └──────────────┘                                  │
                    └─────────────────────────────────────────────────────┘
```

---

## Proof of Possession at Registration

The §5.2 "binding" problem (a hosted directory can't be self-signed because we don't hold the client's private key) is solved by requiring the client to **sign a challenge during registration**:

```
REGISTRATION FLOW (one-time per key):

1. Client generates Ed25519 key pair locally
2. Client calls Registration API:
   POST /v1/agents/register
   {
     "tenant_id": "...",
     "agent_domain": "acme-bot.com",
     "public_key_jwk": { "kty":"OKP", "crv":"Ed25519", "x":"..." },
     "proof": "<base64url-signature-over-domain|timestamp>",
     "timestamp": 1712793600
   }

3. Server:
   a. Verifies the proof (proves client holds private key matching the submitted public key)
   b. Computes JWK Thumbprint → kid
   c. Stores: public key + metadata
   d. Serves JWKS directory at well-known path

4. Directory served at:
   https://acme-bot.com/.well-known/http-message-signatures-directory
   — or via path routing: /directories/{agent-id}/.well-known/http-message-signatures-directory
```

---

## Module Structure

```
wba/
├── cmd/
│   ├── wba-server/       # Main server (registration API + directory + gateway)
│   ├── wba-keygen/       # CLI: generate Ed25519 key pair
│   ├── wba-register/     # CLI: register agent with platform
│   ├── wba-verify/       # CLI: verify WBA signatures
│   └── e2e-test/         # End-to-end integration test
├── pkg/
│   ├── httpsig/          # RFC 9421 HTTP Message Signatures (sign + verify)
│   ├── directory/        # JWKS directory serving + remote fetching
│   ├── gateway/          # Verification HTTP middleware
│   ├── resolver/         # Dual-mode key resolution (local DB → remote fetch)
│   ├── registration/     # Registration API with proof of possession
│   ├── keystore/         # Multi-tenant key storage (interface + backends)
│   ├── jwkutil/          # Ed25519 key gen, JWK Thumbprint (RFC 7638), PEM↔JWK
│   └── nonce/            # Nonce policy enforcement (none / required / time-window)
├── internal/
│   └── sfv/              # Structured Field Values (RFC 8941) parser
└── go.mod                # github.com/calvernaz/wba — zero external dependencies
```

---

## Package Details

### `internal/sfv` — RFC 8941 Structured Field Values
- Dictionary, inner list, item, and parameter parsing
- Byte sequence and token support
- Both parsing and serialization
- Handles WBA-specific patterns (e.g., `"signature-agent";key="sig1"`)

### `pkg/jwkutil` — JWK Utilities
- Ed25519 key generation
- JWK Thumbprint (RFC 7638/8037) — verified against RFC 8037 A.3 test vector
- PEM ↔ JWK conversion
- Public/private key extraction

### `pkg/httpsig` — RFC 9421 HTTP Message Signatures
- **Signer**: builds signature base, signs with Ed25519, applies headers to requests
- **Verifier**: extracts signatures, rebuilds base, verifies against public key
- Signature base construction per §2.5: component IDs, parameters, `@signature-params`
- WBA helper functions: `WBAParams()`, `WBAComponents()`, `GenerateNonce()`
- 5-minute clock skew tolerance on `created` timestamp
- Multiple signatures per request supported

### `pkg/keystore` — Multi-Tenant Key Storage
- `Store` interface with tenant-isolated CRUD operations
- `Agent` model: ID, tenant, domain, name, status (active/suspended/revoked)
- `StoredKey` model: KID, agent, tenant, JWK, nbf, exp, directory signature, active flag
- `MemoryStore` implementation (thread-safe, for testing and development)
- Expired keys filtered from lookup queries automatically

### `pkg/nonce` — Nonce Policies
- `NonePolicy` — accepts any nonce (no replay protection)
- `RequiredPolicy` — requires nonce presence
- `TimeWindowPolicy` — rejects duplicate nonces within their validity window (TTL-based eviction)

### `pkg/directory` — JWKS Directory Server
- Serves `application/http-message-signatures-directory+json` at well-known path
- **Subdomain routing**: Host header → lookup by agent domain
- **Path routing**: `/directories/{agent-id}/.well-known/...` → lookup by agent ID
- `Cache-Control` based on nearest key expiry (capped at 24h)
- Includes stored directory self-signatures in response headers
- `RemoteClient` for fetching and parsing remote directories (federated mode)

### `pkg/resolver` — Dual-Mode Key Resolution
- **Local path** (O(1)): DB lookup by KID → immediate return
- **Federated path**: fetch remote directory via Signature-Agent, validate, cache
- `AgentIdentity` struct: agent ID, domain, KID, resolution mode
- TTL-based directory cache (default: 15 minutes)

### `pkg/gateway` — Verification HTTP Middleware
- Parses `Signature`, `Signature-Input`, `Signature-Agent` headers
- Filters for `tag="web-bot-auth"` signatures
- Resolves keys via `KeyResolver` interface
- Verifies signatures per RFC 9421
- Enforces configurable nonce policy
- Adds identity headers to forwarded requests: `X-Agent-ID`, `X-Agent-Domain`, `X-Agent-KID`, `X-Agent-Verification-Mode`
- Configurable: `RequireWBA` (reject unsigned) or passthrough mode

### `pkg/registration` — Registration API
- `POST /v1/agents/register` — register agent with proof of possession
- `POST /v1/agents/{id}/rotate` — add new key (rotation)
- `GET /v1/agents/{id}` — agent status and active keys
- `DELETE /v1/agents/{id}/keys/{kid}` — revoke a key
- Proof: client signs `domain|timestamp` with their private key (5-minute freshness)
- Key lifetime: 90 days default

---

## Design Decisions

| Decision | Choice | Rationale |
|----------|--------|-----------|
| Algorithm | Ed25519 only | User preference; small signatures, fast verify |
| External deps | None (stdlib only) | Minimal attack surface, easy audit |
| Tenant routing | Both subdomain + path | Subdomain is spec-compliant; path works without wildcard DNS |
| Auto-registration | Disabled | Unknown federated agents require explicit registration |
| Directory self-signing | PoP at registration | Client signs challenge during registration; stored signature proves key ownership |
| Signature-Agent format | sf-dictionary (v04+) | `sig1="https://agent.example"` per draft v04 change |
| Nonce policy | Configurable per deployment | Some use cases need replay protection, others don't |

---

## E2E Flow (Verified Working)

```
1. Generate Ed25519 key pair
   → KID: Otj9CbVWqGJsE3Y1EJvQwG_0FB-GQqwaz1xVRiBj9Dc

2. Register agent with proof of possession
   POST /v1/agents/register → 201 Created
   → Agent ID: 4J1DUyMSU9lYgHOr8MsayQ

3. Fetch agent's JWKS directory
   GET /.well-known/http-message-signatures-directory (Host: acme-bot.com)
   → 200 OK, Content-Type: application/http-message-signatures-directory+json
   → 1 key in directory

4. Send WBA-signed request through verification gateway
   GET /api/data (with Signature, Signature-Input, Signature-Agent headers)
   → 200 OK, {"agent_id":"...","domain":"acme-bot.com","mode":"local"}

5. Unsigned request rejected
   GET /api/data (no WBA headers)
   → 401 Unauthorized
```

---

## Key Rotation

Overlap-based rotation per the draft:

1. Generate new key pair before old key expires
2. Call `POST /v1/agents/{id}/rotate` with new key + PoP
3. Directory now contains both old and new keys
4. Agent starts signing with new key
5. Old key expires → no longer served in directory

For enterprise (AWS Secrets Manager pattern):
```
Key Generation Job → AWS Secrets Manager (cross-account) ← Services (sync)
                                                                  │
                                                     serves JWKS directory
                                                     + signs outbound requests
```

---

## Test Coverage

| Package | Tests | Coverage |
|---------|-------|----------|
| `internal/sfv` | 8 | Parsing, serialization, round-trips, WBA patterns |
| `pkg/jwkutil` | 5 | Key gen, thumbprint (RFC 8037 test vector), PEM round-trip |
| `pkg/httpsig` | 7 | Sign/verify, tamper detection, wrong key, expiry, multiple sigs |
| `pkg/keystore` | 6 | CRUD, duplicates, tenant isolation, key lifecycle, expiry |
| `pkg/nonce` | 4 | None/required/time-window policies, uniqueness |
| `pkg/directory` | 7 | Subdomain routing, path routing, unknown agent, cache-control |
| `pkg/resolver` | 3 | Local lookup, missing key, cache TTL |
| `pkg/gateway` | 6 | Valid sig, missing sig required/optional, WBA parsing, agent extraction |
| `pkg/registration` | 7 | Register, bad proof, expired timestamp, get agent, rotate, revoke, tenant isolation |
| **Total** | **53** | |

---

## Running

```bash
# Generate keys
go run ./cmd/wba-keygen -out ./keys

# Start server
go run ./cmd/wba-server -addr :8080 -nonce none

# Register an agent
go run ./cmd/wba-register -server http://localhost:8080 -tenant my-tenant -domain acme-bot.com -key ./keys/private.jwk

# Run all tests
go test ./... -count=1

# Run E2E integration test
go run ./cmd/e2e-test
```

---

## Remaining Work (Production Readiness)

### Must Have
- [ ] PostgreSQL keystore backend (replace MemoryStore for persistence)
- [ ] Git repository initialization + CI (GitHub Actions)
- [ ] TLS termination + wildcard DNS for subdomain routing
- [ ] Rate limiting on registration API and federated directory fetches
- [ ] Request body size limits on registration endpoints

### Should Have
- [ ] Directory self-signature validation for remote directories (§5.2)
- [ ] Prometheus metrics (requests verified, agents registered, cache hit rate)
- [ ] Structured logging (slog)
- [ ] Graceful shutdown
- [ ] Configuration via environment variables / config file
- [ ] API authentication for tenant management endpoints

### Nice to Have
- [ ] AWS Secrets Manager keystore backend
- [ ] `wba-sign` CLI tool for signing test requests
- [ ] OpenTelemetry tracing
- [ ] Admin dashboard
- [ ] Public registry integration (when standardized)
- [ ] RSA-PSS-SHA512 algorithm support (in addition to Ed25519)

---

## Standards Reference

| Standard | What it covers |
|----------|---------------|
| [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421) | HTTP Message Signatures — signing and verifying HTTP requests |
| [RFC 8941](https://www.rfc-editor.org/rfc/rfc8941) | Structured Field Values — header format used by RFC 9421 |
| [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638) | JWK Thumbprint — deterministic key identifier from JWK |
| [RFC 8037](https://www.rfc-editor.org/rfc/rfc8037) | CFRG Elliptic Curves for JOSE — Ed25519 in JWK format |
| [Directory Draft](https://datatracker.ietf.org/doc/html/draft-meunier-http-message-signatures-directory-05) | HTTP Message Signatures Directory — JWKS hosting for bots |
| [Architecture Draft](https://datatracker.ietf.org/doc/html/draft-meunier-web-bot-auth-architecture-05) | Web Bot Auth Architecture — E2E protocol for bot identity |
