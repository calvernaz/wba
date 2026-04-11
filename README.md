# WBA — Web Bot Auth Platform

A Go implementation of [Web Bot Auth](https://fingerprint.com/blog/web-bot-auth-guide/) (WBA), the emerging IETF standard for cryptographic bot identity based on [HTTP Message Signatures (RFC 9421)](https://www.rfc-editor.org/rfc/rfc9421).

## Quick Start

### Prerequisites

- Go 1.25+
- Docker & Docker Compose (for PostgreSQL)

### Start PostgreSQL

```bash
docker compose up -d postgres
```

This starts PostgreSQL on port 5432 and runs the schema migration automatically.

### Run the Server

**With PostgreSQL:**

```bash
go run ./cmd/wba-server -dsn "postgres://wba:wba@localhost:5432/wba?sslmode=disable"
```

**With in-memory store (no database needed):**

```bash
go run ./cmd/wba-server
```

The server starts on `:8080` by default. Verify with:

```bash
curl http://localhost:8080/health
```

### Run with Docker Compose (server + postgres)

```bash
docker compose up -d
```

This builds and starts both the WBA server and PostgreSQL.

---

## Development

### Run Tests

```bash
# All tests (no database required — uses in-memory store)
go test ./...

# Verbose
go test ./... -v

# Single package
go test ./pkg/httpsig/... -v
```

### Run E2E Integration Test

Exercises the full flow: key generation → registration → directory fetch → signed request → rejection of unsigned request.

```bash
go run ./cmd/e2e-test
```

### Generate Keys

```bash
go run ./cmd/wba-keygen -out ./keys
```

Creates `keys/public.jwk` and `keys/private.jwk` (Ed25519).

### Register an Agent

```bash
# Start server first, then:
go run ./cmd/wba-register \
  -server http://localhost:8080 \
  -tenant my-tenant \
  -domain acme-bot.com \
  -name "ACME Bot" \
  -key ./keys/private.jwk
```

### Fetch a Directory

```bash
curl -H "Host: acme-bot.com" http://localhost:8080/.well-known/http-message-signatures-directory
```

---

## Server Configuration

| Flag | Env Var | Default | Description |
|------|---------|---------|-------------|
| `-addr` | `WBA_ADDR` | `:8080` | Listen address |
| `-dsn` | `WBA_DSN` | *(empty)* | PostgreSQL DSN. Empty = in-memory store |
| `-nonce` | `WBA_NONCE` | `none` | Nonce policy: `none`, `required`, `time-window` |
| `-require-wba` | `WBA_REQUIRE_WBA` | `false` | Reject unsigned requests on `/api/*` |

---

## API Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/v1/agents/register` | Register agent with public key + proof of possession |
| `POST` | `/v1/agents/{id}/rotate` | Add new key (rotation) |
| `GET` | `/v1/agents/{id}` | Get agent info and active keys |
| `DELETE` | `/v1/agents/{id}/keys/{kid}` | Revoke a key |
| `GET` | `/.well-known/http-message-signatures-directory` | JWKS directory (subdomain routing) |
| `GET` | `/directories/{id}/.well-known/http-message-signatures-directory` | JWKS directory (path routing) |
| `*` | `/api/*` | Gateway-protected routes (echo backend) |
| `GET` | `/health` | Health check |

---

## Project Structure

```
wba/
├── cmd/
│   ├── wba-server/       # Main server
│   ├── wba-keygen/       # Key generation CLI
│   ├── wba-register/     # Agent registration CLI
│   ├── wba-verify/       # Signature verification CLI
│   └── e2e-test/         # End-to-end integration test
├── pkg/
│   ├── httpsig/          # RFC 9421 HTTP Message Signatures
│   ├── directory/        # JWKS directory server + remote client
│   ├── gateway/          # Verification middleware
│   ├── resolver/         # Dual-mode key resolution
│   ├── registration/     # Registration API with proof of possession
│   ├── keystore/         # Key storage (memory + PostgreSQL backends)
│   ├── jwkutil/          # JWK utilities (keygen, thumbprint, conversion)
│   └── nonce/            # Nonce enforcement policies
├── internal/
│   └── sfv/              # RFC 8941 Structured Field Values parser
├── migrations/           # PostgreSQL schema
├── docker-compose.yml
├── Dockerfile
└── PLAN.md               # Detailed architecture and design decisions
```
