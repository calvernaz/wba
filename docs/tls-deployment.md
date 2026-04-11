# TLS Termination & Wildcard DNS — Deployment Guide

The WBA platform serves per-agent key directories at subdomains like
`{agent-id}.keys.example.com`. This requires wildcard DNS and TLS.

## Architecture

```
Internet → *.keys.example.com → Caddy (TLS + reverse proxy) → wba-server :8080
```

Caddy handles automatic HTTPS via Let's Encrypt / ZeroSSL, including wildcard
certificates with DNS-01 challenge.

## DNS Setup

Add two records to your DNS provider:

| Type  | Name               | Value              |
|-------|--------------------|--------------------|
| A     | keys.example.com   | <server-ip>        |
| CNAME | *.keys.example.com | keys.example.com   |

## Caddy Configuration

### Caddyfile

```caddyfile
# Wildcard TLS for agent directories
*.keys.example.com {
    tls {
        dns cloudflare {env.CF_API_TOKEN}
    }

    reverse_proxy localhost:8080
}

# API endpoint (registration, admin)
api.example.com {
    reverse_proxy localhost:8080
}
```

> Wildcard certificates require the DNS-01 ACME challenge. Install the
> appropriate Caddy DNS plugin for your provider:
> `caddy-dns/cloudflare`, `caddy-dns/route53`, etc.

### With Route53 (AWS)

```caddyfile
*.keys.example.com {
    tls {
        dns route53 {
            region us-east-1
        }
    }
    reverse_proxy localhost:8080
}
```

## Docker Compose (production)

```yaml
services:
  caddy:
    image: ghcr.io/slicingmelon/caddy-dns-cloudflare:latest
    ports:
      - "80:80"
      - "443:443"
    volumes:
      - ./Caddyfile:/etc/caddy/Caddyfile
      - caddy_data:/data
      - caddy_config:/config
    environment:
      CF_API_TOKEN: ${CF_API_TOKEN}
    depends_on:
      - wba-server

  wba-server:
    build: .
    environment:
      WBA_ADDR: ":8080"
      WBA_DSN: "postgres://wba:wba@postgres:5432/wba?sslmode=disable"
    depends_on:
      postgres:
        condition: service_healthy

  postgres:
    image: postgres:17-alpine
    environment:
      POSTGRES_USER: wba
      POSTGRES_PASSWORD: wba
      POSTGRES_DB: wba
    volumes:
      - pgdata:/var/lib/postgresql/data
      - ./migrations:/docker-entrypoint-initdb.d
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U wba"]
      interval: 5s
      timeout: 3s
      retries: 5

volumes:
  pgdata:
  caddy_data:
  caddy_config:
```

## Alternative: nginx + certbot

If you prefer nginx:

```nginx
server {
    listen 443 ssl http2;
    server_name *.keys.example.com;

    ssl_certificate     /etc/letsencrypt/live/keys.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/keys.example.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

Obtain the wildcard cert:
```bash
certbot certonly --dns-cloudflare \
  --dns-cloudflare-credentials ~/.secrets/cloudflare.ini \
  -d 'keys.example.com' \
  -d '*.keys.example.com'
```

## Verifying

```bash
# Check DNS resolution
dig +short test-agent.keys.example.com

# Check TLS
curl -v https://test-agent.keys.example.com/.well-known/jwks.json

# Check certificate covers wildcard
echo | openssl s_client -connect test-agent.keys.example.com:443 2>/dev/null | \
  openssl x509 -noout -text | grep DNS
```
