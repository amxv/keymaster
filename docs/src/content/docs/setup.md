---
title: Deploy keymaster
description: Deploy keymaster on Vercel with Upstash Redis, generate its signing key and enrollment token, and enroll your passkey.
order: 2
category: Start
summary: Vercel, Redis, signing key, first passkey.
---

## Prerequisites

- A Vercel project for the API, deployed by GitHub Actions (`.github/workflows/ci.yml`).
- An Upstash Redis database. keymaster keeps grants, refresh tokens, sessions, passkeys and registered clients there under one owner-scoped key prefix.
- A permanent HTTPS hostname for the issuer, such as `https://api.keymaster.example.com`. The hostname is also the passkey relying party, so changing it later means enrolling passkeys again and reconnecting every assistant.

## 1. Generate secrets

Build the CLI from the repository and write each secret to a file. Nothing secret is printed.

```bash
go build -o keymaster ./cmd/keymaster
./keymaster keygen --out signing-key.pem
./keymaster bootstrap-token --out bootstrap-token.txt
```

`keygen` prints the `KEYMASTER_SIGNING_KEY_ID` to use. `bootstrap-token` prints the `KEYMASTER_BOOTSTRAP_TOKEN_HASH`. Keep `bootstrap-token.txt` until you have enrolled your first passkey, then delete it.

## 2. Configure the Vercel project

Set these as Production environment variables. Mark the key and Redis token as sensitive.

| Variable | Value |
| --- | --- |
| `KEYMASTER_ISSUER` | The exact issuer origin, lowercase, no path or trailing slash |
| `KEYMASTER_OWNER_SUBJECT` | Your stable owner identifier, for example `owner`. Every protected server must use the same value |
| `KEYMASTER_SIGNING_KEY_PEM` | Contents of `signing-key.pem` |
| `KEYMASTER_SIGNING_KEY_ID` | The key ID printed by `keygen` |
| `KEYMASTER_BOOTSTRAP_TOKEN_HASH` | The hash printed by `bootstrap-token` |
| `KEYMASTER_RESOURCES_JSON` | The servers keymaster protects (below) |
| `KEYMASTER_REDIS_REST_URL`, `KEYMASTER_REDIS_REST_TOKEN` | Upstash REST credentials |

Optional: `KEYMASTER_DCR_REDIRECT_HOSTS` (comma-separated extra callback hosts for dynamic registration), `KEYMASTER_CLIENTS_JSON` (predefined public clients), `KEYMASTER_VERIFICATION_KEYS_JSON` (retiring public keys during [rotation](/docs/security#signing-key-rotation)).

`KEYMASTER_RESOURCES_JSON` is an array with one entry per server:

```json
[
  {"resource": "https://mcp.example.com/mcp", "name": "Example tools"},
  {"resource": "https://files.example.com/mcp", "name": "Files", "scopes": ["mcp"]}
]
```

`resource` must be the exact URL you paste into the assistant. `scopes` defaults to `["mcp"]`.

## 3. Deploy and check

Push to `main`. CI runs the Go tests and deploys the API. Then:

```bash
curl -s https://api.keymaster.example.com/healthz
curl -s https://api.keymaster.example.com/.well-known/oauth-authorization-server
```

`/healthz` reports `"configured": true` and the configured resource URLs. If it reports `false`, the function log names the variable that failed validation, never its value.

## 4. Enroll your passkey

Open `https://api.keymaster.example.com/oauth/login`. While no owner exists, the page asks for the enrollment token. Paste the contents of `bootstrap-token.txt` and create a passkey. Enrollment works once; after it succeeds the token is useless.

Add a second passkey from **Connected clients** right away, on another device, for recovery. Adding one requires a passkey sign-in within the last five minutes.
