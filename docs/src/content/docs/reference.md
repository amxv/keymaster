---
title: Reference
description: Endpoints, the access token profile, limits, and every environment variable.
order: 10
category: Reference
summary: Protocol details for operators.
---

## Endpoints

| Path | Purpose |
| --- | --- |
| `/.well-known/oauth-authorization-server` | RFC 8414 metadata, cacheable for five minutes |
| `/oauth/jwks.json` | Public signing keys, cacheable for five minutes |
| `/oauth/authorize` | Authorization request; renders passkey sign-in and consent |
| `/oauth/token` | Authorization code and refresh token exchange |
| `/oauth/register` | Narrow RFC 7591 dynamic client registration |
| `/oauth/revoke` | RFC 7009 revocation; revokes the whole grant |
| `/oauth/login`, `/oauth/grants` | Owner sign-in, approved servers and connected clients |
| `/healthz` | Service name, version and whether configuration is valid; never the resource list |

Metadata advertises `client_id_metadata_document_supported: true`, `authorization_response_iss_parameter_supported: true`, PKCE `S256` only, and token endpoint authentication `none`, `client_secret_basic`, `client_secret_post` (in that order). Secrets apply only to confidential clients created by registration.

## Authorization requests

- `response_type=code`, PKCE `S256`, a `state`, and an exact `resource` URL (lowercase HTTPS, a path, no query, port or trailing slash) are required.
- A `resource` keymaster has not seen goes to the owner as a **New server** request. Approving adds it with the requested scopes (`mcp` when `scope` is omitted). Denying adds nothing.
- An omitted `scope` means all of the resource's scopes.
- Every response, including errors, carries `iss` (RFC 9207).
- Request objects and client assertions are refused.

## Access token profile

ES256 JWT with header `typ: at+jwt` and the active `kid`. Claims: `iss` (issuer), `aud` (one resource URL, a string), `sub` (always `owner`: keymaster has one owner), `iat`, `exp` (one hour later, never past the grant), `jti`, `scope`, `client_id`, `gid` (grant), `token_use: access`. Resource servers reject any other algorithm or type, embedded key headers, a list audience, and lifetimes over one hour.

## Refresh tokens and grants

- Opaque, stored as hashes, rotated on every use.
- A spent token reused within 60 seconds of its first use issues a sibling successor; reuse after that revokes the grant.
- Grants last at most 30 days; refreshing never extends them.
- At most 64 approved servers, 128 active grants and 32 registered clients. Registered clients expire after 180 days.
- Removing a server revokes every grant for it. The token endpoint then answers `invalid_target` for it until it is approved again.

## Rate limits

Browser sessions, authorization requests and token exchanges have per-session and per-grant budgets; new anonymous sessions share 60 per minute; registrations share 20 per hour; metadata document fetches share 12 per minute. Limits answer `429` with `Retry-After: 60`.

## Environment variables

| Variable | Required | Meaning |
| --- | --- | --- |
| `KEYMASTER_URL` | yes | This keymaster's exact public origin, such as `https://api.keymaster.example.com`; it is the token issuer and the passkey relying party |
| `KEYMASTER_SIGNING_KEY_PEM`, `KEYMASTER_SIGNING_KEY_ID` | yes | Active ES256 P-256 key |
| `KEYMASTER_REDIS_REST_URL`, `KEYMASTER_REDIS_REST_TOKEN` | yes | Upstash REST endpoint |
| `KEYMASTER_BOOTSTRAP_TOKEN_HASH` | first enrollment | SHA-256 of the one-time enrollment token |
| `KEYMASTER_VERIFICATION_KEYS_JSON` | no | Retiring public keys during rotation, by key ID |
| `KEYMASTER_CLIENTS_JSON` | no | Predefined public clients: `client_id`, `client_name`, `redirect_uris` |
| `KEYMASTER_DCR_REDIRECT_HOSTS` | no | Extra HTTPS callback hosts for registration |

## CLI

Install with `go install github.com/amxv/keymaster/cmd/keymaster@latest`.

| Command | Purpose |
| --- | --- |
| `keymaster keygen --out FILE` | Write a new ES256 signing key (mode 0600) and print its key ID |
| `keymaster bootstrap-token --out FILE` | Write a one-time enrollment token and print its hash |
| `keymaster recover --lost-passkeys\|--compromised [--yes]` | Reset owner state for [recovery](/docs/security#recovery). Reads `KEYMASTER_REDIS_REST_URL` and `KEYMASTER_REDIS_REST_TOKEN`; counts only until `--yes` |
| `keymaster resources list \| add URL NAME \| remove URL` | List, pre-approve or remove servers in Redis (same variables as `recover`). Servers are normally added by approving their first connection |
| `keymaster doctor MCP_URL [--keymaster URL]` | Check a protected server and the issuer's metadata |

Secrets are written to files, never printed.

## Resource verifiers

The Go package `github.com/amxv/keymaster/resource` and the npm package `@amxv/keymaster` behave identically. Both pass the shared vectors in `resource/testdata/verifier-vectors.json`:

- A key set response over 64 KiB, with no keys or more than 16, with a duplicate `kid`, a private key member or a malformed EC key is refused as a whole. Keys of other types are skipped.
- JSON with duplicate member names at any depth, more than 16 levels of nesting or invalid UTF-8 is refused. A token header may be at most 2 KiB.
- Keys are cached for an hour. An unknown `kid` triggers at most one fetch a minute; requests that arrive during a fetch wait for it.

## Environment variables

Every Redis command times out within four seconds and is never retried, so an OAuth endpoint never holds a request open waiting on the store.
