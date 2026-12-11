---
title: Changelog
description: Release-visible changes to keymaster.
order: 20
category: Reference
summary: What changed in each version.
---

## 0.2.0 (2026-12-11)

Published as [v0.2.0](https://github.com/amxv/keymaster/releases/tag/v0.2.0) ([`3c4be03`](https://github.com/amxv/keymaster/commit/3c4be03)) with [`@amxv/keymaster@0.2.0`](https://www.npmjs.com/package/@amxv/keymaster). See [Protect a server](/docs/protect-a-server).

- `KEYMASTER_ISSUER` is renamed `KEYMASTER_URL`, on keymaster and on every protected server.
- `KEYMASTER_OWNER_SUBJECT` is gone. keymaster has one owner, so every token's subject is the fixed value `owner` (`resource.Owner` in Go, `OWNER` in `@amxv/keymaster`). The Go `resource.Config.OwnerSubject` field and the npm `ownerSubject` option are removed.
- `keymaster doctor --issuer` is renamed `--keymaster`. `recover` and `resources` no longer read an owner variable.
- **Upgrade:** on keymaster and on each server, set `KEYMASTER_URL` to the old `KEYMASTER_ISSUER` value before deploying 0.2.0, then delete `KEYMASTER_ISSUER` and `KEYMASTER_OWNER_SUBJECT`. A deployment that used an owner subject other than `owner` must re-enroll its passkey and reconnect its assistants, because owner state is keyed by the subject.

## 0.1.0 (2026-12-11)

Published as [v0.1.0](https://github.com/amxv/keymaster/releases/tag/v0.1.0) ([`5aa0286`](https://github.com/amxv/keymaster/commit/5aa0286)): the API, `go install github.com/amxv/keymaster/cmd/keymaster@v0.1.0`, the Go module `github.com/amxv/keymaster/resource`, and the npm package [`@amxv/keymaster@0.1.0`](https://www.npmjs.com/package/@amxv/keymaster). Setup: [Deploy keymaster](/docs/setup), [Protect a server](/docs/protect-a-server).


- Single-owner OAuth 2.1 authorization server extracted from Angelos's first-party OAuth: passkey sign-in, pinned client ID metadata documents for ChatGPT, Claude, Claude Code and Codex, loopback callbacks on any port, refresh rotation with a 60-second reuse grace, per-session and per-grant rate limits.
- Multiple protected resources from `KEYMASTER_RESOURCES_JSON`; tokens carry exactly one resource as audience.
- One-hour ES256 access tokens verified offline by resource servers.
- Narrow dynamic client registration for Gemini, Muse and other clients, with an allowlist of callback hosts.
- RFC 7009 revocation endpoint.
- Sign-in, consent and connections pages in the agentbox design system, with bundled fonts and system light and dark modes. Connections are grouped by server, and the sign-in page names the assistant and server waiting for approval.
- `resource` Go package and `js/keymaster-resource.ts` for resource servers, and the `keymaster` CLI with `keygen`, `bootstrap-token` and `doctor`.
- `keymaster recover --lost-passkeys|--compromised` resets owner state so a new enrollment token works. The earlier manual procedure left the enrollment lock behind and could not re-enroll. See [Recovery](/docs/security#recovery).
- `/healthz` no longer lists the protected resource URLs.
- The Worker verifier matches the Go verifier: concurrent requests share a cold key fetch instead of failing, key sets are size- and count-limited and never partly applied, nested claims are accepted, and duplicate JSON members are refused at any depth. Both verifiers pass shared test vectors.- No server list to configure: the first connection to a server keymaster has not seen is marked **New server** on the consent page, and approving it adds the server. Approved servers live in Redis and can be removed from **Connections**, which revokes every assistant on them. `KEYMASTER_RESOURCES_JSON` is gone, and adding a server never needs a redeploy. **Upgrade:** add existing servers with `keymaster resources add URL NAME` before deploying, or approve them again on next connection.
- `keymaster resources list|add|remove` manages approved servers from a terminal.
- The Worker verifier is published to npm as `@amxv/keymaster`; Go servers import `github.com/amxv/keymaster/resource`. The `scripts/sync-resource.sh` copy workflow is gone.
- Install the CLI with `go install github.com/amxv/keymaster/cmd/keymaster@latest`.
- CI deploys the API from any repository that sets `VERCEL_API_PROJECT_ID`, so forks can deploy their own keymaster. See [Deploy keymaster](/docs/setup).
