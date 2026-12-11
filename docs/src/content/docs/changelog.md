---
title: Changelog
description: Release-visible changes to keymaster.
order: 20
category: Reference
summary: What changed in each version.
---

## 0.1.0 (Unreleased)

- Single-owner OAuth 2.1 authorization server extracted from Angelos's first-party OAuth: passkey sign-in, pinned client ID metadata documents for ChatGPT, Claude, Claude Code and Codex, loopback callbacks on any port, refresh rotation with a 60-second reuse grace, per-session and per-grant rate limits.
- Multiple protected resources from `KEYMASTER_RESOURCES_JSON`; tokens carry exactly one resource as audience.
- One-hour ES256 access tokens verified offline by resource servers.
- Narrow dynamic client registration for Gemini, Muse and other clients, with an allowlist of callback hosts.
- RFC 7009 revocation endpoint.
- Sign-in, consent and connections pages in the agentbox design system, with bundled fonts and system light and dark modes. Connections are grouped by server, and the sign-in page names the assistant and server waiting for approval.
- `resource` Go package and `js/keymaster-resource.ts` for resource servers, and the `keymaster` CLI with `keygen`, `bootstrap-token` and `doctor`.
- `keymaster recover --lost-passkeys|--compromised` resets owner state so a new enrollment token works. The earlier manual procedure left the enrollment lock behind and could not re-enroll. See [Recovery](/docs/security#recovery).
- `/healthz` no longer lists the protected resource URLs.
- The Worker verifier matches the Go verifier: concurrent requests share a cold key fetch instead of failing, key sets are size- and count-limited and never partly applied, nested claims are accepted, and duplicate JSON members are refused at any depth. Both verifiers pass shared test vectors. Re-sync Worker copies with `scripts/sync-resource.sh ts`.
- CI deploys the API from any repository that sets `VERCEL_API_PROJECT_ID`, so forks can deploy their own keymaster. See [Deploy keymaster](/docs/setup).
