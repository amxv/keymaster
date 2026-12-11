---
title: Overview
description: What keymaster does, how assistants sign in through it, and what each MCP server still has to do.
order: 1
category: Start
summary: The model in one page.
---

keymaster is an OAuth 2.1 authorization server for one person: you. It replaces secret keys in MCP server URLs with the sign-in flow that ChatGPT, Claude, Codex and other assistants already support.

## How a connection works

1. You add an MCP server to an assistant by its plain URL, such as `https://mcp.example.com/mcp`. There is no key in it.
2. The server answers the first request with `401` and a `WWW-Authenticate` header that points to its protected resource metadata (RFC 9728). That document names keymaster as the authorization server.
3. The assistant identifies itself to keymaster. ChatGPT, Claude (web, Desktop, mobile and Claude Code) and Codex use a client ID metadata document (CIMD) that keymaster pins. Assistants without a pinned document, such as Gemini, register through a narrow dynamic client registration (DCR) endpoint.
4. Your browser opens keymaster. You sign in with your passkey and approve that assistant for that one server. The first time any assistant asks for a server keymaster has not seen, the consent page says it is a new server, and approving adds it.
5. The assistant receives a one-hour access token for that server only, plus a refresh token that rotates on every use.
6. Every MCP request carries the access token. The server checks its signature, issuer, audience, owner and lifetime locally against keymaster's public keys.

## What stays in one place

- Sign-in, passkeys, consent, the servers you have approved, and the list of connected clients.
- The pinned client identities of ChatGPT, Claude, Claude Code and Codex.
- The callback hosts accepted for dynamic registration.
- Token signing keys and their rotation.

An MCP server only knows three values: the keymaster issuer, its own canonical URL, and the owner subject. See [Protect a server](/docs/protect-a-server).

## Limits to know

- **Single owner.** Every token is issued to one configured subject. keymaster is not a multi-user identity provider.
- **Revocation takes up to an hour to reach a server.** Servers verify tokens offline. Revoking a grant stops its refresh token at once; an access token already issued keeps working until it expires, at most one hour later.
- **Only servers you approved.** keymaster issues tokens only for server URLs you approved with your passkey, at most 64. Remove one from **Connections** to revoke every assistant on it.
