---
title: Protect a server
description: Make an MCP server accept keymaster tokens with the Go package or the npm package, deploy it, and check it with keymaster doctor.
order: 3
category: Start
summary: Go and Cloudflare Worker integration, then doctor.
---

A protected server does three things: it serves protected resource metadata, it answers unauthenticated requests with a `401` challenge, and it verifies bearer tokens. The Go package `github.com/amxv/keymaster/resource` and the npm package `@amxv/keymaster` (Cloudflare Workers and other WebCrypto runtimes) do all three. There is nothing to register in keymaster: the first connection to a new server asks you to approve it.

## Configuration

| Variable | Value |
| --- | --- |
| `KEYMASTER_URL` | Your keymaster, such as `https://api.keymaster.example.com` |
| `MCP_RESOURCE_URL` | This server's exact public MCP URL: the one you paste into assistants |

Neither is a secret, and there is no owner setting: every keymaster token names the same fixed owner, `owner`. The server fetches keymaster's public keys from `/oauth/jwks.json`, caches them for an hour, and refetches at most once a minute when it sees an unknown key ID.

## Go

```bash
go get github.com/amxv/keymaster
```

```go
import keymaster "github.com/amxv/keymaster/resource"

config, err := keymaster.ConfigFromEnv() // KEYMASTER_URL, MCP_RESOURCE_URL
if err != nil {
	// fail closed: serve 503
}
v, err := keymaster.New(config)
if err != nil {
	// fail closed: serve 503
}
mux.Handle("/mcp", v.Handler(mcpHandler))
mux.Handle("/.well-known/oauth-protected-resource", v.Handler(mcpHandler))
mux.Handle("/.well-known/oauth-protected-resource/mcp", v.Handler(mcpHandler))
```

`Handler` serves both metadata paths and protects everything else. `keymaster.PrincipalFromContext` returns the verified subject, client and scopes inside tool handlers.

The package uses only the standard library, so importing it adds nothing else to your build. `keymaster.NewTestIssuer(url)` mints valid tokens for handler tests without a keymaster deployment.

On Vercel Go Functions, route the metadata paths to the same function:

```json
{
  "rewrites": [
    {"source": "/mcp", "destination": "/api/mcp"},
    {"source": "/.well-known/oauth-protected-resource", "destination": "/api/mcp"},
    {"source": "/.well-known/oauth-protected-resource/mcp", "destination": "/api/mcp"}
  ]
}
```

## Cloudflare Workers

```bash
npm install @amxv/keymaster
```

Put the three variables in `wrangler.jsonc` `vars`, then gate requests:

```ts
import { keymasterFromEnv } from "@amxv/keymaster";

const gate = await keymasterFromEnv(env).gate(request);
if (gate instanceof Response) return gate; // metadata or 401/403
// gate is the verified principal; continue to the MCP handler
```

Create the verifier once per isolate so its key cache is reused.

## Deploy and verify

Deploy the server, then check it with doctor:

```bash
go install github.com/amxv/keymaster/cmd/keymaster@latest
keymaster doctor https://mcp.example.com/mcp --keymaster https://api.keymaster.example.com
```

Then connect an assistant to the server's URL. keymaster's consent page shows **New server** the first time; approve it, and that server is added. Later connections from other assistants show the usual consent.

Doctor checks the `401` challenge and its speed, that a `?key=` URL is refused, that a malformed token gets `invalid_token`, that the metadata names this exact URL and keymaster, and that keymaster advertises what ChatGPT, Claude and Gemini need.

## Keep long-lived requests out

On a serverless host, a request that waits is billed until it times out. A server with a fixed tool list must not advertise `tools.listChanged`, so a client's `subscriptions/listen` request finishes at once. With the Go MCP SDK, set `Capabilities: &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{}}` explicitly.
