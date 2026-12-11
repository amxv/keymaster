---
title: Protect a server
description: Make an MCP server accept keymaster tokens, register it with keymaster, and verify it with keymaster doctor.
order: 3
category: Start
summary: Go and Cloudflare Worker integration, then doctor.
---

A protected server does three things: it serves protected resource metadata, it answers unauthenticated requests with a `401` challenge, and it verifies bearer tokens. The `resource` package (Go) and `js/keymaster-resource.ts` (Workers) do all three.

## Configuration

| Variable | Value |
| --- | --- |
| `KEYMASTER_ISSUER` | The keymaster issuer origin |
| `MCP_RESOURCE_URL` | This server's exact public MCP URL, as listed in `KEYMASTER_RESOURCES_JSON` |
| `KEYMASTER_OWNER_SUBJECT` | The same owner subject keymaster uses |

None of these are secrets. The server fetches keymaster's public keys from `/oauth/jwks.json`, caches them for an hour, and refetches at most once a minute when it sees an unknown key ID.

## Go

```go
v, err := keymaster.New(keymaster.Config{
	Issuer:       os.Getenv("KEYMASTER_ISSUER"),
	Resource:     os.Getenv("MCP_RESOURCE_URL"),
	OwnerSubject: os.Getenv("KEYMASTER_OWNER_SUBJECT"),
})
if err != nil {
	// fail closed: serve 503
}
mux.Handle("/mcp", v.Handler(mcpHandler))
mux.Handle("/.well-known/oauth-protected-resource", v.Handler(mcpHandler))
mux.Handle("/.well-known/oauth-protected-resource/mcp", v.Handler(mcpHandler))
```

`Handler` serves both metadata paths and protects everything else. `keymaster.PrincipalFromContext` returns the verified subject, client and scopes inside tool handlers.

Import it with `go get github.com/amxv/keymaster` and `import keymaster "github.com/amxv/keymaster/resource"`. The package uses only the standard library. To vendor it instead, run `scripts/sync-resource.sh go /path/to/server/internal/keymaster` from a keymaster checkout; the copy names the revision it came from and should never be edited by hand.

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

Copy `js/keymaster-resource.ts` with `scripts/sync-resource.sh ts /path/to/worker/src/keymaster-resource.ts`, then gate requests:

```ts
import { keymasterFromEnv } from "./keymaster-resource";

const gate = await keymasterFromEnv(env).gate(request);
if (gate instanceof Response) return gate; // metadata or 401/403
// gate is the verified principal; continue to the MCP handler
```

Create the verifier once per isolate so its key cache is reused.

## Register and verify

1. Add the server's URL to `KEYMASTER_RESOURCES_JSON` and redeploy keymaster.
2. Deploy the server.
3. Run doctor:

```bash
./keymaster doctor https://mcp.example.com/mcp --issuer https://api.keymaster.example.com
```

Doctor checks the `401` challenge and its speed, that a `?key=` URL is refused, that a malformed token gets `invalid_token`, that the metadata names this exact URL and keymaster, and that keymaster advertises what ChatGPT, Claude and Gemini need.

## Keep long-lived requests out

On a serverless host, a request that waits is billed until it times out. A server with a fixed tool list must not advertise `tools.listChanged`, so a client's `subscriptions/listen` request finishes at once. With the Go MCP SDK, set `Capabilities: &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{}}` explicitly.
