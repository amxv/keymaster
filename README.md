# keymaster

Self-hosted, passkey-powered OAuth for personal MCP infrastructure. Connect AI assistants without putting API keys in URLs.

keymaster is a single-owner OAuth 2.1 authorization server. Your MCP servers keep plain URLs. ChatGPT, Claude, Codex, Gemini and other assistants sign in through keymaster with your passkey, and each server only checks short-lived tokens issued for its own URL.

**Docs:** [keymaster.ashray.xyz](https://keymaster.ashray.xyz)

## How it works

1. An assistant calls your MCP server, which answers `401` and points at keymaster (RFC 9728).
2. You sign in with a passkey and approve that assistant for that server.
3. keymaster issues a one-hour ES256 token whose audience is that one server.
4. The server verifies it offline against keymaster's public keys. No database, no shared secret.

There is no server list to maintain. The first time an assistant connects to a server keymaster has not seen, the consent page marks it as new, and approving it adds the server.

## Get started

- [Deploy keymaster](https://keymaster.ashray.xyz/docs/setup) to your own Vercel project with Upstash Redis.
- [Protect a server](https://keymaster.ashray.xyz/docs/protect-a-server):
  - Go: `go get github.com/amxv/keymaster` and wrap your handler with `github.com/amxv/keymaster/resource`.
  - Cloudflare Workers: `npm install @amxv/keymaster`.
  - Set `KEYMASTER_URL` (your keymaster, such as `https://api.keymaster.example.com`) and `MCP_RESOURCE_URL` (the server's own MCP URL), deploy, and connect.
- Check a server with `go install github.com/amxv/keymaster/cmd/keymaster@latest`, then `keymaster doctor <url>`.
- [Connect assistants](https://keymaster.ashray.xyz/docs/connect-assistants), and read the [security model](https://keymaster.ashray.xyz/docs/security), including recovery.

## Development

```bash
go test -race ./...    # KEYMASTER_TEST_REDIS_ADDR=127.0.0.1:6379 adds the Redis tests
go vet ./...
(cd js && bun test)
(cd docs && bun run check && bun run build)
```

Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE).
