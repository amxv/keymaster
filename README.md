# keymaster

One sign-in for all your MCP servers.

keymaster is a single-owner OAuth 2.1 authorization server for the MCP servers you run yourself. Assistants connect to plain server URLs, with no keys in them, and sign in through keymaster with your passkey. Each MCP server only verifies short-lived tokens issued for its own URL.

- Pinned client ID metadata documents for ChatGPT, Claude (web, Desktop, mobile), Claude Code and Codex.
- Narrow dynamic client registration for Gemini, Meta Muse and other clients, limited to allowlisted callback hosts.
- Passkey sign-in, per-assistant per-server consent, and a page to revoke any connection.
- One-hour ES256 access tokens bound to one server; refresh tokens that rotate with a 60-second reuse grace.
- Resource-server verifiers for Go (`resource/`) and Cloudflare Workers (`js/keymaster-resource.ts`), plus `keymaster doctor` to check a deployed server.

Documentation: [docs/](docs/src/content/docs/), deployed at https://keymaster.ashray.xyz.

## Layout

| Path | Contents |
| --- | --- |
| `main.go` | Authorization server entry point (Vercel, framework `go`) |
| `internal/authserver` | OAuth endpoints, passkeys, consent, Redis state |
| `internal/redisrest` | Hardened Upstash REST client |
| `resource` | Go verifier for MCP servers (standard library only) |
| `js` | Worker verifier for MCP servers |
| `cmd/keymaster` | `keygen`, `bootstrap-token`, `doctor` |
| `scripts/sync-resource.sh` | Copies the verifiers into a server repository |
| `docs` | Astro + ZueDocs site |

## Checks

```bash
go test -race ./...
go vet ./...
(cd js && bun test)
(cd docs && bun run check && bun run build)
```

Set `KEYMASTER_TEST_REDIS_ADDR=127.0.0.1:6379` to include the Redis integration tests.

## Origin

The authorization server is extracted from the first-party OAuth in [Angelos](https://github.com/amxv/angelos), including its production fixes for Claude.ai, Claude Code and Codex sign-in, refresh races, and rate-limit isolation.

## License

Apache License 2.0. See [LICENSE](LICENSE).
