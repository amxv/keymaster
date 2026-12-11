# Agent guidance

keymaster is security code. Keep changes small, tested and fail-closed.

- Never log or print secrets: signing keys, bootstrap tokens, refresh tokens, Redis credentials, client secrets. The CLI writes secrets to files only.
- Never fetch a URL taken from a request. Client metadata is fetched only from the pinned URLs in `internal/authserver/clients.go`.
- Every Redis command must stay bounded (see `internal/redisrest`). No OAuth endpoint may wait on a client or hold a request open: on Vercel a waiting request is billed until it times out.
- Pinned client identities (ChatGPT, Claude, Claude Code, Codex) and the 60-second refresh reuse grace come from production fixes in Angelos. Do not remove them without a replacement verified against the real clients.
- The Go and Worker verifiers must agree: both run `resource/testdata/verifier-vectors.json`. Add a vector for any change to what a verifier accepts, regenerating with `KEYMASTER_WRITE_VECTORS=1 go test ./resource -run TestWriteVerifierVectors`.
- `resource/` must keep using only the standard library, because every protected Go server imports it. `js/keymaster-resource.ts` is published as `@amxv/keymaster` by the Release workflow on a `v*` tag; keep `js/package.json`'s version equal to the tag.
- Servers are approved at runtime and stored in Redis (`internal/authserver/resources.go`); never reintroduce a configured server list or a redeploy step for adding a server.
- Update `docs/` and `docs/src/content/docs/changelog.md` in the same change as any behavior, endpoint, variable or limit change. Do not document planned behavior as implemented.

## Validation

```bash
gofmt -l .
go vet ./...
go test -race ./...
(cd js && bun test)
cd docs && bun run check && bun run build
```

Run docs checks serially. Deployments happen only from GitHub Actions (`ci.yml` for the API, `docs-deploy.yml` for the site); Vercel Git deployments stay disabled.
