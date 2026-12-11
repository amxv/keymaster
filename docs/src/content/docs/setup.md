---
title: Deploy keymaster
description: Fork keymaster, deploy it to your own Vercel project with Upstash Redis, and enroll your passkey.
order: 2
category: Start
summary: Fork, Vercel, Redis, first passkey.
---

You run your own keymaster: your fork of the repository, your Vercel project, your Redis database and your passkey. Nothing is shared with anyone else's deployment.

## Prerequisites

- A GitHub account, to fork the repository. CI tests every push and deploys the API from your fork's `main`.
- A Vercel account for the API, and the [Vercel CLI](https://vercel.com/docs/cli) to create the project.
- An [Upstash](https://upstash.com) Redis database. keymaster keeps grants, refresh tokens, sessions, passkeys and registered clients there under one owner-scoped key prefix.
- A permanent HTTPS hostname for the issuer, such as `https://api.keymaster.example.com`. The hostname is also the passkey relying party, so changing it later means enrolling passkeys again and reconnecting every assistant.
- Go, to build the `keymaster` CLI.

## 1. Fork and create the Vercel project

Fork [amxv/keymaster](https://github.com/amxv/keymaster), clone your fork, and link the repository root to a new Vercel project:

```bash
vercel link --yes --project keymaster-api
cat .vercel/project.json   # orgId and projectId, used in step 4
```

`vercel.json` already selects the Go runtime and turns off Vercel's own Git deployments, so only CI deploys. Add your issuer hostname under **Settings → Domains**.

## 2. Generate secrets

In your clone, build the CLI and write each secret to a file. Nothing secret is printed.

```bash
go build -o keymaster ./cmd/keymaster
./keymaster keygen --out signing-key.pem
./keymaster bootstrap-token --out bootstrap-token.txt
```

`keygen` prints the `KEYMASTER_SIGNING_KEY_ID` to use. `bootstrap-token` prints the `KEYMASTER_BOOTSTRAP_TOKEN_HASH`. Keep `bootstrap-token.txt` until you have enrolled your first passkey, then delete it.

## 3. Configure the Vercel project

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

## 4. Connect CI and deploy

The deploy job runs only in repositories that set `VERCEL_API_PROJECT_ID`, so forks that skip this step only run tests. In your fork:

```bash
gh secret set VERCEL_API_TOKEN            # a Vercel access token, pasted at the prompt
gh variable set VERCEL_ORG_ID --body <orgId>
gh variable set VERCEL_API_PROJECT_ID --body <projectId>
```

Push to `main`, or run the **CI** workflow by hand with **redeploy_api** checked. CI runs the Go tests, `go vet` and `govulncheck`, and deploys only if they pass. Later pushes deploy when Go sources or `vercel.json` change. Then:

```bash
curl -s https://api.keymaster.example.com/healthz
curl -s https://api.keymaster.example.com/.well-known/oauth-authorization-server
```

`/healthz` reports `"configured": true` and the version. If it reports `false`, the function log names the variable that failed validation, never its value. It never lists your protected servers.

## 5. Enroll your passkey

Open `https://api.keymaster.example.com/oauth/login`. While no owner exists, the page asks for the enrollment token. Paste the contents of `bootstrap-token.txt` and create a passkey. Enrollment works once; after it succeeds the token is useless.

Add a second passkey from **Connected clients** right away, on another device, for recovery. Adding one requires a passkey sign-in within the last five minutes.

If you ever lose every passkey, follow [Recovery](/docs/security#recovery).
