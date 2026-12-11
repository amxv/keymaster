# @amxv/keymaster

Verify [keymaster](https://keymaster.ashray.xyz) OAuth access tokens in a Cloudflare Worker or any WebCrypto runtime. It serves RFC 9728 protected resource metadata, answers unauthenticated requests with a `401` challenge, and checks ES256 tokens offline against keymaster's public keys. It has no dependencies.

```bash
npm install @amxv/keymaster
```

```ts
import { keymasterFromEnv, type KeymasterVerifier } from "@amxv/keymaster";

let verifier: KeymasterVerifier | undefined; // one per isolate, so keys stay cached

export default {
  async fetch(request: Request, env: Env) {
    verifier ??= keymasterFromEnv(env);
    const gate = await verifier.gate(request);
    if (gate instanceof Response) return gate; // metadata, 401 or 403
    // gate is the verified principal: { subject, clientId, scopes }
    return handleMcp(request, gate);
  },
};
```

Set three public variables (in `wrangler.jsonc` `vars`):

| Variable | Value |
| --- | --- |
| `KEYMASTER_ISSUER` | Your keymaster origin, such as `https://api.keymaster.example.com` |
| `MCP_RESOURCE_URL` | This server's exact public MCP URL, such as `https://mcp.example.com/mcp` |
| `KEYMASTER_OWNER_SUBJECT` | keymaster's owner subject |

Route both `/.well-known/oauth-protected-resource` and `/.well-known/oauth-protected-resource/mcp` to the Worker. See [Protect a server](https://keymaster.ashray.xyz/docs/protect-a-server).

Apache License 2.0.
