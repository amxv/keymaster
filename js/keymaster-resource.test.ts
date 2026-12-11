import { describe, expect, test } from "bun:test";
import { KeymasterVerifier } from "./keymaster-resource";

const issuer = "https://api.keymaster.example.com";
const resource = "https://mcp.example.com/mcp";
const owner = "owner";

const enc = (v: unknown) => btoa(JSON.stringify(v)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const encBytes = (b: ArrayBuffer) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

async function signer(kid = "k1") {
  const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const pub = (await crypto.subtle.exportKey("jwk", pair.publicKey)) as JsonWebKey;
  const jwks = { keys: [{ kty: "EC", crv: "P-256", x: pub.x, y: pub.y, kid, use: "sig", alg: "ES256" }] as JsonWebKey[] };
  async function token(header: Record<string, unknown>, claims: Record<string, unknown>) {
    const input = enc(header) + "." + enc(claims);
    const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, pair.privateKey, new TextEncoder().encode(input));
    return input + "." + encBytes(sig);
  }
  return { jwks, token };
}

const now = () => Math.floor(Date.now() / 1000);
const header = (kid = "k1") => ({ alg: "ES256", typ: "at+jwt", kid });
const claims = (over: Record<string, unknown> = {}) => ({ iss: issuer, aud: resource, sub: owner, iat: now(), exp: now() + 3600, jti: "j", scope: "mcp", client_id: "https://chatgpt.com/oauth/client.json", token_use: "access", ...over });

describe("KeymasterVerifier", () => {
  test("accepts only the keymaster token profile", async () => {
    const s = await signer();
    const v = new KeymasterVerifier({ issuer, resource, ownerSubject: owner, jwks: s.jwks });
    const ok = await v.verify(await s.token(header(), claims()));
    expect(ok.ok).toBe(true);
    const other = await signer();
    const bad: Record<string, string> = {
      "wrong key": await other.token(header(), claims()),
      "other resource": await s.token(header(), claims({ aud: "https://other.example.com/mcp" })),
      "audience list": await s.token(header(), claims({ aud: [resource] })),
      "other issuer": await s.token(header(), claims({ iss: "https://evil.example.com" })),
      "other subject": await s.token(header(), claims({ sub: "x" })),
      expired: await s.token(header(), claims({ iat: now() - 7200, exp: now() - 3600 })),
      "too long": await s.token(header(), claims({ exp: now() + 7200 })),
      "refresh use": await s.token(header(), claims({ token_use: "refresh" })),
      "plain JWT": await s.token({ alg: "ES256", typ: "JWT", kid: "k1" }, claims()),
      "embedded key": await s.token({ ...header(), jku: "https://evil.example.com" }, claims()),
      "unknown kid": await s.token(header("k2"), claims()),
    };
    for (const [name, token] of Object.entries(bad)) {
      const r = await v.verify(token);
      if (r.ok) throw new Error(name + " accepted");
    }
    const scope = await v.verify(await s.token(header(), claims({ scope: "other" })));
    expect(scope.ok ? 0 : scope.status).toBe(403);
  });

  test("challenges, serves metadata, and refuses query tokens", async () => {
    const s = await signer();
    const v = new KeymasterVerifier({ issuer, resource, ownerSubject: owner, jwks: s.jwks });
    for (const path of ["/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"]) {
      const res = (await v.gate(new Request("https://mcp.example.com" + path))) as Response;
      const doc = (await res.json()) as Record<string, unknown>;
      expect(doc.resource).toBe(resource);
      expect((doc.authorization_servers as string[])[0]).toBe(issuer);
    }
    const challenged = (await v.gate(new Request(resource + "?key=old", { method: "POST" }))) as Response;
    expect(challenged.status).toBe(401);
    expect(challenged.headers.get("WWW-Authenticate")).toBe('Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp", scope="mcp"');
    const token = await s.token(header(), claims());
    const query = (await v.gate(new Request(resource + "?access_token=" + token, { method: "POST" }))) as Response;
    expect(query.status).toBe(401);
    const principal = await v.gate(new Request(resource, { method: "POST", headers: { Authorization: "Bearer " + token } }));
    expect(principal instanceof Response).toBe(false);
  });

  test("fetches keys from the issuer and rate-limits refetches", async () => {
    const s = await signer();
    let fetches = 0;
    let clock = Date.now();
    const fetcher = (async (url: string) => {
      fetches++;
      expect(url).toBe(issuer + "/oauth/jwks.json");
      return Response.json(s.jwks);
    }) as unknown as typeof fetch;
    const v = new KeymasterVerifier({ issuer, resource, ownerSubject: owner, fetch: fetcher }, () => clock);
    for (let i = 0; i < 3; i++) expect((await v.verify(await s.token(header(), claims()))).ok).toBe(true);
    for (let i = 0; i < 3; i++) await v.verify(await s.token(header("forged"), claims()));
    expect(fetches).toBe(1);
    clock += 120_000;
    for (let i = 0; i < 3; i++) await v.verify(await s.token(header("forged"), claims()));
    expect(fetches).toBe(2);
  });

  test("concurrent requests share a cold key fetch instead of failing", async () => {
    const s = await signer();
    let fetches = 0;
    const fetcher = (async () => {
      fetches++;
      await new Promise((resolve) => setTimeout(resolve, 20));
      return Response.json(s.jwks);
    }) as unknown as typeof fetch;
    const v = new KeymasterVerifier({ issuer, resource, ownerSubject: owner, fetch: fetcher });
    const token = await s.token(header(), claims());
    const results = await Promise.all(Array.from({ length: 5 }, () => v.verify(token)));
    expect(results.map((r) => r.ok)).toEqual([true, true, true, true, true]);
    expect(fetches).toBe(1);
  });

  test("rejects unsafe configuration", () => {
    for (const c of [
      { issuer: issuer + "/", resource, ownerSubject: owner },
      { issuer: "http://api.keymaster.example.com", resource, ownerSubject: owner },
      { issuer, resource: "https://mcp.example.com", ownerSubject: owner },
      { issuer, resource: resource + "?key=1", ownerSubject: owner },
      { issuer, resource, ownerSubject: "" },
    ]) expect(() => new KeymasterVerifier(c)).toThrow();
  });
});
