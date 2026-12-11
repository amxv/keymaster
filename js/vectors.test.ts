import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { KeymasterVerifier } from "./keymaster-resource";

// Shared with resource/vectors_test.go: both verifiers must agree on every
// token and key set. Regenerate with
// KEYMASTER_WRITE_VECTORS=1 go test ./resource -run TestWriteVerifierVectors
type Vectors = {
  issuer: string;
  resource: string;
  owner: string;
  now: number;
  jwks: string;
  tokens: { name: string; token: string; result: "ok" | "invalid_token" | "insufficient_scope" }[];
  key_sets: { name: string; document: string; valid: boolean }[];
};

const vectors = JSON.parse(readFileSync(new URL("../resource/testdata/verifier-vectors.json", import.meta.url), "utf8")) as Vectors;

function verifier(document: string) {
  const fetcher = (async () => new Response(document, { headers: { "Content-Type": "application/json" } })) as unknown as typeof fetch;
  return new KeymasterVerifier({ issuer: vectors.issuer, resource: vectors.resource, ownerSubject: vectors.owner, fetch: fetcher }, () => vectors.now * 1000);
}

test("token vectors match the Go verifier", async () => {
  const v = verifier(vectors.jwks);
  const mismatches: string[] = [];
  for (const vector of vectors.tokens) {
    const r = await v.verify(vector.token);
    const got = r.ok ? "ok" : r.error;
    if (got !== vector.result) mismatches.push(`${vector.name}: got ${got}, want ${vector.result}`);
  }
  expect(mismatches).toEqual([]);
});

test("key set vectors match the Go verifier", async () => {
  const mismatches: string[] = [];
  for (const set of vectors.key_sets) {
    const r = await verifier(set.document).verify(vectors.tokens[0].token);
    if (r.ok !== set.valid) mismatches.push(`${set.name}: valid=${set.valid}, got ${r.ok}`);
  }
  expect(mismatches).toEqual([]);
});
