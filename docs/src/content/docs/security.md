---
title: Security model
description: What keymaster protects, how revocation and key rotation work, and how to recover from lost or compromised passkeys.
order: 11
category: Reference
summary: Threat model, revocation, rotation, recovery.
---

## What changes compared to URL keys

A key in a URL is a permanent bearer credential that ends up in logs, browser history and screenshots, and works for anyone who sees it. With keymaster, the URL is public. Access needs a token that is bound to one server, expires within an hour, and is issued only after you sign in with a passkey and approve that specific assistant.

## Trust boundaries

- **keymaster** holds the signing key and all grant state. A leaked signing key lets someone mint tokens for every protected server until you rotate it. Keep it as a sensitive environment variable on the API project only.
- **Protected servers** hold no secrets for keymaster. They trust tokens signed by the issuer's published keys for their own URL and the configured owner.
- **Assistants** hold refresh tokens. Revoke a grant from **Connected clients** to cut an assistant off.

## Approving new servers

keymaster has no server list to configure. When an assistant asks for a server URL keymaster has not seen, the consent page marks it **New server** and shows the exact URL; approving adds it, denying adds nothing. Nothing is added without a passkey sign-in, and a token for one server is never accepted by another, so approving an unfamiliar URL can only hand that URL's own server a token for itself. Still, approve only addresses you run. **Connections** lists every approved server; removing one revokes every assistant on it.

## Revocation

Revoking a grant (from the grants page or through `/oauth/revoke`) deletes it at once: its refresh token stops working and no new access token is issued. Servers verify access tokens offline, so a token issued before revocation keeps working until it expires, at most one hour later. To cut off every token immediately, replace the signing key and redeploy the protected servers, as described for a compromised key below.

## Signing key rotation

1. Generate a new key with `keymaster keygen`.
2. Publish the old key's public half under its key ID in `KEYMASTER_VERIFICATION_KEYS_JSON`, and set the new key as `KEYMASTER_SIGNING_KEY_PEM` / `KEYMASTER_SIGNING_KEY_ID`. Deploy.
3. Remove the old entry after at least one hour plus the five-minute JWKS cache.

Servers refetch keys when they see an unknown key ID (at most once a minute), so new tokens verify right away.

For a compromised key, skip step 2: replace the key and deploy keymaster, then redeploy every protected server. A running server keeps keys it has already fetched for up to an hour; a fresh deployment starts with an empty cache and fetches only the new key. Assistants then refresh their tokens and continue.

## Recovery

There is no reset endpoint. Recovery runs from your machine with `keymaster recover`, using the deployment's own Redis credentials. Pick the case that matches:

| | Lost passkeys | Compromised |
| --- | --- | --- |
| When | Every passkey is gone, and nobody else has one | A passkey, a signed-in browser, a refresh token or the Redis credentials may be in someone else's hands |
| Command | `keymaster recover --lost-passkeys` | `keymaster recover --compromised` |
| Removes | Owner record, enrollment lock, browser sessions, pending sign-ins and consents | All of that, plus every grant, refresh token, authorization code and registered client |
| Keeps | Grants and refresh tokens: assistants stay connected | Nothing but rate-limit counters: every assistant reconnects |

Both commands only count what they would remove until you add `--yes`. They never touch another owner's keys or anything outside keymaster's prefix, and you can run them again if one stops partway.

### Steps

1. **Replace the enrollment token first.** Run `keymaster bootstrap-token --out bootstrap-token.txt`, set the printed `KEYMASTER_BOOTSTRAP_TOKEN_HASH` on the API project, and deploy. Until this is live, whoever holds the old token could enroll.
2. **For a compromise, also rotate everything the attacker may hold.** Rotate the Upstash token if the Redis credentials leaked. Replace the signing key as described for a [compromised key](#signing-key-rotation): grants removed in step 3 stop refreshing at once, but access tokens already issued stay valid for up to an hour unless the key changes.
3. **Reset.** Export the deployment's `KEYMASTER_REDIS_REST_URL`, `KEYMASTER_REDIS_REST_TOKEN` and `KEYMASTER_OWNER_SUBJECT`, then run the command for your case, first without and then with `--yes`:

   ```bash
   ./keymaster recover --lost-passkeys
   ./keymaster recover --lost-passkeys --yes
   ```

4. **Enroll.** Open `/oauth/login`, paste the new token and create a passkey. Add a second passkey on another device, then delete `bootstrap-token.txt`.
5. **Reconnect** (compromised only). Each assistant asks you to sign in again the next time it calls a server.

Do not flush the Redis database instead: it may hold other data, and a partial manual deletion that leaves the `bootstrap-disabled` key behind keeps enrollment locked.

## Pinned clients

keymaster fetches client metadata only from the four pinned URLs, with no redirects, a five-second timeout and a 32 KiB limit, from public addresses only. A document may narrow its callbacks but never add one. Dynamic registration accepts only loopback callbacks and HTTPS callbacks on allowlisted hosts.
