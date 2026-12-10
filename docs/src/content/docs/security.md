---
title: Security model
description: What keymaster protects, how revocation and key rotation work, and how to recover.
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

## Revocation

Revoking a grant (from the grants page or through `/oauth/revoke`) deletes it at once: its refresh token stops working and no new access token is issued. Servers verify access tokens offline, so a token issued before revocation keeps working until it expires, at most one hour later. To cut off every token immediately, replace the signing key and redeploy the protected servers, as described for a compromised key below.

## Signing key rotation

1. Generate a new key with `keymaster keygen`.
2. Publish the old key's public half under its key ID in `KEYMASTER_VERIFICATION_KEYS_JSON`, and set the new key as `KEYMASTER_SIGNING_KEY_PEM` / `KEYMASTER_SIGNING_KEY_ID`. Deploy.
3. Remove the old entry after at least one hour plus the five-minute JWKS cache.

Servers refetch keys when they see an unknown key ID (at most once a minute), so new tokens verify right away.

For a compromised key, skip step 2: replace the key and deploy keymaster, then redeploy every protected server. A running server keeps keys it has already fetched for up to an hour; a fresh deployment starts with an empty cache and fetches only the new key. Assistants then refresh their tokens and continue.

## Recovery

If every passkey is lost, there is no reset endpoint. Take keymaster offline, remove the owner record from Redis deliberately, set a new `KEYMASTER_BOOTSTRAP_TOKEN_HASH`, and enroll again. Do not flush the whole database: grants and refresh state live there too.

## Pinned clients

keymaster fetches client metadata only from the four pinned URLs, with no redirects, a five-second timeout and a 32 KiB limit, from public addresses only. A document may narrow its callbacks but never add one. Dynamic registration accepts only loopback callbacks and HTTPS callbacks on allowlisted hosts.
