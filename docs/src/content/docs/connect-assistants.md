---
title: Connect assistants
description: Add a keymaster-protected MCP server to ChatGPT, Claude, Claude Code, Codex, Gemini, Muse and Grok.
order: 4
category: Start
summary: Per-assistant steps and how each one identifies itself.
---

In every assistant, use the server's plain URL (no key) and OAuth. You approve each assistant once per server on keymaster's consent page, which names the assistant, its callback and the server. The first connection to a server keymaster has not seen is marked **New server**: approving it also adds the server.

| Assistant | How it identifies itself | Callback |
| --- | --- | --- |
| ChatGPT | Pinned CIMD `https://chatgpt.com/oauth/client.json` | `https://chatgpt.com/connector_platform_oauth_redirect` |
| Claude (web, Desktop, mobile, Cowork) | Pinned CIMD `https://claude.ai/oauth/mcp-oauth-client-metadata` | `https://claude.ai/api/mcp/auth_callback` |
| Claude Code | Pinned CIMD `https://claude.ai/oauth/claude-code-client-metadata` | `http://localhost/callback` or `http://127.0.0.1/callback`, any port |
| Codex | Pinned CIMD `https://chatgpt.com/oauth/codex/client.json` | `http://127.0.0.1/callback` or `http://localhost/callback`, any port |
| Gemini app | Dynamic registration (required by Gemini) | `https://oauth-redirect.googleusercontent.com/...` |
| Meta Muse | Dynamic registration | `https://agent.meta.ai/api/hatch/oauth/callback` |
| Grok, other clients | Dynamic registration; add the callback host to `KEYMASTER_DCR_REDIRECT_HOSTS` | Shown in the registration error |

keymaster fetches only the pinned metadata documents, never a URL a request supplies.

## ChatGPT

**Plugins → Add (+) → Add custom MCP server.** Enter the URL, choose **OAuth**, and create it. ChatGPT opens keymaster; sign in with your passkey and approve. Leave any client ID or secret fields empty.

## Claude

**Customize → Connectors → Add custom connector.** Enter the URL and leave **OAuth Client ID** and **Secret** empty. Click **Connect**, then sign in and approve on keymaster.

## Claude Code

```bash
claude mcp add --transport http example https://mcp.example.com/mcp
```

Run `/mcp` in Claude Code (or `claude mcp login example`) to sign in. Several Claude Code processes can share one stored refresh token: a token reused within 60 seconds of its first use still refreshes.

## Codex

```bash
codex mcp add example --url https://mcp.example.com/mcp
codex mcp login example
```

## Gemini, Muse and Grok

These register dynamically. Gemini and Muse callbacks are accepted by default. If registration fails, the error names the callback host it rejected; if you trust that assistant, add the host to `KEYMASTER_DCR_REDIRECT_HOSTS` and redeploy keymaster. A registered client is only an identity: you still sign in and approve it.

Gemini custom apps are currently limited to US personal Google accounts with Gemini Apps activity on.
