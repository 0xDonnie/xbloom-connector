# xBloom connector for Claude

**Manage your xBloom coffee recipes by talking to Claude.**

A small Cloudflare Worker that turns your xBloom account into a remote
[MCP](https://modelcontextprotocol.io) server. Add it to claude.ai as a custom connector,
then just ask: *"make me a 1:16 Kenya recipe with a 45 ml bloom"*, *"lower the grind on my
morning recipe by 3"*, *"what's popular in the community for light roasts?"* — Claude
designs the recipe, checks it against the machine's limits, saves it to your account, and it
shows up in the xBloom app ready to send to the machine.

> **Unofficial.** Not affiliated with, authorized or endorsed by xBloom. xBloom has no public
> API; the protocol comes from the open-source library
> [xbloom-py](https://github.com/Alshekhi/xbloom-py) (MIT) by Mansour Alshekhi, which verified
> it on real accounts. If xBloom changes its servers, this connector may stop working until
> it is updated.

## What Claude can do

| Tool | What it does |
|---|---|
| `list_recipes`, `get_recipe` | Read your own recipes and the ones saved from share links |
| `create_recipe`, `update_recipe`, `delete_recipe` | Write to your account |
| `read_share_link` | Read a `share-h5.xbloom.com` link and optionally save it to your account |
| `search_community`, `get_community_recipe` | Search and read community recipes (filters by origin, varietal, process, roast, flavor) |

It does **not** start brews: the machine receives recipes from the app over Bluetooth, as always.

### Safe by design

- **Validated before sending.** Every value is checked against the machine's limits — dose per
  cup type (xPod / Omni / other / tea), ratio 1:5–1:25, grind 1–80, 60–120 rpm in steps of 10,
  1–9 pours, 20–98 °C, and the pours must add up to dose × ratio. If anything is off, nothing is
  sent and Claude gets the list of errors.
- **Read back after writing.** After each write the recipe is re-read from xBloom, so Claude
  reports what was actually saved, not what it meant to save. Edits preserve the fields the
  tools don't expose (color, creation date, folder, bypass values).
- **Gentle with your account.** One login, session token cached in KV and renewed on expiry.
  If the xBloom login fails, the connector waits 30 minutes before trying again.
- **Locked-down access.** OAuth with a single access password (≥ 12 characters, fails closed
  if unset), tokens delivered only to `claude.ai` / `claude.com`, 15-minute lockout after
  5 wrong passwords. Your xBloom credentials live only in Worker secrets.
- **Third-party text is data.** Community and share-link text is sanitized before it reaches Claude.

## Setup

You need a Cloudflare account (the free plan is enough) and Node.js.

```sh
npm install
npx wrangler kv namespace create OAUTH_KV   # paste the id into wrangler.toml
npx wrangler deploy
npx wrangler secret put XBLOOM_EMAIL
npx wrangler secret put XBLOOM_PASSWORD
npx wrangler secret put ACCESS_PASSWORD     # at least 12 characters
```

`XBLOOM_EMAIL` / `XBLOOM_PASSWORD` are your xBloom app credentials. If you signed up with
Apple or Google, set a password in the xBloom app first: the connector only logs in with email
and password.

Then on claude.ai: **Settings → Connectors → Add custom connector**, URL
`https://xbloom-connector.<your-subdomain>.workers.dev/mcp`. On first connect a login page
opens: enter `ACCESS_PASSWORD` and approve.

`BASE_URL` in `wrangler.toml` is optional; when unset, the Worker's `workers.dev` address is used.

## Development

```sh
npm test                 # 13 tests against a fake xBloom server that really decrypts the RSA bodies
npx wrangler dev         # local, needs .dev.vars with ACCESS_PASSWORD
node test/oauth-e2e.mjs  # full OAuth + MCP flow against wrangler dev
```

Code layout: `src/app.js` (OAuth + login page + MCP endpoint), `src/tools.js` (tool
definitions and JSON-RPC dispatcher, no Cloudflare dependencies), `src/xbloom.js` (xBloom
client: RSA-encrypted requests, session handling, recipe conversion and validation).

Tool descriptions and messages are in Italian; Claude handles them fine in any language, but
PRs adding other languages are welcome.

## Italiano

Connettore MCP non ufficiale che collega Claude al tuo account xBloom: elenca, legge, crea,
modifica e cancella le ricette, legge i link di condivisione e cerca nella community. Controlla
ogni valore contro i limiti della macchina prima di inviare e rilegge la ricetta dopo ogni
scrittura. Installazione: vedi *Setup* qui sopra.

## License

MIT. The xBloom protocol details are derived from
[xbloom-py](https://github.com/Alshekhi/xbloom-py), © 2026 Mansour Alshekhi, MIT License.
