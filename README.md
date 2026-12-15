# ai-mcp — MCP adapter for the SVG editor (P0 spike)

> **Public standalone repo: https://github.com/RayziaOfficial/rayzia-mcp** (docs page: https://rayzia.com/mcp/).
> When `server.mjs` / `bridge.js` / `_selftest.mjs` change here, push the same change there
> (the public copies differ only in path comments: `…` → repo root).

Lets an MCP client (Claude Desktop, Claude Code, any) drive the **running** editor:
discover the tool catalog, read scene state, run semantic verbs, draw, export SVG.
It talks to the editor's existing SVL layer (`public/engine/parts/tools/72-AICommandLayer.js`)
through the host facade — **no engine edits, zero npm dependencies** (Node ≥16 built-ins only).

```
MCP client ──stdio JSON-RPC──▶ server.mjs ──SSE /events──▶ bridge.js (browser)
                                    ▲                            │
                                    └──────── POST /reply ───────┘
bridge.js ──▶ window.__skiavgW2.host ──▶ worker SVL ──▶ engine
```

## Run it — the in-app way (recommended)

The editor has this bridge **built in**: open the AI column (top right), switch its title to
**MCP Live**, press **Copy setup** (one setup for every agent: it embeds this server's code, a
capability token and the port) and paste it into your agent (Claude Code, Codex, Cursor, Gemini CLI,
VS Code or any MCP client). It saves the server and registers it the way its client does. Then press
**Connect** in the same column. The column shows your agent by the name its MCP client gives (server 0.3.1+).

## Run it (dev spike, console paste)

1. **Start the editor** (`npm run dev`) and open it in a browser.
2. **Connect the bridge.** Paste the whole of [`bridge.js`](bridge.js) into the editor's
   DevTools console. (Or add `<script src="/bridge.js"></script>` to `index.html`
   after copying it under `public/`, for auto-connect. Override with
   `window.__AI_MCP_URL = 'http://127.0.0.1:8765'` / `window.__AI_MCP_TOKEN` before it loads.)
   You should see `[ai-mcp bridge] connected …`.
3. **Point your MCP client** at the server. Example `.mcp.json` / Claude Desktop config:

   ```json
   {
     "mcpServers": {
       "svgeditor": {
         "command": "node",
         "args": ["server.mjs"],
         "env": { "AI_MCP_PORT": "8765", "AI_MCP_TOKEN": "<the same as window.__AI_MCP_TOKEN>", "AI_MCP_DEV": "1" }
       }
     }
   }
   ```

   (Use an absolute path to `server.mjs` if the client's cwd isn't the repo root.)

The server prints diagnostics to **stderr** (stdout is the JSON-RPC channel). The default
bridge port is `8765`, override with `AI_MCP_PORT`.

## Tools exposed

| Tool | Purpose |
|---|---|
| `get_design_rules` | START HERE FOR ANY DESIGN (0.4.0+): how Rayzia's design method runs with your model as the brain: its steps, the shape of each answer, the rules. Free. |
| `design_step` | Rayzia's design method, the AI Agent's own route (the idea, the art, the layout with the design skills it picks, the page built live by the agent's hand, every object named, the check and its fixes), one task at a time: `{start: {brief, w, h, lang}}`, then `{job, answer}` for each task, `{job}` to wait while the editor works. The design text a task carries is for that job only. Free. |
| `build_design` | A page you wrote yourself as HTML, built by the same steps from the build on. Free. |
| `get_catalog` | Discover verbs (with param schemas), all 533 commands (typed where declared), 69 effects, tools. Call first. |
| `get_state` | Selection + all objects (recursed) with ids/bboxes/paint, active tool, doc size, view. |
| `run_verb` | High-level verb: `createShape`, `applyBlend`, `addGradient`, `transformEffect`, `applyEnvelopeWarp`, `applyEffect`, `setPaint`, `group`, `select`. One undo each. |
| `search_assets` | The Rayzia stock (graphics, icons, photos, templates) with the library panel's search and order. Small rows, no artwork; a failed catalogue is an error, never an empty result. |
| `preview_assets` | One contact-sheet PNG of up to 36 stock items (an MCP image block). |
| `place_asset` | Place one stock item at a box through the panel's own prepare path: one undo, returns its id, box and painted bounds. A premium item needs Pro or the trial. |
| `draw` | Synthetic input: `drawPath` (Pen) / `freehand` (Pencil/Calligraphy). |
| `run_command` | Escape hatch: any raw engine command by name + positional args (deny-listed file/doc ops excluded; prefix-routed `Selector.*`/`Zoom.*` included). |
| `get_svg` | Export current document as an SVG string. |
| `get_render` | PNG of the canvas as a real MCP image block (fits page first) — lets the model SEE its work. |
| `get_agent_run` | The in-app AI Agent's job now. A job that ran out of credits part way is PAUSED: its run id, the step, need, balance, the top-up link and what to tell the person (owner 11-13). |
| `resume_agent_run` | Go on with that job from the step it stopped at, after the person topped up; that step is charged once. Refused with `no_credits`, the link and the same run while the balance is still short. |
| `stop_agent_run` | End the paused job; what it made stays. |

## Security (protocol 2, 11-12 audit C1)

- `AI_MCP_TOKEN` is **required**: without it every HTTP request gets 503. Every route
  (`/status`, `/run`, `/events`, `/reply`, `/prompt`, `/`) needs it. Your agent and curl send the
  token itself (`x-ai-mcp-token`); the editor sends only `sha256("rayzia-editor-key:" + token)`
  (`x-rz-editor-key`, or `?k=` on `/events` and `/status`). The editor key cannot drive `/run`.
- Origin allow-list, no `*`: `https://rayzia.com`, `https://www.rayzia.com`,
  `https://rayzia-editor.pages.dev` and its subdomains. `http://localhost:*` / `http://127.0.0.1:*`
  only with `AI_MCP_DEV=1` (a dev server); more with `AI_MCP_ORIGINS="https://a,https://b"`.
  Any other Origin gets 403 and no CORS header. A Host that is not localhost / 127.0.0.1 gets 403.
- Ops on `/events` carry `sv` (2) and `proof = HMAC-SHA256(callerToken, "rayzia-op:" + reqId)`,
  never the token; the editor checks the proof. `/status` reports `security` and `version`; the
  editor (`src/ai/cc-bridge.js` `MIN_SERVER_SECURITY`) refuses an older server and tells the person
  to update.
- The in-app SKILL.md embeds the token automatically. Console bridges (`bridge.js`,
  `public/ai-bridge.js`) need `window.__AI_MCP_TOKEN` set.
- **Changing `server.mjs` here means pushing the same file to the public repo
  (`RayziaOfficial/rayzia-mcp`, `server.mjs` at its root)**: the editor's update line downloads it
  from `https://raw.githubusercontent.com/RayziaOfficial/rayzia-mcp/main/server.mjs`.

## Self-test

`_selftest.mjs` spawns the server, waits for a browser bridge, and drives the full
round-trip (initialize → tools/list → get_catalog → createShape → addGradient →
get_state → get_svg). Run it, then paste `bridge.js` (with the matching port) into the
editor console:

```bash
AI_MCP_PORT=8791 node _selftest.mjs
```

Expect `SELFTEST PASS`.

## ⚠ Security (P0 is localhost-only)

The bridge port has **no auth**, and the worker's message handlers have **no origin
check** — exposing this beyond localhost hands arbitrary command dispatch to anything
that can reach the socket. Before any real deployment: add a per-session capability
token, a **worker-side** command allowlist (not just the adapter-side deny-list), and
suppress AI-issued mutations from the user's session-recorder tape. See the design doc.
