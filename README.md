<div align="center">

<picture><source media="(prefers-color-scheme: light)" srcset="assets/orbit-light.png"><img src="assets/orbit-dark.png" width="220" alt="Rayzia in the middle, with Claude Code, Cursor and other MCP agents around it"></picture>

# The design MCP server that drives a real SVG editor

Connect the agent you already use to the [Rayzia](https://rayzia.com) editor in your browser,<br>and watch it design on a live canvas with real tools. Everything it makes stays editable.

<a href="https://rayzia.com/editor/"><picture><source media="(prefers-color-scheme: light)" srcset="assets/btn-open-light.png"><img src="assets/btn-open-dark.png" width="168" alt="Open the editor"></picture></a> <a href="https://rayzia.com/mcp/live/"><picture><source media="(prefers-color-scheme: light)" srcset="assets/btn-how-light.png"><img src="assets/btn-how-dark.png" width="148" alt="How it works"></picture></a>

<sub>MCP Live is part of Rayzia Pro and of its 14-day trial, which needs no credit card.</sub>

<br>

<img src="assets/mcp-live-poster.gif" width="840" alt="Claude Code makes a concert poster in the Rayzia editor: the headline, the tree and the guitar land on the page one by one">

<sub>One prompt in Claude Code, one poster in the editor. A real take, sped up.</sub>

<br><br>

<picture><source media="(prefers-color-scheme: light)" srcset="assets/feature1-light.png"><img src="assets/feature1-dark.png" width="274" alt="Real tools, not a file: it draws with the Pen, type, gradients and effects of the editor you have open"></picture> <picture><source media="(prefers-color-scheme: light)" srcset="assets/feature2-light.png"><img src="assets/feature2-dark.png" width="274" alt="You stay in charge: watch each step land, take over, change it or undo it"></picture> <picture><source media="(prefers-color-scheme: light)" srcset="assets/feature3-light.png"><img src="assets/feature3-dark.png" width="274" alt="It looks at its work: it reads the page, renders it, sees what is wrong and fixes it"></picture>

</div>

<br>

## Two ways to connect

| | MCP Live | MCP Cloud |
|---|---|---|
| Status | **Ready to use** | Coming soon |
| Where the editor runs | In the browser tab you have open | On our servers |
| What you install | One small file, this repository | Nothing, your agent connects by a URL |
| Good for | Watching your agent work and taking over | Agents that run with no tab open |
| Read more | [MCP Live](https://rayzia.com/mcp/live/) | [MCP Cloud](https://rayzia.com/mcp/cloud/) |

## Set up MCP Live in a minute

1. Open the [editor](https://rayzia.com/editor/) and open the AI column.
2. Switch the column to **MCP Live** and press **Copy setup**.
3. Paste it into your agent. It saves the server and registers it for you. Restart the agent once.
4. Press **Connect**, then ask for something:

> Make a poster for a garden concert called Songs Under the Shade Tree. Saturday 23 January, 4 pm. Free entry.

Works with **Claude Code, Codex, Cursor, Gemini CLI, VS Code** and any MCP client that runs a local server.

<details>
<summary><b>Set it up by hand</b></summary>

<br>

Save [`server.mjs`](server.mjs). Your port and token are in the MCP Live column, under **Set it up by hand instead**.

**Claude Code**

```bash
claude mcp add rayzia --env AI_MCP_PORT=8765 --env AI_MCP_TOKEN=<token> -- node /absolute/path/to/server.mjs
```

**Cursor** (`.cursor/mcp.json`), **Gemini CLI** (`~/.gemini/settings.json`)

```json
{
  "mcpServers": {
    "rayzia": {
      "command": "node",
      "args": ["/absolute/path/to/server.mjs"],
      "env": { "AI_MCP_PORT": "8765", "AI_MCP_TOKEN": "<token>" }
    }
  }
}
```

**VS Code** (`.vscode/mcp.json`)

```json
{
  "servers": {
    "rayzia": {
      "type": "stdio",
      "command": "node",
      "args": ["/absolute/path/to/server.mjs"],
      "env": { "AI_MCP_PORT": "8765", "AI_MCP_TOKEN": "<token>" }
    }
  }
}
```

**Codex** (`~/.codex/config.toml`)

```toml
[mcp_servers.rayzia]
command = "node"
args = ["/absolute/path/to/server.mjs"]
env = { AI_MCP_PORT = "8765", AI_MCP_TOKEN = "<token>" }
```

Node 16 or newer. One file, no npm packages.

</details>

<br>

<div align="center">

## What you can make

Pick a job. Each page shows the piece being made in the real editor.

  <a href="https://rayzia.com/make/business-card/"><picture><source media="(prefers-color-scheme: light)" srcset="assets/card-business-card-light.png"><img src="assets/card-business-card-dark.png" width="270" alt="Business card"></picture></a> <a href="https://rayzia.com/make/certificate/"><picture><source media="(prefers-color-scheme: light)" srcset="assets/card-certificate-light.png"><img src="assets/card-certificate-dark.png" width="270" alt="Certificate"></picture></a> <a href="https://rayzia.com/make/chart/"><picture><source media="(prefers-color-scheme: light)" srcset="assets/card-chart-light.png"><img src="assets/card-chart-dark.png" width="270" alt="Chart"></picture></a> <a href="https://rayzia.com/make/flowchart/"><picture><source media="(prefers-color-scheme: light)" srcset="assets/card-flowchart-light.png"><img src="assets/card-flowchart-dark.png" width="270" alt="Flowchart"></picture></a> <a href="https://rayzia.com/make/resume/"><picture><source media="(prefers-color-scheme: light)" srcset="assets/card-resume-light.png"><img src="assets/card-resume-dark.png" width="270" alt="Resume"></picture></a> <a href="https://rayzia.com/make/t-shirt/"><picture><source media="(prefers-color-scheme: light)" srcset="assets/card-t-shirt-light.png"><img src="assets/card-t-shirt-dark.png" width="270" alt="T-shirt design"></picture></a>

</div>

<br>

## The tools

105 tools in version 0.4.1. These are the ones to know first.

| Tool | What it does |
|---|---|
| `get_catalog` | Everything the editor can do: verbs, commands and effects, with their parameters |
| `get_state` | The page now: the selection, every object, its size and its colours |
| `run_verb` `run_command` | Shapes, text, gradients, effects, warps and blends |
| `draw` | Draw with the Pen or the Pencil |
| `design_step` `build_design` `check_design` | Plan a design, build it and check it, step by step |
| `search_assets` `place_asset` | Graphics, icons, photos and templates from the Rayzia stock |
| `check_plan` | Check a floor plan after walls, doors or furniture change |
| `get_render` `get_svg` | See the page as a picture, or read it as SVG |
| `get_marks` | Work through the numbered areas you drew on the page |
| `list_comments` `reply_comment` | Read and answer the comments on a design |

## Safe by design

- The server listens on `127.0.0.1` only, on your own computer.
- A token is required. Without it every request is refused.
- Only Rayzia's own pages may connect.
- The editor checks a signed proof on every operation before it runs.

<br>

<div align="center">

[![Rayzia MCP on Glama](https://glama.ai/mcp/servers/RayziaOfficial/rayzia-mcp/badges/score.svg)](https://glama.ai/mcp/servers/RayziaOfficial/rayzia-mcp)

[rayzia.com](https://rayzia.com) · [MCP](https://rayzia.com/mcp/) · [Pricing](https://rayzia.com/pricing/) · [Report a bug](https://github.com/RayziaOfficial/rayzia-mcp/issues) · [MIT licence](LICENSE)

  <a href="https://www.youtube.com/@RayziaOfficial"><picture><source media="(prefers-color-scheme: light)" srcset="assets/social-youtube-light.png"><img src="assets/social-youtube-dark.png" width="44" alt="YouTube"></picture></a> <a href="https://www.tiktok.com/@rayzia.official"><picture><source media="(prefers-color-scheme: light)" srcset="assets/social-tiktok-light.png"><img src="assets/social-tiktok-dark.png" width="44" alt="TikTok"></picture></a> <a href="https://x.com/RayziaOfficial"><picture><source media="(prefers-color-scheme: light)" srcset="assets/social-x-light.png"><img src="assets/social-x-dark.png" width="44" alt="X"></picture></a>

</div>
