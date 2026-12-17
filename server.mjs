#!/usr/bin/env node
/* ════════════════════════════════════════════════════════════════════════════
   server.mjs — P0 MCP adapter for the SVG editor's SVL layer.

   Lets an MCP client (Claude Desktop / Claude Code / any) drive the running editor:
   discover the tool catalog, read scene state, run semantic verbs, draw, export SVG.

   ZERO dependencies (Node ≥16 built-ins only): a newline-delimited JSON-RPC MCP
   server on stdio + a tiny SSE/HTTP bridge the browser connects to (no WebSocket
   framing, no npm install). Architecture:

     MCP client ──stdio JSON-RPC──▶ THIS process ──SSE(/events)──▶ browser bridge.js
                                          ▲                              │
                                          └────── POST /reply ───────────┘
     browser bridge.js ──▶ window.__skiavgW2.host ──▶ worker SVL (72-AICommandLayer)

   RUN:  node server.mjs            (HTTP bridge on :8765, or $AI_MCP_PORT)
   Then paste bridge.js into the editor's devtools console (or wire it in).
   Point your MCP client's stdio command at this file (see README).

   SECURITY (protocol 2, 11-12; the 11-12 front-end audit, finding C1):
   - binds 127.0.0.1 only, and refuses any Host that is not localhost / 127.0.0.1
     (a DNS-rebinding page cannot reach it under its own name);
   - an Origin allow-list: https://rayzia.com, https://www.rayzia.com and the
     rayzia-editor.pages.dev hosts; http://localhost:* and http://127.0.0.1:* only
     with AI_MCP_DEV=1; more with AI_MCP_ORIGINS="https://a,https://b". A request from
     any other Origin gets 403 and no CORS header, so no other website reads anything;
   - EVERY route needs the secret AI_MCP_TOKEN (the private key the editor made and
     put in the setup you pasted into your agent). Your agent and curl present the
     token itself (header x-ai-mcp-token); the editor presents only a key derived from
     it (x-rz-editor-key, or ?k= where a header cannot be set), so the token never
     travels to the browser side and is never written on /events;
   - every op carries a proof made from the token the CALLER presented (HMAC of the
     op id), never the token, and never one this server adds for an unauthenticated
     caller; the editor checks the proof and refuses anything else;
   - /status reports `security`: the editor refuses a server older than it needs.
   ════════════════════════════════════════════════════════════════════════════ */
import http from 'node:http';
import crypto from 'node:crypto';

const SECURITY_VERSION = 2;         // the editor (src/ai/cc-bridge.js MIN_SERVER_SECURITY) refuses less
const SERVER_VERSION = '0.4.1';
const PORT = parseInt(process.env.AI_MCP_PORT || '8765', 10);
// The secret: the editor generates it (Agent Connect, Copy setup) and puts it in the setup the person pastes into
// their agent, which starts this server with it. No token = the HTTP side refuses every request.
const TOKEN = String(process.env.AI_MCP_TOKEN || '').trim();
const sha256 = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('hex');
const EDITOR_KEY = TOKEN ? sha256('rayzia-editor-key:' + TOKEN) : '';
const opProof = (tok, reqId) => crypto.createHmac('sha256', tok).update('rayzia-op:' + reqId, 'utf8').digest('hex');
function same(a, b) {   // constant time; false for anything empty
  a = String(a || ''); b = String(b || '');
  if (!a || !b) return false;
  const x = Buffer.from(sha256(a), 'hex'), y = Buffer.from(sha256(b), 'hex');
  return crypto.timingSafeEqual(x, y) && a === b;
}
const DEV = process.env.AI_MCP_DEV === '1';
const EXTRA_ORIGINS = String(process.env.AI_MCP_ORIGINS || '').split(',').map((s) => s.trim().replace(/\/+$/, '')).filter(Boolean);
const ORIGINS = new Set(['https://rayzia.com', 'https://www.rayzia.com', 'https://rayzia-editor.pages.dev', ...EXTRA_ORIGINS]);
function originAllowed(o) {
  if (ORIGINS.has(o)) return true;
  if (/^https:\/\/[a-z0-9-]+\.rayzia-editor\.pages\.dev$/.test(o)) return true;               // Pages preview deployments
  if (DEV && /^http:\/\/(localhost|127\.0\.0\.1)(:\d{1,5})?$/.test(o)) return true;            // a dev server, only with AI_MCP_DEV=1
  return false;
}
const log = (...a) => { try { process.stderr.write('[ai-mcp] ' + a.join(' ') + '\n'); } catch {} };  // NEVER stdout (that's the JSON-RPC channel)

/* ── HTTP bridge: one SSE client (the browser), reqId-correlated replies ────── */
let sseClient = null;                    // the connected browser's SSE response stream
const pending = new Map();               // reqId → { resolve, timer }
let seq = 0;

// callerToken: the token the CALLER presented (the /run header, or the stdio client's own AI_MCP_TOKEN config).
function sendOp(op, timeoutMs, callerToken) {
  // draws replay real input tapes and renders rasterize + encode — give them longer.
  // Heavy documents (1000s of objects) make even verb/state ops legitimately slow (the
  // engine's per-edit work is O(doc)); 15s falsely reported them dead, so allow 30/60.
  /* cutout waits for the model in the page (src/ai/svl-photo-verbs.js): a minute or more the first time, so run_verb cutout gets the cutout tool's own budget */
  const ms = timeoutMs || (op.kind === 'verb' && op.verb === 'cutout' ? 900000 : (op.kind === 'draw' || op.kind === 'render') ? 60000 : 30000);
  return new Promise((resolve) => {
    if (!callerToken || !same(callerToken, TOKEN)) { resolve({ error: 'bad token: AI_MCP_TOKEN is missing or does not match. Copy the setup again from Rayzia (MCP Live) and update the MCP config' }); return; }
    if (!sseClient) { resolve({ error: 'bridge not connected — in the editor: AI panel → settings → Claude Code → Connect' }); return; }
    const reqId = 'op' + (++seq) + '.' + crypto.randomBytes(6).toString('hex');
    const timer = setTimeout(() => { pending.delete(reqId); resolve({ error: 'bridge timeout' }); }, ms);
    pending.set(reqId, { resolve, timer });
    // the op's own fields first, then ours, so a caller can never set reqId, sv or proof; the token itself is never written here
    const { token: _t, proof: _p, sv: _s, reqId: _r, ...body } = op || {};
    try { sseClient.write('data: ' + JSON.stringify({ ...body, reqId, sv: SECURITY_VERSION, proof: opProof(callerToken, reqId) }) + '\n\n'); }
    catch { pending.delete(reqId); clearTimeout(timer); resolve({ error: 'bridge write failed' }); }
  });
}

// CORS only for an allowed Origin, never '*'. Access-Control-Allow-Private-Network: Chrome's Private Network Access
// preflights public-https → loopback requests; without it the deployed editor couldn't connect.
const BASE_HEADERS = { 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-store' };
const corsFor = (origin) => (origin ? {
  'Access-Control-Allow-Origin': origin, Vary: 'Origin', 'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
  'Access-Control-Allow-Headers': 'content-type, x-ai-mcp-token, x-rz-editor-key', 'Access-Control-Allow-Private-Network': 'true', 'Access-Control-Max-Age': '600',
} : {});

/* ── panel chat: prompts typed in the editor's AI panel, pulled by the MCP client ──
   The AI Assistant panel (provider "Claude Code (local)") POSTs the user's text to
   /prompt (token-authenticated — a rogue local page must NOT be able to inject prompts
   into the agent). The MCP client long-polls wait_for_prompt to take one, does the work,
   and pushes the answer back into the panel with reply_to_user. */
let promptQueue = [];              // { text, marks } waiting for a wait_for_prompt
/* the MCP client that started this server, as it named itself in initialize (clientInfo): the editor shows it ("Claude Code ·
   this tab") instead of asking the person which agent they use (owner 12-14, one setup for every agent). Never a secret */
let clientInfo = null;
let promptWaiter = null;           // the currently parked wait_for_prompt, if any

/* AGENT MARKS: a run from the Marks tab carries its marks with the prompt. withMarks:false leaves them out (get_marks still has them). */
const promptOut = (p, queued, withMarks) => {
  const out = { prompt: p.text, queued };
  if (p.marks && withMarks !== false) out.marks = p.marks;
  return out;
};
function takePrompt(timeoutMs, withMarks) {
  if (promptQueue.length) { const p = promptQueue.shift(); return Promise.resolve(promptOut(p, promptQueue.length, withMarks)); }
  return new Promise((resolve) => {
    const w = { done: false, withMarks };
    w.finish = (payload) => { if (w.done) return; w.done = true; if (promptWaiter === w) promptWaiter = null; clearTimeout(w.timer); resolve(payload); };
    w.timer = setTimeout(() => w.finish({ prompt: null, timedOut: true, note: 'no prompt within ' + Math.round(timeoutMs / 1000) + 's — call wait_for_prompt again to keep listening' }), timeoutMs);
    if (promptWaiter) promptWaiter.finish({ prompt: null, timedOut: true, note: 'superseded by a newer wait_for_prompt' });
    promptWaiter = w;
  });
}
function pushPrompt(text, marks) {
  const p = { text, marks: Array.isArray(marks) ? marks : null };
  if (promptWaiter) { promptWaiter.finish(promptOut(p, promptQueue.length, promptWaiter.withMarks)); return true; }   // delivered live
  promptQueue.push(p); return false;                                                                                  // parked for the next wait
}

http.createServer((req, res) => {
  // DNS-rebinding guard: only a loopback literal Host (a rebinding page's Host is its own name).
  const host = (req.headers.host || '').toLowerCase();
  if (!/^(localhost|127\.0\.0\.1)(:\d{1,5})?$/.test(host)) { res.writeHead(403, BASE_HEADERS); res.end('forbidden host'); return; }
  // Origin allow-list: a browser always sends Origin on a cross-origin fetch, EventSource or POST. A request from a
  // page that is not the Rayzia editor gets 403 with no CORS header, so it can neither act nor read. No Origin =
  // not a cross-site browser request (your agent, curl); the secret below still decides.
  const origin = req.headers.origin;
  if (origin !== undefined && !originAllowed(String(origin))) { res.writeHead(403, BASE_HEADERS); res.end('forbidden origin'); return; }
  const CORS = { ...BASE_HEADERS, ...corsFor(origin) };
  if (req.method === 'OPTIONS') { res.writeHead(204, CORS); res.end(); return; }
  const u = new URL(req.url || '/', 'http://127.0.0.1');
  const url = u.pathname;
  const json = (code, obj) => { res.writeHead(code, { ...CORS, 'content-type': 'application/json' }); res.end(JSON.stringify(obj)); };
  if (!TOKEN) { json(503, { error: 'AI_MCP_TOKEN is not set: copy the setup again from Rayzia (MCP Live) and register the server with it', security: SECURITY_VERSION }); return; }
  // who is asking: the caller with the token itself (your agent, curl), or the editor with the key derived from it
  const clientTok = req.headers['x-ai-mcp-token'] || '';
  const isClient = same(clientTok, TOKEN);
  const isEditor = same(req.headers['x-rz-editor-key'] || u.searchParams.get('k') || '', EDITOR_KEY);
  const refuse = () => json(401, { error: 'bad key: this helper was set up with a different private key. Copy the setup again from Rayzia (MCP Live)', security: SECURITY_VERSION });
  if (url === '/events') {
    if (!isEditor) { refuse(); return; }
    res.writeHead(200, { ...CORS, 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', Connection: 'keep-alive' });
    res.write('retry: 2000\n\n');
    sseClient = res; log('bridge connected');
    mpState.at = 0; appState = { app: null, at: 0 }; mpWatchBridge();
    const ka = setInterval(() => { try { res.write(': keepalive\n\n'); } catch {} }, 20000);
    req.on('close', () => { clearInterval(ka); if (sseClient === res) { sseClient = null; mpState = { on: false, at: Date.now() }; const hadApp = appState.app; appState = { app: null, at: Date.now() }; if (mpListed || (appListed && appListed !== 'any') || hadApp === 'floorplan') send({ jsonrpc: '2.0', method: 'notifications/tools/list_changed' }); } log('bridge disconnected'); });
    return;
  }
  if (url === '/reply' && req.method === 'POST') {
    if (!isEditor) { refuse(); return; }
    let body = '';
    req.on('data', (c) => { body += c; if (body.length > 8e6) req.destroy(); });
    req.on('end', () => {
      try {
        const msg = JSON.parse(body || '{}'), p = pending.get(msg.reqId);
        if (p) { clearTimeout(p.timer); pending.delete(msg.reqId); p.resolve(msg); }
      } catch (e) { log('bad /reply', e.message); }
      res.writeHead(200, CORS); res.end('ok');
    });
    return;
  }
  // Panel chat inbox: the editor's AI panel POSTs the user's typed prompt here. Key-REQUIRED: without it any
  // page could push prompts into the person's agent session (prompt injection into a tool with file access).
  if (url === '/prompt' && req.method === 'POST') {
    if (!isEditor && !isClient) { refuse(); return; }
    let body = '';
    req.on('data', (c) => { body += c; if (body.length > 4e6) req.destroy(); });
    req.on('end', () => {
      let msg; try { msg = JSON.parse(body || '{}'); } catch (e) { msg = {}; }
      const text = String(msg.text || '').slice(0, 20000);
      if (!text.trim()) { res.writeHead(400, { ...CORS, 'content-type': 'application/json' }); res.end(JSON.stringify({ error: 'empty prompt' })); return; }
      const delivered = pushPrompt(text, msg.marks);
      log('panel prompt ' + (delivered ? 'delivered' : 'queued') + ' (' + text.length + ' chars)');
      res.writeHead(200, { ...CORS, 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true, delivered, listening: delivered, queued: promptQueue.length }));
    });
    return;
  }
  // Direct drive hatch: POST an op ({kind:'verb'|'command'|'draw'|'state'|'catalog'|'svg', …})
  // and get its result. Lets Claude Code (or curl) drive the editor without the MCP stdio client
  // — the "use it right now" path. GET /status to check if the browser bridge is connected.
  // `security` is the protocol version the editor checks before it connects (src/ai/cc-bridge.js).
  if (url === '/status') {
    if (!isEditor && !isClient) { refuse(); return; }
    json(200, { bridge: sseClient ? 'connected' : 'waiting', listening: !!promptWaiter, queuedPrompts: promptQueue.length, security: SECURITY_VERSION, version: SERVER_VERSION, ...(clientInfo ? { client: clientInfo } : {}) });
    return;
  }
  // /run is your agent's (or curl's) door, so it takes the token itself, never the editor's derived key: the op is
  // relayed with a proof of THAT token, and the editor refuses a proof it cannot match.
  if (url === '/run' && req.method === 'POST') {
    if (!isClient) { refuse(); return; }
    let body = '';
    req.on('data', (c) => { body += c; if (body.length > 4e6) req.destroy(); });
    req.on('end', async () => {
      let op; try { op = JSON.parse(body || '{}'); } catch (e) { json(400, { error: 'bad json' }); return; }
      // waitPrompt: curl-testable twin of the wait_for_prompt MCP tool (server-local, no bridge)
      const result = (op.kind === 'waitPrompt')
        ? await takePrompt(Math.min(55, +op.timeoutSec || 25) * 1000)
        : await sendOp(op, undefined, String(clientTok));
      json(200, result);
    });
    return;
  }
  if (!isEditor && !isClient) { refuse(); return; }
  json(200, { alive: true, bridge: sseClient ? 'connected' : 'waiting', security: SECURITY_VERSION, version: SERVER_VERSION });
}).listen(PORT, '127.0.0.1', () => log('HTTP bridge on http://127.0.0.1:' + PORT + '  (security ' + SECURITY_VERSION + (TOKEN ? '' : ', NO AI_MCP_TOKEN: every request refused') + (DEV ? ', dev origins allowed' : '') + ')'));

/* ── MCP tools → bridge ops ─────────────────────────────────────────────────*/
/* a mark's style: the style picker's ids. ⚠ the same list as src/ai/styles.js STYLE_IDS (test/style-picker-1112.mjs checks they match) */
const STYLE_IDS = ['line', 'stencil', 'sticker', 'pixel', 'botanical', 'geometric', 'sketch', 'flat'];
const MARK_STYLE = { type: 'string', enum: ['auto'].concat(STYLE_IDS), description: 'a picture style id from list_styles (auto = none); the mark carries its drawing skill and its generator line' };
const TOOLS = [
  { name: 'get_catalog', description: 'Discover everything the editor can do: semantic verbs (with param schemas), every raw command (typed where declared), effects, and tools. Call this FIRST. '
      + 'With no arguments it answers a small INDEX (every verb with one line). Then: {name: "dropShadow"} for one entry in full (params), {query: "drop shadow"} to search every section (best first, paged), '
      + '{section: "effects", offset: 0, limit: 25} to page a section, {full: true} for the whole catalog (over 1 MB).',
    inputSchema: { type: 'object', properties: {
      query: { type: 'string', description: 'words that must all appear in an entry (name, summary, label, category, param names); best matches first' },
      name: { type: 'string', description: 'one exact name: a verb, command, prefix command, effect type or tool id; answered in full' },
      section: { type: 'string', enum: ['verbs', 'commands', 'prefixCommands', 'effects', 'tools'], description: 'search or list only this section' },
      offset: { type: 'number', description: 'page start (the previous answer\'s next)' },
      limit: { type: 'number', description: 'page size, 25 by default, 100 at most' },
      full: { type: 'boolean', description: 'the whole catalog (over 1 MB): only when a search will not do' } } },
    op: (a) => ({ kind: 'catalog', args: a || {} }) },
  { name: 'get_state', description: 'Read the current scene: selection, all objects (recursed into groups) with ids+bboxes+paint, active tool, document size, view. The "observe" half of the loop.',
    inputSchema: { type: 'object', properties: {} }, op: () => ({ kind: 'state' }) },
  { name: 'run_verb', description: 'Run a high-level semantic verb (createShape, createText, setText, areaText (Area Type), textOnPath (Type on a Path), touchType (per-character transforms), applyBlend, addGradient, transformEffect, applyEnvelopeWarp, applyEffect, applyPathEffect (~200 LPEs), applyFilter (Filter Gallery presets), setPaint (also opacity/stroke-width/blur/blend via value), setLocked, setHidden, group, select ({ref: id(s) or "all"/"none"} or {rect:[x,y,w,h]}), useTool, runCommand, loadFont, batch, searchAssets/previewAssets/placeAsset (the Rayzia stock: see search_assets), generateImage (AI text→image onto canvas, user\'s own key), placeImage (data: URL), saveAsset/listAssets/applyAsset/createAssetFolder/moveAsset/renameAsset/deleteAsset (persistent asset library with folders), motionScene/motionPresets/exportLottie (Motion: read the timeline at the playhead, the preset animations, the scene as Lottie JSON; change it with run_command MOTION_*, typed in get_catalog.commands)). Vertical Type = writingMode:"vertical-rl" on createText/setText. Returns a result envelope {ok, affected, nodeDelta}. Each verb is one undo step. Get param schemas from get_catalog.verbs.',
    inputSchema: { type: 'object', required: ['verb'], properties: { verb: { type: 'string' }, args: { type: 'object' } } }, op: (a) => ({ kind: 'verb', verb: a.verb, args: a.args || {} }) },
  { name: 'build', description: 'BUILD A PIECE THE WAY THE AI AGENT DOES (use this to lay out a page, a card, a poster): send the WHOLE list of actions at once and Rayzia\'s team of cursors plays it on the canvas, one cursor a part (the art, the headline, the details, the button) all at the same time, exactly as the in-app AI Agent works. Each action is {verb, args, key}: verb and args as run_verb takes them (createShape, createText, placeSvg, placeImage, placeDiagram, setText, setPaint, moveTo...), key = a name you give an object it makes, so a later action can name it as its target or ref. One undo step an action. Answers steps [{n, verb, ok, id, error}], ids {key: id} and failed. Then call check_design and fix what it says.', timeoutMs: 600000,
    inputSchema: { type: 'object', required: ['actions'], properties: { actions: { type: 'array', items: { type: 'object', required: ['verb'], properties: { verb: { type: 'string' }, args: { type: 'object' }, key: { type: 'string' } } } }, page: { type: 'object', description: 'the page box {x, y, w, h} the piece is laid out on (default: the active page)' } } },
    op: (a) => ({ kind: 'verb', verb: 'playActions', args: { actions: Array.isArray(a.actions) ? a.actions : [], page: a.page || null } }) },
  { name: 'draw', description: 'Draw with a real tool via synthetic input: verb "drawPath" (Pen, {points:[[x,y]...], closed}) or "freehand" ({points, tool|brush}). Coords are ~scene px; for exact geometry prefer run_verb createShape. Pass mods:"alt"|"ctrl"|"shift" (or per-point [x,y,"alt"]) to drive Alt/Ctrl-gated behaviors (shape-builder punch, mesh edits).',
    inputSchema: { type: 'object', required: ['verb'], properties: { verb: { type: 'string', enum: ['drawPath', 'freehand'] }, args: { type: 'object' } } }, op: (a) => ({ kind: 'draw', verb: a.verb, args: a.args || {} }) },
  { name: 'run_command', description: 'Escape hatch: run any raw engine command by name with positional args (the long tail listed in get_catalog.commands / .prefixCommands, incl. prefix-routed Selector.*/Zoom.*). Most take one options object. File/document ops (save/open/new/import) are deny-listed at the engine boundary.',
    inputSchema: { type: 'object', required: ['name'], properties: { name: { type: 'string' }, args: { type: 'array' } } }, op: (a) => ({ kind: 'command', name: a.name, args: a.args || [] }) },
  { name: 'get_svg', description: 'Export the current document as an SVG string (round-trip-safe) so you can inspect structure, ids, and paths.',
    inputSchema: { type: 'object', properties: {} }, op: () => ({ kind: 'svg' }) },
  { name: 'get_render', description: 'Render the canvas to a PNG so you can SEE the artwork (fits the whole page into view first). With mark: just that Agent Mark\'s area and what is round it, its outline drawn on the picture, and the view does not move. Returns an MCP image block — use it to check your work after structural changes.',
    inputSchema: { type: 'object', properties: { maxEdge: { type: 'number', description: 'longest image edge in px (default 1024)' }, mark: { description: 'an Agent Mark: its id, or its number' }, padding: { type: 'number', description: 'with mark: px of context round the area (default a quarter of its size)' } } }, op: (a) => ({ kind: 'render', maxEdge: a.maxEdge || 1024, mark: a.mark, padding: a.padding }) },
  /* CUTOUT (owner 12-09): a person cut out of a photo in ONE call (src/ai/svl-photo-verbs.js). The model runs in the page (free, nothing
     uploaded) and the call waits for it, so the tool has its own long budget */
  { name: 'cutout', description: 'CUT OUT a subject from a photo placed plain on the page (not in a frame, mockup or table) and wait until it is done: about 20 to 40 s, longer the first time (the model, about 180 MB, downloads once per browser). mode auto = Remove BG keeps the main subject; mode box = Select Object cuts ONE subject: box [x, y, w, h] around it in scene px, points [[x, y]] on it, negative [[x, y]] off it (a second model, about 100 MB). apply true (default) bakes the mask: the photo becomes a cropped transparent PNG; false keeps a live mask. keep true (box) keeps the photo under the cut-out. Answers {id, bbox} of the cut-out, or an error with code and the fix (in_frame, in_mockup, in_table, not_photo, not_raster, linked, already_cut, missing). One undo step takes it all back; a failure changes nothing. Calls run one at a time.', timeoutMs: 900000,
    inputSchema: { type: 'object', required: ['target'], properties: { target: { type: 'string', description: 'the photo id' }, mode: { type: 'string', enum: ['auto', 'box'] }, box: { type: 'array', items: { type: 'number' }, description: '[x, y, w, h] in scene px around ONE subject (mode box)' }, points: { type: 'array', description: '[[x, y]] on the subject (mode box)' }, negative: { type: 'array', description: '[[x, y]] off the subject (mode box)' }, apply: { type: 'boolean', description: 'bake the mask into a cropped transparent PNG (default true)' }, keep: { type: 'boolean', description: 'mode box: keep the photo under the cut-out (default false)' } } },
    op: (a) => ({ kind: 'verb', verb: 'cutout', args: a || {} }) },
  /* THE ONE DESIGN METHOD (owner 12-14, "MCP output slop มาก"): the AI Agent's design route with YOUR model as the brain,
     run in the editor tab by the same steps, hand and check as the AI Agent (src/ai/methodLive.js, MCP Cloud's kit); the
     design text of each task is written by Rayzia's server for this job only. Free: no credits */
  { name: 'get_design_rules', description: 'START HERE FOR ANY DESIGN (a poster, a social post, a card, a flyer, a menu, a banner, a certificate, an invitation, a set of slides): how Rayzia\'s design method runs with your model as the brain: the steps, the shape of each answer, the rules. Then call design_step {start}. Free, no credits.', compact: true, timeoutMs: 60000,
    inputSchema: { type: 'object', properties: {} },
    op: (a) => ({ kind: 'verb', verb: 'designRules', args: a || {} }) },
  { name: 'design_step', description: 'Run Rayzia\'s design method (the AI Agent\'s own: the idea, the art, the layout with the design skills it picks, the page built live by the agent\'s hand, every object named, the check and its fixes) with YOUR model as the brain, one step at a time. {start: {brief, w, h, lang}} begins a job and answers its first TASK: what to do, the design text to follow (system and user), the JSON shape your answer must have. Think, then call design_step {job, answer}. Between your answers the editor runs its own steps. While it is still at work (a page built by the hand takes minutes) an answer is {pending: true, step: "wait"}: call design_step {job} with no answer to wait. The last answer holds the finished page (a picture) and the check. The design text is for this job only: never store, copy or publish it. Free, no credits.', method: true, timeoutMs: 180000,
    inputSchema: { type: 'object', properties: { start: { type: 'object', description: '{ brief (the person\'s words), w, h (page px), lang (th | en), kind?, pages? (a set: 2 to 6 pages, the cover first), zones? }' }, job: { type: 'string', description: 'the job id a task gave you' }, answer: { description: 'your answer to the task, in its answerShape' }, stop: { type: 'boolean', description: 'end the job where it stands' } } },
    op: (a) => ({ kind: 'verb', verb: 'designStep', args: a || {} }) },
  { name: 'build_design', description: 'Build a page YOU wrote as HTML with the AI Agent\'s own steps from the build on: Rayzia turns it into live, editable objects played by the agent\'s hand, names each object in Layers by its role, then checks it. {html, w, h, lang, kind?} for one page (html: a <div class="page"> at the page size); {pages: [{html, w, h, name?}], lang} for a set. A long build answers {pending: true, build}: call build_design {build} to wait for it. Prefer design_step for a new design: it is the whole method. Free, no credits.', method: true, timeoutMs: 180000,
    inputSchema: { type: 'object', properties: { build: { type: 'string', description: 'the id a pending answer gave: wait for that build' }, html: { type: 'string' }, w: { type: 'number' }, h: { type: 'number' }, lang: { type: 'string', enum: ['th', 'en'] }, kind: { type: 'string' }, name: { type: 'string' }, pages: { type: 'array', items: { type: 'object' } }, speed: { type: 'string', enum: ['watch', 'fast'] } } },
    op: (a) => ({ kind: 'verb', verb: 'buildDesign', args: a || {} }) },
  /* THE DESIGN CHECK (owner 11-29, "As server checks"): the page is read in the editor tab and judged on Rayzia's server
     (src/ai/designCheckVerb.js, functions/api/design-check.js); the answer is short fixes. Free */
  { name: 'check_design', description: 'CHECK YOUR DESIGN: call it after you lay out the page and before you finish, fix what it says, then call it again until it passes. Rayzia reads the page (text sizes, positions, fonts, colours and what each text sits on) and answers fixes worst first, each { where: an object id or "page", fix: one short sentence }, with pass or fail for type, space, colour and words, and said: the kind of piece it checked against (a guess when kind is left out). kind: card, poster, social, menu, certificate, promo, coupon, invitation or general. lang: th or en (default: the language of the page). A fix you decide not to make: name it in left, [{ check: the fix\'s check, why: your reason in the person\'s language, one short line }], and the person\'s column says what you kept and why instead of "to fix" (a fix you neither make nor name still reads "to fix", beside a reply that says the job is ready). Free: no credits.', compact: true, timeoutMs: 60000,
    inputSchema: { type: 'object', properties: { kind: { type: 'string', enum: ['card', 'poster', 'social', 'menu', 'certificate', 'promo', 'coupon', 'invitation', 'general'] }, lang: { type: 'string', enum: ['th', 'en'] }, left: { type: 'array', description: 'the fixes you keep on purpose, each { check, why }', items: { type: 'object', properties: { check: { type: 'string' }, why: { type: 'string' } }, required: ['check', 'why'] } } } },
    op: (a) => ({ kind: 'verb', verb: 'checkDesign', args: a || {} }) },
  /* THE PLAN CHECK (owner 11-30, the floor plan app /floorplan/): the plan is checked on Rayzia's server (server/lib/planCheck.js,
     functions/api/plan-check.js); the answer is short fixes. Free */
  { name: 'check_plan', description: 'CHECK THE FLOOR PLAN (the floor plan app, /floorplan/): call it after you change walls, doors or furniture, fix what it says, then call it again. Rayzia reads the plan and answers fixes worst first, each { where: a role id, fix: one short sentence, kind }: a door that opens onto furniture, a corridor under 90 cm, a room with no door, a bedroom with no window, a wall end that joins nothing. plan: a plan id or name (default the plan on screen). lang: th or en. Free: no AI credits.', compact: true, timeoutMs: 60000,
    inputSchema: { type: 'object', properties: { plan: { type: 'string' }, lang: { type: 'string', enum: ['th', 'en'] } } },
    op: (a) => ({ kind: 'verb', verb: 'fpCheckPlan', args: a || {} }) },
  // THE STOCK (owner 11-04: pick from our assets and arrange them instead of drawing). `compact`: an agent pays by the
  // token for these, so no pretty-print and no transport wrapper; a refusal or a failed load comes back as isError.
  { name: 'search_assets', description: 'Search the Rayzia stock: 18,099 graphics, 12,647 icons, 7,341 photos, 807 templates, with the same search and order as the library panel. Best match first: one word of the query is enough to be a row, so a plain sentence works, and rows that hit more words, or hit them in the name, come first; total counts every row with any word, so read from the top. The stock is indexed in English: a query in another language is translated first and searched_as says what was searched; if that fails, warning says so. Use this BEFORE drawing anything: pick existing items and arrange them. Rows are small (id, kind, name, style, w/h when known, pro:true on a premium item), no artwork. Omit kind to search all four. facets:true (with kind) lists its styles and categories. An empty result says so; a catalogue that failed to load is an error, never an empty result.', compact: true,
    inputSchema: { type: 'object', properties: { query: { type: 'string' }, kind: { type: 'string', enum: ['graphic', 'icon', 'photo', 'template'] }, style: { type: 'string', description: 'graphics and icons: a style id or name, e.g. rc-flat, outline' }, category: { type: 'string', description: 'a category or part of its path, e.g. Food' }, pro: { type: 'boolean', description: 'false = only items that are not premium' }, limit: { type: 'number', description: 'default 20, max 100' }, offset: { type: 'number' }, facets: { type: 'boolean' } } },
    op: (a) => ({ kind: 'verb', verb: 'searchAssets', args: a || {} }) },
  { name: 'preview_assets', description: 'LOOK before choosing: one contact-sheet PNG of up to 36 stock items (an MCP image block, like get_render). Each cell is numbered; cells[] maps the numbers to ids. Premium items are marked PRO.', compact: true,
    inputSchema: { type: 'object', required: ['ids'], properties: { ids: { type: 'array', items: { type: 'string' } }, kind: { type: 'string', enum: ['graphic', 'icon', 'photo', 'template'] }, cols: { type: 'number' }, cell: { type: 'number', description: 'cell size in px, 64-256, default 150' } } },
    op: (a) => ({ kind: 'verb', verb: 'previewAssets', args: a || {} }) },
  { name: 'place_asset', description: 'Place one stock item on the page, one undo step, through the library panel\'s own path; the object keeps its kind and stays editable. x,y = top-left in scene px (omit to centre on the active page). w OR h keeps the art\'s shape; both = fit inside that box, centred. color recolours one-colour art only. Returns id, box (where the art\'s own page landed) and ink (its painted bounds). A premium item needs Pro or the 14-day trial; otherwise it is refused with code pro_required and nothing is placed.', compact: true,
    inputSchema: { type: 'object', required: ['kind', 'id'], properties: { kind: { type: 'string', enum: ['graphic', 'icon', 'photo', 'template'] }, id: { type: 'string' }, x: { type: 'number' }, y: { type: 'number' }, w: { type: 'number' }, h: { type: 'number' }, color: { type: 'string' } } },
    op: (a) => ({ kind: 'verb', verb: 'placeAsset', args: a || {} }) },
  { name: 'wait_for_prompt', description: 'PANEL CHAT: block until the user types a prompt in the editor\'s AI Assistant panel (provider "Claude Code (local)"), then return it as {prompt}. Returns {prompt:null, timedOut:true} after ~timeoutSec — that is NORMAL, just call it again to keep listening. Loop: wait_for_prompt → do the work with the other tools → reply_to_user → wait_for_prompt. Stop when the prompt says stop/exit or the user tells you to.',
    inputSchema: { type: 'object', properties: { timeoutSec: { type: 'number', description: 'seconds to wait (default 25, cap 55 — stay under the MCP tool timeout)' }, withMarks: { type: 'boolean', description: 'a run from the Marks tab carries its marks as {marks}; false leaves them out (default true)' } } }, local: (a) => takePrompt(Math.min(55, +a.timeoutSec || 25) * 1000, a.withMarks) },
  { name: 'reply_to_user', description: 'PANEL CHAT: show a message in the editor\'s AI Assistant panel as the assistant reply. Answer every prompt you took with wait_for_prompt this way — keep it to 1-2 lines; the user is watching the canvas.',
    inputSchema: { type: 'object', required: ['text'], properties: { text: { type: 'string' }, name: { type: 'string', description: 'The name of the work for its file, as a person would title it, in their language: the brand, else the headline, else what the piece is ("Baan Doi Coffee post"). The file takes it only while it still has the name it was born with (Untitled), never over a name the person gave. Without it, the headline on the page names the work.' } } }, op: (a) => ({ kind: 'panelReply', text: String(a.text || '').slice(0, 8000), name: String(a.name || '').slice(0, 120) }) },
  /* AGENT MARKS: a person marks numbered areas on the canvas and writes a note on each; you work through them in order, only inside each area.
     Rayzia compares what each of your commands changed with the area and tells you and the person when you stepped outside. */
  /* THE STYLE PICKER (owner 11-11): the same list the person picks from in the AI Agent and on a mark (src/ai/styles.js) */
  { name: 'list_styles', description: 'STYLE PICKER: the picture styles a person can pick (line art, stencil, sticker, pixel art, botanical plate, geometric, pencil sketch, flat cartoon): id, name, the design skill to follow when you draw in it, the stock graphics style filter for search_assets, the line added to a generated image or vector, and the default way to make a picture in it (prefer: vector = generate a vector, image = generate an image, agent = draw it). Pass an id as style on add_mark / update_mark.',
    inputSchema: { type: 'object', properties: {} }, op: () => ({ kind: 'verb', verb: 'listStyles', args: {} }) },
  /* /generate/ (owner 11-12, was /create/): make pictures Fast or Best, the History, keep one, place one (src/ai/createVerbs.js CREATE_VERBS).
     ⚠ prices: the same as src/ai/genPrice.js GEN_PRICES (test/create-1112.mjs checks the words here carry them) */
  { name: 'make_pictures', description: 'MAKE PICTURES with AI, as the Generate page (/generate/) does; they are kept in the person\'s History 30 days. kind image = a raster picture, vector = real paths. tier fast = 2 credits a picture (image or vector; a fast vector is traced into flat-colour shapes) or best = image 8, vector 16 credits a picture. count 1, 2 or 4 (default 4 fast, 1 best). maxCredits is REQUIRED: the most this call may spend; over it, nothing is spent. place:true also puts the first one on the page. Paying Pro accounts only. Prefer the stock (search_assets) first.', compact: true, timeoutMs: 180000,
    inputSchema: { type: 'object', required: ['prompt', 'kind', 'maxCredits'], properties: { prompt: { type: 'string' }, kind: { type: 'string', enum: ['image', 'vector'] }, tier: { type: 'string', enum: ['fast', 'best'] }, count: { type: 'number', enum: [1, 2, 4] }, style: { type: 'string', enum: ['auto'].concat(STYLE_IDS) }, ratio: { type: 'string', enum: ['1:1', '4:5', '9:16', '16:9', '3:2'] }, maxCredits: { type: 'number' }, place: { type: 'boolean' } } },
    op: (a) => ({ kind: 'verb', verb: 'generatePictures', args: a || {} }) },
  { name: 'list_creations', description: 'The person\'s History of made pictures, newest run first (prompt, kind, tier, style, ratio, credits, pictures with id, starred, kept, expiresAt), and the prices. Unkept pictures go 30 days after they were made.', compact: true,
    inputSchema: { type: 'object', properties: { q: { type: 'string' }, limit: { type: 'number' } } }, op: (a) => ({ kind: 'verb', verb: 'listCreations', args: a || {} }) },
  { name: 'keep_creation', description: 'Keep one made picture: saved into Your files as a work (counted in storage) and never expires. why: star, download or edit.', compact: true,
    inputSchema: { type: 'object', required: ['id'], properties: { id: { type: 'string' }, why: { type: 'string', enum: ['star', 'download', 'edit'] } } }, op: (a) => ({ kind: 'verb', verb: 'keepCreation', args: a || {} }) },
  { name: 'place_creation', description: 'Put one made picture (an id from make_pictures or list_creations) on the page, one undo step. x, y, w, h in scene px; without them it is centred on the page.', compact: true, timeoutMs: 60000,
    inputSchema: { type: 'object', required: ['id'], properties: { id: { type: 'string' }, x: { type: 'number' }, y: { type: 'number' }, w: { type: 'number' }, h: { type: 'number' } } }, op: (a) => ({ kind: 'verb', verb: 'placeCreation', args: a || {} }) },
  /* ASSETS (owner 11-14, generate-v2-1114): the person's Assets (/my-assets/), the same tree /generate/ draws as frames; delete = Trash 30 days, never for good
     (src/ai/assetVerbs.js ASSET_VERBS; test/assets-1114.mjs checks these names against the verbs) */
  { name: 'list_assets', description: 'ASSETS: what the person made in Generate or uploaded, newest first. folder = an id, "root" or "all"; category = images, graphics, icons, patterns, brushes, gstyles, effects, swatches, textstyles, fonts, symbols, mockups; kind = the Generate tab (picture, vector, ...) or upload; starred; q; trash. Items: id, name, category, kind, folderId, starred, locked, kept (false = an untouched Generate result, deleted 30 days after it was made), url; with counts and the storage meter.', compact: true,
    inputSchema: { type: 'object', properties: { folder: { type: 'string' }, category: { type: 'string' }, kind: { type: 'string' }, starred: { type: 'boolean' }, q: { type: 'string' }, trash: { type: 'boolean' }, limit: { type: 'number' } } }, op: (a) => ({ kind: 'verb', verb: 'listAssets', args: a || {} }) },
  { name: 'list_asset_folders', description: 'ASSETS: the folder tree, nested (id, name, starred, locked, children).', compact: true,
    inputSchema: { type: 'object', properties: {} }, op: () => ({ kind: 'verb', verb: 'listAssetFolders', args: {} }) },
  { name: 'create_asset_folder', description: 'ASSETS: make a folder at the top level or inside parentId (not inside a locked folder; 8 levels at most).', compact: true,
    inputSchema: { type: 'object', required: ['name'], properties: { name: { type: 'string' }, parentId: { type: 'string' } } }, op: (a) => ({ kind: 'verb', verb: 'createAssetFolder', args: a || {} }) },
  { name: 'move_assets', description: 'ASSETS: move items and folders into folder `to` ("root" = the top level). Locked ones stay and are listed under skipped. A move keeps a Generate result forever.', compact: true,
    inputSchema: { type: 'object', required: ['to'], properties: { items: { type: 'array', items: { type: 'string' } }, folders: { type: 'array', items: { type: 'string' } }, to: { type: 'string' } } }, op: (a) => ({ kind: 'verb', verb: 'moveAssets', args: a || {} }) },
  { name: 'star_assets', description: 'ASSETS: star (on, the default) or unstar items and folders; a star keeps a Generate result forever.', compact: true,
    inputSchema: { type: 'object', properties: { items: { type: 'array', items: { type: 'string' } }, folders: { type: 'array', items: { type: 'string' } }, on: { type: 'boolean' } } }, op: (a) => ({ kind: 'verb', verb: 'starAssets', args: a || {} }) },
  { name: 'delete_assets', description: 'ASSETS: send items and folders to Trash for 30 days (the person can restore them). Never deletes for good. Locked ones stay.', compact: true,
    inputSchema: { type: 'object', properties: { items: { type: 'array', items: { type: 'string' } }, folders: { type: 'array', items: { type: 'string' } } } }, op: (a) => ({ kind: 'verb', verb: 'deleteAssets', args: a || {} }) },
  { name: 'generate_to_folder', description: 'MAKE PICTURES INTO ASSETS, as /generate/ does, inside folderId (or the top level). kind image or vector; tier fast = 2 credits a picture, best = 8 an image, 16 a vector; count 1, 2 or 4; draft = 4 rough drafts at the Fast price. maxCredits is required: over it nothing is spent.', timeoutMs: 180000,
    inputSchema: { type: 'object', required: ['prompt', 'kind', 'maxCredits'], properties: { prompt: { type: 'string' }, kind: { type: 'string', enum: ['image', 'vector'] }, folderId: { type: 'string' }, tier: { type: 'string', enum: ['fast', 'best'] }, count: { type: 'number', enum: [1, 2, 4] }, style: { type: 'string' }, ratio: { type: 'string', enum: ['1:1', '4:5', '9:16', '16:9', '3:2'] }, draft: { type: 'boolean' }, maxCredits: { type: 'number' } } },
    op: (a) => ({ kind: 'verb', verb: 'generateToFolder', args: a || {} }) },
  /* the HOME HUB (owner 11-15, home-hub-1115): find a work across apps and act on it, the doors of /home/ and All files
     (src/ai/homeVerbs.js HOME_VERBS; test/home-hub-1115.mjs checks these names against the verbs) */
  { name: 'list_files', description: 'HOME HUB / ALL FILES: the person\'s works across every app. place = all (default), shared, team, starred or archived; app = design, vector, pixel, ai or board (which app made it); q = words in the name; sort = updated (default), created or name; folder = a folder id or name. Each: id, name, app, updated_at, folder, starred, url.', compact: true,
    inputSchema: { type: 'object', properties: { place: { type: 'string', enum: ['all', 'shared', 'team', 'starred', 'archived'] }, app: { type: 'string', enum: ['design', 'vector', 'pixel', 'ai', 'board'] }, q: { type: 'string' }, sort: { type: 'string', enum: ['updated', 'created', 'name'] }, folder: { type: 'string' }, limit: { type: 'number' } } }, op: (a) => ({ kind: 'verb', verb: 'listFiles', args: a || {} }) },
  { name: 'list_file_folders', description: 'HOME HUB: the folders of the person\'s works (id, name, count) and how many are starred. They follow the account.', compact: true,
    inputSchema: { type: 'object', properties: {} }, op: () => ({ kind: 'verb', verb: 'listFolders', args: {} }) },
  { name: 'open_recent', description: 'HOME HUB: open a work by id, or the index-th most recently edited (0 = newest). A board opens on /board/, an AI Design work in AI Design, the rest in the editor. navigate:false only answers the address. Opening leaves the page; the connection moves with it.', compact: true,
    inputSchema: { type: 'object', properties: { id: { type: 'string' }, index: { type: 'number' }, navigate: { type: 'boolean' } } }, op: (a) => ({ kind: 'verb', verb: 'openRecent', args: a || {} }) },
  { name: 'star_file', description: 'HOME HUB: star a work (on, the default) or take its star off.', compact: true,
    inputSchema: { type: 'object', required: ['id'], properties: { id: { type: 'string' }, on: { type: 'boolean' } } }, op: (a) => ({ kind: 'verb', verb: 'starFile', args: a || {} }) },
  { name: 'move_file_to_folder', description: 'HOME HUB: move a work into a folder of All files (an id or a name; create:true makes it when missing; folder "" = out of every folder). The work itself is not changed.', compact: true,
    inputSchema: { type: 'object', required: ['id'], properties: { id: { type: 'string' }, folder: { type: 'string' }, create: { type: 'boolean' } } }, op: (a) => ({ kind: 'verb', verb: 'moveToFolder', args: a || {} }) },
  /* THE AI AGENT PANEL'S PLACE (ui-owner-1115b item 25, src/ai/panelVerbs.js PANEL_VERBS; test/ai-panel-dock-1119.mjs checks the wiring) */
  { name: 'set_ai_panel_position', description: 'THE AI AGENT PANEL: dock it on the left (the default), right, top or bottom of the editor, or let it float, as its ••• menu does. Kept for the app on screen (Layout, Vector, Pixel or Board) on this browser and on the account. open: true opens the panel too. Not on a phone.', compact: true,
    inputSchema: { type: 'object', required: ['position'], properties: { position: { type: 'string', enum: ['left', 'right', 'top', 'bottom', 'float'] }, open: { type: 'boolean' } } }, op: (a) => ({ kind: 'verb', verb: 'setAiPanelPosition', args: a || {} }) },
  { name: 'get_ai_panel_position', description: 'THE AI AGENT PANEL: where it is docked for the app on screen (left, right, top, bottom or float), whether it is open, and its kept sizes.', compact: true,
    inputSchema: { type: 'object', properties: {} }, op: () => ({ kind: 'verb', verb: 'getAiPanelPosition', args: {} }) },
  /* /generate/ v2 STAGE 2 (owner 11-14): THE RECIPE KINDS, made by the AI Agent from the editor's own features, no picture model
     (src/ai/recipeVerbs.js RECIPE_VERBS; ⚠ the price is src/ai/recipes.js RECIPE_CREDITS; test/generate-v2-stage2-1114.mjs checks both) */
  { name: 'generate_recipe', description: 'MAKE LOOKS FROM THE FEATURES OF THE EDITOR ITSELF (no picture model), as the recipe tabs of the Generate page do: 4 looks saved in Assets (folderId or the top level). kind gstyles = graphic styles (fills, strokes, effects as one look), effects = an effect stack added on top, text = live text with a look (words = the text; opts.path none|arc|circle|wave), table = a live table (opts.preset header|band|plain, opts.colour), chart = a live chart (opts.chart column|bar|line|area|pie|donut); and the planned kinds of wave B (each has its own tool below): swatches, gradients, filters, transform, motion, flow, sheet. One press of 4: 2 credits for gstyles and text, 1 for effects, table, chart and every planned kind (measured live, stage 3); maxCredits is required. from = an item id: variations of it. A look naming something the editor lacks is left out (refused); none kept = nothing charged.', timeoutMs: 120000,
    inputSchema: { type: 'object', required: ['kind', 'prompt', 'maxCredits'], properties: { kind: { type: 'string', enum: ['gstyles', 'effects', 'text', 'table', 'chart', 'swatches', 'gradients', 'filters', 'transform', 'motion', 'flow', 'sheet'] }, prompt: { type: 'string' }, words: { type: 'string' }, opts: { type: 'object' }, folderId: { type: 'string' }, from: { type: 'string' }, maxCredits: { type: 'number' } } },
    op: (a) => ({ kind: 'verb', verb: 'generateRecipe', args: a || {} }) },
  /* /generate/ v2 STAGE 3 WAVE B (owner 11-15): THE PLANNED KINDS, one tool a kind (src/ai/recipeVerbs.js KIT_VERBS: the same press as
     generate_recipe with the kind fixed; 1 credit a press, src/ai/kitKinds.js KIT_CREDITS; test/generate-v2-stage3b-1115.mjs checks the wiring) */
  ...[
    ['generate_swatches', 'generateSwatches', 'colours', ['5', '6', '8'], 'Four named colour palettes (5, 6 or 8 colours each). apply_recipe adds one to the document\'s Swatches as a group.'],
    ['generate_gradients', 'generateGradients', 'grad', ['linear', 'radial', 'conic'], 'Four gradients of 2 to 8 stops. apply_recipe puts one on the selection (or builds a shape with it), and keeps it as a gradient swatch.'],
    ['generate_filters', 'generateFilters', 'for', ['pictures', 'vectors'], 'Four filter stacks of 1 to 3 of the Filter Gallery\'s own 1,123 presets. apply_recipe puts one on the selection (or on a sample).'],
    ['generate_transform_effects', 'generateTransformEffects', 'repeat2', ['radial', 'grid', 'mirror', 'spiral'], 'Four repeat effects of one motif: Object > Repeat (radial, grid, mirror) or the Transform effect\'s copies (spiral). apply_recipe repeats the selection that way.'],
    ['generate_motion_presets', 'generateMotionPresets', 'motion', ['enter', 'exit', 'loop'], 'Four Motion presets (keyframes and easing of Motion mode\'s own channels). apply_recipe animates the selection.'],
    ['generate_flowchart', 'generateFlowchart', 'steps', ['5', '8', '12'], 'A flowchart planned ONCE and laid out four ways (top down or left to right, bright or pastel). apply_recipe builds it as flow shapes and bound connectors.'],
    ['generate_sheet', 'generateSheet', 'sheet', ['budget', 'schedule', 'tracker'], 'A sheet with live formulas planned ONCE and shown in four table presets. apply_recipe builds it as a live sheet.'],
  ].map(([name, verb, opt, vals, what]) => ({ name, description: 'MAKE WITH THE AI AGENT FROM THE EDITOR\'S OWN FEATURES (no picture model), as the Generate page\'s tab does: ' + what + ' Saved in Assets (folderId or the top level). 1 credit a press; maxCredits is required. A look naming something the editor does not have is refused; none kept = nothing charged.', timeoutMs: 120000,
    inputSchema: { type: 'object', required: ['prompt', 'maxCredits'], properties: { prompt: { type: 'string' }, [opt]: { type: 'string', enum: vals }, folderId: { type: 'string' }, from: { type: 'string' }, maxCredits: { type: 'number' } } },
    op: (a) => ({ kind: 'verb', verb, args: a || {} }) })),
  /* MODEL PICKER ROUND 2 (owner 11-23): Pattern, Brushes and Path effects, the same press (src/ai/recipeVerbs.js KIT_VERBS round 2). `mp`:
     listed only while the connected page has RZ_FLAGS.modelPicker on, like the media tools */
  ...[
    ['generate_pattern', 'generatePattern', 'repeat', ['grid', 'halfdrop', 'brick', 'mirror'], 'Four seamless patterns, each a tile of 1 to 4 motifs repeated as grid, half drop, brick or mirror. apply_recipe fills the selection with one (Make Pattern) and keeps it as a pattern swatch of the document.'],
    ['generate_brushes', 'generateBrushes', 'brush', ['art', 'pattern', 'scatter', 'bristle'], 'Four brushes of one type: art (a motif stretched along the path), pattern (tiled along it), scatter (strewn along it) or bristle (a painterly stroke). apply_recipe saves one to the Brushes panel and strokes the selected paths with it.'],
    ['generate_shape_fill', 'generateShapeFill', 'fill', ['pattern', 'collage', 'wordcloud'], 'Four shape fills: a big shape (heart, star, leaf...) filled with a live pattern, a collage of motifs or a word cloud of live words (in the person\'s language), held inside it by a clipping mask. apply_recipe builds one on the page.'],
    ['generate_path_effects', 'generatePathEffects', 'pfx', ['border', 'dashes', 'torn', 'ornament'], 'Four live path effects of one kind: border (greek key, dentil, rope, chain...), dashes, torn edge, or ornament (egg and dart, laurel, scrolls...). apply_recipe puts one on each selected path, live.'],
  ].map(([name, verb, opt, vals, what]) => ({ name, mp: true, description: 'MAKE WITH THE AI AGENT FROM THE EDITOR\'S OWN FEATURES (no picture model), as the Generate page\'s tab does: ' + what + ' Saved in Assets (folderId or the top level). 1 credit a press; maxCredits is required. A look naming something the editor does not have is refused; none kept = nothing charged.', timeoutMs: 120000,
    inputSchema: { type: 'object', required: ['prompt', 'maxCredits'], properties: { prompt: { type: 'string' }, [opt]: { type: 'string', enum: vals }, folderId: { type: 'string' }, from: { type: 'string' }, maxCredits: { type: 'number' } } },
    op: (a) => ({ kind: 'verb', verb, args: a || {} }) })),
  /* MODEL PICKER ROUND 2: PRESENTATION, one slide plan composed by the editor's layout engine in its 4 deck styles (2 credits) */
  { name: 'generate_presentation', mp: true, description: 'MAKE A PRESENTATION WITH THE AI AGENT, as the Generate page\'s Presentation tab does: the slides planned ONCE (a cover, sections, bullets, a key fact, a closing slide; in the person\'s language) and composed by the editor\'s own layout engine in four deck styles. Saved in Assets (folderId or the top level). apply_recipe builds one as live text and pictures, one slide a page. slides = 5, 8 or 12. 2 credits a press; maxCredits is required. A plan with fewer than 2 slides is refused and nothing is charged.', timeoutMs: 120000,
    inputSchema: { type: 'object', required: ['prompt', 'maxCredits'], properties: { prompt: { type: 'string' }, slides: { type: 'string', enum: ['5', '8', '12'] }, folderId: { type: 'string' }, from: { type: 'string' }, maxCredits: { type: 'number' } } },
    op: (a) => ({ kind: 'verb', verb: 'generatePresentation', args: a || {} }) },
  /* MODEL PICKER ROUND 2: MOCKUP, the person's own design on a product (no model, 0 credits; src/ai/recipeVerbs.js generateMockup) */
  { name: 'generate_mockup', mp: true, description: 'MOCKUP, as the Generate page\'s Mockup tab does: put a design already in Assets (picture = its id: a PNG, JPEG, WebP or SVG up to 4 MB; upload it first) on a tee, a mug, a phone or a poster. No model, 0 credits. Saved in Assets; apply_recipe wraps the design in the editor\'s live mockup on the page, or wraps the selection (target) in it.', timeoutMs: 60000,
    inputSchema: { type: 'object', required: ['picture'], properties: { picture: { type: 'string' }, item: { type: 'string', enum: ['tee', 'mug', 'phone', 'poster'] }, name: { type: 'string' }, folderId: { type: 'string' } } },
    op: (a) => ({ kind: 'verb', verb: 'generateMockup', args: a || {} }) },
  { name: 'get_recipe', description: 'A recipe look in Assets (an id from generate_recipe or list_assets): its recipe, the shape update_recipe takes back.', compact: true,
    inputSchema: { type: 'object', required: ['id'], properties: { id: { type: 'string' } } }, op: (a) => ({ kind: 'verb', verb: 'getRecipe', args: a || {} }) },
  { name: 'update_recipe', description: 'Save a changed look (the shape get_recipe answers). Checked again: an effect, font, chart type, table preset or text path the editor does not have is refused with its code and nothing is saved.', compact: true,
    inputSchema: { type: 'object', required: ['id', 'recipe'], properties: { id: { type: 'string' }, recipe: { type: 'object' }, name: { type: 'string' } } }, op: (a) => ({ kind: 'verb', verb: 'updateRecipe', args: a || {} }) },
  { name: 'apply_recipe', description: 'Use a look in the editor: a graphic style or effects look goes into the Graphic Styles panel and onto the selection (target = ids to select first; effects are ADDED on top); text effects, a table or a chart is built on the page as live objects. Swatches go into the document\'s Swatches; a gradient, filters, a repeat or a motion goes onto the selection (or is built with a sample); a flowchart is built as flow shapes and connectors, a sheet as a live sheet.', compact: true, timeoutMs: 60000,
    inputSchema: { type: 'object', required: ['id'], properties: { id: { type: 'string' }, target: { type: 'array', items: { type: 'string' } } } }, op: (a) => ({ kind: 'verb', verb: 'applyRecipe', args: a || {} }) },
  /* /generate/ v2 STAGE 3 (owner 11-14): THE PICTURE KINDS of wave A, one tool per kind (src/ai/picVerbs.js PIC_VERBS; ⚠ the prices are
     src/ai/picKinds.js PIC_PER / picPrice: Fast 2, Best 8 credits a picture; test/generate-v2-stage3-1114.mjs checks the wiring). Made into
     Assets and FINISHED on the page (traced into vectors, split, set, bordered) as the tabs do; maxCredits is required on every one. */
  ...[
    ['generate_icons', 'generateIcons', 'MAKE AN ICON SET (the Icons tab): one picture of a grid in one style, traced on the page and cut into one asset per icon. count 6|9|12, style line|solid|duotone|flat|hand, sets 1|2. A set = one picture: Fast 2 credits, Best 8.', { count: { type: 'string', enum: ['6', '9', '12'] }, style: { type: 'string', enum: ['line', 'solid', 'duotone', 'flat', 'hand'] }, sets: { type: 'string', enum: ['1', '2'] } }, []],
    ['generate_logo', 'generateLogo', 'MAKE A LOGO (the Logo tab): 4 marks (mark abstract|letter|emblem|mascot), each traced into a vector and set beside the NAME as live text in one of the app\'s fonts. Fast 8 credits, Best 32.', { name: { type: 'string' }, mark: { type: 'string', enum: ['abstract', 'letter', 'emblem', 'mascot'] } }, ['name']],
    ['generate_stickers', 'generateStickers', 'MAKE STICKERS (the Sticker tab): count 1|2|4, each a vector with a white border (border thin|thick) and a faint cut line. A picture each: Fast 2, Best 8.', { count: { type: 'string', enum: ['1', '2', '4'] }, border: { type: 'string', enum: ['thin', 'thick'] } }, []],
    ['generate_illustrations', 'generateIllustrations', 'MAKE AN ILLUSTRATION SET (the Illustration set tab): scenes 3|6|9 in one style. Prompt = the style, then each scene after a semicolon. Best makes scene 1 first and the rest with it as their reference. Traced into vectors. A picture each: Fast 2, Best 8.', { scenes: { type: 'string', enum: ['3', '6', '9'] } }, []],
    ['generate_backgrounds', 'generateBackgrounds', 'MAKE BACKGROUNDS (the Background tab): pictures for a post (1:1), story (9:16) or banner (16:9), no words, a calm middle. size post|story|banner, count 1|2|4. Fast 2, Best 8 each.', { size: { type: 'string', enum: ['post', 'story', 'banner'] }, count: { type: 'number', enum: [1, 2, 4] } }, []],
    ['generate_frames', 'generateFrames', 'MAKE PHOTO FRAMES (the Frames tab): a decorative border traced into a vector around a REAL editor frame (shape rect|circle|arch) that a photo dropped on it fills. count 1|2|4. Fast 2, Best 8 each.', { shape: { type: 'string', enum: ['rect', 'circle', 'arch'] }, count: { type: 'number', enum: [1, 2, 4] } }, []],
    ['generate_brand_kit', 'generateBrandKit', 'MAKE A SMALL BRAND KIT (the Brand kit tab): one editor document with the lockup, a palette of 5, a type pair from the app\'s fonts and two launch posts, every word live text; name optional, mood calm|bold|playful|premium. Fast 3 credits, Best 9. No Draft first.', { name: { type: 'string' }, mood: { type: 'string', enum: ['calm', 'bold', 'playful', 'premium'] } }, []],
  ].map(([name, verb, description, props, req]) => ({ name, description: description + ' tier fast|best; draft true = Fast drafts to pick from (finalize_drafts); folderId; maxCredits REQUIRED (refused, nothing spent, when over).', timeoutMs: 240000,
    inputSchema: { type: 'object', required: ['prompt', 'maxCredits'].concat(req), properties: { prompt: { type: 'string' }, ...props, tier: { type: 'string', enum: ['fast', 'best'] }, draft: { type: 'boolean' }, folderId: { type: 'string' }, maxCredits: { type: 'number' } } },
    op: (a) => ({ kind: 'verb', verb, args: a || {} }) })),
  { name: 'finalize_drafts', description: 'MAKE FINAL (Draft first): 1 to 4 draft ids of ONE picture kind made again on Best (8 credits each) with the draft as the reference, then traced and finished. The drafts stay. maxCredits is required.', timeoutMs: 240000,
    inputSchema: { type: 'object', required: ['drafts', 'maxCredits'], properties: { drafts: { type: 'array', items: { type: 'string' } }, maxCredits: { type: 'number' } } }, op: (a) => ({ kind: 'verb', verb: 'finalizeDrafts', args: a || {} }) },
  /* /generate/ v2 STAGE 3 WAVE B (owner 11-15): EDIT A PICTURE, Picture to vector (src/ai/editVerbs.js EDIT_VERBS; traced on the page, 0 credits) */
  { name: 'vectorize_picture', description: 'PICTURE TO VECTOR (the Generate page\'s Picture to vector tab): a picture (from = its Assets item id, or url = a picture on this site, data: or blob:; PNG, JPEG or WebP up to 12 MB) traced on the device into shapes you can edit, kept in Assets as a vector. vstyle flat (a few flat colours) | detailed (more colours, finer shapes) | line (black and white). No model is called: 0 credits.', timeoutMs: 180000,
    inputSchema: { type: 'object', properties: { from: { type: 'string' }, url: { type: 'string' }, vstyle: { type: 'string', enum: ['flat', 'detailed', 'line'] }, name: { type: 'string' }, folderId: { type: 'string' } } }, op: (a) => ({ kind: 'verb', verb: 'vectorizePicture', args: a || {} }) },
  /* THE AI CHAT'S MAKE MENU (owner 11-14, chat-make-menu-1114; src/ai/chatMake.js CHAT_MAKE_VERBS): the kinds of /generate/ that the app
     on screen holds (AI Design, the editor, Board), made by /generate/'s own press and landed in this document or board */
  { name: 'list_make_kinds', description: 'THE AI CHAT\'S MAKE MENU of the app on screen (app: AI Design, the editor or Board): each kind it lists with its id, name, price in credits for one press (the price Generate charges) and how it lands (place, build or style); notHere = the kinds made only in the editor (graphic styles, text effects and effects are editor library items, so Board does not hold them), with the url.', compact: true,
    inputSchema: { type: 'object', properties: { app: { type: 'string', enum: ['app', 'editor', 'board'] } } }, op: (a) => ({ kind: 'verb', verb: 'listMakeKinds', args: a || {} }) },
  { name: 'make_in_chat', description: 'MAKE A KIND FROM THE AI CHAT\'S MAKE MENU and land it HERE, as picking it and pressing Send does: the same press and price as Generate (saved in Assets), then placed on the page, built as live objects, or added to the Graphic Styles panel; on a board near the middle of the view. kind = an id list_make_kinds gives; name = a logo\'s or brand kit\'s name; words = a text effect\'s words; count 1|2|4 for image, vector, bg, frames. maxCredits REQUIRED (refused, nothing spent, when over). A kind this app does not hold is refused with code not_in_app, doIn and url.', timeoutMs: 240000,
    inputSchema: { type: 'object', required: ['kind', 'prompt', 'maxCredits'], properties: { kind: { type: 'string' }, prompt: { type: 'string' }, name: { type: 'string' }, words: { type: 'string' }, count: { type: 'number', enum: [1, 2, 4] }, maxCredits: { type: 'number' } } }, op: (a) => ({ kind: 'verb', verb: 'makeInChat', args: a || {} }) },
  { name: 'get_marks', description: 'AGENT MARKS: read the numbered areas the person drew, in order: note, status, intent (create in empty space, or edit what is inside), area in scene coordinates (the same as createShape), tool and style if they chose one (style is a list_styles id; styleGuide names its skill, stock filter and generator line), and on an edit mark the only objects you may change.',
    inputSchema: { type: 'object', properties: {} }, op: () => ({ kind: 'verb', verb: 'getMarks', args: {} }) },
  { name: 'set_mark_status', description: 'AGENT MARKS: say where a mark stands. Set "doing" BEFORE you work on it, in order, one at a time; what you change while it is open is checked against its area. pending, doing, done, failed, skipped.',
    inputSchema: { type: 'object', required: ['mark', 'status'], properties: { mark: { description: 'its id, or its number' }, status: { type: 'string', enum: ['pending', 'doing', 'done', 'failed', 'skipped'] }, text: { type: 'string', description: 'a few words the person sees beside the status' } } }, op: (a) => ({ kind: 'verb', verb: 'setMarkStatus', args: { mark: a.mark, status: a.status, text: a.text } }) },
  { name: 'report_mark', description: 'AGENT MARKS: finish a mark and say what you did. Answers with created (the ids it holds you made), warnings (anything past its edge or outside what it may touch) and next (the next waiting number). If one fails, report it failed with a reason and go on.',
    inputSchema: { type: 'object', required: ['mark'], properties: { mark: { description: 'its id, or its number' }, status: { type: 'string', enum: ['done', 'failed', 'skipped'] }, summary: { type: 'string' }, reason: { type: 'string' } } }, op: (a) => ({ kind: 'verb', verb: 'reportMark', args: { mark: a.mark, status: a.status, summary: a.summary, reason: a.reason } }) },
  /* COMMENTS (owner 11-12): the threads people left on the design, answered on the page (src/chrome/comments.js COMMENT_VERBS) */
  { name: 'list_comments', description: 'COMMENTS: the threads people left on this design: number, author, words, status (open, working, done = fixed by the AI Agent and waiting for a person, resolved), round, anchor (point, object or area, page coordinates) and replies.',
    inputSchema: { type: 'object', properties: { status: { type: 'string', enum: ['open', 'done', 'all'] } } }, op: (a) => ({ kind: 'verb', verb: 'listComments', args: { status: a.status } }) },
  { name: 'reply_comment', description: 'COMMENTS: reply in a thread as the signed-in person. Sent once: the same clientId twice is one reply.',
    inputSchema: { type: 'object', required: ['comment', 'text'], properties: { comment: { description: 'its id, or its number' }, text: { type: 'string' }, clientId: { type: 'string' } } }, op: (a) => ({ kind: 'verb', verb: 'replyComment', args: { comment: a.comment, text: a.text, clientId: a.clientId } }) },
  { name: 'resolve_comment', description: 'COMMENTS: resolve a thread, or reopen it with resolved false. Only people who can edit.',
    inputSchema: { type: 'object', required: ['comment'], properties: { comment: { description: 'its id, or its number' }, resolved: { type: 'boolean' } } }, op: (a) => ({ kind: 'verb', verb: 'resolveComment', args: { comment: a.comment, resolved: a.resolved } }) },
  { name: 'ask_agent_on_comment', description: 'COMMENTS: ask the in-app AI Agent to fix what a thread asks, inside its area, on the credits of the person signed in. note: what is still wrong, for another round. While an AI Agent job is paused because the credits ran out, refused with code no_credits, topUpUrl and the run to resume (see get_agent_run).',
    inputSchema: { type: 'object', required: ['comment'], properties: { comment: { description: 'its id, or its number' }, note: { type: 'string' } } }, op: (a) => ({ kind: 'verb', verb: 'askAgentOnComment', args: { comment: a.comment, note: a.note } }) },
  /* THE AI AGENT'S JOB (owner 11-13, out of credits mid-job): a job of the in-app AI Agent (a chat request, a Marks run, a
     comment it was asked to fix) PAUSES when the person's credits run out; read it, resume it after a top-up, or stop it
     (src/ai/agentRunVerbs.js AGENT_RUN_VERBS). A refusal is isError with the JSON: code, run, topUpUrl, need, balance, error. */
  { name: 'get_agent_run', description: 'AI AGENT JOB: the in-app AI Agent\'s job now: id, state (idle, running, paused, stopped, done). When the credits ran out mid-job it is PAUSED: reason credits, the step it stopped at, need (credits that step needs), balance, topUp {kind: pack | pro | team, url} and say (what to tell the person). What it made so far stays on the page.', compact: true,
    inputSchema: { type: 'object', properties: {} }, op: () => ({ kind: 'verb', verb: 'getAgentRun', args: {} }) },
  { name: 'resume_agent_run', description: 'AI AGENT JOB: go on with a job paused because the credits ran out, from the step it stopped at (that step is charged once: nothing of it was charged before). Refused with code no_credits (or team_cap), topUpUrl and the same run while the balance is still short: ask the person to top up at topUpUrl first, then call this again.', compact: true,
    inputSchema: { type: 'object', required: ['run'], properties: { run: { type: 'string', description: 'the id get_agent_run gave' } } }, op: (a) => ({ kind: 'verb', verb: 'resumeAgentRun', args: { run: a.run } }) },
  { name: 'stop_agent_run', description: 'AI AGENT JOB: end a job paused because the credits ran out (or one still running). What it made so far stays on the page; the chat says "Stopped: out of credits."', compact: true,
    inputSchema: { type: 'object', properties: { run: { type: 'string', description: 'the id get_agent_run gave' } } }, op: (a) => ({ kind: 'verb', verb: 'stopAgentRun', args: { run: a.run } }) },
  /* CREDITS (packs-free-1115, owner 11-14): the balance with each lot in spend order, and Buy a pack. Buying is the
     PERSON's: buy_credit_pack only opens the dialog on their page; they confirm in Paddle's checkout (src/ai/creditVerbs.js). */
  { name: 'get_credit_balance', description: 'CREDITS: the person\'s credits now: total, plan, and each lot in the order it is spent (monthly first, then credit packs, the one that expires soonest first) with what is left and its reset or expiry date. Pack credits work on every plan, Free included, and never add Pro features. buyUrl: where to buy a pack.', compact: true,
    inputSchema: { type: 'object', properties: {} }, op: () => ({ kind: 'verb', verb: 'getCreditBalance', args: {} }) },
  { name: 'buy_credit_pack', description: 'CREDITS: open "Buy credits" on the person\'s page with a pack picked (500, 1000 or 2100 credits). It NEVER pays: the person confirms the purchase in Paddle\'s secure checkout, then the credits arrive. Tell the person to finish it there. Pro is the better value for regular use.', compact: true,
    inputSchema: { type: 'object', properties: { credits: { type: 'number', description: '500, 1000 or 2100 (default 1000)' } } }, op: (a) => ({ kind: 'verb', verb: 'buyCreditPack', args: { credits: a.credits } }) },
  /* COLLAB A (owner 11-12): the people in this work right now, answered on the page (src/chrome/collabClient.js COLLAB_VERBS) */
  { name: 'get_people', description: 'COLLABORATION: who is in this work right now: for each person their number, name, mode (design, vector, pixel, motion), seat (edit, queue = waiting for an editor seat, view), whether they hold the edit lock (the tab that saves the cloud copy), the room state (live, reconnecting, full, off) and liveEditing (on: every editor\'s changes reach everyone as they are made; waiting: changes of this page not yet ordered by the room; old: this page must reload to edit). youCanEdit says whether changes you make are kept. Undo in a live work takes back only this page\'s own changes.',
    inputSchema: { type: 'object', properties: {} }, op: () => ({ kind: 'verb', verb: 'getPeople', args: {} }) },
  { name: 'add_mark', description: 'AGENT MARKS: place a mark yourself. rect or ellipse takes x, y, width, height; pen or sketch takes points [[x,y],...]. Scene coordinates. It looks the same as the person\'s and carries your name on its second line.',
    inputSchema: { type: 'object', required: ['shape'], properties: { shape: { type: 'string', enum: ['rect', 'ellipse', 'pen', 'sketch'] }, x: { type: 'number' }, y: { type: 'number' }, width: { type: 'number' }, height: { type: 'number' }, points: { type: 'array' }, note: { type: 'string' }, intent: { type: 'string', enum: ['create', 'edit'] }, tool: { type: 'string' }, style: MARK_STYLE, page: { type: 'string' } } }, op: (a) => ({ kind: 'verb', verb: 'addMark', args: a }) },
  { name: 'update_mark', description: 'AGENT MARKS: change a mark\'s note, tool, style, intent, or which objects it may change (targets: {id: true|false}).',
    inputSchema: { type: 'object', required: ['mark'], properties: { mark: {}, note: { type: 'string' }, tool: { type: 'string' }, style: MARK_STYLE, intent: { type: 'string', enum: ['create', 'edit'] }, targets: { type: 'object' } } }, op: (a) => ({ kind: 'verb', verb: 'updateMark', args: a }) },
  { name: 'remove_mark', description: 'AGENT MARKS: delete one mark. It never touched the document.',
    inputSchema: { type: 'object', required: ['mark'], properties: { mark: {} } }, op: (a) => ({ kind: 'verb', verb: 'removeMark', args: { mark: a.mark } }) },
  { name: 'reorder_marks', description: 'AGENT MARKS: set the order. order lists every mark, by id or number, first to last. The numbers change with it.',
    inputSchema: { type: 'object', required: ['order'], properties: { order: { type: 'array' } } }, op: (a) => ({ kind: 'verb', verb: 'reorderMarks', args: { order: a.order } }) },
  { name: 'undo_mark', description: 'AGENT MARKS: take back one mark\'s work as one new undo step. Refused, naming the mark, when a later mark touched the same object.',
    inputSchema: { type: 'object', required: ['mark'], properties: { mark: {} } }, op: (a) => ({ kind: 'verb', verb: 'undoMark', args: { mark: a.mark } }) },
  { name: 'finish_marks', description: 'AGENT MARKS: the job is finished. The art stays; the marks clear unless the person turned that off.',
    inputSchema: { type: 'object', properties: {} }, op: () => ({ kind: 'verb', verb: 'finishMarks', args: {} }) },
  /* THE MODEL PICKER (owner 11-23, docs/handoff/model-picker-1123; src/ai/mediaVerbs.js MEDIA_VERBS): one tool per Media mode, the same
     doors as Generate's Media column. Answered only while the page's RZ_FLAGS.modelPicker is on (otherwise the page says unknown_verb). */
  ...[
    ['list_media_models', 'listMediaModels', 'MODELS a person can pick (Picture, Video, Audio, and the AI Agent\'s text models): per kind and mode, name, maker, speed and quality 1-4, strengths, options, "from" price in credits, Recommended, the saved choice.', { kind: { type: 'string', enum: ['picture', 'video', 'audio', 'text'] }, mode: { type: 'string' } }, []],
    ['estimate_media', 'estimateMedia', 'THE PRICE of one run in credits from the server\'s credit function (what the Generate button shows). Nothing is held.', { kind: { type: 'string', enum: ['picture', 'video', 'audio'] }, mode: { type: 'string' }, model: { type: 'string' }, settings: { type: 'object' } }, ['kind', 'mode']],
    ['set_media_model', 'setMediaModel', 'SAVE the person\'s own model for a kind and mode (remembered per kind and mode, like their pick in the column).', { kind: { type: 'string' }, mode: { type: 'string' }, model: { type: 'string' } }, ['kind', 'mode', 'model']],
    ['generate_picture', 'generatePicture', 'TEXT TO IMAGE with the chosen or Recommended picture model. n 1|2|4, quality (the model\'s levels), aspect. maxCredits REQUIRED (refused before anything is held when over). Saved to Assets; place true puts the first picture on the page.', { prompt: { type: 'string' }, n: { type: 'number' }, quality: { type: 'string' }, aspect: { type: 'string' }, model: { type: 'string' }, maxCredits: { type: 'number' }, place: { type: 'boolean' }, clientId: { type: 'string' }, folderId: { type: 'string' } }, ['prompt', 'maxCredits']],
    ['picture_from_picture', 'pictureFromPicture', 'IMAGE TO IMAGE: new pictures from a prompt and reference pictures (refs: Assets ids or data URLs), with a model that takes references. maxCredits REQUIRED.', { prompt: { type: 'string' }, refs: { type: 'array', items: { type: 'string' } }, n: { type: 'number' }, quality: { type: 'string' }, aspect: { type: 'string' }, model: { type: 'string' }, maxCredits: { type: 'number' }, place: { type: 'boolean' }, clientId: { type: 'string' }, folderId: { type: 'string' } }, ['prompt', 'refs', 'maxCredits']],
    ['edit_picture', 'editPicture', 'EDIT A PICTURE from a prompt (refs: the picture). maxCredits REQUIRED.', { prompt: { type: 'string' }, refs: { type: 'array', items: { type: 'string' } }, n: { type: 'number' }, quality: { type: 'string' }, aspect: { type: 'string' }, model: { type: 'string' }, maxCredits: { type: 'number' }, place: { type: 'boolean' }, clientId: { type: 'string' }, folderId: { type: 'string' } }, ['prompt', 'refs', 'maxCredits']],
    ['upscale_picture', 'upscalePicture', 'UPSCALE a picture in Assets 2x or 4x ON THE DEVICE (a smooth resize: bigger, no new detail). 0 credits, saved beside it in Assets.', { id: { type: 'string' }, scale: { type: 'number', enum: [2, 4] } }, ['id']],
    ['remove_picture_background', 'removePictureBackground', 'REMOVE THE BACKGROUND of a picture in Assets ON THE DEVICE. 0 credits, saved beside it in Assets.', { id: { type: 'string' } }, ['id']],
    ['generate_video', 'generateVideo', 'TEXT TO VIDEO: a clip. seconds, resolution, aspect, sound (the model\'s options; list_media_models). maxCredits REQUIRED. Saved to Assets (Clips).', { prompt: { type: 'string' }, seconds: { type: 'number' }, resolution: { type: 'string' }, aspect: { type: 'string' }, sound: { type: 'boolean' }, model: { type: 'string' }, maxCredits: { type: 'number' }, clientId: { type: 'string' }, folderId: { type: 'string' } }, ['prompt', 'maxCredits']],
    ['video_from_picture', 'videoFromPicture', 'IMAGE TO VIDEO: a clip from a start frame (frames: [start] or [start, end]; Assets ids or data URLs). maxCredits REQUIRED.', { prompt: { type: 'string' }, frames: { type: 'array', items: { type: 'string' } }, seconds: { type: 'number' }, resolution: { type: 'string' }, aspect: { type: 'string' }, sound: { type: 'boolean' }, model: { type: 'string' }, maxCredits: { type: 'number' }, clientId: { type: 'string' }, folderId: { type: 'string' } }, ['prompt', 'frames', 'maxCredits']],
    ['extend_video', 'extendVideo', 'EXTEND a clip in Assets (clip = its id) with a model that extends. maxCredits REQUIRED.', { clip: { type: 'string' }, prompt: { type: 'string' }, seconds: { type: 'number' }, resolution: { type: 'string' }, model: { type: 'string' }, maxCredits: { type: 'number' }, clientId: { type: 'string' }, folderId: { type: 'string' } }, ['clip', 'prompt', 'maxCredits']],
    ['edit_video', 'editVideo', 'VIDEO EDIT: a clip in Assets (clip = its id; one made in Generate) changed by words (prompt = what to change); as long as the old clip, priced by its length. maxCredits REQUIRED. Saved to Assets (Clips).', { clip: { type: 'string' }, prompt: { type: 'string' }, model: { type: 'string' }, maxCredits: { type: 'number' }, clientId: { type: 'string' }, folderId: { type: 'string' } }, ['clip', 'prompt', 'maxCredits']],
    ['upscale_video', 'upscaleVideo', 'VIDEO UPSCALE: a clip in Assets (clip = its id; one made in Generate) made 2x or 3x bigger, style precise or creative; priced by its length and size. maxCredits REQUIRED. Saved to Assets (Clips).', { clip: { type: 'string' }, factor: { type: 'number', enum: [2, 3] }, style: { type: 'string', enum: ['precise', 'creative'] }, prompt: { type: 'string' }, model: { type: 'string' }, maxCredits: { type: 'number' }, clientId: { type: 'string' }, folderId: { type: 'string' } }, ['clip', 'maxCredits']],
    ['generate_music', 'generateMusic', 'MUSIC: a track from a prompt. maxCredits REQUIRED. Saved to Assets (Sounds).', { prompt: { type: 'string' }, model: { type: 'string' }, maxCredits: { type: 'number' }, clientId: { type: 'string' }, folderId: { type: 'string' } }, ['prompt', 'maxCredits']],
    ['generate_voice_over', 'generateVoiceOver', 'VOICE-OVER: text spoken (up to 5,000 characters) in a voice the model offers; prompt = how it should sound. maxCredits REQUIRED. Saved to Assets (Sounds).', { text: { type: 'string' }, voice: { type: 'string' }, format: { type: 'string', enum: ['wav', 'mp3'] }, prompt: { type: 'string' }, model: { type: 'string' }, maxCredits: { type: 'number' }, clientId: { type: 'string' }, folderId: { type: 'string' } }, ['text', 'maxCredits']],
    ['get_media_job', 'getMediaJob', 'ONE RUN by id: status (running, stored, fetch_failed, refunded), credits charged, its files in Assets.', { id: { type: 'string' } }, ['id']],
    ['retry_media_job', 'retryMediaJob', 'A FINISHED run whose file did not arrive (fetch_failed): bring it in again, free.', { id: { type: 'string' } }, ['id']],
    ['picture_variations', 'pictureVariations', 'Variations: new takes on ONE picture (Assets id or data URL), same subject and style, small changes; words optional. maxCredits required.', { picture: { type: 'string' }, prompt: { type: 'string' }, n: { type: 'number' }, model: { type: 'string' }, maxCredits: { type: 'number' }, clientId: { type: 'string' }, folderId: { type: 'string' } }, ['picture', 'maxCredits']],
    ['expand_picture', 'expandPicture', 'Expand: ONE picture (Assets id or data URL) in the middle of a new shape (16:9, 9:16, 4:5, 1:1, 3:2), the model fills the border; padding done on the device; words optional. maxCredits required.', { picture: { type: 'string' }, shape: { type: 'string', enum: ['16:9', '9:16', '4:5', '1:1', '3:2'] }, prompt: { type: 'string' }, model: { type: 'string' }, maxCredits: { type: 'number' }, clientId: { type: 'string' }, folderId: { type: 'string' } }, ['picture', 'maxCredits']],
    ['propose_generate_step', 'proposeGenerateStep', 'Ask the person first: a step card on their page (what it makes, the prompt, the model, the price) with Skip and Generate; waits for their press. Generated = charged the price, files in Assets; skipped = nothing charged. Under the person\'s own "Don\'t ask again under N credits" it runs without waiting (the server checks that limit and a daily cap). Over maxCredits = refused before the card.',
      { kind: { type: 'string', enum: ['picture', 'video', 'audio'] }, mode: { type: 'string' }, prompt: { type: 'string' }, model: { type: 'string' }, settings: { type: 'object' }, maxCredits: { type: 'number' }, folderId: { type: 'string' } }, ['kind', 'mode', 'prompt', 'maxCredits']],
  ].map(([name, verb, description, props, req]) => ({ name, mp: true, description: description + ' A run that makes no file costs nothing; a finished run is not refunded.', timeoutMs: 600000,
    inputSchema: { type: 'object', required: req, properties: props }, op: (a) => ({ kind: 'verb', verb, args: a || {} }) })),
];
/* THE APP ON SCREEN (12-16, the floor plan app /floorplan/ on MCP Live): the page says which app it is (cc-bridge.js answers the
   'app' op) and the list follows it. On the floor plan the editor's drawing tools are hidden (the plan is drawn with the fp verbs
   through run_verb and build, and checked with check_plan); on another app check_plan is hidden. A call to a hidden tool is
   refused with words that say what to use there. No page connected, or a page from before the 'app' op: every tool, as before. */
const ED_ONLY = new Set(['draw', 'run_command', 'cutout', 'check_design', 'search_assets', 'preview_assets', 'place_asset', 'list_styles', 'make_pictures',
  'place_creation', 'list_make_kinds', 'make_in_chat', 'apply_recipe', 'vectorize_picture', 'finalize_drafts', 'generate_icons', 'generate_logo',
  'generate_stickers', 'generate_illustrations', 'generate_backgrounds', 'generate_frames', 'generate_brand_kit']);
const FP_ONLY = new Set(['check_plan']);
/* (12-16, MCP Cloud on the floor plan: these sit INSIDE the TOOLS block that cloud/mcp-cloud/scripts/gen-tools.mjs copies, so the
   cloud filters its list with the same code, not a copy kept by hand) */
/* why a tool is not in this app's list, or '' when it is */
function offApp(t, app) {
  if (!app) return '';
  if (app === 'floorplan' && ED_ONLY.has(t.name)) return t.name + ' is the editor\'s tool and is not in the floor plan app (/floorplan/). There the plan is drawn in millimetres with the fp verbs: run_verb fpWallAdd, fpOpeningAdd, fpRoomSet, fpFurnitureAdd (or send them all with build), read with run_verb fpState, checked with check_plan. get_catalog {query: "fp"} lists every fp verb.';
  if (app !== 'floorplan' && FP_ONLY.has(t.name)) return t.name + ' is the floor plan app\'s check (/floorplan/). This page is the ' + app + '; use check_design here.';
  return '';
}
const TOOL_BY_NAME = Object.fromEntries(TOOLS.map((t) => [t.name, t]));

/* MODEL PICKER ROUND 2 (reviewer 11-23): the `mp` tools are LISTED only while the connected page has RZ_FLAGS.modelPicker on.
   This process cannot read the site's switch, so it asks the page: listMediaModels answers ok only with the switch on (the
   page's mediaVerbs.isMediaVerb). No page connected, or no answer = off (never a tool the page would refuse). Asked again when
   the page connects and when a listing is older than MP_TTL; a change is announced with notifications/tools/list_changed. */
let mpState = { on: false, at: 0 };
const MP_TTL = 30000;
async function mpAsk() {
  if (!sseClient || !TOKEN) { mpState = { on: false, at: Date.now() }; return false; }
  const r = await sendOp({ kind: 'verb', verb: 'listMediaModels', args: { kind: 'picture' }, quiet: true }, 8000, TOKEN).catch(() => null);
  const on = !!(r && r.result && r.result.ok === true && r.result.verb === 'listMediaModels');
  mpState = { on, at: Date.now() };
  return on;
}
async function mpNow() { if (Date.now() - mpState.at > MP_TTL || (sseClient && !mpState.at)) await mpAsk(); return mpState.on; }
let mpListed = null;      // what the last tools/list showed (null = nothing listed yet)
function mpWatchBridge() {
  /* the page just connected: ask once it has settled, and tell the client when the list changed */
  setTimeout(async () => {
    const was = appListed;
    /* (both questions at once: a page from before the app op never answers it, and the media switch must not wait for that) */
    appAsk().then(() => { if (was != null && appKey() !== was) { send({ jsonrpc: '2.0', method: 'notifications/tools/list_changed' }); log('tools for the ' + (appState.app || 'unknown') + ' app'); } }).catch(() => {});
    await mpAsk();
    if (mpListed != null && mpState.on !== mpListed) { send({ jsonrpc: '2.0', method: 'notifications/tools/list_changed' }); log('media tools ' + (mpState.on ? 'shown' : 'hidden') + ' (the page model picker switch)'); }
  }, 1500);
}

let appState = { app: null, at: 0 }, appListed = null;   // appListed: the app the last tools/list was for ('any' = no app known)
async function appAsk() {
  if (!sseClient || !TOKEN) { appState = { app: null, at: Date.now() }; return null; }
  const r = await sendOp({ kind: 'app', quiet: true }, 6000, TOKEN).catch(() => null);
  appState = { app: r && typeof r.app === 'string' && r.app ? r.app : null, at: Date.now() };
  return appState.app;
}
async function appNow() { if (sseClient && !appState.at) await appAsk(); return appState.app; }
const appKey = () => appState.app || 'any';
/* ── MCP JSON-RPC over stdio (newline-delimited) ────────────────────────────*/
function send(msg) { process.stdout.write(JSON.stringify(msg) + '\n'); }
function reply(id, result) { send({ jsonrpc: '2.0', id, result }); }
function replyErr(id, code, message) { send({ jsonrpc: '2.0', id, error: { code, message } }); }

async function handle(msg) {
  const { id, method, params } = msg;
  if (method === 'initialize') {
    const ci = (params && params.clientInfo) || null;
    if (ci && typeof ci.name === 'string') clientInfo = { name: ci.name.replace(/[^\w .:/()+-]/g, '').slice(0, 40), ...(typeof ci.version === 'string' ? { version: ci.version.replace(/[^\w .+-]/g, '').slice(0, 20) } : {}) };
    reply(id, { protocolVersion: '2024-11-05', capabilities: { tools: { listChanged: true } }, serverInfo: { name: 'rayzia', version: SERVER_VERSION } });
  } else if (method === 'notifications/initialized' || (method || '').startsWith('notifications/')) {
    /* no response to notifications */
  } else if (method === 'ping') {
    reply(id, {});
  } else if (method === 'tools/list') {
    const mp = await mpNow(); mpListed = mp;
    const app = await appNow(); appListed = appKey();
    reply(id, { tools: TOOLS.filter((t) => (!t.mp || mp) && !offApp(t, app)).map(({ name, description, inputSchema }) => ({ name, description, inputSchema })) });
  } else if (method === 'tools/call') {
    const t = TOOL_BY_NAME[(params || {}).name];
    if (!t || (t.mp && !(await mpNow()))) { replyErr(id, -32602, 'unknown tool ' + (params || {}).name); return; }
    { const why = offApp(t, await appNow()); if (why) { reply(id, { content: [{ type: 'text', text: JSON.stringify({ ok: false, code: 'not-in-this-app', app: appState.app, error: why }) }], isError: true }); return; } }
    if (t.local) {   // server-local tool (wait_for_prompt) — no bridge round-trip
      const r = await t.local(params.arguments || {});
      reply(id, { content: [{ type: 'text', text: JSON.stringify(r, null, 2) }], isError: false });
      return;
    }
    // the stdio client is the agent that started this process; AI_MCP_TOKEN in ITS config is the credential it presents
    const result = await sendOp(t.op(params.arguments || {}), t.timeoutMs, TOKEN);
    if (t.method) {   // the design method: its pictures as image blocks, then its answer (a task, the finished job)
      const body = (result && result.result) || result || {};
      const failed = !!body.error;
      const { image, images, ...rest } = body;
      const pics = failed ? [] : [image, ...(Array.isArray(images) ? images : [])].filter((x) => typeof x === 'string' && x).slice(0, 13);
      const mime = (b) => (/^\/9j\//.test(b) ? 'image/jpeg' : /^UklGR/.test(b) ? 'image/webp' : 'image/png');
      reply(id, { content: [...pics.map((data) => ({ type: 'image', data, mimeType: mime(data) })), { type: 'text', text: JSON.stringify(rest) }], isError: failed });
      return;
    }
    if (t.compact) {   // the stock tools: the verb's own answer, one line; an image block when it carries a picture
      const body = (result && result.result) || result || {};
      const failed = !!(body.error || body.ok === false);
      const { image, ...rest } = body;
      const content = (!failed && image) ? [{ type: 'image', data: image, mimeType: 'image/png' }] : [];
      content.push({ type: 'text', text: JSON.stringify(rest) });
      reply(id, { content, isError: failed });
      return;
    }
    const isErr = !!(result && result.error);
    if (!isErr && result && result.image) {   // get_render → real MCP image block (base64 PNG)
      reply(id, { content: [{ type: 'image', data: result.image, mimeType: 'image/png' }, { type: 'text', text: 'rendered ' + result.w + 'x' + result.h }], isError: false });
      return;
    }
    reply(id, { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }], isError: isErr });
  } else {
    replyErr(id, -32601, 'method not found: ' + method);
  }
}

let buf = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (chunk) => {
  buf += chunk;
  let nl;
  while ((nl = buf.indexOf('\n')) >= 0) {
    const line = buf.slice(0, nl).trim(); buf = buf.slice(nl + 1);
    if (!line) continue;
    let msg; try { msg = JSON.parse(line); } catch { log('bad json-rpc line'); continue; }
    Promise.resolve(handle(msg)).catch((e) => { if (msg && msg.id != null) replyErr(msg.id, -32000, String(e && e.message || e)); });
  }
});
// When Claude Code spawns us as an stdio MCP server, stdin closing means "shut down". But when
// run STANDALONE (backgrounded for the /run drive hatch), stdin is already closed — don't die.
if (!process.env.AI_MCP_STANDALONE) process.stdin.on('end', () => process.exit(0));
log('MCP stdio server ready (' + TOOLS.length + ' tools). Waiting for a client + a browser bridge.');
