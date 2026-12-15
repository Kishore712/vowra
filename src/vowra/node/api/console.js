// Vowra console: owner UI for one node. No framework, no external code.
"use strict";
const $ = (s, el = document) => el.querySelector(s);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
let S = { csrf: null, account: null, strong: false, tab: "contacts" };

function toast(msg) { const t = $("#toast"); t.textContent = msg; t.style.display = "block"; clearTimeout(t._h); t._h = setTimeout(() => (t.style.display = "none"), 4000); }

async function api(method, path, body) {
  const headers = { "content-type": "application/json" };
  if (S.csrf) headers["x-csrf-token"] = S.csrf;
  const r = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), credentials: "same-origin" });
  const data = await r.json().catch(() => ({}));
  if (!r.ok) { const e = new Error(data?.error?.message || r.statusText); e.code = data?.error?.code; throw e; }
  return data;
}

// --- WebAuthn helpers -------------------------------------------------------
const b64uToBuf = (s) => { s = s.replace(/-/g, "+").replace(/_/g, "/"); while (s.length % 4) s += "="; return Uint8Array.from(atob(s), (c) => c.charCodeAt(0)).buffer; };
const bufToB64u = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
function creationOptions(o) {
  o.challenge = b64uToBuf(o.challenge); o.user.id = b64uToBuf(o.user.id);
  (o.excludeCredentials || []).forEach((c) => (c.id = b64uToBuf(c.id)));
  return { publicKey: o };
}
function requestOptions(o) { o.challenge = b64uToBuf(o.challenge); (o.allowCredentials || []).forEach((c) => (c.id = b64uToBuf(c.id))); return { publicKey: o }; }
function credToJSON(c) {
  const r = c.response, out = { id: c.id, rawId: bufToB64u(c.rawId), type: c.type, clientExtensionResults: c.getClientExtensionResults(), response: {} };
  for (const k of ["clientDataJSON", "attestationObject", "authenticatorData", "signature", "userHandle"]) if (r[k]) out.response[k] = bufToB64u(r[k]);
  if (r.getTransports) out.response.transports = r.getTransports();
  if (c.authenticatorAttachment) out.authenticatorAttachment = c.authenticatorAttachment;
  return out;
}
async function passkeyCreate(optionsPath, body) {
  const opts = await api("POST", optionsPath, body);
  return credToJSON(await navigator.credentials.create(creationOptions(opts)));
}
async function passkeyGet(optionsPath) {
  const opts = await api("POST", optionsPath, {});
  return credToJSON(await navigator.credentials.get(requestOptions(opts)));
}
async function stepUp() {
  const credential = await passkeyGet("/console/api/stepup/options");
  await api("POST", "/console/api/stepup/verify", { credential });
  S.strong = true;
}

// --- boot --------------------------------------------------------------------
async function boot() {
  const s = await api("GET", "/console/api/session");
  const next = new URLSearchParams(location.search).get("next");
  if (s.signed_in) {
    if (next && next.startsWith("/oauth/authorize")) { location.href = next; return; }
    S = { ...S, csrf: s.csrf, account: s.account, strong: s.strong };
    $("#who").textContent = `${s.account.display_name}${s.account.handle ? " · @" + s.account.handle : ""}`;
    $("#logout").classList.remove("hidden");
    renderNav(); show(S.tab);
  } else renderWelcome(s.signup, next);
}

function renderWelcome(signup, next) {
  $("#main").innerHTML = `
  <div class="card"><h2>Sign in</h2><p>Use the passkey you created for this node.</p><button id="login">Sign in with a passkey</button></div>
  ${signup === "open" ? `<div class="card"><h2>Create an account</h2>
    <label>Your name (shown to your contacts)<input id="name" maxlength="80" placeholder="Alice"></label>
    <label>Handle (optional; lets people find you as @handle)<input id="handle" maxlength="32" placeholder="alice"></label>
    <button id="signup">Create account with a passkey</button>
    <p class="muted">Your keys are created inside this node and never leave it. Messages to your contacts are end-to-end encrypted; the relay only sees ciphertext.</p></div>` : `<p class="muted">Sign-up is closed on this node.</p>`}`;
  $("#login").onclick = async () => {
    try { const credential = await passkeyGet("/console/api/login/options"); await api("POST", "/console/api/login/verify", { credential }); after(next); }
    catch (e) { toast(e.message); }
  };
  const su = $("#signup");
  if (su) su.onclick = async () => {
    try {
      const credential = await passkeyCreate("/console/api/signup/options", { display_name: $("#name").value });
      await api("POST", "/console/api/signup/verify", { credential, handle: $("#handle").value || null }); after(next);
    } catch (e) { toast(e.message); }
  };
}
function after(next) { if (next && next.startsWith("/oauth/authorize")) location.href = next; else location.reload(); }

const TABS = [["contacts", "Contacts"], ["approvals", "Approvals"], ["agents", "Agents"], ["rules", "Rules"], ["activity", "Activity"], ["settings", "Settings"]];
function renderNav() {
  const nav = $("#nav"); nav.classList.remove("hidden");
  nav.innerHTML = TABS.map(([k, v]) => `<button data-tab="${k}" class="${S.tab === k ? "on" : ""}">${v}</button>`).join("");
  nav.querySelectorAll("button").forEach((b) => (b.onclick = () => { S.tab = b.dataset.tab; renderNav(); show(S.tab); }));
}
async function show(tab) {
  try { await ({ contacts, approvals, agents, rules, activity, settings }[tab])(); } catch (e) { $("#main").innerHTML = `<p>${esc(e.message)}</p>`; }
}

// --- contacts ------------------------------------------------------------------
let presets = null;
async function contacts() {
  presets = presets || (await api("GET", "/v1/owner/presets"));
  const list = await api("GET", "/v1/owner/contacts");
  const presetOpts = (sel) => Object.entries(presets).map(([k, v]) => `<option value="${k}" ${k === sel ? "selected" : ""}>${esc(v.title)}</option>`).join("");
  $("#main").innerHTML = `
  <div class="card"><h3>Invite someone</h3><div class="row">
    <select id="ipreset" class="grow">${presetOpts(S.account.settings.default_preset)}</select><button id="mkinv">Create invite link</button></div>
    <div id="invout"></div></div>
  <div class="card"><h3>Connect</h3><div class="row"><input id="link" class="grow" placeholder="Paste an invite link, or @handle"><button id="conn">Connect</button></div></div>
  <div id="list">${list.length ? "" : `<p class="muted">No contacts yet.</p>`}</div>`;
  $("#mkinv").onclick = async () => {
    const r = await api("POST", "/v1/owner/invites", { preset: $("#ipreset").value }).catch((e) => toast(e.message));
    if (r) $("#invout").innerHTML = `<p>Share this link (works once, until ${esc(r.expires.slice(0, 10))}):</p><code>${esc(r.link)}</code>`;
  };
  $("#conn").onclick = async () => {
    const v = $("#link").value.trim(); if (!v) return;
    const body = v.startsWith("@") || !v.includes("#") ? { handle: v.replace(/^@/, "") } : { link: v };
    try { await api("POST", "/v1/owner/connect", body); toast("Request sent"); contacts(); } catch (e) { toast(e.message); }
  };
  const el = $("#list");
  for (const c of list) {
    const d = document.createElement("div"); d.className = "card";
    d.innerHTML = `<div class="row"><b class="grow">${esc(c.name)}</b>${c.handle ? `<span class="muted">@${esc(c.handle)}</span>` : ""}
      <span class="pill state-${esc(c.state)}">${esc(c.state.replace("_", " "))}</span></div>
      ${c.note ? `<p class="muted">Note: ${esc(c.note)}</p>` : ""}
      ${c.safety_code ? `<p class="muted">Safety code: <code>${esc(c.safety_code)}</code> — compare with them to be sure no one is in between.</p>` : ""}
      <div class="row">
        ${c.state === "requested_in" ? `<select data-a="preset-accept">${presetOpts(c.preset)}</select><button data-a="accept">Accept</button><button class="ghost" data-a="decline">Decline</button>` : ""}
        ${["active", "paused"].includes(c.state) ? `<label class="row">Rules <select data-a="preset">${presetOpts(c.preset)}</select></label>
          ${c.state === "active" ? `<button class="ghost" data-a="pause">Pause</button>` : `<button class="ghost" data-a="resume">Resume</button>`}
          <button class="ghost" data-a="timeline">Timeline</button><button class="ghost" data-a="end">End</button><button class="bad" data-a="block">Block</button>` : ""}
      </div><p class="muted">${esc(c.my_rules_summary || "")}</p><div data-a="tl"></div>`;
    const act = (a) => d.querySelector(`[data-a="${a}"]`);
    const run = async (f) => { try { await f(); contacts(); } catch (e) { toast(e.message); } };
    if (act("accept")) act("accept").onclick = () => run(() => api("POST", `/v1/owner/contacts/${c.contact_id}/accept`, { preset: act("preset-accept").value }));
    if (act("decline")) act("decline").onclick = () => run(() => api("POST", `/v1/owner/contacts/${c.contact_id}/decline`, {}));
    for (const a of ["pause", "resume", "end", "block"]) if (act(a)) act(a).onclick = () => (a === "pause" || a === "resume" || confirm(`${a} ${c.name}?`)) && run(() => api("POST", `/v1/owner/contacts/${c.contact_id}/${a}`, {}));
    if (act("preset")) act("preset").onchange = () => run(() => api("PUT", `/v1/owner/contacts/${c.contact_id}/preset`, { preset: act("preset").value }));
    if (act("timeline")) act("timeline").onclick = async () => {
      const tl = await api("GET", `/v1/owner/contacts/${c.contact_id}/timeline`);
      act("tl").innerHTML = tl.filter((t) => ["message", "task", "task_update"].includes(t.type)).map((t) => `<div class="msg ${t.direction}">
        <div class="muted">${t.direction === "out" ? "→ you" : "← them"} · ${esc(t.type)}${t.wire_state ? " (" + esc(t.wire_state) + ")" : ""} · ${esc(t.state)}${t.task_state ? " · task " + esc(t.task_state) : ""} · ${esc(t.agent || "")} · ${esc(t.created.slice(0, 16).replace("T", " "))}</div>
        ${partsHtml(t.parts)}${t.result ? `<div class="muted">Result:</div>${partsHtml(t.result)}` : ""}</div>`).join("") || `<p class="muted">Nothing yet.</p>`;
    };
    el.appendChild(d);
  }
}
function partsHtml(parts) { return (parts || []).map((p) => (p.type === "text" ? `<div>${esc(p.text)}</div>` : `<pre>${esc(JSON.stringify(p.data, null, 1))}</pre>`)).join(""); }

// --- approvals ----------------------------------------------------------------
async function approvals() {
  const list = await api("GET", "/v1/owner/approvals");
  $("#main").innerHTML = list.length ? "" : `<p class="muted">Nothing is waiting for you.</p>`;
  for (const a of list) {
    const d = document.createElement("div"); d.className = "card";
    d.innerHTML = `<b>${esc(a.summary)}</b> ${a.strong ? `<span class="pill">needs passkey</span>` : ""}
      ${a.content ? `<div class="msg">${partsHtml(a.content.parts)}</div>` : ""}
      ${a.kind === "receive" ? `<p class="muted">This was written by another person's agent. Approving lets your agents see it.</p>` : ""}
      <p class="muted">Why: ${esc((a.reasons || []).map((r) => r.note || r.rule).join("; "))}</p>
      <div class="row"><button data-a="ok">Approve</button><button class="ghost" data-a="no">Decline</button></div>`;
    d.querySelector('[data-a="ok"]').onclick = async () => {
      try { if (a.strong && !S.strong) await stepUp(); await api("POST", `/v1/owner/approvals/${a.id}/approve`, {}); toast("Approved"); approvals(); }
      catch (e) { if (e.code === "step_up") { try { await stepUp(); await api("POST", `/v1/owner/approvals/${a.id}/approve`, {}); approvals(); } catch (e2) { toast(e2.message); } } else toast(e.message); }
    };
    d.querySelector('[data-a="no"]').onclick = async () => { try { await api("POST", `/v1/owner/approvals/${a.id}/decline`, {}); approvals(); } catch (e) { toast(e.message); } };
    $("#main").appendChild(d);
  }
}

// --- agents --------------------------------------------------------------------
async function agents() {
  const list = await api("GET", "/v1/owner/agents");
  $("#main").innerHTML = `<div class="card"><h3>Connect an assistant</h3>
    <p>In Claude, Muse or another MCP client, add a custom connector with this URL and sign in when asked:</p><code>${esc(S.account.mcp_url)}</code>
    <p class="muted">For clients without sign-in support, create a token instead:</p>
    <div class="row"><input id="tlabel" class="grow" placeholder="Agent name, e.g. Home server"><button id="mktoken">Create token</button></div><div id="tout"></div></div>
    <div id="alist"></div>`;
  $("#mktoken").onclick = async () => {
    const r = await api("POST", "/v1/owner/agents/tokens", { label: $("#tlabel").value || "Agent" }).catch((e) => toast(e.message));
    if (r) { $("#tout").innerHTML = `<p>Token (shown once): <code>${esc(r.token)}</code></p><p class="muted">Use it as <code>Authorization: Bearer …</code> for ${esc(r.mcp_url)}</p>`; agentsList(); }
  };
  agentsList(list);
}
async function agentsList(list) {
  list = list || (await api("GET", "/v1/owner/agents"));
  $("#alist").innerHTML = "";
  for (const a of list) {
    const d = document.createElement("div"); d.className = "card";
    d.innerHTML = `<div class="row"><b class="grow">${esc(a.label)}</b><span class="pill">${esc(a.kind)}</span><span class="pill">${esc(a.status)}</span></div>
      <p class="muted">Last seen: ${esc(a.last_seen ? a.last_seen.slice(0, 16).replace("T", " ") : "never")}</p>
      ${a.status !== "revoked" ? `<div class="row"><label><input type="checkbox" data-a="send" ${a.settings.can_send ? "checked" : ""} style="width:auto"> may send</label>
      <label><input type="checkbox" data-a="respond" ${a.settings.can_respond ? "checked" : ""} style="width:auto"> may reply</label>
      <button class="ghost" data-a="pause">${a.status === "paused" ? "Resume" : "Pause"}</button><button class="bad" data-a="revoke">Revoke</button></div>` : ""}`;
    const q = (x) => d.querySelector(`[data-a="${x}"]`);
    const upd = (b) => api("PATCH", `/v1/owner/agents/${a.id}`, b).then(() => agentsList()).catch((e) => toast(e.message));
    if (q("send")) {
      q("send").onchange = () => upd({ can_send: q("send").checked });
      q("respond").onchange = () => upd({ can_respond: q("respond").checked });
      q("pause").onclick = () => upd({ status: a.status === "paused" ? "active" : "paused" });
      q("revoke").onclick = () => confirm(`Revoke ${a.label}? It stops working immediately.`) && api("POST", `/v1/owner/agents/${a.id}/revoke`, {}).then(() => agentsList());
    }
    $("#alist").appendChild(d);
  }
}

// --- rules ---------------------------------------------------------------------
async function rules() {
  const list = await api("GET", "/v1/owner/rules");
  $("#main").innerHTML = `<div class="card"><h3>Your rules</h3><p class="muted">Rules add to each contact's preset. Deny always wins; otherwise the strictest hold wins.</p>
    <div id="rl">${list.length ? "" : `<p class="muted">No custom rules.</p>`}</div></div>
    <div class="card"><h3>Add a rule</h3><textarea id="rj" rows="6">{"level": "account", "hooks": ["send"], "capabilities": ["payment.*"], "effect": "hold_strong", "note": "payments need my passkey"}</textarea>
    <p class="muted">Levels: account, agent (agent_id), relationship (relationship_id), conversation (conversation_id), capability. Hooks: send, receive, present, respond, relationship. Effects: allow, hold, hold_strong, deny. Optional: kinds, capabilities, hours {from,to,days,tz,outside}, until, max_chars, limit {max, per}.</p>
    <button id="addr">Add rule</button></div>`;
  for (const r of list) {
    const d = document.createElement("div"); d.className = "row";
    d.innerHTML = `<span class="grow">${esc(r.description)} <span class="muted">(${esc(r.level)})</span></span><button class="ghost">Delete</button>`;
    d.querySelector("button").onclick = () => api("DELETE", `/v1/owner/rules/${r.id}`).then(rules).catch((e) => toast(e.message));
    $("#rl").appendChild(d);
  }
  $("#addr").onclick = async () => { try { await api("POST", "/v1/owner/rules", JSON.parse($("#rj").value)); rules(); } catch (e) { toast(e.message); } };
}

// --- activity ------------------------------------------------------------------
async function activity() {
  const [ev, ver] = await Promise.all([api("GET", "/v1/owner/events?limit=200"), api("GET", "/v1/owner/events/verify")]);
  $("#main").innerHTML = `<div class="card"><b>Audit log</b>: ${ver.valid ? `<span class="state-active">intact</span> (${ver.checked} records, hash-chained)` : `<span class="state-ended">BROKEN</span>`}</div>
    <div class="card">${ev.map((e) => `<div class="row"><span class="muted">${esc(e.at.slice(0, 19).replace("T", " "))}</span><span class="grow">${esc(e.type)}</span><span class="muted">${esc(JSON.stringify(e.data).slice(0, 120))}</span></div>`).join("")}</div>`;
}

// --- settings ------------------------------------------------------------------
async function settings() {
  const a = await api("GET", "/v1/owner/me"); S.account = a;
  $("#main").innerHTML = `<div class="card"><h3>Profile</h3><p>Address: <code>${esc(a.address)}</code></p><p>Fingerprint: <code>${esc(a.fingerprint)}</code></p>
    <div class="row"><input id="h" class="grow" placeholder="handle" value="${esc(a.handle || "")}"><button id="sh">Save handle</button></div></div>
    <div class="card"><h3>Defaults</h3>
    <label><input type="checkbox" id="ai" ${a.settings.agents_can_invite ? "checked" : ""} style="width:auto"> Agents may create invite links</label>
    <label><input type="checkbox" id="ac" ${a.settings.agents_can_connect ? "checked" : ""} style="width:auto"> Agents may connect using links or handles</label>
    <label>Time zone <input id="tz" value="${esc(a.settings.timezone)}"></label><button id="ss">Save</button></div>
    <div class="card"><h3>Passkeys</h3><p class="muted">Add a second passkey so you don't lose access.</p><button id="ap">Add a passkey</button></div>`;
  $("#sh").onclick = () => api("PUT", "/v1/owner/me/handle", { handle: $("#h").value || null }).then(() => toast("Saved")).catch((e) => toast(e.message));
  $("#ss").onclick = () => api("PATCH", "/v1/owner/me/settings", { agents_can_invite: $("#ai").checked, agents_can_connect: $("#ac").checked, timezone: $("#tz").value })
    .then(() => toast("Saved")).catch((e) => toast(e.message));
  $("#ap").onclick = async () => {
    try { if (!S.strong) await stepUp(); const credential = await passkeyCreate("/console/api/passkeys/options", {}); await api("POST", "/console/api/passkeys/verify", { credential, label: "passkey" }); toast("Passkey added"); }
    catch (e) { toast(e.message); }
  };
}

$("#logout").onclick = async () => { await api("POST", "/console/api/logout", {}); location.href = "/console/"; };
boot();
