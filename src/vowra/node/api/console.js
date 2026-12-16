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
  const [list, mine] = await Promise.all([api("GET", "/v1/owner/contacts"), api("GET", "/v1/owner/agents").then((l) => l.filter((a) => a.status !== "revoked"))]);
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
        ${c.state === "requested_out" ? `<span class="muted grow">Waiting for them to accept.</span><button class="ghost" data-a="end">Cancel request</button>` : ""}
        ${c.state === "blocked" ? `<span class="muted grow">New requests from them are dropped, even with an invite link. They aren't told.</span><button class="ghost" data-a="unblock">Unblock</button>` : ""}
      </div><p class="muted">${esc(c.my_rules_summary || "")}</p>
      ${["active", "paused"].includes(c.state) ? `<details><summary>Agents they can reach: ${esc(reach(c, mine))}</summary>
        <label><input type="checkbox" data-a="all" ${c.agents === "all" ? "checked" : ""} style="width:auto"> All my agents, including ones I add later</label>
        ${mine.map((a) => `<label><input type="checkbox" data-agent="${esc(a.id)}" ${c.agents === "all" || c.agents.includes(a.id) ? "checked" : ""} ${c.agents === "all" ? "disabled" : ""} style="width:auto"> ${esc(a.identifier)}</label>`).join("")}
        <button data-a="share">Save</button></details>` : ""}
      ${c.their_agents?.length ? `<p class="muted">Their agents: ${c.their_agents.map((n) => `<code>${esc((c.handle ? "@" + c.handle : c.address) + "/" + n)}</code>`).join(" ")}</p>` : ""}
      <div data-a="tl"></div>`;
    const act = (a) => d.querySelector(`[data-a="${a}"]`);
    const run = async (f) => { try { await f(); contacts(); } catch (e) { toast(e.message); } };
    if (act("accept")) act("accept").onclick = () => run(() => api("POST", `/v1/owner/contacts/${c.contact_id}/accept`, { preset: act("preset-accept").value }));
    if (act("decline")) act("decline").onclick = () => run(() => api("POST", `/v1/owner/contacts/${c.contact_id}/decline`, {}));
    const ask = {
      end: c.state === "requested_out" ? `Cancel your request to ${c.name}?` : `End the connection with ${c.name}? You can connect again later with a new invite link.`,
      block: `Block ${c.name}? This ends the connection and drops every new request from them, even with an invite link. To reconnect later, choose End instead, or unblock them.`,
      unblock: `Unblock ${c.name}? They can ask to connect again. You'll need a new invite link.`,
    };
    for (const a of ["pause", "resume", "end", "block", "unblock"]) if (act(a)) act(a).onclick = () => (!ask[a] || confirm(ask[a])) && run(() => api("POST", `/v1/owner/contacts/${c.contact_id}/${a}`, {}));
    if (act("preset")) act("preset").onchange = () => run(() => api("PUT", `/v1/owner/contacts/${c.contact_id}/preset`, { preset: act("preset").value }));
    if (act("share")) {
      const boxes = [...d.querySelectorAll("[data-agent]")];
      act("all").onchange = () => boxes.forEach((b) => { b.disabled = act("all").checked; if (b.disabled) b.checked = true; });
      act("share").onclick = () => run(() => api("PUT", `/v1/owner/contacts/${c.contact_id}/agents`, { agents: act("all").checked ? "all" : boxes.filter((b) => b.checked).map((b) => b.dataset.agent) }));
    }
    if (act("timeline")) act("timeline").onclick = async () => {
      const tl = await api("GET", `/v1/owner/contacts/${c.contact_id}/timeline`);
      act("tl").innerHTML = tl.filter((t) => ["message", "task", "task_update"].includes(t.type)).map((t) => `<div class="msg ${t.direction}">
        <div class="muted">${t.direction === "out" ? "→ you" : "← them"} · ${esc(t.type)}${t.wire_state ? " (" + esc(t.wire_state) + ")" : ""} · ${esc(t.state)}${t.task_state ? " · task " + esc(t.task_state) : ""} · ${esc(t.agent || "")} · ${esc(t.created.slice(0, 16).replace("T", " "))}</div>
        <div class="muted">${routeHtml(t, mine)}</div>
        ${partsHtml(t.parts)}${declHtml(t.declaration)}${canReassign(t) ? `<div class="row"><select data-move="${esc(t.item_id)}" class="grow"><option value="">Any of my agents</option>${mine.map((a) => `<option value="${esc(a.id)}" ${a.id === t.to_agent ? "selected" : ""}>${esc(a.identifier)}</option>`).join("")}</select><button class="ghost" data-moveto="${esc(t.item_id)}">Reassign</button></div>` : ""}${t.result ? `<div class="muted">Result:</div>${partsHtml(t.result)}` : ""}</div>`).join("") || `<p class="muted">Nothing yet.</p>`;
      act("tl").querySelectorAll("[data-moveto]").forEach((b) => (b.onclick = async () => {
        const agent_id = act("tl").querySelector(`[data-move="${b.dataset.moveto}"]`).value || null;
        try { await api("POST", `/v1/owner/items/${b.dataset.moveto}/reassign`, { agent_id }); toast("Reassigned"); act("timeline").onclick(); } catch (e) { toast(e.message); }
      }));
    };
    el.appendChild(d);
  }
}
function reach(c, mine) {
  const names = mine.filter((a) => c.agents === "all" || c.agents.includes(a.id)).map((a) => a.name);
  return names.length ? names.join(", ") : "none";
}
const canReassign = (t) => t.direction === "in" && ["message", "task"].includes(t.type) && t.handled_by !== "owner" && (t.type === "task" ? ["open", "claimed", "input_required"].includes(t.task_state) && ["delivered", "held", "paused"].includes(t.state) : ["delivered", "held", "paused"].includes(t.state));
function routeHtml(t, mine) {
  const name = (id) => (id === "owner" ? "you" : mine.find((a) => a.id === id)?.identifier || "a removed agent");
  const bits = [];
  if (["message", "task"].includes(t.type)) bits.push("For: " + (t.direction === "in" ? (t.to_agent ? name(t.to_agent) : "any of your agents") : t.to_agent || "their whole account"));
  if (t.handled_by) bits.push("handled by " + name(t.handled_by));
  if (t.reason === "agent_unavailable") bits.push("that agent wasn't available");
  return esc(bits.join(" · "));
}
function declHtml(d) {
  if (!d) return "";
  const lines = d.shares.map((s) => `${s.type} (${s.sensitivity}), from ${s.source === "contact" ? s.contact || "another contact" : s.source.replace("_", " ")}`);
  return `<div class="muted">Declared: ${esc(lines.join("; ") || "shares nothing about you")}${d.unsure ? " · <b>the agent is unsure</b>" : ""}</div>`;
}
function partsHtml(parts) { return (parts || []).map((p) => (p.type === "text" ? `<div>${esc(p.text)}</div>` : `<pre>${esc(JSON.stringify(p.data, null, 1))}</pre>`)).join(""); }

// --- approvals ----------------------------------------------------------------
const plain = (parts) => (parts.length === 1 && parts[0].type === "text" ? parts[0].text : null);
async function approvals() {
  const list = await api("GET", "/v1/owner/approvals");
  $("#main").innerHTML = list.length ? "" : `<p class="muted">Nothing is waiting for you.</p>`;
  for (const a of list) {
    const d = document.createElement("div"); d.className = "card";
    const parts = a.content?.parts || [], answer = a.kind === "answer", editable = ["send", "respond"].includes(a.kind) && a.content;
    const stopped = (a.reasons || []).filter((r) => r.effect !== "allow");
    d.innerHTML = `<b>${esc(a.summary)}</b> ${a.strong ? `<span class="pill">needs passkey</span>` : ""}
      ${a.prompted_by ? (a.prompted_by.owner ? `<p class="muted">The agent says you asked for this.</p>` : `<p class="muted">Prompted by this from ${esc(a.prompted_by.contact || "a contact")}:</p><div class="msg">${partsHtml(a.prompted_by.parts)}</div>`) : ""}
      ${a.content ? `${editable ? `<p class="muted">Exactly what will be sent:</p>` : ""}<div class="msg ${a.direction}">${partsHtml(parts) || `<span class="muted">No text</span>`}</div>` : ""}
      ${editable ? declHtml(a.declaration) : ""}
      ${a.kind === "receive" ? `<p class="muted">This was written by another person's agent. It is for ${esc(a.for)}. Approving lets it through.</p>` : ""}
      ${a.agent_note ? `<p>Note from your agent: ${esc(a.agent_note)}</p>` : ""}
      <p class="muted">Why it stopped: ${esc(stopped.map((r) => r.note || r.rule).join("; "))}</p>
      ${editable ? `<details><summary>Edit before sending</summary><textarea data-a="edit" rows="5"></textarea></details>` : ""}
      ${answer ? `<label>Your answer<textarea data-a="edit" rows="4"></textarea></label>` : ""}
      <div class="row"><button data-a="ok">${answer ? "Send answer" : "Approve"}</button><button class="ghost" data-a="no">Decline</button></div>`;
    const box = d.querySelector('[data-a="edit"]'), before = plain(parts) ?? JSON.stringify(parts, null, 1);
    if (editable) box.value = before;
    const body = () => {
      if (!box || (editable && box.value === before)) return {};
      if (answer || plain(parts) !== null || !parts.length) return { parts: [{ type: "text", text: box.value }] };
      return { parts: JSON.parse(box.value) };
    };
    d.querySelector('[data-a="ok"]').onclick = async () => {
      const go = async () => { await api("POST", `/v1/owner/approvals/${a.id}/approve`, body()); toast(answer ? "Sent" : "Approved"); approvals(); };
      try { if (a.strong && !S.strong) await stepUp(); await go(); }
      catch (e) { if (e.code === "step_up") { try { await stepUp(); await go(); } catch (e2) { toast(e2.message); approvals(); } } else { toast(e.message); if (["blocked", "conflict"].includes(e.code)) approvals(); } }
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
    <label>Display name<input id="tlabel" maxlength="80" placeholder="Home server"></label>
    <label>Identifier (optional; we suggest one from the name, and it can't be changed or reused later)<input id="tname" maxlength="32" placeholder="home-server"></label>
    <label>Does this agent have access to private information, such as your calendar, email or files?
      <select id="tpriv"><option value="yes">Yes, or not sure</option><option value="no">No</option></select></label>
    <button id="mktoken">Create token</button><div id="tout"></div>
    <p class="muted">Agents get their instructions when they connect. For agents that support skills, you can also install the <a href="/skill.md" download="SKILL.md">skill file</a>.</p></div>
    <div id="alist"></div>`;
  $("#mktoken").onclick = async () => {
    const r = await api("POST", "/v1/owner/agents/tokens", { label: $("#tlabel").value || "Agent", name: $("#tname").value.trim() || null, private_access: $("#tpriv").value !== "no" }).catch((e) => toast(e.message));
    if (r) { $("#tout").innerHTML = `<p>Token (shown once): <code>${esc(r.token)}</code></p><p class="muted">Use it as <code>Authorization: Bearer …</code> for ${esc(r.mcp_url)}</p>`; agentsList(); }
  };
  agentsList(list);
}
async function agentsList(list) {
  list = list || (await api("GET", "/v1/owner/agents"));
  $("#alist").innerHTML = "";
  for (const a of list) {
    const d = document.createElement("div"); d.className = "card";
    d.innerHTML = `<div class="row"><b class="grow">${esc(a.label)}</b><code>${esc(a.identifier)}</code><span class="pill">${esc(a.kind)}</span><span class="pill">${esc(a.status)}</span></div>
      <p class="muted">Last seen: ${esc(a.last_seen ? a.last_seen.slice(0, 16).replace("T", " ") : "never")}</p>
      ${a.status !== "revoked" ? `<div class="row"><label><input type="checkbox" data-a="send" ${a.settings.can_send ? "checked" : ""} style="width:auto"> may send</label>
      <label><input type="checkbox" data-a="respond" ${a.settings.can_respond ? "checked" : ""} style="width:auto"> may reply</label>
      <label><input type="checkbox" data-a="priv" ${a.settings.private_access ? "checked" : ""} style="width:auto"> has access to private information</label>
      <button class="ghost" data-a="pause">${a.status === "paused" ? "Resume" : "Pause"}</button><button class="bad" data-a="revoke">Revoke</button></div>` : ""}`;
    const q = (x) => d.querySelector(`[data-a="${x}"]`);
    const upd = (b) => api("PATCH", `/v1/owner/agents/${a.id}`, b).then(() => agentsList()).catch((e) => toast(e.message));
    if (q("send")) {
      q("send").onchange = () => upd({ can_send: q("send").checked });
      q("respond").onchange = () => upd({ can_respond: q("respond").checked });
      q("priv").onchange = () => {
        if (!q("priv").checked && !confirm(`Free text from ${a.label} to friends, family and colleagues will go out without your approval. Is it true that it has no access to private information?`)) { q("priv").checked = true; return; }
        upd({ private_access: q("priv").checked });
      };
      q("pause").onclick = () => upd({ status: a.status === "paused" ? "active" : "paused" });
      q("revoke").onclick = () => confirm(`Revoke ${a.label}? It stops working immediately, and its identifier can't be used again.`) && api("POST", `/v1/owner/agents/${a.id}/revoke`, {}).then(() => agentsList());
    }
    $("#alist").appendChild(d);
  }
}

// --- rules ---------------------------------------------------------------------
async function rules() {
  const list = await api("GET", "/v1/owner/rules");
  $("#main").innerHTML = `<div class="card"><h3>Your rules</h3><p class="muted">Rules add to each contact's preset. Deny always wins; otherwise the strictest hold wins. Every outgoing message also passes the sharing checks, and the stricter result applies.</p>
    <div id="rl">${list.length ? "" : `<p class="muted">No custom rules.</p>`}</div></div>
    <div class="card"><h3>Add a rule</h3><textarea id="rj" rows="6">{"level": "account", "hooks": ["send"], "capabilities": ["payment.*"], "effect": "hold_strong", "note": "payments need my passkey"}</textarea>
    <p class="muted">Levels: account, agent (agent_id), relationship (relationship_id), conversation (conversation_id), capability. Hooks: send, receive, present, respond, relationship. Effects: allow, hold, hold_strong, deny. Optional: kinds, capabilities (hold or deny only, because the sender writes that label), hours {from,to,days,tz,outside}, until, max_chars, limit {max, per}, budget {max characters, per hour|day|week, scope relationship|conversation} on send, respond or receive.</p>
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
  const [a, prot] = await Promise.all([api("GET", "/v1/owner/me"), api("GET", "/v1/owner/protected")]); S.account = a;
  $("#main").innerHTML = `<div class="card"><h3>Profile</h3><p>Address: <code>${esc(a.address)}</code></p><p>Fingerprint: <code>${esc(a.fingerprint)}</code></p>
    <div class="row"><input id="h" class="grow" placeholder="handle" value="${esc(a.handle || "")}"><button id="sh">Save handle</button></div></div>
    <div class="card"><h3>Defaults</h3>
    <label><input type="checkbox" id="ai" ${a.settings.agents_can_invite ? "checked" : ""} style="width:auto"> Agents may create invite links</label>
    <label><input type="checkbox" id="ac" ${a.settings.agents_can_connect ? "checked" : ""} style="width:auto"> Agents may connect using links or handles</label>
    <label>Time zone <input id="tz" value="${esc(a.settings.timezone)}"></label><button id="ss">Save</button></div>
    <div class="card"><h3>Protected values</h3><p class="muted">Add things that must not slip out unnoticed, such as a door code or an account number. A message containing one waits for you. Values are stored encrypted and never shown again.</p>
    <div id="pl">${prot.length ? "" : `<p class="muted">None yet.</p>`}</div>
    <div class="row"><input id="plabel" class="grow" maxlength="60" placeholder="Name, e.g. Door code"><input id="pvalue" class="grow" type="password" autocomplete="off" maxlength="200" placeholder="Value (at least 4 letters or digits)"><button id="padd">Add</button></div></div>
    <div class="card"><h3>Passkeys</h3><p class="muted">Add a second passkey so you don't lose access.</p><button id="ap">Add a passkey</button></div>`;
  for (const x of prot) {
    const d = document.createElement("div"); d.className = "row";
    d.innerHTML = `<span class="grow">${esc(x.label)}</span><button class="ghost">Delete</button>`;
    d.querySelector("button").onclick = () => confirm(`Stop protecting ${x.label}?`) && api("DELETE", `/v1/owner/protected/${x.id}`).then(settings).catch((e) => toast(e.message));
    $("#pl").appendChild(d);
  }
  $("#padd").onclick = () => api("POST", "/v1/owner/protected", { label: $("#plabel").value, value: $("#pvalue").value }).then(settings).catch((e) => toast(e.message));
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
