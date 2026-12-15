/* IncidentReplay UI: hash-routed single page app, no build step. All dynamic text goes through esc(). */
const API = "/api/v1";
const $ = (s, r = document) => r.querySelector(s);
const esc = v => String(v ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const view = $("#view");
let state = { poll: null, kb: null };

async function api(path, opt = {}) {
  const o = { method: opt.method || "GET", headers: {} };
  if (opt.json !== undefined) { o.body = JSON.stringify(opt.json); o.headers["Content-Type"] = "application/json"; }
  if (opt.body) o.body = opt.body;
  const r = await fetch(API + path, o);
  if (r.status === 204) return null;
  let d = null; try { d = await r.json(); } catch { }
  if (!r.ok) throw new Error(d?.error?.message || `Request failed (${r.status})`);
  return d;
}
function toast(msg, kind = "") {
  const t = document.createElement("div"); t.className = "toast " + kind; t.textContent = msg; t.setAttribute("role", "status");
  $("#toasts").append(t); setTimeout(() => t.remove(), 4500);
}
const guard = fn => async (...a) => { try { return await fn(...a); } catch (e) { toast(e.message, "err"); } };
const fmtTs = t => t ? t.replace("T", " ").replace(/\.\d+Z$/, "Z").replace(/Z$/, " UTC") : "-";
const sev = s => `<span class="sev ${esc(s)}">${esc(s)}</span>`;
const skel = () => `<div class="skel"></div><div class="skel"></div><div class="skel" style="width:60%"></div>`;
const cites = ids => (ids || []).map(i => `<button class="cite" data-ev="${+i}" title="Open event ${+i}">E${+i}</button>`).join("");
const citeText = t => esc(t).replace(/\[E(\d+)\]/g, (_, n) => `<button class="cite" data-ev="${n}">E${n}</button>`);
function clearPoll() { if (state.poll) { clearInterval(state.poll); state.poll = null; } }

/* theme */
const root = document.documentElement;
try { root.dataset.theme = localStorage.getItem("ir-theme") || "light"; } catch { root.dataset.theme = "light"; }
$("#theme").onclick = () => { const n = root.dataset.theme === "dark" ? "light" : "dark"; root.dataset.theme = n; try { localStorage.setItem("ir-theme", n); } catch { } };

/* global delegated handlers: citation chips open the raw-event drawer */
document.addEventListener("click", e => {
  const c = e.target.closest("[data-ev]"); if (c) openEvent(+c.dataset.ev);
});
document.addEventListener("keydown", e => {
  if (e.key === "Escape") { closeDrawer(); }
  if (/INPUT|TEXTAREA|SELECT/.test(e.target.tagName)) return;
  if (e.key === "/") { const f = $("#f-q"); if (f) { e.preventDefault(); f.focus(); } }
  if (e.key === "j" || e.key === "k") {
    const rows = [...document.querySelectorAll("tr.click")]; if (!rows.length) return;
    const i = rows.findIndex(r => r.classList.contains("sel")); const n = Math.max(0, Math.min(rows.length - 1, i + (e.key === "j" ? 1 : -1)));
    rows.forEach(r => r.classList.remove("sel")); rows[n].classList.add("sel"); rows[n].scrollIntoView({ block: "nearest" }); rows[n].click();
  }
});

/* drawer */
function drawer(html) { closeDrawer(); const d = document.createElement("aside"); d.className = "drawer"; d.id = "drawer"; d.setAttribute("role", "dialog"); d.setAttribute("aria-modal", "false");
  d.innerHTML = `<div class="row sb"><span></span><button class="btn sm" id="dclose" aria-label="Close">Close (Esc)</button></div>` + html; document.body.append(d); $("#dclose").onclick = closeDrawer; return d; }
function closeDrawer() { $("#drawer")?.remove(); }
const openEvent = guard(async id => {
  const e = await api(`/events/${id}`);
  const keys = ["timestamp", "host", "user", "event_type", "event_code", "process_name", "process_id", "parent_process_name", "parent_process_id", "command_line", "file_path", "registry_key", "src_ip", "dst_ip", "dst_port", "domain", "target_image", "hash_sha256"];
  drawer(`<h2>Event [E${+e.id}]</h2><dl class="kv">${keys.filter(k => e[k] != null && e[k] !== "").map(k => `<dt>${k}</dt><dd class="${k === "command_line" ? "mono" : ""}">${esc(e[k])}</dd>`).join("")}</dl>
  <h3>Source</h3><div class="mut">${esc(e.raw_ref || "")}</div><h3>Raw record (as stored)</h3><pre class="raw">${esc(typeof e.raw === "string" ? e.raw : JSON.stringify(e.raw ?? e.extra ?? {}, null, 2))}</pre>`);
});

/* router */
function route() {
  clearPoll(); closeDrawer();
  const [, p1, p2, p3] = location.hash.split("/");
  if (p1 === "case" && p2) return caseView(p2, p3 || "overview");
  return casesView();
}
window.addEventListener("hashchange", route);

/* ------------------------------------------------------------- cases list */
const casesView = guard(async () => {
  view.innerHTML = skel();
  const cs = await api("/cases");
  view.innerHTML = `<div class="row sb"><div><h1>Cases</h1><div class="mut">Offline analysis of exported logs. Use synthetic or public data only.</div></div>
    <div class="row"><button class="btn" id="demo">Load demo case</button><button class="btn p" id="new">New case</button></div></div><div id="list" style="margin-top:14px"></div>`;
  $("#list").innerHTML = cs.length ? `<div class="card"><table><thead><tr><th>Title</th><th>Customer</th><th>Severity</th><th>Status</th><th>Events</th><th>Findings</th><th></th></tr></thead><tbody>${cs.map(c =>
    `<tr class="click" data-id="${esc(c.id)}"><td><a href="#/case/${esc(c.id)}">${esc(c.title)}</a></td><td>${esc(c.customer)}</td><td>${sev(c.severity)}</td><td>${esc(c.status)}</td><td>${c.counts.events}</td><td>${c.counts.findings}</td><td><button class="btn sm d" data-del="${esc(c.id)}">Delete</button></td></tr>`).join("")}</tbody></table></div>`
    : `<div class="card empty"><h2>No cases yet</h2><p>Create a case and upload logs, or load the built-in synthetic demo to see the whole workflow.</p><button class="btn p" id="demo2">Try demo case</button></div>`;
  $("#demo").onclick = $("#demo2") ? ($("#demo2").onclick = loadDemo) : loadDemo;
  $("#new").onclick = newCaseDialog;
  view.querySelectorAll("tr.click").forEach(r => r.onclick = e => { if (!e.target.closest("button,a")) location.hash = "#/case/" + r.dataset.id; });
  view.querySelectorAll("[data-del]").forEach(b => b.onclick = guard(async () => { if (!confirm("Delete this case and all its evidence?")) return; await api("/cases/" + b.dataset.del, { method: "DELETE" }); toast("Case deleted", "ok"); casesView(); }));
});
const loadDemo = guard(async () => { toast("Loading demo case…"); const c = await api("/demo/load", { method: "POST" }); location.hash = "#/case/" + c.id; });
function newCaseDialog() {
  const m = document.createElement("div"); m.className = "modal";
  m.innerHTML = `<form><h2>New case</h2><label for="n-t">Title</label><input id="n-t" required maxlength="200" style="width:100%"><label for="n-c">Customer</label><input id="n-c" style="width:100%">
  <label for="n-s">Severity</label><select id="n-s"><option>low</option><option selected>medium</option><option>high</option><option>critical</option></select>
  <label for="n-a">Analyst</label><input id="n-a" style="width:100%"><div class="row" style="margin-top:14px;justify-content:flex-end"><button type="button" class="btn" id="n-x">Cancel</button><button class="btn p">Create</button></div></form>`;
  m.firstElementChild.setAttribute("role", "dialog"); document.body.append(m); $("#n-t").focus();
  $("#n-x").onclick = () => m.remove();
  m.querySelector("form").onsubmit = guard(async e => { e.preventDefault();
    const c = await api("/cases", { method: "POST", json: { title: $("#n-t").value, customer: $("#n-c").value, severity: $("#n-s").value, analyst: $("#n-a").value } });
    m.remove(); location.hash = "#/case/" + c.id + "/evidence"; });
}

/* ------------------------------------------------------------- case shell */
const TABS = [["overview", "Overview"], ["evidence", "Evidence"], ["timeline", "Timeline"], ["detections", "Detections"], ["iocs", "IOCs"], ["story", "Attack Story"], ["copilot", "Ask the Case"], ["report", "Report"], ["replay", "Replay view"]];
let CASE = null;
const caseView = guard(async (id, tab) => {
  if (!CASE || CASE.id !== id || tab === "overview") CASE = await api("/cases/" + id);
  view.innerHTML = `<div class="row sb"><div><a href="#/">&larr; Cases</a><h1>${esc(CASE.title)}</h1><div class="mut">${esc(CASE.customer || "")} ${sev(CASE.severity)} <span class="pill">${esc(CASE.status)}</span></div></div></div>
  <nav class="tabs" aria-label="Case sections">${TABS.map(([k, l]) => `<a href="#/case/${esc(id)}/${k}" class="${k === tab ? "on" : ""}" ${k === tab ? 'aria-current="page"' : ""}>${l}</a>`).join("")}</nav><div id="tab">${skel()}</div>`;
  const fn = { overview, evidence, timeline, detections, iocs, story, copilot, report, replay }[tab] || overview;
  await fn(id, $("#tab"));
});

/* ------------------------------------------------------------- overview */
async function overview(id, el) {
  const [st, es] = await Promise.all([api(`/cases/${id}/findings/stats`), api(`/cases/${id}/events/stats`)]);
  const c = CASE.counts;
  el.innerHTML = `<div class="grid g4"><div class="card stat">${c.files}<small>evidence files</small></div><div class="card stat">${c.events}<small>normalized events</small></div>
  <div class="card stat">${c.hosts}<small>hosts</small></div><div class="card stat">${st.total}<small>findings (${Object.entries(st.by_severity).map(([k, v]) => v + " " + k).join(", ") || "none"})</small></div></div>
  <div class="card"><h2>ATT&amp;CK coverage <span class="mut">(tactics with at least one finding)</span></h2><div class="cov">${st.coverage.map(t => `<div class="${t.count ? "on" : ""}" title="${esc(t.tactic)}">${esc(t.tactic)}${t.count ? "<br>" + t.count : ""}</div>`).join("")}</div></div>
  <div class="card"><h2>Next steps</h2><div class="row"><button class="btn" id="run">Run detections</button><a class="btn" href="#/case/${esc(id)}/story">Generate attack story</a><a class="btn" href="#/case/${esc(id)}/report">Build report</a></div>
  <p class="mut">Time span: ${fmtTs(es.first)} to ${fmtTs(es.last)}. Detections are deterministic rules; the narrative engine only explains what the rules found and every claim is checked against stored events.</p></div>
  <div class="banner">IncidentReplay assists analysis and does not guarantee detection or provide legal conclusions. Analyst review is required for every finding.</div>`;
  $("#run").onclick = guard(async () => { const r = await api(`/cases/${id}/detect`, { method: "POST" }); toast(`Detection complete: ${r.findings_total ?? r.total ?? ""} findings`, "ok"); CASE = null; caseView(id, "overview"); });
}

/* ------------------------------------------------------------- evidence */
async function evidence(id, el) {
  el.innerHTML = `<div class="card"><div class="drop" id="drop" tabindex="0" role="button" aria-label="Upload evidence files">Drag log files here or click to choose<br><span class="mut">.evtx (needs python-evtx), .xml, .json/.jsonl, .csv, .txt, .log, .zip</span><input type="file" id="file" multiple hidden></div></div><div id="elist">${skel()}</div>`;
  const drop = $("#drop"), file = $("#file");
  drop.onclick = () => file.click(); drop.onkeydown = e => { if (e.key === "Enter" || e.key === " ") file.click(); };
  drop.ondragover = e => { e.preventDefault(); drop.classList.add("over"); }; drop.ondragleave = () => drop.classList.remove("over");
  drop.ondrop = e => { e.preventDefault(); drop.classList.remove("over"); up(e.dataTransfer.files); }; file.onchange = () => up(file.files);
  const up = guard(async files => { for (const f of files) { const fd = new FormData(); fd.append("file", f); toast(`Uploading ${f.name}…`); await api(`/cases/${id}/evidence`, { method: "POST", body: fd }); } toast("Upload complete; parsing in background", "ok"); CASE = null; draw(); });
  async function draw() {
    const list = await api(`/cases/${id}/evidence`);
    $("#elist").innerHTML = list.length ? `<div class="card"><table><thead><tr><th>File</th><th>Type</th><th>Status</th><th>Events</th><th>SHA-256</th><th>Uploaded</th></tr></thead><tbody>${list.map(f =>
      `<tr><td>${esc(f.filename)}${f.parse_error ? `<div class="mut">${esc(f.parse_error)}</div>` : ""}</td><td>${esc(f.source_type)}</td><td><span class="tag ${f.parse_status === "parsed" ? "ok" : /failed/.test(f.parse_status) ? "bad" : ""}">${esc(f.parse_status)}</span></td><td>${f.event_count}</td>
      <td><span class="mono">${esc(f.sha256.slice(0, 16))}…</span> <button class="btn sm" data-copy="${esc(f.sha256)}">Copy</button></td><td>${fmtTs(f.uploaded_at)}</td></tr>`).join("")}</tbody></table></div>` : `<div class="card empty">No evidence yet. Upload exported logs above. Originals are hashed on arrival and never modified.</div>`;
    document.querySelectorAll("[data-copy]").forEach(b => b.onclick = () => { navigator.clipboard?.writeText(b.dataset.copy); toast("SHA-256 copied", "ok"); });
    if (list.some(f => ["pending", "parsing", "uploaded"].includes(f.parse_status))) { if (!state.poll) state.poll = setInterval(draw, 1500); } else clearPoll();
  }
  draw();
}

/* ------------------------------------------------------------- timeline */
async function timeline(id, el) {
  const F = { limit: 100, offset: 0 };
  const stats = await api(`/cases/${id}/events/stats`);
  const opt = (arr) => `<option value="">all</option>` + arr.map(x => `<option>${esc(x.key)}</option>`).join("");
  el.innerHTML = `<div class="card"><div class="hist" id="hist" aria-label="Event histogram">${(() => { const m = Math.max(1, ...stats.histogram.map(h => h.count)); return stats.histogram.map(h => `<i style="height:${Math.max(2, h.count / m * 100)}%" title="${new Date(h.t * 1000).toISOString()} : ${h.count}"></i>`).join(""); })()}</div>
  <div class="mut" style="margin-top:4px">${stats.total} events, ${fmtTs(stats.first)} to ${fmtTs(stats.last)}</div></div>
  <div class="card"><div class="row"><input id="f-q" placeholder="Search ( / )" aria-label="Search"><select id="f-host" aria-label="Host">${opt(stats.by_host)}</select><select id="f-type" aria-label="Event type">${opt(stats.by_event_type)}</select>
  <input id="f-user" placeholder="user" size="12"><input id="f-ip" placeholder="IP" size="12"><button class="btn" id="f-go">Apply</button><span class="mut">j/k to move through rows</span></div></div><div id="evs">${skel()}</div>`;
  const load = guard(async () => {
    const p = new URLSearchParams({ limit: F.limit, offset: F.offset });
    [["q", "#f-q"], ["host", "#f-host"], ["event_type", "#f-type"], ["user", "#f-user"], ["ip", "#f-ip"]].forEach(([k, s]) => { const v = $(s).value.trim(); if (v) p.set(k, v); });
    const r = await api(`/cases/${id}/events?` + p);
    $("#evs").innerHTML = `<div class="card"><table><thead><tr><th>ID</th><th>Time</th><th>Host</th><th>Type</th><th>Process</th><th>Detail</th></tr></thead><tbody>${r.items.map(e =>
      `<tr class="click" data-ev="${e.id}"><td class="mono">E${e.id}</td><td class="mono">${fmtTs(e.timestamp).slice(5, 23)}</td><td>${esc(e.host)}</td><td>${esc(e.event_type)}</td><td>${esc(e.process_name || "")}</td><td class="mono">${esc((e.command_line || e.file_path || e.domain || e.dst_ip || e.target_image || "").slice(0, 110))}</td></tr>`).join("")}</tbody></table>
      <div class="row sb" style="margin-top:8px"><span class="mut">${r.offset + 1}–${r.offset + r.items.length} of ${r.total}</span><span><button class="btn sm" id="pv" ${r.offset ? "" : "disabled"}>Prev</button> <button class="btn sm" id="nx" ${r.offset + r.limit < r.total ? "" : "disabled"}>Next</button></span></div></div>`;
    $("#pv").onclick = () => { F.offset = Math.max(0, F.offset - F.limit); load(); }; $("#nx").onclick = () => { F.offset += F.limit; load(); };
  });
  $("#f-go").onclick = () => { F.offset = 0; load(); }; el.querySelectorAll("input").forEach(i => i.onkeydown = e => { if (e.key === "Enter") { F.offset = 0; load(); } });
  load();
}

/* ------------------------------------------------------------- detections */
async function detections(id, el) {
  const [fs, ch, st] = await Promise.all([api(`/cases/${id}/findings`), api(`/cases/${id}/chain`), api(`/cases/${id}/findings/stats`)]);
  el.innerHTML = `<div class="card"><h2>ATT&amp;CK coverage</h2><div class="cov">${st.coverage.map(t => `<div class="${t.count ? "on" : ""}" title="${esc(t.tactic)}">${esc(t.tactic)}${t.count ? "<br>" + t.count : ""}</div>`).join("")}</div></div>
  <div class="row sb"><h2>Findings (${fs.length})</h2><button class="btn" id="rerun">Re-run detections</button></div><div id="fl"></div>
  <h2 style="margin-top:20px">Attack chain</h2><div id="chain"></div>`;
  $("#rerun").onclick = guard(async () => { await api(`/cases/${id}/detect`, { method: "POST" }); toast("Detections re-run (analyst decisions preserved)", "ok"); detections(id, el); });
  $("#fl").innerHTML = fs.length ? fs.map(f => `<div class="card"><div class="row sb"><div>${sev(f.severity)} <span class="tag">${esc(f.rule_id)}</span> <span class="tag">${esc(f.attack_tactic)} / ${esc(f.attack_technique)}</span> <span class="tag">confidence ${esc(f.confidence)}</span> <span class="tag ${f.analyst_status === "accepted" ? "ok" : f.analyst_status === "rejected" ? "bad" : ""}">${esc(f.analyst_status)}</span></div>
    <button class="btn sm" data-f="${f.id}">Review</button></div><h3 style="margin-top:8px">${esc(f.title)}</h3><div class="mut">${esc(f.explanation)}</div><div style="margin-top:6px">${cites(f.evidence_event_ids)}</div></div>`).join("")
    : `<div class="card empty">No findings. Run detections after evidence is parsed. Absence of findings is not proof of absence of compromise.</div>`;
  el.querySelectorAll("[data-f]").forEach(b => b.onclick = () => findingDrawer(fs.find(x => x.id == b.dataset.f), id, el));
  $("#chain").innerHTML = ch.length ? ch.map(c => `<div class="card"><div class="mut">${esc(c.host || "")} ${esc(c.chain_id)}</div>${c.nodes.map(n => `<div class="step"><div class="n">${n.ord}</div><div class="b"><b>${esc(n.title)}</b> <span class="tag">${esc(n.tactic || "")}</span> <span class="tag">${esc(n.technique || "")}</span><div class="mut mono">${fmtTs(n.time)}</div><div>${esc(n.description || "")}</div><div>${cites(n.evidence_event_ids || [])}</div></div></div>`).join("")}</div>`).join("") : `<div class="card empty">No attack chain.</div>`;
}
function findingDrawer(f, id, el) {
  const d = drawer(`<h2>${esc(f.title)}</h2><div>${sev(f.severity)} <span class="tag">${esc(f.rule_id)}</span> <span class="tag">${esc(f.attack_technique_name || f.attack_technique)}</span></div><p>${esc(f.explanation)}</p>
  <h3>Evidence</h3><div>${cites(f.evidence_event_ids)}</div><h3>Entities</h3><pre class="raw">${esc(JSON.stringify(f.entities, null, 2))}</pre>
  <label for="fn">Analyst notes</label><textarea id="fn">${esc(f.analyst_notes || "")}</textarea><div class="row" style="margin-top:10px"><button class="btn p" data-s="accepted">Accept</button><button class="btn d" data-s="rejected">Reject</button><button class="btn" data-s="edited">Save notes</button><button class="btn" data-s="pending">Reset</button></div>
  <p class="mut">Why it may be a false positive: see the rule documentation under /api/v1/rules.</p>`);
  d.querySelectorAll("[data-s]").forEach(b => b.onclick = guard(async () => { await api(`/findings/${f.id}`, { method: "PATCH", json: { analyst_status: b.dataset.s, analyst_notes: $("#fn").value, who: CASE.analyst || "analyst" } }); toast("Saved", "ok"); detections(id, el); closeDrawer(); }));
}

/* ------------------------------------------------------------- iocs */
async function iocs(id, el) {
  const list = await api(`/cases/${id}/iocs`); let defang = true;
  const draw = () => { el.innerHTML = `<div class="row sb"><h2>Indicators (${list.length})</h2><div class="row"><label style="margin:0"><input type="checkbox" id="df" ${defang ? "checked" : ""}> defang</label>
    <a class="btn" href="${API}/cases/${id}/iocs/export?format=csv&defang=${defang ? 1 : 0}">CSV</a><a class="btn" href="${API}/cases/${id}/iocs/export?format=json&defang=${defang ? 1 : 0}">JSON</a></div></div>
    ${list.length ? `<div class="card"><table><thead><tr><th>Type</th><th>Value</th><th>Count</th><th>First seen</th><th>Events</th></tr></thead><tbody>${list.map(i => `<tr><td><span class="tag">${esc(i.type)}</span></td><td class="mono">${esc(defang ? defangV(i) : i.value)}</td><td>${i.count}</td><td class="mono">${fmtTs(i.first_seen)}</td><td>${cites(i.source_event_ids.slice(0, 4))}</td></tr>`).join("")}</tbody></table></div>` : `<div class="card empty">No indicators extracted yet.</div>`}`;
    const c = $("#df"); if (c) c.onchange = () => { defang = c.checked; draw(); }; };
  draw();
}
function defangV(i) { if (!["ip", "domain", "url"].includes(i.type)) return i.value; return i.value.replace(/\./g, "[.]").replace(/^http/i, "hxxp"); }

/* ------------------------------------------------------------- AI story */
async function story(id, el) {
  const status = await api("/ai/status");
  let s = null; try { s = await api(`/cases/${id}/story`); } catch { }
  const redact = CASE.redact_for_ai;
  const remote = status.sends_data_off_machine;
  el.innerHTML = `<div class="banner">${remote ? `Provider: <b>${esc(status.provider)}</b> (${esc(status.model)}). Case data leaves this machine only as a redacted brief of findings, IOCs and cited events.
   <label style="display:inline;margin-left:10px"><input type="checkbox" id="rd" ${redact ? "checked" : ""}> redact usernames, hostnames and private IPs before sending</label> <button class="btn sm" id="pv">Preview what is sent</button>`
   : `<b>Built-in narrative engine</b> (${esc(status.model)}): the story is written from the detection results using a MITRE ATT&amp;CK knowledge base and report templates. No API key, no network; nothing leaves this machine.`}</div>
  <div class="row sb"><h2>Attack story</h2><button class="btn p" id="gen">${s ? "Regenerate" : "Generate story"}</button></div><div id="sb">${s ? "" : `<div class="card empty">No story yet. Run detections, then generate. Claims without valid event citations are marked unverified.</div>`}</div>`;
  if (remote) {
  $("#rd").onchange = guard(async e => { CASE = await api("/cases/" + id, { method: "PATCH", json: { redact_for_ai: e.target.checked } }); toast("Redaction " + (e.target.checked ? "on" : "off"), "ok"); });
  $("#pv").onclick = guard(async () => { const p = await api(`/cases/${id}/ai/preview`); drawer(`<h2>Outbound brief preview</h2><pre class="raw" style="max-height:80vh">${esc(JSON.stringify(p, null, 2))}</pre>`); });
  }
  $("#gen").onclick = guard(async () => { $("#gen").disabled = true; toast("Generating and verifying…"); await api(`/cases/${id}/story/generate`, { method: "POST" }); story(id, el); });
  if (s) renderStory(s, id, $("#sb"));
}
function claimHtml(c) {
  const st = c.review_status === "rejected" ? "rejected" : c.status;
  return `<div class="claim ${esc(st)}" data-k="${esc(c.claim_key)}"><span class="tag ${c.type}">${esc(c.type)}</span> <span class="tag">${esc(c.confidence)}</span> ${c.status === "unverified" ? '<span class="tag bad">unverified</span>' : c.status === "verified" ? '<span class="tag ok">verified</span>' : ""}${c.downgraded ? ' <span class="tag bad">downgraded</span>' : ""}
  <div>${citeText(c.display_text || c.text)}</div><div>${cites(c.valid_event_ids)}${(c.invalid_event_ids || []).map(i => `<span class="cite bad" title="Event not found in this case">E${+i}</span>`).join("")}</div>
  ${(c.verification_reasons || []).length ? `<div class="mut">${c.verification_reasons.map(esc).join("; ")}</div>` : ""}
  <div class="row" style="margin-top:4px"><button class="btn sm" data-r="accepted">Accept</button><button class="btn sm" data-r="rejected">Reject</button><button class="btn sm" data-r="edited">Edit</button>${c.review_status !== "pending" ? `<span class="tag">${esc(c.review_status)}</span>` : ""}</div></div>`;
}
function renderStory(s, id, el) {
  const v = s.verification;
  el.innerHTML = `<div class="card"><div class="row"><span class="tag ${v.claims_unverified ? "bad" : "ok"}">${v.claims_verified}/${v.claims_total} claims verified</span><span class="tag">${v.downgraded} downgraded</span><span class="tag">v${s.version}</span><span class="mut">${fmtTs(s.created_at)}</span></div>
  <p>${esc(s.story.executive_summary)}</p></div>${s.story.attack_story.map(st => `<div class="card"><h3>${esc(st.stage)} <span class="tag">${esc(st.tactic)}</span></h3><div class="mut">${esc(st.narrative)}</div>${st.claims.map(claimHtml).join("")}</div>`).join("")}
  ${(s.story.recommendations || []).length ? `<div class="card"><h3>Recommendations (analyst to validate)</h3>${s.story.recommendations.map(r => `<div>• ${esc(typeof r === "string" ? r : r.text || r.action || JSON.stringify(r))}</div>`).join("")}</div>` : ""}`;
  el.querySelectorAll(".claim").forEach(cl => cl.querySelectorAll("[data-r]").forEach(b => b.onclick = guard(async () => {
    let txt = null; if (b.dataset.r === "edited") { txt = prompt("Edit claim text", cl.querySelector("div").textContent); if (txt === null) return; }
    await api(`/cases/${id}/story/claims`, { method: "PATCH", json: { claim_key: cl.dataset.k, status: b.dataset.r, edited_text: txt, who: CASE.analyst || "analyst" } }); toast("Claim " + b.dataset.r, "ok"); story(id, $("#tab")); })));
}

/* ------------------------------------------------------------- copilot */
function copilot(id, el) {
  const chips = ["What happened?", "How did the attacker get in?", "What is the scope?", "Was data stolen?", "What indicators should we block?", "What should we do next?", "How confident are these findings?"];
  el.innerHTML = `<div class="banner">Ask in plain English. Answers are built from stored events and detection results only; each claim cites events and is verified like the story. Try a host, user, process or IP name too.</div><div class="row">${chips.map(c => `<button class="btn sm" data-q="${esc(c)}">${esc(c)}</button>`).join("")}</div>
  <form class="row" style="margin:12px 0" id="qf"><input id="qi" style="flex:1" placeholder="Ask about this case" aria-label="Question" maxlength="1000"><button class="btn p">Ask</button></form><div class="chat" id="chat"></div>`;
  const ask = guard(async q => { const box = $("#chat"); const n = document.createElement("div"); n.innerHTML = `<div class="q">${esc(q)}</div>${skel()}`; box.prepend(n);
    try { const r = await api(`/cases/${id}/copilot`, { method: "POST", json: { question: q } }); n.innerHTML = `<div class="q">${esc(q)}</div><p>${esc(r.answer_summary)}</p>${r.claims.map(claimHtml).join("")}`; n.querySelectorAll("[data-r]").forEach(b => b.remove()); }
    catch (e) { n.remove(); throw e; } });
  el.querySelectorAll("[data-q]").forEach(b => b.onclick = () => ask(b.dataset.q));
  $("#qf").onsubmit = e => { e.preventDefault(); const v = $("#qi").value.trim(); if (v) { ask(v); $("#qi").value = ""; } };
}

/* ------------------------------------------------------------- report */
async function report(id, el) {
  let mode = "technical", inc = false;
  el.innerHTML = `<div class="card"><div class="row"><label style="margin:0">Mode <select id="rm"><option value="technical">Technical</option><option value="executive">Executive</option></select></label>
  <label style="margin:0"><input type="checkbox" id="ri"> include unverified claims</label><select id="rf" aria-label="Format"><option>pdf</option><option>docx</option><option>html</option></select><button class="btn p" id="rg">Generate file</button></div></div>
  <div id="rl"></div><iframe class="rep" id="rp" title="Report preview" sandbox></iframe>`;
  const prev = guard(async () => { const p = await api(`/cases/${id}/report/preview?mode=${mode}&include_unverified=${inc ? 1 : 0}`); $("#rp").srcdoc = p.html; });
  $("#rm").onchange = e => { mode = e.target.value; prev(); }; $("#ri").onchange = e => { inc = e.target.checked; prev(); };
  $("#rg").onclick = guard(async () => { toast("Rendering…"); await api(`/cases/${id}/reports`, { method: "POST", json: { mode, format: $("#rf").value, include_unverified: inc } }); toast("Report generated", "ok"); list(); });
  const list = guard(async () => { const rs = await api(`/cases/${id}/reports`);
    $("#rl").innerHTML = rs.length ? `<div class="card"><table><thead><tr><th>#</th><th>Mode</th><th>Format</th><th>Status</th><th>Created</th><th></th></tr></thead><tbody>${rs.map(r => `<tr><td>${r.id}</td><td>${esc(r.mode)}</td><td>${esc(r.format)}</td><td><span class="tag ${r.approved_by ? "ok" : ""}">${esc(r.status)}</span>${r.approved_by ? " by " + esc(r.approved_by) : ""}</td><td>${fmtTs(r.created_at)}</td>
      <td><a class="btn sm" href="${API}/reports/${r.id}/download">Download</a> ${!r.approved_by ? `<button class="btn sm" data-ap="${r.id}">Approve</button>` : ""}</td></tr>`).join("")}</tbody></table></div>` : "";
    el.querySelectorAll("[data-ap]").forEach(b => b.onclick = guard(async () => { const who = prompt("Approving analyst name"); if (!who) return; await api(`/reports/${b.dataset.ap}/approve`, { method: "POST", json: { approved_by: who } }); toast("Approved: watermark removed", "ok"); list(); })); });
  list(); prev();
}

/* ------------------------------------------------------------- three-pane replay */
async function replay(id, el) {
  const [s, p] = await Promise.all([api(`/cases/${id}/story`).catch(() => null), api(`/cases/${id}/report/preview?mode=executive`).catch(() => null)]);
  if (!s) { el.innerHTML = `<div class="card empty">Generate the attack story first to use the three-pane replay.</div>`; return; }
  el.innerHTML = `<div class="three"><div><h2>Raw events</h2><div id="p1" class="mut">Click a citation in the middle pane.</div></div>
  <div><h2>Explanation</h2><p>${esc(s.story.executive_summary)}</p>${s.story.attack_story.map(st => `<h3>${esc(st.stage)}</h3>${st.claims.map(c => `<div class="claim ${esc(c.status)}"><span class="tag ${c.type}">${esc(c.type)}</span> ${citeText(c.display_text || c.text)} ${cites(c.valid_event_ids)}</div>`).join("")}`).join("")}</div>
  <div><h2>Report preview</h2><iframe class="rep" style="height:100%" sandbox title="Report"></iframe></div></div>`;
  if (p) el.querySelector("iframe").srcdoc = p.html;
  el.querySelectorAll("[data-ev]").forEach(b => { b.onclick = async e => { e.stopPropagation(); e.stopImmediatePropagation();
    const ev = await api("/events/" + b.dataset.ev); $("#p1").innerHTML = `<dl class="kv">${["timestamp", "host", "user", "event_type", "process_name", "command_line", "file_path", "dst_ip", "domain"].filter(k => ev[k] != null).map(k => `<dt>${k}</dt><dd class="mono">${esc(ev[k])}</dd>`).join("")}</dl>`; }; });
}

route();
