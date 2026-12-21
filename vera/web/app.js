// vERA Console: vanilla JS, no dependencies, no build step, same-origin only.
// Everything that came from a target or a run is inserted with textContent.
"use strict";
const $ = (s) => document.querySelector(s);
const state = { token: localStorage.getItem("vera.operatorToken") || "", run: null, live: false, abort: null };

function el(tag, text, cls) {
  const e = document.createElement(tag);
  if (text !== undefined && text !== null) e.textContent = String(text);
  if (cls) e.className = cls;
  return e;
}

async function api(path, opts = {}) {
  const headers = Object.assign({ Authorization: "Bearer " + state.token }, opts.headers || {});
  if (opts.body) headers["Content-Type"] = "application/json";
  const r = await fetch(path, Object.assign({}, opts, { headers }));
  if (!r.ok) {
    let msg = r.status + "";
    try { const j = await r.json(); msg = j.error + ": " + j.message; } catch (_) { /* not JSON */ }
    throw new Error(msg);
  }
  const ct = r.headers.get("content-type") || "";
  return ct.includes("application/json") ? r.json() : r.text();
}

async function loadVersion() {
  try { const h = await (await fetch("/health")).json(); $("#version").textContent = h.version; } catch (_) { /* offline */ }
}

async function loadRuns() {
  const body = $("#run-table tbody");
  body.replaceChildren();
  try {
    const runs = await api("/api/runs");
    $("#login-status").textContent = "token accepted";
    for (const r of runs) {
      const tr = el("tr", null, "clickable");
      tr.append(el("td", r.run_id, "id"), el("td", r.target), el("td", r.date), el("td", r.status),
        el("td", `${r.confirmed} confirmed / ${r.hardening} hardening / ${r.unverified} unverified`));
      tr.addEventListener("click", () => openRun(r.run_id, r.status));
      body.append(tr);
    }
  } catch (e) {
    $("#login-status").textContent = e.message;
  }
}

function addMeta(k, v) { $("#meta").append(el("dt", k), el("dd", v)); }

async function openRun(runId, status) {
  if (state.abort) state.abort.abort();
  state.run = runId;
  state.live = status === "running";
  $("#detail").hidden = false;
  $("#detail-id").textContent = runId;
  for (const id of ["#meta", "#actions", "#confirms", "#coverage"]) $(id).replaceChildren();
  $("#finding-table tbody").replaceChildren();
  $("#trace").textContent = "";
  if (status === "running") {
    addMeta("status", "running");
    const c = el("button", "Cancel run");
    c.addEventListener("click", () => api(`/api/assess/${runId}/cancel`, { method: "POST" }).catch((e) => alert(e.message)));
    $("#actions").append(c);
  }
  streamTrace(runId);
  if (status !== "running") await showResults(runId);
  $("#detail").scrollIntoView();
}

async function showResults(runId) {
  let d;
  try { d = await api(`/api/runs/${runId}`); } catch (e) { if (runId === state.run) addMeta("error", e.message); return; }
  if (runId !== state.run) return; // the operator opened another run meanwhile
  for (const id of ["#meta", "#actions", "#coverage"]) $(id).replaceChildren();
  $("#finding-table tbody").replaceChildren();
  const h = d.findings.header, c = d.coverage;
  for (const [k, v] of [["target", h.target], ["date", h.date], ["status", h.run_status], ["duration", c.duration_s + "s"],
    ["manifest_sha256", h.manifest_sha256], ["js_rendering", h.js_rendering + (h.js_rendering_caveat ? " — " + h.js_rendering_caveat : "")]]) addMeta(k, v);
  const links = $("#actions");
  for (const [label, path, name] of [["Download report.md", "report?format=md", "report.md"], ["Download audit.jsonl", "audit", "audit.jsonl"]]) {
    const b = el("button", label);
    b.addEventListener("click", () => download(`/api/runs/${runId}/${path}`, `${runId}-${name}`));
    links.append(b, document.createTextNode(" "));
  }
  const body = $("#finding-table tbody");
  for (const sec of ["findings", "hardening", "unverified"]) {
    for (const f of d.findings[sec]) {
      const tr = el("tr");
      const sev = el("td"); sev.append(el("span", f.severity, "sev sev-" + f.severity));
      const st = sec === "unverified" ? "unverified" : (f.status || "open");
      const rt = el("button", "Retest " + f.id);
      rt.addEventListener("click", () => retest(f.id, runId, rt));
      const act = el("td"); act.append(rt);
      tr.append(el("td", f.id, "id"), el("td", f.title), sev, el("td", st, "status-" + st), el("td", f.method + " " + f.endpoint), act);
      body.append(tr);
    }
  }
  const cov = $("#coverage");
  cov.append(el("p", `tested ${c.tested.length} · blocked ${c.blocked.length} · unknown ${c.unknown.length} · requests ${c.requests_sent} · budget exhausted: ${c.budget_exhausted ? "yes" : "no"}`));
  const ul = el("ul");
  for (const b of c.blocked) ul.append(el("li", `${b.reason} — ${b.target}`));
  cov.append(ul);
}

async function download(path, name) {
  try {
    const text = await api(path);
    const a = el("a");
    a.href = URL.createObjectURL(new Blob([typeof text === "string" ? text : JSON.stringify(text)], { type: "text/plain" }));
    a.download = name; a.click();
  } catch (e) { alert(e.message); }
}

async function retest(fid, runId, btn) {
  btn.disabled = true; btn.textContent = "retesting…";
  try {
    const r = await api(`/api/retest/${fid}`, { method: "POST", body: JSON.stringify({ run_id: runId }) });
    btn.textContent = (r.reverified ? "still present" : "not reproduced (fixed)") + ` · exit ${r.exit_code}`;
  } catch (e) { btn.textContent = e.message; }
}

function showConfirm(runId, req) {
  const box = el("div", null, "confirm");
  box.id = "confirm-" + req.probe_id;
  const params = Object.entries(req.params || {}).map(([k, v]) => `${k}=${v}`).join(", ");
  box.append(el("strong", `Probe ${req.tool} ${req.method} ${req.endpoint}`), el("div", params),
    el("div", `requested by ${req.agent}; auto-deny at ${req.expires_at}`));
  for (const decision of ["allow", "deny"]) {
    const b = el("button", decision === "allow" ? "Allow" : "Deny");
    b.addEventListener("click", async () => {
      try {
        await api(`/api/assess/${runId}/confirm`, { method: "POST", body: JSON.stringify({ probe_id: req.probe_id, decision }) });
        box.remove();
      } catch (e) { box.append(el("div", e.message, "error")); }
    });
    box.append(b, document.createTextNode(" "));
  }
  $("#confirms").append(box);
}

function onEvent(runId, ev, data, id) {
  if (runId !== state.run) return; // a stream of a run that is no longer open
  if (ev === "probe_request") { showConfirm(runId, data); return; }
  if (ev === "probe_allowed_by_operator" || ev === "probe_denied_by_operator") {
    const box = document.getElementById("confirm-" + data.probe_id);
    if (box) box.remove();
  }
  const t = $("#trace");
  const summary = data.tool || data.agent || data.finding_id || data.reason || data.status || "";
  t.textContent += `${id ? "#" + id + " " : ""}${ev} ${typeof summary === "string" ? summary : ""}\n`;
  t.scrollTop = t.scrollHeight;
  if ((ev === "run_completed" || ev === "run_failed") && state.live) { // only a run we watched live needs a refresh
    state.live = false;
    setTimeout(() => { loadRuns(); showResults(runId); }, 500);
  }
}

// SSE over fetch (EventSource cannot send the Authorization header).
async function streamTrace(runId) {
  const ctl = new AbortController();
  state.abort = ctl;
  let r;
  try {
    r = await fetch(`/api/assess/${runId}/events`, { headers: { Authorization: "Bearer " + state.token }, signal: ctl.signal });
  } catch (_) { return; }
  if (!r.ok) { $("#trace").textContent = "stream refused: " + r.status; return; }
  const reader = r.body.getReader(), dec = new TextDecoder();
  let buf = "";
  for (;;) {
    let chunk;
    try { chunk = await reader.read(); } catch (_) { return; }
    if (chunk.done) return;
    buf += dec.decode(chunk.value, { stream: true });
    let i;
    while ((i = buf.indexOf("\n\n")) >= 0) {
      const block = buf.slice(0, i); buf = buf.slice(i + 2);
      let ev = "message", id = null, data = "";
      for (const line of block.split("\n")) {
        if (line.startsWith("event: ")) ev = line.slice(7);
        else if (line.startsWith("id: ")) id = line.slice(4);
        else if (line.startsWith("data: ")) data += line.slice(6);
      }
      if (!data) continue; // comment / heartbeat
      try { onEvent(runId, ev, JSON.parse(data), id); } catch (_) { /* malformed */ }
    }
  }
}

$("#save-token").addEventListener("click", () => {
  state.token = $("#token").value.trim(); localStorage.setItem("vera.operatorToken", state.token); $("#token").value = ""; loadRuns();
});
$("#forget-token").addEventListener("click", () => { state.token = ""; localStorage.removeItem("vera.operatorToken"); loadRuns(); });
$("#refresh").addEventListener("click", loadRuns);
$("#assess-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = new FormData(e.target), body = Object.fromEntries(f.entries());
  if (!body.scope_path) delete body.scope_path;
  try {
    const r = await api("/api/assess", { method: "POST", body: JSON.stringify(body) });
    $("#assess-status").textContent = `started ${r.run_id}` + (r.warning ? ` (warning: ${r.warning})` : "");
    await loadRuns();
    openRun(r.run_id, "running");
  } catch (err) { $("#assess-status").textContent = err.message; }
});
loadVersion();
if (state.token) loadRuns();
