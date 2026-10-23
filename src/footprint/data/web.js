"use strict";
// footprint's local web UI. Talks to the same machine's footprint server over SSE.

const KINDS = [
  { id: "person", label: "a person", fields: [["name", "full name", "Jane Doe", true], ["phone", "phone number", "+212 6 12 34 56 78", false], ["email", "email(s), comma-separated", "jane@example.com", false], ["username", "handle(s), comma-separated", "janedoe", false], ["company", "where they work", "Acme Inc", false], ["location", "city or country", "London", false]] },
  { id: "phone", label: "a phone number", fields: [["phone", "phone number, country code first", "+212 6 12 34 56 78", true], ["country", "country code if no +  (MA, FR, US)", "MA", false], ["name", "a name to go with it", "", false]] },
  { id: "email", label: "an email", fields: [["email", "email address", "jane@example.com", true], ["name", "a name to go with it", "", false]] },
  { id: "username", label: "a handle", fields: [["username", "handle", "janedoe", true], ["name", "a name to go with it", "", false]] },
  { id: "domain", label: "a domain", fields: [["domain", "domain or website", "example.com", true], ["company", "the organisation behind it", "", false]] },
  { id: "company", label: "a company", fields: [["company", "company name", "Acme Inc", true], ["domain", "its domain", "acme.com", false]] },
  { id: "ip", label: "an IP address", fields: [["ip", "IP address", "1.1.1.1", true]] },
];

const PHONE_HINT = "with the country code first, like +212 6 12 34 56 78, +33 6 12 34 56 78 or +1 415 555 0134";
const CATS = [
  ["phone", "Phone number"], ["company", "Company"], ["identity", "Identity"], ["profile", "Profiles"],
  ["email", "Email addresses"], ["breach", "Breaches"], ["code", "In public code"], ["domain", "Domains"],
  ["dns", "DNS"], ["website", "Website"], ["subdomain", "Subdomains"], ["host", "Hosts"],
  ["mention", "Web mentions"], ["dork", "Queries to run by hand"],
];
const CONF_RANK = { confirmed: 3, strong: 2, lead: 1, info: 0 };

let kind = "person";
let MODE = { public: false, allowed: KINDS.map((k) => k.id) };
const esc = (s) => String(s == null ? "" : s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const linkify = (u, t) => (/^https?:\/\//.test(u) ? `<a href="${esc(u)}" target="_blank" rel="noopener noreferrer">${esc(t || u)}</a>` : esc(t || u));

function visibleKinds() {
  return KINDS.filter((k) => MODE.allowed.includes(k.id));
}

function drawForm() {
  const kinds = visibleKinds();
  if (!kinds.some((k) => k.id === kind)) kind = kinds[0].id;
  const kc = document.getElementById("kinds");
  kc.innerHTML = "";
  kinds.forEach((k) => {
    const b = document.createElement("button");
    b.textContent = k.label;
    b.className = k.id === kind ? "on" : "";
    b.onclick = () => { kind = k.id; drawForm(); };
    kc.appendChild(b);
  });
  const fc = document.getElementById("fields");
  fc.innerHTML = "";
  const spec = KINDS.find((k) => k.id === kind);
  const fields = MODE.public ? spec.fields.filter(([n]) => !["name", "phone", "email", "location"].includes(n)) : spec.fields;
  fields.forEach(([name, label, ph, req]) => {
    const wrap = document.createElement("div");
    wrap.className = "field" + (spec.fields.length === 1 || label.length > 24 ? " full" : "");
    const hint = name === "phone" ? ` <span class="hint">(${esc(PHONE_HINT)})</span>` : "";
    wrap.innerHTML = `<label>${esc(label)}${req ? "" : " <span class='dim'>(optional)</span>"}${hint}</label><input type="text" id="f_${name}" placeholder="${esc(ph)}">`;
    fc.appendChild(wrap);
  });
  document.getElementById("formnote").textContent = "a person takes 30-50s; a domain or IP is quicker.";
}

function params() {
  const spec = KINDS.find((k) => k.id === kind);
  const p = new URLSearchParams();
  p.set("kind", kind);
  spec.fields.forEach(([name]) => {
    const el = document.getElementById("f_" + name);
    if (el && el.value.trim()) p.set(name, el.value.trim());
  });
  return p;
}

const state = { result: null, byCat: {} };

function run() {
  const p = params();
  const spec = KINDS.find((k) => k.id === kind);
  const first = spec.fields[0][0];
  if (!p.get(first) && !["person"].includes(kind)) { alert("fill in " + spec.fields[0][1]); return; }
  if (kind === "person" && !p.get("name") && !p.get("phone") && !p.get("email") && !p.get("username")) { alert("give at least a name"); return; }

  state.result = null; state.byCat = {};
  document.getElementById("out").innerHTML = "";
  document.getElementById("run").disabled = true;
  const prog = document.getElementById("progress");
  prog.classList.remove("hidden");
  const ptext = document.getElementById("progtext");
  const pbar = document.getElementById("progbar");
  ptext.innerHTML = "starting...";
  let done = 0, total = 24;

  const es = new EventSource("run?" + p.toString());
  const running = new Set();
  es.addEventListener("start", (e) => { running.add(JSON.parse(e.data).module); paint(); });
  es.addEventListener("module", (e) => {
    const d = JSON.parse(e.data);
    running.delete(d.module); done++;
    pbar.style.width = Math.min(100, (done / total) * 100) + "%";
    mergeFindings(d.findings);
    renderAll();
    paint();
  });
  es.addEventListener("pivot", () => { ptext.innerHTML = '<span class="run">round two</span>: chasing what the first pass turned up...'; done = 0; });
  es.addEventListener("error_line", (e) => { /* collected into result at the end */ });
  es.addEventListener("done", (e) => {
    state.result = JSON.parse(e.data);
    es.close();
    prog.classList.add("hidden");
    document.getElementById("run").disabled = false;
    renderAll(true);
  });
  es.onerror = () => {
    ptext.textContent = "connection closed.";
    document.getElementById("run").disabled = false;
    es.close();
  };
  function paint() {
    const names = [...running];
    ptext.innerHTML = names.length ? `<span class="run">working</span>: ${names.map(esc).join(", ")}` : "wrapping up...";
  }
}

function mergeFindings(list) {
  (list || []).forEach((f) => {
    const arr = (state.byCat[f.category] = state.byCat[f.category] || []);
    const key = f.category + "|" + f.source.toLowerCase() + "|" + (f.value || "").toLowerCase().replace(/\/$/, "");
    const i = arr.findIndex((x) => x._key === key);
    f._key = key;
    if (i < 0) arr.push(f);
    else if (CONF_RANK[f.confidence] > CONF_RANK[arr[i].confidence]) arr[i] = f;
  });
}

function confSpan(c) { return `<span class="c-${c}">${c}</span>`; }

function renderAll(final) {
  const out = document.getElementById("out");
  let html = "";
  if (final && state.result) html += picture(state.result) + counts(state.result);
  CATS.forEach(([cat, title]) => {
    const fs = (state.byCat[cat] || []).slice().sort((a, b) => CONF_RANK[b.confidence] - CONF_RANK[a.confidence] || a.source.localeCompare(b.source));
    if (!fs.length) return;
    html += section(cat, title, fs, final);
  });
  if (final && state.result) {
    const p = new URLSearchParams(params());
    html += `<div class="downloads"><a href="report?${p}">open the full HTML report</a> <a href="result.json?${p}">download the JSON</a></div>`;
    if ((state.result.errors || []).length) {
      html += `<h2>Notes (${state.result.errors.length})</h2><table>` + state.result.errors.map((e) => `<tr><td class="k">${esc(e.source)}</td><td class="err">${esc(e.error)}</td></tr>`).join("") + "</table>";
    }
  }
  html += `<footer>Everything here is public already. Run it on yourself, your company, or someone who asked you to.</footer>`;
  out.innerHTML = html;
}

function picture(r) {
  const p = r.picture;
  if (!p || (!p.lines.length && !p.open_first.length)) return "";
  let h = `<div class="card picture"><div class="pic-label">the picture</div>`;
  if (p.headline) h += `<div class="pic-head">${esc(p.headline)}</div>`;
  p.lines.forEach(([l, t]) => { h += `<div class="pic-row"><span class="l">${esc(l)}:</span> <span class="${l === "worth closing" ? "warn" : ""}">${esc(t)}</span></div>`; });
  if (p.open_first.length) {
    h += `<div class="dim" style="margin-top:8px">open first:</div>`;
    p.open_first.forEach(([w, u]) => { h += `<div class="pic-row">&nbsp;&nbsp;<span class="k">${esc(w)}</span> ${linkify(u)}</div>`; });
  }
  return h + "</div>";
}

function counts(r) {
  const c = { confirmed: 0, strong: 0, lead: 0, info: 0 };
  (r.findings || []).forEach((f) => { if (f.category !== "dork") c[f.confidence]++; });
  return `<div class="card"><div class="counts">${["confirmed", "strong", "lead", "info"].map((k) => `${confSpan(k)} ${c[k]}`).join("")}</div><div class="dim">${r.checks} checks</div></div>`;
}

function section(cat, title, fs, final) {
  let body = "";
  if (cat === "profile") {
    const sure = fs.filter((f) => CONF_RANK[f.confidence] >= 2);
    const leads = fs.filter((f) => f.confidence === "lead");
    body = rows(sure, cat);
    if (leads.length) {
      const by = {};
      leads.forEach((f) => { const u = (f.details && f.details.username) || "?"; (by[u] = by[u] || []).push(f); });
      body += `<div style="margin-top:10px"></div>`;
      Object.entries(by).sort((a, b) => b[1].length - a[1].length).forEach(([u, g]) => {
        body += `<div class="lead-group"><span class="h">${esc(u)}</span> <span class="dim">(${g.length})</span>: ${g.map((f) => linkify(f.value, f.source)).join(", ")}</div>`;
      });
      return `<h2>${esc(title)} (${sure.length} tied, ${leads.length} leads)</h2>${body}`;
    }
    return `<h2>${esc(title)} (${sure.length})</h2>${body}`;
  }
  if (cat === "dork") {
    body = `<p class="dim">Google and the big social sites block scripts. Run these yourself.</p><table>` +
      fs.map((f) => `<tr><td class="dim">${esc(f.title)}</td><td>${f.value.startsWith("http") ? linkify(f.value) : "<code>" + esc(f.value) + "</code>"} ${f.details && f.details.google ? linkify(f.details.google, "google") : ""}</td></tr>`).join("") + "</table>";
    return `<h2>${esc(title)} (${fs.length})</h2>${body}`;
  }
  return `<h2>${esc(title)} (${fs.length})</h2>${rows(fs, cat)}`;
}

function rows(fs, cat) {
  if (!fs.length) return "";
  if (cat === "profile" || cat === "identity" || cat === "company") {
    return `<table><tr><th>Source</th><th>Conf</th><th>Where</th><th>Why</th></tr>` +
      fs.map((f) => `<tr><td class="k">${esc(f.source)}</td><td>${confSpan(f.confidence)}</td><td>${linkify(f.value)}</td><td class="dim">${esc(f.evidence)}</td></tr>`).join("") + "</table>";
  }
  if (cat === "mention") {
    return `<table><tr><th>Conf</th><th>Page</th><th>Why</th></tr>` +
      fs.map((f) => `<tr><td>${confSpan(f.confidence)}</td><td><span class="k">${esc(f.title)}</span><br>${linkify(f.value)}<br><span class="snip">${esc((f.details && f.details.snippet) || "")}</span></td><td class="dim">${esc(f.evidence)} (${esc(f.source)})</td></tr>`).join("") + "</table>";
  }
  return `<table><tr><th>What</th><th>Conf</th><th>Value</th><th>Why</th></tr>` +
    fs.map((f) => `<tr><td class="k">${esc(f.title)}</td><td>${confSpan(f.confidence)}</td><td>${linkify(f.value)}</td><td class="dim">${esc(f.evidence)}</td></tr>`).join("") + "</table>";
}

function applyMode() {
  const tag = document.querySelector("header .tag");
  if (MODE.public) {
    if (tag) tag.innerHTML = "<b>look up a domain, a company, an IP or a handle</b> &middot; a public, read-only recon tool";
    const banner = document.createElement("div");
    banner.className = "card";
    banner.style.borderColor = "var(--acc-dim)";
    banner.innerHTML = '<div class="dim">This is the public build: it looks up <b>infrastructure and handles</b>, not people. To research a person by name, phone or email, run footprint on your own machine: <a href="https://github.com/RedaKarrach/footprint" target="_blank" rel="noopener">github.com/RedaKarrach/footprint</a>. Everything it reads is already public.</div>';
    const form = document.getElementById("form");
    form.parentNode.insertBefore(banner, form);
  }
  drawForm();
}

fetch("mode").then((r) => r.json()).then((m) => { MODE = m; applyMode(); }).catch(() => drawForm());
document.getElementById("run").onclick = run;
document.addEventListener("keydown", (e) => { if (e.key === "Enter" && e.target.tagName === "INPUT") run(); });
