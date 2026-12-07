"use strict";
const CASE = unpackCase(JSON.parse(document.getElementById("case-data").textContent));
// The page's data as written packed (case_report/pack.py, which says how): tables as field names once and rows of
// values, repeated texts once. Unpacked here to the same rows, keys in the same order, a repeated text shared.
function unpackCase(v) {
  if (Array.isArray(v)) return v.map(unpackCase);
  if (v === null || typeof v !== "object") return v;
  const kind = v["\u0000p"];
  if (kind === 1 && Array.isArray(v.k) && Array.isArray(v.r)) return unpackRows(v);
  if (kind === 2 && Array.isArray(v.i) && v.v) {
    const rows = unpackRows(v.v), out = {};
    v.i.forEach((id, n) => { out[id] = rows[n]; });
    return out;
  }
  const out = {};
  for (const k of Object.keys(v)) out[k] = unpackCase(v[k]);
  return out;
}
function unpackRows(t) {
  const names = t.k, words = names.map((_, i) => (t.d || {})[String(i)] || null), shapes = t.s || null;
  const all = names.map((_, i) => i);
  return t.r.map(row => {
    const fields = shapes ? shapes[row[0]] : all, start = shapes ? 1 : 0, obj = {};
    for (let j = 0; j < fields.length; j++) {
      const i = fields[j], x = row[start + j], w = words[i];
      obj[names[i]] = w ? (x === null ? null : w[x]) : unpackCase(x);
    }
    return obj;
  });
}
// Menu groups: [heading or null, [[section, label], ...]].
const NAV = [
  [null, [["overview", "Overview"]]],
  // the joined-up views first, then each host's and the raw alerts
  ["Triage", [["incidents", "Activity clusters"], ["leads", "Leads"], ["detections", "Alerts"], ["highlights", "Notable events"],
    ["keywordhits", "Keyword & IOC hits"], ["flags", "My flags"]]],
  ["Across the case", [["casetimeline", "Case timeline"], ["lateral", "Lateral movement"], ["rdpmap", "RDP connections (map)"],
    ["ipaddresses", "IP addresses (event logs)"]]],
  ["System profile", [["system", "System"], ["network", "Network settings"], ["hostsfile", "Hosts file"], ["security", "Security settings"],
    ["audit", "Audit policy"], ["software", "Software"], ["grouppolicy", "Group Policy & DNS server"], ["certificates", "Certificates (AD CS)"]]],
  ["Access & logons", [["users", "Users & groups"], ["logons", "Logons"], ["sessions", "Logon sessions"], ["dcauth", "Domain controller authentication"],
    ["credentials", "Credentials"], ["rdp", "Remote Desktop"], ["ssh", "SSH"], ["weblogs", "Web server logs"], ["webfiles", "Web server files"]]],
  ["Program execution", [["prefetch", "Prefetch"], ["amcache", "Amcache files"], ["bam", "BAM / DAM"], ["shimcache", "Shimcache (presence, not execution)"], ["pca", "PCA"],
    ["powershell", "PowerShell history"], ["lolbas", "LOLBAS binaries"], ["writable", "Programs in user-writable folders"], ["otherexec", "Other execution evidence"]]],
  ["Persistence", [["autostart", "Autostart"], ["services", "Services"], ["tasks", "Scheduled tasks"], ["wmi", "WMI"], ["bits", "BITS jobs"]]],
  ["Files & user activity", [["recent", "Recent files & MRUs"], ["lnk", "LNK files"], ["jumplists", "Jump lists"], ["shellbags", "ShellBags"],
    ["browser", "Browser history"], ["timeline", "Windows Timeline"], ["userassist", "UserAssist"], ["featureusage", "Taskbar (FeatureUsage)"],
    ["usb", "USB & storage devices"], ["srum", "SRUM"]]],
  ["Deleted & recovered", [["recyclebin", "Recycle Bin"], ["shadowcopies", "Volume shadow copies"], ["regdeleted", "Deleted registry entries"],
    ["regreplay", "Registry transaction logs"]]],
  ["Linux", [["lxsystem", "System & accounts"], ["lxlogins", "Logins & SSH"], ["lxlive", "Processes & network (live)"], ["lxpkgs", "Packages, storage & containers"], ["lxpersist", "Persistence"], ["lxhistory", "Shell history"],
    ["lxaudit", "Audit log (auditd)"], ["lxfiles", "Files worth a look"], ["lxgtfo", "GTFOBins"], ["lxsigma", "Sigma rules"], ["lxtracks", "Covering tracks"]]],
  ["Network logs", [["netsources", "Log sources"], ["netconn", "Connections"], ["netbeacons", "Beaconing"], ["netdenied", "Denied traffic"],
    ["nettransfers", "Largest transfers"], ["netweb", "Web requests"], ["netusers", "Users & VPN"]]],
  ["Memory", [["memoverview", "Memory overview"], ["memproc", "Processes"], ["memevil", "FindEvil"], ["memtimeline", "Timeline around the incident"],
    ["memnet", "Connections & DNS"], ["memhandles", "Handles"], ["memmods", "Modules"], ["memexec", "Prefetch & Amcache"],
    ["mempersist", "Services, drivers & tasks"]]],
  // the case server's pages for files: each host's $MFT as folders (/fs), and the files theramin wrote and copied (/jsonl)
  ["Case files & tools", [["fsbrowse", "Browse filesystem"], ["evidence", "Evidence files"], ["casefiles", "Case files"], ["casehosts", "Case hosts"],
    ["processing", "Processing time"]]],
  ["Reference", [["eventlog", "Event log overview"], ["regref", "Registry reference"], ["symbols", "Symbols reference"], ["dfirref", "DFIR reference (dfir-scripts)"]]],
];
// Menu groups start closed; the current section's group and any the viewer opened are shown. "shut" is
// the current section's group closed by the viewer, until the section changes.
const state = {host: "*", section: "overview", reveal: false, opened: new Set(), shut: new Set(), q: "", prefill: "", session: null};
try { state.opened = new Set(JSON.parse(localStorage.getItem("case-summary-opened") || "[]")); } catch (e) { /* storage unavailable */ }

// ---- DOM helpers (all data goes in as text, never as HTML) ----
function el(tag, attrs, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === "class") n.className = v; else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v === true ? "" : v);
  }
  for (const k of kids.flat()) if (k != null && k !== false) n.append(k instanceof Node ? k : String(k));
  return n;
}
const dash = () => el("span", {class: "muted"}, "—");
// The flag: a pennant hanging down with a swallowtail notch, filled when set.
function flagIcon(on) {
  const ns = "http://www.w3.org/2000/svg", svg = document.createElementNS(ns, "svg"), path = document.createElementNS(ns, "path");
  for (const [k, v] of Object.entries({viewBox: "0 0 12 16", width: "11", height: "15", class: "flagicon", "aria-hidden": "true"})) svg.setAttribute(k, v);
  for (const [k, v] of Object.entries({d: "M1.5 1.5h9v13l-4.5-4-4.5 4z", fill: on ? "currentColor" : "none", stroke: "currentColor",
    "stroke-width": "1.5", "stroke-linejoin": "round"})) path.setAttribute(k, v);
  svg.append(path);
  return svg;
}
// An eye: a row shown (click to hide it), or struck through for a hidden row shown with "Show hidden" (click to unhide)
function hideIcon(hidden) {
  const ns = "http://www.w3.org/2000/svg", svg = document.createElementNS(ns, "svg");
  for (const [k, v] of Object.entries({viewBox: "0 0 16 16", width: "14", height: "14", class: "hideicon", "aria-hidden": "true"})) svg.setAttribute(k, v);
  const add = (tag, attrs) => { const n = document.createElementNS(ns, tag); for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v); svg.append(n); };
  const line = {fill: "none", stroke: "currentColor", "stroke-width": "1.4", "stroke-linecap": "round", "stroke-linejoin": "round"};
  add("path", {d: "M1.5 8s2.4-4.5 6.5-4.5S14.5 8 14.5 8 12.1 12.5 8 12.5 1.5 8 1.5 8z", ...line});
  add("circle", {cx: "8", cy: "8", r: "2", ...line});
  if (hidden) add("path", {d: "M2.5 13.5l11-11", ...line});
  return svg;
}
function t(v) { return v ? String(v).replace("T", " ").replace(/\.\d+Z$/, "Z") : null; }
// The search text, as the record search reads it (clickhouse_search.parse_query): words (each must appear, ignoring
// case), "quoted text" as one piece, - in front of a word, phrase or group excludes it, OR (in capitals) or | takes
// either side, ( ) groups; words side by side bind closer than OR. A lowercase "or" is a word; a missing ) closes at
// the end, a stray one is ignored. A tree: ["term", text] | ["not", node] | ["and", [..]] | ["or", [..]]; null if empty.
function queryTokens(q) {
  const out = [], re = /(-?)"([^"]*)"|(-?\()|(\))|(\S+)/g, count = (w, c) => w.split(c).length - 1;
  let m;
  while ((m = re.exec(q || ""))) {
    if (m[2] !== undefined) { if (m[2]) out.push([m[1] ? "-term" : "term", m[2]]); }
    else if (m[3]) out.push([m[3][0] === "-" ? "-(" : "(", ""]);
    else if (m[4]) out.push([")", ""]);
    else {
      let w = m[5];
      if (w === "OR" || w === "|") { out.push(["or", ""]); continue; }
      let close = 0;
      while (w.length > 1 && w.endsWith(")") && count(w, ")") > count(w, "(")) { w = w.slice(0, -1); close++; }
      const neg = w.length > 1 && w[0] === "-", text = neg ? w.slice(1) : w;
      if (text) out.push([neg ? "-term" : "term", text]);
      for (let i = 0; i < close; i++) out.push([")", ""]);
    }
  }
  return out;
}
function parseQuery(q) {
  const toks = queryTokens(q);
  let i = 0, depth = 0;
  function expr() {
    const alts = [];
    let cur = [];
    while (i < toks.length) {
      const [kind, text] = toks[i];
      i++;
      if (kind === ")") { if (depth) break; continue; }
      if (kind === "or") { if (cur.length) alts.push(cur); cur = []; }
      else if (kind === "term" || kind === "-term") { const n = ["term", text.toLowerCase()]; cur.push(kind === "-term" ? ["not", n] : n); }
      else { depth++; const inner = expr(); depth--; if (inner) cur.push(kind === "-(" ? ["not", inner] : inner); }
    }
    if (cur.length) alts.push(cur);
    const groups = alts.map(g => g.length === 1 ? g[0] : ["and", g]);
    return !groups.length ? null : groups.length === 1 ? groups[0] : ["or", groups];
  }
  return expr();
}
// tree tested against lowercased text; queryWords: the pieces looked for (not the excluded), for highlighting
function queryMatch(tree, lower) {
  if (!tree) return true;
  const [kind, x] = tree;
  return kind === "term" ? lower.includes(x) : kind === "not" ? !queryMatch(x, lower)
    : kind === "and" ? x.every(n => queryMatch(n, lower)) : x.some(n => queryMatch(n, lower));
}
function queryWords(tree, neg = false, out = []) {
  if (!tree) return out;
  if (tree[0] === "term") { if (!neg) out.push(tree[1]); }
  else if (tree[0] === "not") queryWords(tree[1], !neg, out);
  else for (const n of tree[1]) queryWords(n, neg, out);
  return out;
}
function val(v) {
  if (v == null || v === "" || (Array.isArray(v) && !v.length)) return dash();
  if (Array.isArray(v)) return v.map(x => el("span", {class: "chip"}, x));
  if (typeof v === "boolean") return v ? "yes" : "no";
  return String(v);
}
const badge = (text, kind) => el("span", {class: "badge b-" + kind}, text);
function kv(pairs) {
  const dl = el("dl", {class: "kv"});
  for (const [k, v] of pairs) dl.append(el("dt", {}, k), el("dd", {}, v instanceof Node || Array.isArray(v) ? v : val(v)));
  return dl;
}
function stat(label, value) { return el("div", {class: "stat"}, el("div", {class: "label"}, label), el("div", {class: "value"}, val(value))); }

// ---- table: columns [{key, label, render(row), sort(row), cls}], filter box, sortable, toggles ----
function table(rows, columns, opts) {
  opts = opts || {};
  const box = el("div", {});
  let sortKey = opts.sort || null, asc = opts.asc !== false, query = state.prefill || "";
  // Opened from the case search: every row that matched is shown, so no checkbox starts on.
  const flags = opts.flags !== false, section = state.section;
  const toggles = [...(opts.toggles || []), ...(flags ? [{label: "Only flagged", keep: r => !!FLAGS[rowId(r, section)], default: false}] : [])]
    .map(tg => ({...tg, on: state.prefill ? false : tg.default !== false}));
  const count = el("span", {});
  const search = el("input", {type: "search", placeholder: "Filter…", value: state.prefill || null, oninput: e => { query = e.target.value; draw(); }});
  const bar = el("div", {class: "tablebar"}, search, count);
  for (const tg of toggles) {
    const cb = el("input", {type: "checkbox", checked: tg.on, onchange: e => { tg.on = e.target.checked; draw(); }});
    bar.append(el("label", {}, cb, tg.label));
  }
  // Rows the analyst hid (the eye beside the flag): left out unless "Show hidden", which appears once one is hidden
  const isHidden = r => flags && !!HIDDEN_ROWS[rowId(r, section)];
  let showHidden = false;
  const hiddenText = el("span", {});
  const hiddenLabel = el("label", {}, el("input", {type: "checkbox", onchange: e => { showHidden = e.target.checked; draw(); }}), hiddenText);
  if (flags) bar.append(hiddenLabel);
  const scroll = el("div", {class: "scroll"});
  box.append(bar, scroll);
  // opts.extraText: more text the filter matches that no column shows (Prefetch: the loaded files).
  const text = r => (columns.map(c => { const v = c.text ? c.text(r) : r[c.key]; return v == null ? "" : (Array.isArray(v) ? v.join(" ") : String(v)); }).join(" ")
    + (opts.extraText ? " " + opts.extraText(r) : "")).toLowerCase();
  function draw() {
    const nOutside = winOn() ? rows.filter(r => !inWindow(r)).length : 0;
    const nHidden = flags ? rows.filter(isHidden).length : 0;
    hiddenLabel.style.display = nHidden ? "" : "none";
    hiddenText.textContent = `Show hidden (${nHidden})`;
    let shown = rows.filter(r => (showHidden || !isHidden(r)) && (!nOutside || inWindow(r)) && toggles.every(tg => !tg.on || tg.keep(r)));
    const tree = parseQuery(query);
    if (tree) shown = shown.filter(r => queryMatch(tree, text(r)));
    if (sortKey) {
      const c = columns.find(c => c.key === sortKey);
      const get = c.sort || (r => r[c.key]);
      shown = [...shown].sort((a, b) => {
        const x = get(a), y = get(b);
        if (x == null && y == null) return 0; if (x == null) return 1; if (y == null) return -1;
        const r = typeof x === "number" && typeof y === "number" ? x - y : String(x).localeCompare(String(y), undefined, {numeric: true});
        return asc ? r : -r;
      });
    }
    count.textContent = (shown.length === rows.length ? `${rows.length} rows` : `${shown.length} of ${rows.length} rows`) +
      (nHidden ? ` (${nHidden} hidden)` : "") + (nOutside ? ` (${nOutside} outside the time window)` : "");
    // The header flag flags every row shown (after the filter and toggles), or unflags them when all are flagged.
    const shownFlagged = shown.filter(r => FLAGS[rowId(r, section)]).length;
    const allFlagged = shown.length > 0 && shownFlagged === shown.length;
    const flagAll = el("button", {type: "button", class: "flag" + (allFlagged ? " on" : ""), "aria-pressed": allFlagged ? "true" : "false",
      title: allFlagged ? `Unflag the ${shown.length} rows shown` : `Flag the ${shown.length} rows shown (${shownFlagged} flagged) for the Spreadsheet of Doom`,
      onclick: () => {
        if (!shown.length) return;
        if (allFlagged) {
          if (shown.length > 200 && !confirm(`Unflag all ${shown.length} rows shown?`)) return;
          for (const r of shown) delete FLAGS[rowId(r, section)];
        } else {
          const todo = shown.filter(r => !FLAGS[rowId(r, section)]);
          if (todo.length > 200 && !confirm(`Flag ${todo.length} rows? Narrow the table with the filter first to flag fewer.`)) return;
          for (const r of todo) FLAGS[rowId(r, section)] = flagRecord(r, columns, section, box);
        }
        saveFlags(); draw();
      }}, flagIcon(allFlagged));
    // The icon cell: the flag and pivot buttons, and the record button -- also on tables without flags when rows have records
    const icons = flags || rows.some(r => (Array.isArray(r._rec) && r._rec.length) || typeof r.doc_id === "string");
    const head = el("tr", {}, icons ? el("th", {class: "flagcell"}, flags ? flagAll : null) : null, columns.map(c => el("th", {
      class: c.key === sortKey ? "sorted" + (asc ? " asc" : "") : null,
      onclick: () => { if (sortKey === c.key) asc = !asc; else { sortKey = c.key; asc = true; } draw(); }}, c.label)));
    const body = shown.map(r => el("tr", {class: isHidden(r) ? "hiddenrow" : null}, icons ? el("td", {class: "flagcell"},
      flags ? flagButton(r, columns, section, box) : null, flags ? hideButton(r, section, draw) : null,
      flags ? pivotButton(r, columns) : null, recButton(r, columns)) : null,
      columns.map(c => el("td", {class: c.cls}, c.render ? c.render(r) : val(r[c.key])))));
    scroll.replaceChildren(resizable(el("table", {}, el("thead", {}, head), el("tbody", {}, body.length ? body
      : [el("tr", {}, el("td", {colspan: columns.length + (icons ? 1 : 0), class: "muted"}, rows.length ? "No rows match." : "No records."))])),
      section + "|" + columns.map(c => c.label).join("|")));
  }
  draw();
  return box;
}
const col = (key, label, extra) => ({key, label, ...(extra || {})});

// ---- pivots: a row's time or file, opened in th_case_query.py or copied as DuckDB SQL ----
// The SQL is case_query.py's PIVOT_SQL, which the page runs with bound parameters; here the values are filled in.
// Only a time with its zone (Z or an offset) pivots: a local time left in a record's data isn't UTC.
const PIVOTS = CASE.pivots || null;
// Served by th_case_query.py (/summary/N): its pivots open on the same server. Opened as a file: the server set in the menu.
const SERVED_META = document.querySelector('meta[name="th-case-query"]');
const PIVOT_SERVED = !!SERVED_META && /^https?:$/.test(location.protocol);
const PIVOT_SERVER_KEY = "case-summary-pivot-server";
// Served: the case's base -- data-base, relative to this page ("." at the case's own /, ".." at /summary/N; older
// servers: none, the page being <base>/summary/N). th_case_query.py: /, or /cases/<name>/ with --cases-root.
function servedBase() { return new URL((SERVED_META && SERVED_META.dataset.base) || "..", location.href).pathname.replace(/\/$/, ""); }
// The header's links, the ways to search the case: served, the list of cases and the server's search pages (record
// search -- or the query page without ClickHouse --, keyword lists, saved queries); and Ask AI, this page's own (it
// says there when it needs the server). The file pages are in the menu's Case files & tools group.
let ASK_BUTTON = null, REPORT_BUTTON = null;
// The report (reportPage): a button at the top right, beside the theme toggle (the user, 2026-11-19; it was "Client
// report" in Reference & tools). Not on CaseMemory.html, whose menu never had it.
function reportButton() {
  if (MODE === "memory") return;
  REPORT_BUTTON = el("button", {type: "button", class: "reportbtn",
    title: "Write up the case from your flagged rows and their notes: print to PDF, or download / save it with the case",
    onclick: () => go({section: "report"})}, "Create Report");
  const toggle = document.querySelector(".topbar .theme-toggle");
  if (toggle) toggle.before(REPORT_BUTTON); else document.querySelector(".topbar").append(REPORT_BUTTON);
}
let HOME_LINK = null;
function headerLinks() {
  const nav = document.createElement("nav");
  nav.className = "serverlinks";
  const add = (href, text, title) => { const a = document.createElement("a"); a.href = href; a.textContent = text; if (title) a.title = title; nav.append(a); };
  if (PIVOT_SERVED && SERVED_META.dataset.links !== undefined) {
    const names = {search: "Record search", keywords: "Keyword lists", query: "Query", queries: "Saved queries", playbook: "Playbook"};
    const base = location.origin + servedBase() + "/";
    // All cases: the last link in the header, before the theme toggle (placed by init, after Create Report)
    if (SERVED_META.dataset.home) {
      const a = el("a", {href: new URL(SERVED_META.dataset.home, base).href, title: "The list of every case on this server"}, "All cases");
      HOME_LINK = el("nav", {class: "serverlinks homelink"}, a);
    }
    for (const k of SERVED_META.dataset.links.split(/\s+/)) if (names[k]) add(base + k, names[k], {
      search: "Every record of the case (ClickHouse), and the pivots: around a time, a file", query: "Pivots: around a time, a file",
      keywords: "Many terms at once: stock lists, your lists, this case's IOC list", queries: "Tested SQL reports over the case's records",
      playbook: "The Ask AI playbook's answers: every host asked the same questions (theramin playbook)"}[k]);
  }
  if (MODE !== "memory") {
    ASK_BUTTON = el("button", {type: "button", title: "Ask questions about the case in plain language: an AI model (LLM) answers from the case's records, citing them",
      onclick: () => go({section: "ask"})}, "Ask AI");
    nav.append(ASK_BUTTON);
  }
  if (nav.children.length) document.querySelector(".topbar h1").after(nav);
}
// PIVOTS.base: the case server's address for this case (a case under its root), else a one-case server on PIVOTS.port.
// A server set in the menu is kept per case when the case has its own base (file:// pages share one localStorage).
function pivotKey() { return PIVOTS && PIVOTS.base ? `${PIVOT_SERVER_KEY} ${PIVOTS.base}` : PIVOT_SERVER_KEY; }
function pivotBase() {
  if (PIVOT_SERVED) return location.origin + servedBase();
  let v = null;
  try { v = localStorage.getItem(pivotKey()); } catch (e) { /* storage unavailable */ }
  return v || PIVOTS.base || `http://127.0.0.1:${PIVOTS.port}`;
}
function setPivotBase(text) {
  let v = text.trim().replace(/\/+$/, "");
  if (v && !/^https?:\/\//i.test(v)) v = "http://" + v;
  try { if (v) localStorage.setItem(pivotKey(), v); else localStorage.removeItem(pivotKey()); } catch (e) { /* storage unavailable */ }
}
const ZONED_TIME = /^\d{4}-\d\d-\d\dT\d\d:\d\d(:\d\d(\.\d+)?)?(Z|[+-]\d\d:?\d\d)$/;
function pivotTarget(r, columns) {
  if (!PIVOTS) return null;
  const name = r.host || (state.host !== "*" ? state.host : CASE.hosts.length === 1 ? CASE.hosts[0].name : null);
  const h = name && CASE.hosts.find(x => x.name === name);
  if (!h) return null;
  const timeCol = columns.find(c => c.key !== "host" && typeof r[c.key] === "string" && ZONED_TIME.test(r[c.key]));
  const time = timeCol ? r[timeCol.key] : null, path = typeof r.fs === "string" && r.fs ? r.fs : null;
  return time || path ? {h, time, timeLabel: timeCol ? timeCol.label : null, path} : null;
}
const sqlLiteral = v => "'" + String(v).replace(/'/g, "''") + "'";
function pivotSql(kind, values) {
  return PIVOTS.sql[kind].sql.replace(/\$([a-z_]+)\b/g, (m, k) => k in values ? sqlLiteral(values[k]) : m);
}
function copyText(text, btn) {
  const label = btn.textContent;
  const done = ok => { btn.textContent = ok ? "Copied" : "Copy failed (no clipboard access)"; setTimeout(() => { btn.textContent = label; }, 1400); };
  const fallback = () => {
    const ta = el("textarea", {style: "position:fixed;left:-9999px"});
    ta.value = text; document.body.append(ta); ta.select();
    let ok = false; try { ok = document.execCommand("copy"); } catch (e) { /* refused */ }
    ta.remove(); return ok;
  };
  if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(text).then(() => done(true), () => done(fallback()));
  else done(fallback());
}
let pivotMenu = null;
function closePivotMenu() {
  if (!pivotMenu) return;
  pivotMenu.btn.setAttribute("aria-expanded", "false");
  pivotMenu.el.remove(); pivotMenu = null;
}
document.addEventListener("click", e => { if (pivotMenu && !pivotMenu.el.contains(e.target) && e.target !== pivotMenu.btn && !pivotMenu.btn.contains(e.target)) closePivotMenu(); });
document.addEventListener("keydown", e => { if (e.key === "Escape") closePivotMenu(); });
function openPivotMenu(btn, p) {
  const base = pivotBase(), w = PIVOTS.window;
  const db = p.h.database || "";
  const values = {host: p.h.name, fallback: db.split(/[\\/]/).slice(-2, -1)[0] || ""};
  const link = (path, params, text) => el("a", {href: `${base}/${path}?${new URLSearchParams(params)}`, target: "_blank", rel: "noopener"}, text);
  const copy = (kind, vals) => el("button", {type: "button", onclick: e => copyText(pivotSql(kind, vals), e.currentTarget)}, "Copy SQL: " + PIVOTS.sql[kind].label);
  const menu = el("div", {class: "pivotmenu", role: "menu"});
  if (p.time) {
    const ms = Date.parse(p.time), at = d => new Date(d).toISOString().replace("T", " ").replace("Z", "");
    const vals = {...values, start: at(ms - w * 60000), end: at(ms + w * 60000)}, q = {host: p.h.name, t: p.time, w};
    menu.append(el("div", {class: "pmhead"}, `${p.timeLabel}: ${t(p.time)} \u00b1 ${w} min`),
      link("time", q, "Alerts & EVTX events \u2197"), link("records", q, "Every record \u2197"),
      copy("alerts", vals), copy("evtx", vals), copy("records", vals));
  }
  if (p.path) {
    const vals = {...values, path: p.path, name: p.path.split("\\").pop()};
    menu.append(el("div", {class: "pmhead"}, p.path), link("file", {host: p.h.name, path: p.path}, "$MFT & USN for this file \u2197"),
      copy("mft", vals), copy("usn", vals), copy("usn_name", vals));
  }
  if (PIVOT_SERVED) {
    menu.append(el("div", {class: "pmnote"}, "\u2197 opens on this th_case_query.py server. Copy SQL is for duckdb on the case's .duckdb file or the query tab."));
  } else {
    const server = el("input", {type: "text", value: pivotBase(), "aria-label": "th_case_query.py server", spellcheck: "false"});
    server.addEventListener("change", () => { setPivotBase(server.value); closePivotMenu(); openPivotMenu(btn, p); });
    menu.append(el("div", {class: "pmnote"}, "\u2197 opens th_case_query.py at", server,
      "start it first with th_case_query.py <case folder> (add --bind 0.0.0.0 to open it from another system, then open " +
      "its page there for this summary). Copy SQL is for duckdb on the case's .duckdb file or the query tab."));
  }
  document.body.append(menu);
  const r = btn.getBoundingClientRect();
  menu.style.top = `${r.bottom + window.scrollY + 4}px`;
  menu.style.left = `${Math.max(8, Math.min(r.left + window.scrollX, window.scrollX + document.documentElement.clientWidth - menu.offsetWidth - 8))}px`;
  btn.setAttribute("aria-expanded", "true");
  pivotMenu = {el: menu, btn};
}
// A magnifier: look this up elsewhere.
function pivotIcon() {
  const ns = "http://www.w3.org/2000/svg", svg = document.createElementNS(ns, "svg");
  for (const [k, v] of Object.entries({viewBox: "0 0 16 16", width: "13", height: "13", class: "flagicon", "aria-hidden": "true"})) svg.setAttribute(k, v);
  for (const [tag, attrs] of [["circle", {cx: "6.5", cy: "6.5", r: "4.5"}], ["path", {d: "M10 10l4.5 4.5"}]]) {
    const n = document.createElementNS(ns, tag);
    for (const [k, v] of Object.entries({...attrs, fill: "none", stroke: "currentColor", "stroke-width": "1.8", "stroke-linecap": "round"})) n.setAttribute(k, v);
    svg.append(n);
  }
  return svg;
}
// ---- the records behind a row: its "_rec" doc_ids (case_report._common.rec), in the record dialog ----
// Served by the case server: the whole JSONL records from /record (one, or a list). Opened as a file (the server is another
// origin, which the page can't read): the IDs, with a link to each on the case server set in the pivot menu.
function recButton(r, columns) {
  // a row's _rec, else the doc_id some rows already carry (session events, RDP and Defender events, shadow copy events)
  const ids = Array.isArray(r._rec) && r._rec.length ? r._rec : typeof r.doc_id === "string" && r.doc_id ? [r.doc_id] : [];
  if (!ids.length) return null;
  return el("button", {type: "button", class: "recbtn", title: ids.length === 1 ? "The record behind this row (JSONL)" :
    `The ${ids.length} records behind this row (JSONL)`, onclick: () => showRowRecords(r, columns)}, "{}");
}
async function showRowRecords(r, columns) {
  const ids = Array.isArray(r._rec) && r._rec.length ? r._rec : [r.doc_id];
  const first = columns.find(c => c.key !== "host" && r[c.key] != null && r[c.key] !== "");
  const title = [r.host, first ? cellText(first.text ? first.text(r) : r[first.key]).slice(0, 120) : null, ids.length > 1 ? `${ids.length} records` : null]
    .filter(Boolean).join(" · ");
  if (PIVOT_SERVED) {
    try {
      const recs = await Promise.all(ids.map(id => askJson(`/record?doc_id=${encodeURIComponent(id)}`)));
      showRecord(title, recs.length === 1 ? recs[0] : recs);
      return;
    } catch (e) {
      showRecord(title, {doc_ids: ids}, [el("div", {class: "warn"}, `The case server didn't return the record(s): ${e.message}`)]);
      return;
    }
  }
  const links = PIVOTS ? ids.map(id => el("div", {}, el("a", {href: `${pivotBase()}/record?${new URLSearchParams({doc_id: id})}`,
    target: "_blank", rel: "noopener"}, `${id} ↗`))) : [];
  showRecord(title, {doc_ids: ids}, [el("div", {class: "muted"}, "Open this summary from the case server (menu option 5) to see the " +
    "records here; or open each on the server:"), ...links]);
}
function pivotButton(r, columns) {
  const p = pivotTarget(r, columns);
  if (!p) return null;
  const b = el("button", {type: "button", class: "pivot", "aria-haspopup": "menu", "aria-expanded": "false",
    title: [p.time ? "Alerts, EVTX and every record around this time" : null, p.path ? "$MFT and USN for this file" : null].filter(Boolean).join("; ")},
    pivotIcon());
  b.addEventListener("click", () => { const open = pivotMenu && pivotMenu.btn === b; closePivotMenu(); if (!open) openPivotMenu(b, p); });
  return b;
}

// ---- column widths: drag a header's right edge; double-click it for automatic widths again ----
let WIDTHS = {};
try { WIDTHS = JSON.parse(localStorage.getItem("case-summary-widths") || "{}") || {}; } catch (e) { /* storage unavailable */ }
function saveWidths() { try { localStorage.setItem("case-summary-widths", JSON.stringify(WIDTHS)); } catch (e) { /* storage unavailable: widths last until the page is closed */ } }
function applyWidths(tbl, w) {
  const ths = [...tbl.tHead.rows[0].cells];
  tbl.classList.toggle("sized", !!w);
  tbl.style.width = w ? w.reduce((a, b) => a + b, 0) + "px" : "";
  ths.forEach((th, i) => { th.style.width = w ? w[i] + "px" : ""; });
}
// id names the table (section and column labels), so widths survive a redraw, another section and a reload.
function resizable(tbl, id) {
  const ths = [...tbl.tHead.rows[0].cells];
  if (WIDTHS[id] && WIDTHS[id].length === ths.length) applyWidths(tbl, WIDTHS[id]);
  ths.forEach((th, i) => {
    if (th.classList.contains("flagcell")) return;
    const grip = el("span", {class: "grip", title: "Drag to resize; double-click for automatic widths",
      onclick: e => e.stopPropagation(),
      ondblclick: e => { e.stopPropagation(); delete WIDTHS[id]; saveWidths(); applyWidths(tbl, null); }});
    grip.addEventListener("pointerdown", e => {
      e.preventDefault(); e.stopPropagation();
      const w = ths.map(h => h.getBoundingClientRect().width), x0 = e.clientX, w0 = w[i];
      grip.setPointerCapture(e.pointerId);
      grip.classList.add("on");
      applyWidths(tbl, w);
      const move = m => { w[i] = Math.max(40, w0 + m.clientX - x0); applyWidths(tbl, w); };
      const up = () => {
        grip.removeEventListener("pointermove", move); grip.removeEventListener("pointerup", up);
        grip.classList.remove("on");
        WIDTHS[id] = w.map(Math.round); saveWidths();
      };
      grip.addEventListener("pointermove", move); grip.addEventListener("pointerup", up);
    });
    th.append(grip);
  });
  return tbl;
}
const tcol = (key, label) => ({key, label, cls: "nw", render: r => val(t(r[key]))});

// ---- data helpers ----
const hosts = () => state.host === "*" ? CASE.hosts : CASE.hosts.filter(h => h.name === state.host);
const multi = () => state.host === "*" && CASE.hosts.length > 1;
const withHost = (pick) => hosts().flatMap(h => pick(h).map(r => ({host: h.name, ...r})));
const hostCol = () => multi() ? [col("host", "Host")] : [];
function sources(h, types) {
  const parts = types.map(at => `${at} (${h.counts[at] || 0})`);
  return el("div", {class: "src"}, "Records: " + parts.join(", "));
}
function missing(h, types, what) {
  return types.every(at => !h.counts[at]) ? el("p", {class: "muted"}, `No ${what} records for ${h.name} (${types.join(", ")}).`) : null;
}
// Fields side by side, hosts as columns.
function compare(fields, hs = hosts()) {
  const rows = fields.map(([label, get]) => ({label, values: hs.map(h => get(h))}));
  const thead = el("tr", {}, el("th", {}, ""), hs.map(h => el("th", {}, h.name)));
  const tbody = rows.map(r => el("tr", {}, el("td", {class: "muted"}, r.label), r.values.map(v => el("td", {class: "brk"}, v instanceof Node ? v : val(v)))));
  return el("div", {class: "scroll"}, resizable(el("table", {}, el("thead", {}, thead), el("tbody", {}, tbody)),
    state.section + "|compare|" + hs.map(h => h.name).join("|")));
}

// ---- sections ----
function ips(h) { return [...new Set(h.network.interfaces.flatMap(i => i.ip))]; }
function admins(h) {
  const g = h.users.groups.find(g => g.rid === 544 && g.domain === "Builtin");
  return g ? g.members.map(m => m.name || m.sid) : [];
}
function rdpState(h) {
  const s = h.security.find(s => s.setting === "fDenyTSConnections (policy)") || h.security.find(s => s.setting === "fDenyTSConnections");
  return s ? (s.value === 0 ? badge("Enabled", "warn") : badge("Disabled", "ok")) : null;
}
const LEVEL_KIND = {critical: "bad", high: "bad", medium: "warn", low: "none", informational: "none"};
const ENGINE = {hayabusa: "Hayabusa", thor: "THOR"};
// This case's IOC list's hits (keyword_hits.py's "case" list), for Detections and the Overview
function iocHits(h) {
  const l = ((h.keyword_hits || {}).lists || []).find(x => x.scope === "case");
  return l ? {terms: l.terms, found: l.found.map(r => ({host: h.name, ...r}))} : null;
}
function detectSummary(h) {
  const d = h.detections, parts = [];
  const ioc = iocHits(h);
  if (ioc && ioc.found.length) parts.push(el("div", {class: "warn"}, `Case IOCs: ${ioc.found.length} of ${ioc.terms} found in ` +
    `${ioc.found.reduce((a, r) => a + r.records, 0).toLocaleString("en-US")} records`));
  for (const [engine, lv] of Object.entries(d.alert_total)) {
    const n = ["critical", "high", "medium"].filter(l => lv[l]).map(l => `${lv[l].toLocaleString("en-US")} ${l}`);
    parts.push(el("div", {}, `${ENGINE[engine] || engine}: `, n.length ? n.join(", ") : "no medium or higher"));
  }
  return parts.length ? el("span", {}, parts) : null;
}
function rdpPeers(h) {
  const n = d => h.rdp.peers.filter(p => p.direction === d).length;
  return h.rdp.peers.length ? `${n("inbound")} inbound, ${n("outbound")} outbound` : null;
}
function auditSummary(h) {
  const st = h.audit.settings; if (!st.length) return null;
  const on = st.filter(s => s.setting && s.setting !== "No Auditing").length;
  return `${on} of ${st.length} subcategories audited`;
}

// ShutdownTime is the last clean shutdown: when the event logs go on past it, say so (host.py after_shutdown).
function lastShutdown(h, short) {
  const s = h.system.last_shutdown, a = h.system.after_shutdown;
  if (!s || !a) return s ? t(s) : null;
  if (short) return `${t(s)} · event logs run on to ${t(a.last_event)} (see System)`;
  const parts = [`event logs continue until ${t(a.last_event)}, so Windows ran after it`];
  if (a.last_boot) parts.push(`last boot ${t(a.last_boot)}`);
  for (const u of a.unclean) parts.push(`${u.event} ${t(u.last)}`);
  for (const x of a.later_shutdown) parts.push(`later than it: ${x.event} ${t(x.last)}`);
  if (!a.later_shutdown.length) parts.push("no clean shutdown recorded after it");
  return `${t(s)} (the last clean shutdown) · ${parts.join(" · ")}`;
}

// The System log's starts and stops (host.py power_history).
function lastBoot(h, short) {
  const p = h.system.power, b = p && p.last_boot;
  if (!b) return null;
  const parts = [t(b.time)];
  if (b.type) parts.push(b.type);
  if (b.safe_mode) parts.push("safe mode");
  if (short && p.boots > 1) parts.push(`${p.boots} boots logged (see System)`);
  return parts.join(" · ");
}
function fastStartup(h) {
  const f = h.system.power && h.system.power.fast_startup;
  if (!f || f.hiberboot_enabled == null) return f ? "HiberbootEnabled not recorded (re-run the system_config parser)" : null;
  if (!f.hiberboot_enabled) return "off (HiberbootEnabled 0)";
  const hib = f.hibernate_enabled ?? f.hibernate_enabled_default;
  return hib === 0 ? "set (HiberbootEnabled 1), but hibernation is off (HibernateEnabled 0), and fast startup needs it"
    : "on (HiberbootEnabled 1): a shutdown from the Start menu hibernates the kernel, and the next start is a fast startup, not a full boot";
}
function upFor(s) {
  if (s == null) return dash();
  const d = Math.floor(s / 86400);
  return d ? `${d} d ${Math.floor(s % 86400 / 3600)} h` : duration(s);
}
const RUN_END = {clean: ["clean shutdown", "none"], unclean: ["unclean (no clean shutdown)", "bad"],
  no_shutdown: ["next boot with no shutdown logged", "warn"], running: ["still running when the logs end", "none"]};
function recordLink(doc, label) {
  return doc && PIVOTS ? el("a", {href: `${pivotBase()}/record?${new URLSearchParams({doc_id: doc})}`, target: "_blank", rel: "noopener"}, label) : label;
}
function powerHistory() {
  const out = [el("h3", {}, "Starts and stops (System event log)")];
  for (const h of hosts()) {
    const p = h.system.power;
    if (!p) { out.push(el("p", {class: "muted"}, `${h.name}: no start or stop events (Kernel-General 12/13) in the System log.`)); continue; }
    const bits = [`${p.boots} boot(s) from ${t(p.log_start)} to ${t(p.log_end)}`, `${p.clean} clean shutdown(s)`];
    if (p.unclean) bits.push(`${p.unclean} unclean`);
    if (p.no_shutdown) bits.push(`${p.no_shutdown} with no shutdown logged before the next boot`);
    if (p.fast_startup_boots) bits.push(`${p.fast_startup_boots} fast startup / resume from hibernation`);
    out.push(el("p", {}, `${h.name}: ${bits.join(" · ")}.` + (p.total_runs > p.runs.length ? ` The newest ${p.runs.length} are listed.` : "")));
  }
  const rows = withHost(h => (h.system.power ? h.system.power.runs : []));
  out.push(table(rows, [...hostCol(),
    col("boot", "Started", {cls: "nw", render: r => r.boot ? recordLink(r.boot_doc, t(r.boot)) : el("span", {class: "muted"}, "before the log starts"), sort: r => r.boot || r.first_event}),
    col("boot_type", "How", {render: r => el("span", {}, val(r.boot_type), r.safe_mode ? badge("safe mode", "warn") : null)}),
    col("shutdown", "Stopped", {cls: "nw", render: r => r.shutdown ? el("span", {}, recordLink(r.shutdown_doc, t(r.shutdown)),
      r.shutdown_event && r.shutdown_event !== "Kernel-General 13" ? el("div", {class: "muted"}, r.shutdown_event) : null) : dash()}),
    col("up_seconds", "Up for", {cls: "nw", render: r => upFor(r.up_seconds), sort: r => r.up_seconds ?? -1}),
    col("end", "Ended", {render: r => { const [l, k] = RUN_END[r.end] || [r.end, "none"]; return badge(l, k); }, text: r => (RUN_END[r.end] || [r.end])[0]}),
    col("requested", "Requested by (User32 1074)", {cls: "brk", render: r => r.requested ? el("span", {}, recordLink(r.requested.doc_id, val(r.requested.process)),
      el("div", {class: "muted"}, [r.requested.action, r.requested.reason, r.requested.user, r.requested.comment].filter(Boolean).join(" · "))) : dash(),
      text: r => r.requested ? [r.requested.process, r.requested.action, r.requested.reason, r.requested.user, r.requested.comment].filter(Boolean).join(" ") : ""}),
    col("unclean", "Unclean-stop events", {cls: "brk", render: r => r.unclean.length ? el("span", {}, ...r.unclean.map(u =>
      el("div", {}, recordLink(u.doc_id, `${u.event} ${t(u.time)}`), el("span", {class: "muted"}, `: ${u.detail}`)))) : dash(),
      text: r => r.unclean.map(u => `${u.event} ${u.detail}`).join(" ")}),
    col("sleep_count", "Sleeps", {cls: "nw", render: r => r.sleep_count ? el("span", {title: r.sleeps.map(x => `${t(x.sleep)} -> ${t(x.wake)}`).join("\n")}, String(r.sleep_count)) : dash(),
      sort: r => r.sleep_count})],
    {sort: "boot", asc: false}));
  out.push(el("p", {class: "muted"}, "Each row is one run of Windows: Kernel-General 12 (its StartTime) starts it, Kernel-Boot 27 says how it " +
    "started, Kernel-General 13 (its StopTime) ends it cleanly, else EventLog 6006, else, for the last run, the registry's ShutdownTime. " +
    "A Kernel-Power 41 or EventLog 6008 just after the next boot marks the run before it unclean (6008's time is when Windows last " +
    "recorded itself running). Sleeps: Power-Troubleshooter 1 (hover for the times), else Kernel-Power 42. A System log that was " +
    "cleared or rolled over has only its last runs."));
  return out;
}

// ---- Start here: the Overview's short list of what the pages flag, most serious first ----
// Each finder reads data a page already shows (nothing new is computed in Python) and returns
// [{level, text}] for a host: "bad" look at it first, "warn" worth a look, "note" context. The list points to pages; it
// isn't a verdict, and an empty list doesn't mean nothing happened. A finder that can't read its data (a summary
// written before that page existed) gives nothing.
const fmtN = n => Number(n || 0).toLocaleString("en-US");
const nOf = (n, one, many) => `${fmtN(n)} ${n === 1 ? one : (many || one + "s")}`;
const firstFew = (xs, n = 3) => { const u = [...new Set(xs.filter(Boolean))]; return u.slice(0, n).join(", ") + (u.length > n ? `, … (${u.length})` : ""); };
const START_LEVEL = {bad: ["look first", "bad"], warn: ["worth a look", "warn"], note: ["context", "none"]};
const START_FINDERS = [
  ["detections", h => {
    const i = iocHits(h);
    if (!i || !i.found.length) return [];
    return [{level: "bad", text: `${i.found.length} of this case's ${i.terms} IOCs found, in ${nOf(i.found.reduce((a, r) => a + r.records, 0), "record")}: ` +
      firstFew(i.found.map(r => r.term))}];
  }],
  ["detections", h => Object.keys(h.detections.alert_total).map(engine => {
    const rules = h.detections.rules.filter(r => r.engine === engine && ["critical", "high"].includes(r.level));
    const n = rules.reduce((a, r) => a + r.count, 0);
    if (!n) return null;
    const lv = h.detections.alert_total[engine];
    const top = [...rules].sort((a, b) => b.count - a.count).map(r => `${r.rule || r.rule_id || "?"} (${fmtN(r.count)})`);
    return {level: "bad", text: `${ENGINE[engine] || engine}: ${[lv.critical && `${fmtN(lv.critical)} critical`, lv.high && `${fmtN(lv.high)} high`].filter(Boolean).join(", ")} ` +
      `alerts from ${nOf(rules.length, "rule")}: ${firstFew(top)}`};
  }).filter(Boolean)],
  ["highlights", h => {
    const c = h.highlights.log_clears;
    return c.length ? [{level: "bad", text: `Event log cleared ${nOf(c.length, "time")} (${firstFew(c.map(x => x.log))}), last ${t([...c].sort((a, b) => (b.time || "").localeCompare(a.time || ""))[0].time)}`}] : [];
  }],
  ["highlights", h => {
    const d = h.highlights.defender.filter(x => x.detection);
    return d.length ? [{level: "bad", text: `Microsoft Defender detections: ${nOf(d.length, "event")}, ${firstFew(d.map(x => x.threat))}`}] : [];
  }],
  ["detections", h => {
    const m = h.detections.mpdetection || [];
    return m.length ? [{level: "bad", text: `Microsoft Defender's detection log (MPDetection): ${nOf(m.length, "detection")}, ` +
      `${firstFew(m.map(x => x.threat))}, last ${t(m[0].time)}`}] : [];
  }],
  // NTDS.dit outside NTDS\ is rarely innocent; copies of the SAM/SECURITY/SYSTEM hives are common leftovers of
  // Windows upgrades and backup software (on 7 of 8 real hosts tried), so they are only worth a look
  ["credentials", h => {
    const c = h.store_copies.copies, ntds = c.filter(x => /ntds/i.test(x.kind)), hives = c.filter(x => !/ntds/i.test(x.kind)), out = [];
    if (ntds.length) out.push({level: "bad", text: `${nOf(ntds.length, "copy", "copies")} of NTDS.dit (every domain password hash) outside where Windows keeps it: ` +
      firstFew(ntds.map(x => x.path), 2)});
    if (hives.length) out.push({level: "warn", text: `${nOf(hives.length, "copy", "copies")} of the ${firstFew(hives.map(x => x.kind.replace(/ hive$/, "")))} hive(s) ` +
      "outside where Windows keeps them (reg save, a shadow-copy pull, or upgrade and backup leftovers)"});
    return out;
  }],
  ["grouppolicy", h => {
    const g = h.group_policy, out = [];
    if (g.passwords.length) out.push({level: "bad", text: `${nOf(g.passwords.length, "Group Policy Preferences password")} (cpassword, decrypted)`});
    if (g.dns && g.dns.plugin_dll) out.push({level: "bad", text: `The DNS Server loads a plugin DLL: ${g.dns.plugin_dll}`});
    return out;
  }],
  ["certificates", h => {
    const odd = h.adcs.requests.filter(r => r.notes.includes("UPN names another account"));
    return odd.length ? [{level: "bad", text: `${nOf(odd.length, "certificate")} with a UPN for an account other than the requester's (ESC1-style)`}] : [];
  }],
  ["hostsfile", h => {
    const sec = (h.hosts_file || {entries: []}).entries.filter(e => e.active && e.notes.includes("security or update site"));
    return sec.length ? [{level: "bad", text: `The hosts file maps ${nOf(sec.length, "security or update name")}: ${firstFew(sec.map(e => e.hostname))}`}] : [];
  }],
  ["shadowcopies", h => {
    const s = h.shadow.summary, out = [];
    if (s.delete_commands) out.push({level: "bad", text: `${nOf(s.delete_commands, "command")} deleting shadow copies, resizing their storage or deleting the backup catalog`});
    if (s.disabled_services.length) out.push({level: "bad", text: `${s.disabled_services.join(", ")} disabled: no shadow copies can be made`});
    if (s.path_events) out.push({level: "warn", text: `${nOf(s.path_events, "event")} naming a file inside a shadow copy`});
    return out;
  }],
  // its pages are in CaseMemory.html, not this page: no button, the file named
  [null, h => h.memory.present && h.memory.findevil_total ? [{level: "warn", text: `Memory image: ${nOf(h.memory.findevil_total, "FindEvil finding")} (CaseMemory.html, beside this page)`}] : []],
  // Defender installs its MpKsl* drivers from ProgramData\Microsoft\Windows Defender (94 of 97 noted installs on 8 real hosts)
  ["highlights", h => {
    const s = h.highlights.services.filter(x => x.notes.length &&
      !(x.notes.every(n => n === "Users/ProgramData folder") && /\\ProgramData\\Microsoft\\Windows Defender\\/i.test(x.image || "")));
    return s.length ? [{level: "warn", text: `${nOf(s.length, "service install")} with a note (${firstFew(s.flatMap(x => x.notes))}): ${firstFew(s.map(x => x.name))}`}] : [];
  }],
  ["regdeleted", h => {
    const s = h.registry_deleted.summary;
    return s.notable ? [{level: "warn", text: `${nOf(s.notable, "deleted registry entry", "deleted registry entries")} in places worth a look: ${firstFew(s.notable_kinds, 5)}`}] : [];
  }],
  ["dcauth", h => {
    const d = h.domain_controller;
    if (!d) return [];
    const s = d.summary, out = [];
    if (s.spray.length) out.push({level: "bad", text: `Possible password spray on the domain controller: one source failing for ${d.thresholds.spray_accounts} or more accounts within ${d.thresholds.spray_minutes} min (${firstFew(s.spray)})`});
    if (s.asrep.length) out.push({level: "bad", text: `TGTs issued without Kerberos pre-authentication (AS-REP roastable): ${firstFew(s.asrep)}`});
    if ((s.trusts_created || []).length) out.push({level: "bad", text: `Domain trust created on the domain controller: ${firstFew(s.trusts_created)}`});
    if ((s.trusts_changed || []).length) out.push({level: "warn", text: `Domain trust removed or changed on the domain controller: ${firstFew(s.trusts_changed)}`});
    if (s.kerberoast_services.length) out.push({level: "warn", text: `RC4 Kerberos service tickets (Kerberoasting pattern) for ${firstFew(s.kerberoast_services)}, requested by ${firstFew(s.kerberoast_accounts)}`});
    if (s.brute_force.length) out.push({level: "warn", text: `Repeated failed authentication on the domain controller (${d.thresholds.brute_count}+ within ${d.thresholds.brute_minutes} min): ${firstFew(s.brute_force)}`});
    if (s.enumeration.length) out.push({level: "warn", text: `Unknown account names tried from one source (enumeration): ${firstFew(s.enumeration)}`});
    if (s.rc4_tgt.length) out.push({level: "warn", text: `RC4 TGTs for user accounts (legacy client, or a hash used as a key): ${firstFew(s.rc4_tgt)}`});
    return out;
  }],
  ["regreplay", h => {
    const s = (h.registry_replay || {}).summary;
    if (!s || !s.notable) return [];
    const kinds = s.notable_counts.map(([k, n]) => k === "service" && s.services.length ? `${nOf(n, "service key")} (${firstFew(s.services)})` : `${k} ${n}`);
    return [{level: "warn", text: `The registry's transaction logs hold ${nOf(s.notable, "change")} not yet in the hive files, in places worth a look: ${kinds.join(", ")}`}];
  }],
  ["security", h => {
    const by = {};
    for (const s of h.security) if (s.note) (by[s.note] = by[s.note] || []).push(s.setting);
    return Object.entries(by).map(([note, settings]) => ({level: "warn", text: `${note}: ${firstFew(settings)}`}));
  }],
  ["highlights", h => {
    const d = h.highlights.defender.filter(x => x.notable && !x.detection);
    return d.length ? [{level: "warn", text: `${nOf(d.length, "Microsoft Defender configuration change")} of the kinds the page keeps (exclusions, Disable* settings, tamper protection)`}] : [];
  }],
  // "disabled in StartupApproved" is the user switching an entry off, not a finding
  ["autostart", h => {
    const a = h.autostart.filter(x => !x.common && x.notes.some(n => !/^disabled in StartupApproved/.test(n)));
    return a.length ? [{level: "warn", text: `${nOf(a.length, "autostart entry", "autostart entries")} with a note ` +
      `(${firstFew(a.flatMap(x => x.notes.filter(n => !/^disabled in StartupApproved/.test(n))))}): ${firstFew(a.map(x => x.name || x.value))}`}] : [];
  }],
  // A task without its SD value is hidden from schtasks (Tarrask) -- unless most of the host's tasks lack it, which is
  // the Windows version (Windows 7 has none: 592 of 593 such notes on 8 real hosts)
  ["tasks", h => {
    const all = h.tasks.tasks, noSd = all.filter(x => x.notes.some(n => n.startsWith("no SD value"))).length;
    const usual = noSd > all.length / 2;
    const a = all.filter(x => x.notes.some(n => !(usual && n.startsWith("no SD value"))));
    return a.length ? [{level: "warn", text: `${nOf(a.length, "scheduled task")} with a note ` +
      `(${firstFew(a.flatMap(x => x.notes.filter(n => !(usual && n.startsWith("no SD value")))))}): ${firstFew(a.map(x => x.path || x.name))}`}] : [];
  }],
  // A sideloaded or unsigned app package that wasn't provisioned in the image (Edge and Teams are developer-signed and
  // provisioned): sideloaded MSIX packages are a known way in. Store apps a user installed are context.
  ["software", h => {
    const a = (h.software.appx || []).filter(r => !r.framework), out = [];
    const side = a.filter(r => /^(Sideloaded|Unsigned|Line of business)/.test(r.how || "") && !r.provisioned);
    if (side.length) out.push({level: "warn", text: `${nOf(side.length, "app package")} sideloaded or unsigned, not part of the image: ` +
      firstFew(side.map(r => `${r.name} (${r.how}${r.first_installed ? ", " + t(r.first_installed) : ""})`), 3)});
    const store = a.filter(r => r.how === "Store, installed by a user");
    if (store.length) out.push({level: "note", text: `${nOf(store.length, "Store app")} installed by a user: ` +
      firstFew(store.map(r => `${r.name} (${r.users.map(u => u.user || u.sid).join(", ")})`), 4)});
    return out;
  }],
  // The AppX deployment log: a package installed from a script or through App Installer (web .appinstaller/.msix
  // links) is how sideloaded packages arrive; removals and packages gone from the machine are context
  ["software", h => {
    const s = (h.software.deployments || {}).summary, out = [];
    if (!s) return out;
    if (s.by_script.length) out.push({level: "warn", text: `${nOf(s.by_script.length, "app package")} installed from a script host: ${firstFew(s.by_script, 3)}`});
    if (s.by_app_installer.length) out.push({level: "warn", text: `${nOf(s.by_app_installer.length, "app package")} installed through App Installer: ${firstFew(s.by_app_installer, 3)}`});
    if (s.removed.length) out.push({level: "note", text: `${nOf(s.removed.length, "app package")} removed (AppX deployment log): ${firstFew(s.removed, 4)}`});
    if (s.gone.length) out.push({level: "note", text: `${nOf(s.gone.length, "app package")} installed once and no longer installed, no removal logged: ${firstFew(s.gone, 4)}`});
    return out;
  }],
  // SRUM's network data per program: one in a user-writable folder that sent data (TESTWS02: the SoftEther VPN
  // admin tool in a user's Downloads, 264 MB; TESTPC06: tor.exe), and the host's largest sender when it is
  // over 1 GB (TESTRD-04: an acquisition agent, 9 GB) -- context, as the biggest uploads are often the responders'
  ["srum", h => {
    const net = ((h.srum || {}).net_apps || []).filter(r => !r.total_row && r.application), out = [];
    const writable = net.filter(r => SRUM_WRITABLE.test(r.application) && (r.sent || 0) >= 1e6).sort((a, b) => b.sent - a.sent);
    if (writable.length) out.push({level: "warn", text: `${nOf(writable.length, "program")} in user-writable folders sent data over the network (SRUM): ` +
      firstFew(writable.map(r => `${r.application.split("\\").pop()} ${bytes(r.sent)}${r.user ? ` (${r.user})` : ""}`), 4)});
    const top = net.reduce((a, r) => (r.sent || 0) > (a ? a.sent || 0 : 0) ? r : a, null);
    if (top && top.sent >= 1e9) out.push({level: "note", text: `Most data sent over the network (SRUM): ${bytes(top.sent)} by ${top.application}`});
    return out;
  }],
  // ShellBags name folders a user opened; one no longer in the $MFT was deleted (on TESTFS02, a staging folder zipped
  // and removed). Only the topmost of a gone chain, and not Explorer's "New folder" (usually renamed at once)
  ["shellbags", h => {
    const gone = (h.shellbags || []).filter(r => (r.disk === "no" || r.disk === "deleted") && !r.new_folder);
    const paths = new Set(gone.map(r => r.path.toLowerCase()));
    const top = gone.filter(r => !paths.has(r.path.toLowerCase().replace(/\\[^\\]+$/, "")));
    const seen = new Set(), items = top.filter(r => !seen.has(r.path.toLowerCase()) && seen.add(r.path.toLowerCase()));
    return items.length ? [{level: "warn", text: `${nOf(items.length, "folder")} opened in Explorer no longer on disk (ShellBags, not in the $MFT): ` +
      firstFew(items.map(r => `${r.path.replace(/^\\\{My Computer\}\\/, "")} (${r.user})`), 4)}] : [];
  }],
  ["writable", h => {
    const f = h.writable.files, ran = f.filter(x => x.ran), pers = f.filter(x => x.persistence.length);
    const out = [];
    if (ran.length) out.push({level: "warn", text: `${nOf(ran.length, "program")} in user-writable folders ran (Prefetch, BAM/DAM, PCA)`});
    if (pers.length) out.push({level: "warn", text: `${nOf(pers.length, "file")} in user-writable folders named by a persistence entry`});
    return out;
  }],
  // A program the LOLBAS catalogue lists that ran from outside its usual folders (lolbas.py: neither a catalogue
  // location nor a usual place). Windows' own (the catalogue's Binaries: certutil, rundll32 ...) is worth a look; an
  // app's (Teams, Update.exe, Office) is usually an installer's copy -- context. Amcache/Shimcache-only paths aren't raised.
  ["lolbas", h => {
    const s = (h.lolbas || {}).summary, out = [];
    if (!s) return out;
    const own = s.unexpected_ran.filter(([, , kind]) => kind === "Binaries"), apps = s.unexpected_ran.filter(([, , kind]) => kind !== "Binaries");
    if (own.length) out.push({level: "warn", text: `${nOf(own.length, "Windows binary", "Windows binaries")} from the LOLBAS catalogue ran from outside its usual folders: ` +
      firstFew(own.map(([n, p]) => `${n} (${p})`), 3)});
    if (apps.length) out.push({level: "note", text: `${nOf(apps.length, "program")} from the LOLBAS catalogue ran from outside the folders the catalogue lists: ` +
      firstFew(apps.map(([n, p]) => `${n} (${p})`), 3)});
    return out;
  }],
  ["eventlog", h => {
    const a = h.evtx_archives;
    return a && (a.files || []).length ? [{level: "note", text: `${nOf(a.files.length, "archived event log")} (${bytes(a.bytes)}) not parsed: ` +
      `their events aren't in the case (the Event log overview has the command that adds them)`}] : [];
  }],
  ["ipaddresses", h => {
    const pub = h.ip_addresses.rows.filter(r => r.scope === "public" && r.events_without_note > 0).sort((a, b) => b.events_without_note - a.events_without_note);
    return pub.length ? [{level: "note", text: `${nOf(pub.length, "public IP address", "public IP addresses")} in the event logs: ${firstFew(pub.map(r => r.address), 4)}`}] : [];
  }],
  ["keywordhits", h => {
    const s = h.keyword_hits.summary;
    return s.terms_found ? [{level: "note", text: `${nOf(s.terms_found, "term")} from the stock keyword lists found: ${firstFew((s.top || []).map(([l, n]) => `${l} (${n})`), 4)}`}] : [];
  }],
  ["logons", h => {
    const n = h.logons.failures.reduce((a, f) => a + (f.count || 1), 0);
    return n >= 10 ? [{level: "note", text: `${nOf(n, "failed logon")} (${firstFew(h.logons.failures.map(f => f.reason))})`}] : [];
  }],
  ["system", h => {
    const p = h.system.power, out = [];
    if (p && p.unclean) out.push({level: "note", text: `${nOf(p.unclean, "unclean shutdown")} of ${nOf(p.boots, "boot")} logged`});
    if (h.system.after_shutdown) out.push({level: "note", text: `The event logs run on past the last clean shutdown (${t(h.system.last_shutdown)} -> ${t(h.system.after_shutdown.last_event)})`});
    return out;
  }],
  ["rdp", h => {
    const inbound = h.rdp.peers.filter(p => p.direction === "inbound");
    return inbound.length ? [{level: "note", text: `Remote Desktop: ${nOf(inbound.length, "inbound peer")} in the event logs: ${firstFew(inbound.map(p => p.address || p.peer || p.ip), 4)}`}] : [];
  }],
];
const START_SHOWN = 12;
// Every finder's items for the hosts shown, most serious first (the finders' order within a level)
function startItems() {
  const items = [];
  for (const h of hosts()) for (const [section, find] of START_FINDERS) {
    let found;
    try { found = find(h) || []; } catch (e) { found = []; }
    for (const f of found) items.push({host: h.name, section, ...f});
  }
  const rank = {bad: 0, warn: 1, note: 2};
  return items.sort((a, b) => rank[a.level] - rank[b.level]);
}
function startHere() {
  const items = startItems();
  const row = x => {
    const [label, kind] = START_LEVEL[x.level];
    return el("li", {}, badge(label, kind), " ", multi() ? el("span", {class: "chip"}, x.host) : null, multi() ? " " : null, x.text, " ",
      x.section && inNav(x.section) ? el("button", {class: "hitlink", onclick: () => go({section: x.section, host: multi() ? x.host : state.host})},
        `${SECTION_LABEL[x.section] || x.section} →`) : null);
  };
  const card = el("div", {class: "card starthere"}, el("h3", {}, "Start here"));
  if (!items.length) {
    card.append(el("p", {class: "muted"}, "Nothing the pages flag: no IOC hits, high or critical alerts, log clears, notable deletions or " +
      "risky settings were found. That's a pointer, not a verdict: go through the pages that matter for this case."));
    return card;
  }
  const bad = items.filter(x => x.level === "bad").length, warn = items.filter(x => x.level === "warn").length;
  card.append(el("p", {class: "muted"}, `What the pages flag${multi() ? ` across ${CASE.hosts.length} hosts` : ""}: ${nOf(bad, "item")} to look at first, ` +
    `${fmtN(warn)} worth a look, ${fmtN(items.length - bad - warn)} for context. Each opens the page that shows it; the list points the way, it isn't a verdict.`));
  card.append(el("ul", {class: "starthere"}, items.slice(0, START_SHOWN).map(row)));
  if (items.length > START_SHOWN)
    card.append(el("details", {}, el("summary", {class: "muted"}, `${items.length - START_SHOWN} more`), el("ul", {class: "starthere"}, items.slice(START_SHOWN).map(row))));
  return card;
}

// ---- Ranked first: the Overview's top activity clusters and leads, the pages that rank what to read first ----
const RANKED_SHOWN = 3;
function rankedFirst() {
  let clusters = CASE.incidents ? incidentRows() : [];
  if (state.host !== "*") clusters = clusters.filter(r => r.hosts.includes(state.host));
  clusters = [...clusters].sort((a, b) => b.score - a.score || a.start.localeCompare(b.start));
  const leadRows = withHost(h => (h.leads || {}).rows || []).sort((a, b) => b.score - a.score || String(a.start).localeCompare(String(b.start)));
  if (!clusters.length && !leadRows.length) return null;
  const when = r => t(r.start) + (r.end && r.end !== r.start ? ` to ${t(r.end)}` : "");
  const more = (n, section, label) => el("button", {class: "hitlink", onclick: () => go({section})}, n > RANKED_SHOWN ? `All ${fmtN(n)} ${label} →` : `${SECTION_LABEL[section]} →`);
  const card = el("div", {class: "card starthere"}, el("h3", {}, "Ranked first"));
  card.append(el("p", {class: "muted"}, "The highest-scoring activity clusters (leads on several hosts tied together) and leads (a host's alerts " +
    "close in time). A score ranks what to read first; it isn't a verdict."));
  if (clusters.length) {
    card.append(el("h4", {}, "Activity clusters"), el("ul", {class: "starthere"}, clusters.slice(0, RANKED_SHOWN).map(r => el("li", {},
      badge(`score ${r.score}`, "none"), " ", el("b", {}, r.hosts.join(", ")),
      r.outside.length ? el("span", {class: "muted"}, ` (reached from ${firstFew(r.outside, 4)})`) : null, " · ", when(r),
      el("div", {class: "muted"}, r.reasons.slice(0, 2).join("; "))))),
      more(clusters.length, "incidents", "activity clusters"));
  }
  if (leadRows.length) {
    card.append(el("h4", {}, "Leads"), el("ul", {class: "starthere"}, leadRows.slice(0, RANKED_SHOWN).map(r => el("li", {},
      badge(`score ${r.score}`, "none"), " ", multi() ? el("span", {class: "chip"}, r.host) : null, multi() ? " " : null, when(r),
      el("div", {class: "muted"}, firstFew(r.rules.map(([n]) => n)))))),
      more(leadRows.length, "leads", "leads"));
  }
  return card;
}

const OVERVIEW_FIELDS = [
  ["Alerts", h => detectSummary(h)],
  ["Computer name", h => h.system.computer_name], ["Domain", h => h.system.domain],
  ["Operating system", h => h.system.os], ["Version / build", h => [h.system.version, h.system.build].filter(Boolean).join(" · ") || null],
  ["Installed", h => t(h.system.installed)], ["Time zone", h => h.system.time_zone ? `${h.system.time_zone} (${h.system.utc_offset || "?"})` : null],
  ["Last shutdown", h => lastShutdown(h, true)], ["Last boot", h => lastBoot(h, true)], ["Last logged-on user", h => h.system.last_logged_on_user],
  ["IP addresses", h => ips(h)], ["Local accounts", h => h.users.accounts.length ? `${h.users.accounts.filter(a => a.enabled).length} enabled of ${h.users.accounts.length}` : null],
  ["Administrators group", h => admins(h)], ["Remote Desktop", h => rdpState(h)],
  ["Installed programs", h => h.software.programs.filter(p => p.name).length || null],
  ["Scheduled tasks", h => h.tasks.tasks.length ? `${h.tasks.tasks.filter(x => !x.microsoft).length} outside \\Microsoft\\ of ${h.tasks.tasks.length}` : null],
  ["RDP peers (event logs)", h => rdpPeers(h)], ["RDP bitmap cache", h => rdpCacheSummary(h)],
  ["Shimcache entries", h => h.shimcache.entries.length || null],
  ["ShellBags folders", h => h.shellbags.length ? `${h.shellbags.length} (${new Set(h.shellbags.map(b => b.user)).size} users)` : null],
  ["Audit policy", h => auditSummary(h)], ["Shadow copies", h => shadowSummary(h)], ["Deleted registry entries", h => regDeletedSummary(h)],
  ["LOLBAS binaries", h => lolbasSummary(h)],
  ["Keyword hits", h => kwSummary(h)],
  ["IP addresses (event logs)", h => ipSummary(h)],
  ["Memory image", h => h.memory.present ? `captured ${t(h.memory.system.capture_time) || "?"}: ${h.memory.process_count} processes, ` +
    `${h.memory.findevil_total.toLocaleString("en-US")} FindEvil findings (CaseMemory.html)` : null],
];

// The case's own information (case_info.json: theramin's option 1, or Edit here when the case server serves the page).
// Served, the page reads the current fields at start (caseInfoRefresh: edits made since the summary was built show at
// once) and Edit saves to the case server's state; option 6 writes them into case_info.json.
const CASE_INFO_LONG = new Set(["description", "points_of_contact", "notes"]);
let CASE_INFO_FORM = null;   // the edit form while it is open: {fields, error}
function caseInfoRefresh() {
  if (!PIVOT_SERVED || MODE === "memory") return;
  askJson("/case-info").then(j => {
    const now = j.summary && j.summary.fields ? j.summary : null;
    if (JSON.stringify(now) === JSON.stringify(CASE.case_info || null)) return;
    CASE.case_info = now;
    if (["overview", "report"].includes(state.section)) draw();
  }).catch(() => { /* an older server: the summary's own copy stays */ });
}
function caseInfoForm(card) {
  const f = CASE_INFO_FORM, inputs = {};
  const form = el("form", {class: "reportedit", onsubmit: async e => {
    e.preventDefault();
    const values = {};
    for (const x of f.fields) if (x.editable && inputs[x.key].value.trim() !== x.value.trim()) values[x.key] = inputs[x.key].value;
    if (!Object.keys(values).length) { CASE_INFO_FORM = null; draw(); return; }
    save.disabled = true; save.textContent = "Saving\u2026";
    try {
      const j = await askJson("/case-info", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({values})});
      CASE.case_info = j.summary && j.summary.fields ? j.summary : null;
      CASE_INFO_FORM = null; draw();
    } catch (err) { f.error = err.message; save.disabled = false; save.textContent = "Save"; status.textContent = "Not saved: " + err.message; }
  }});
  for (const x of f.fields.filter(x => x.editable)) {
    const attrs = {name: x.key, placeholder: x.hint || null, maxlength: "4000"};
    inputs[x.key] = CASE_INFO_LONG.has(x.key) ? el("textarea", {...attrs, rows: x.key === "description" ? "5" : "3"}, x.value)
      : el("input", {...attrs, type: "text", value: x.value});
    form.append(el("label", {class: "rfield"}, x.label, inputs[x.key]));
  }
  const save = el("button", {type: "submit", class: "primary"}, "Save");
  const status = el("span", {class: "muted"}, f.error ? "Not saved: " + f.error : "");
  form.append(el("div", {class: "tablebar flagbar"}, save, el("button", {type: "button", onclick: () => { CASE_INFO_FORM = null; draw(); }}, "Cancel"), status),
    el("p", {class: "muted"}, "Saved with the case on this server, shown here at once; the next option 6 writes it into case_info.json. " +
      "Status, retention and legal hold are set in theramin (option 1)."));
  card.append(form);
}
async function caseInfoEdit() {
  try { CASE_INFO_FORM = {fields: (await askJson("/case-info")).fields, error: ""}; draw(); }
  catch (e) { alert("The case information can't be edited: " + e.message); }
}
function caseInfoCard() {
  const ci = CASE.case_info;
  const has = !!(ci && ci.fields && ci.fields.length);
  if (!has && !PIVOT_SERVED) return null;
  const card = el("div", {class: "card"}, el("h3", {}, "Case"));
  if (CASE_INFO_FORM) { caseInfoForm(card); return card; }
  if (has) card.append(kv(ci.fields.map(([label, value]) => [label, el("span", {class: "prewrap"}, value)])));
  else card.append(el("p", {class: "muted"}, "No case information yet: the case's name, number, examiner, client, incident date and summary."));
  const when = has ? [ci.created_at && `created ${t(ci.created_at)}`, ci.updated_at && ci.updated_at !== ci.created_at && `updated ${t(ci.updated_at)}`].filter(Boolean) : [];
  card.append(el("p", {class: "muted"}, PIVOT_SERVED ? el("button", {type: "button", class: "hitlink", onclick: caseInfoEdit}, "Edit case information") : null,
    PIVOT_SERVED ? " \u00b7 " : null,
    `From case_info.json${when.length ? " (" + when.join(", ") + ")" : ""}${PIVOT_SERVED ? " and edits made here" : ""}: theramin's option 1 edits it too; option 6 rebuilds this summary.`));
  return card;
}

function overview() {
  const out = [el("h2", {}, multi() ? `Overview · ${CASE.hosts.length} hosts` : "Overview")];
  const info = caseInfoCard();
  if (info) out.push(info);
  const ranked = rankedFirst();
  if (ranked) out.push(ranked);
  out.push(startHere());
  // each kind of host its own fields: a Linux host's or the Network host's aren't the registry's
  const others = [["Linux hosts", LINUX_OVERVIEW_FIELDS, isLinux], ["Network logs", NETWORK_OVERVIEW_FIELDS, isNetwork]];
  if (multi()) {
    const win = hosts().filter(isWindows);
    if (win.length) out.push(...(win.length < hosts().length ? [el("h3", {}, "Windows hosts")] : []), compare(OVERVIEW_FIELDS, win));
    for (const [label, fields, is] of others) { const hs = hosts().filter(is); if (hs.length) out.push(el("h3", {}, label), compare(fields, hs)); }
    return out;
  }
  for (const h of hosts()) {
    const own = others.find(([, , is]) => is(h));
    if (own) {
      out.push(el("div", {class: "card"}, el("div", {class: "grid"}, own[1].map(([label, get]) => { const v = get(h);
        return el("div", {class: "stat"}, el("div", {class: "label"}, label), el("div", {class: "value"}, v instanceof Node ? v : val(v))); }))));
      continue;
    }
    const s = h.system;
    out.push(el("div", {class: "card"}, el("div", {class: "grid"},
      OVERVIEW_FIELDS.map(([label, get]) => { const v = get(h); return el("div", {class: "stat"}, el("div", {class: "label"}, label),
        el("div", {class: "value"}, v instanceof Node ? v : val(v))); }))));
    const notes = h.security.filter(x => x.note);
    if (notes.length) out.push(el("h3", {}, "Settings worth a look"), table(notes, [col("area", "Area"), col("setting", "Setting"),
      col("value", "Value"), col("meaning", "Meaning"), col("note", "Note", {render: r => badge(r.note, "warn")})]));
  }
  return out;
}

function system() {
  const out = [el("h2", {}, "System")];
  const types = ["software:os_version", "network:computer_name", "system_config:timezone", "system_config:shutdown_timestamp", "system_config:power_configuration", "security:last_logged_on_user", "system_config:source_os"];
  const fields = [
    ["Computer name", h => h.system.computer_name], ["Hostname", h => h.system.hostname], ["Domain", h => h.system.domain],
    ["Machine SID", h => h.users.machine_sid], ["Operating system", h => h.system.os], ["Edition", h => h.system.edition],
    ["Version", h => h.system.version], ["Build", h => h.system.build], ["Build lab", h => h.system.build_lab],
    ["Installed (current OS)", h => t(h.system.installed)], ["Registered owner", h => h.system.registered_owner],
    ["Registered organization", h => h.system.registered_organization],
    ["Time zone", h => h.system.time_zone], ["Standard offset", h => h.system.utc_offset],
    ["Offset in effect at last boot", h => h.system.active_offset], ["Last shutdown", h => lastShutdown(h)],
    ["Last boot", h => lastBoot(h)],
    ["… Session Manager\\Power key last written (at each boot)", h => t(h.system.power && h.system.power.power_key_written)],
    ["Fast startup", h => fastStartup(h)],
    ["Last logged-on user", h => h.system.last_logged_on_user], ["… display name", h => h.system.last_logged_on_display],
    ["… SID", h => h.system.last_logged_on_sid], ["… LogonUI key last written", h => t(h.system.last_logged_on_time)],
  ];
  if (multi()) out.push(compare(fields));
  else for (const h of hosts()) out.push(el("div", {class: "card"}, missing(h, types, "system"), kv(fields.map(([l, g]) => [l, g(h)])), sources(h, types)));
  out.push(...powerHistory());
  const prev = withHost(h => h.system.previous_os);
  out.push(el("h3", {}, "Earlier Windows versions (feature updates replaced)"),
    table(prev, [...hostCol(), col("product", "Product"), col("release", "Release"), col("build", "Build"),
      tcol("installed", "Installed"), col("replaced_local", "Replaced (local time)"), col("build_lab", "Build lab", {cls: "mono"})], {sort: "installed"}));
  return out;
}

function network() {
  const out = [el("h2", {}, "Network settings")];
  const ifs = withHost(h => h.network.interfaces);
  out.push(el("h3", {}, "Interfaces (TCP/IP parameters)"), table(ifs, [...hostCol(),
    col("description", "Adapter", {render: r => el("span", {}, val(r.description), r.alias ? el("div", {class: "muted"}, r.alias) : null)}),
    col("ip", "IP address"), col("subnet", "Subnet mask"), col("gateway", "Gateway"), col("dns", "DNS servers"),
    col("dhcp", "DHCP", {render: r => r.dhcp ? (r.dhcp_server ? `yes (${r.dhcp_server})` : "yes") : "no"}),
    col("domain", "Domain"), col("ssid", "SSID"), tcol("key_time", "Key last written"),
    col("guid", "Interface GUID", {cls: "mono"})],
    {toggles: [{label: "Only interfaces with an address", keep: r => r.ip.length > 0}]}));
  const prof = withHost(h => h.network.profiles);
  out.push(el("h3", {}, "Networks connected to (NetworkList profiles)"), table(prof, [...hostCol(),
    col("name", "Profile"), col("description", "Description"), col("category", "Category"), col("type", "Type"),
    col("dns_suffix", "DNS suffix"), col("gateway_mac", "Gateway MAC", {cls: "mono"}),
    col("created", "First connected", {cls: "nw", render: r => r.created ? t(r.created) : val(r.created_local && t(r.created_local) + " (local)"), sort: r => r.created || r.created_local}),
    col("last_connected", "Last connected", {cls: "nw", render: r => r.last_connected ? t(r.last_connected) : val(r.last_connected_local && t(r.last_connected_local) + " (local)"), sort: r => r.last_connected || r.last_connected_local})],
    {sort: "last_connected", asc: false}));
  return out;
}

function hostsfile() {
  const out = [el("h2", {}, "Hosts file")];
  const hf = h => h.hosts_file || {database_path: null, files: [], entries: [], total: 0};  // a summary's data from before this page
  const NOTE = {"localhost": "none", "not a mapping (Windows ignores the line)": "none", "security or update site": "bad"};
  for (const h of hosts()) {
    const d = hf(h).database_path;
    if (d && d.changed) out.push(el("div", {class: "problem"}, `${h.name}: Windows reads hosts from ${d.value} (Tcpip\\Parameters\\DataBasePath), ` +
      `not ${d.default}` + (d.folder_found ? "." : "; that folder isn't on the Windows volume collected, so the file Windows reads isn't here.")));
    const active = hf(h).files.find(f => f.active);
    const mapped = hf(h).entries.filter(e => e.active && e.address_kind && e.hostname && !e.notes.includes("localhost"));
    const sec = mapped.filter(e => e.notes.includes("security or update site"));
    if (sec.length) out.push(el("div", {class: "problem"}, `${h.name}: the hosts file maps ${sec.length} security or update name(s) ` +
      `(${[...new Set(sec.map(e => e.hostname))].slice(0, 5).join(", ")}${sec.length > 5 ? ", ..." : ""}) -- a way to stop updates and security tools reaching their servers.`));
    if (!hf(h).files.length) out.push(el("p", {class: "muted"}, `${h.name}: no hosts file in the case (the parser didn't run, or drivers\\etc wasn't collected).`));
    else if (!active) out.push(el("p", {class: "muted"}, `${h.name}: no hosts file in the folder Windows reads it from.`));
    else out.push(el("p", {}, `${h.name}: ${active.path}, ${mapped.length ? `${mapped.length} name(s) mapped` : "no names mapped (as Windows ships it)"}` +
      (hf(h).total > hf(h).entries.length ? `; the first ${hf(h).entries.length.toLocaleString("en-US")} of ${hf(h).total.toLocaleString("en-US")} lines are listed.` : ".")));
  }
  out.push(el("h3", {}, "Entries"));
  out.push(table(withHost(h => hf(h).entries), [...hostCol(), col("file", "File", {render: r => el("span", {title: r.path}, r.file, r.active ? null : el("span", {class: "muted"}, " (not read by Windows)")),
      text: r => r.path}), col("line", "Line"),
    col("ip", "Address", {cls: "mono"}), col("hostname", "Name", {cls: "brk mono", render: r => el("span", {}, val(r.hostname), r.alias ? el("span", {class: "muted"}, " (alias)") : null)}),
    col("address_kind", "Address kind", {render: r => val(r.address_kind)}), col("comment", "Comment", {cls: "brk"}),
    col("notes", "Stands out", {render: r => r.notes.map(n => badge(n, NOTE[n] || "warn")), text: r => r.notes.join(" "),
      sort: r => r.notes.filter(n => NOTE[n] !== "none").length})],
    {toggles: [{label: "Only names mapped in the file Windows reads", keep: r => r.active && !!r.address_kind && !r.notes.includes("localhost"), default: true}]}));
  out.push(el("h3", {}, "Files"));
  for (const h of hosts()) {
    const d = hf(h).database_path;
    if (d) out.push(el("div", {class: "card"}, el("h4", {}, `${h.name}: where Windows reads it`),
      kv([["DataBasePath", d.value == null ? `not set (${d.default})` : d.value], ["Changed from the default", d.changed ? "yes" : "no"],
        ["Folder on the volume", d.folder || "not found"], ["Tcpip\\Parameters written", t(d.key_last_write_time)]])));
    for (const f of hf(h).files) out.push(el("div", {class: "card"}, el("h4", {}, `${h.name}: ${f.path}`, f.active ? " " : null, f.active ? badge("read by Windows", "ok") : badge("not read by Windows", "none")),
      kv([["Size", `${(f.size || 0).toLocaleString("en-US")} bytes`], ["Modified", t(f.modified)], ["SHA-256", f.sha256 || dash()],
        ["Lines", `${f.lines} (${f.comment_lines} comments, ${f.blank_lines} blank, ${f.mapping_lines} with a mapping, ${f.other_lines} not understood)`],
        ["Names mapped", String(f.entries) + (f.localhost_entries ? ` (and ${f.localhost_entries} localhost)` : "")], ["Encoding", f.encoding]]),
      el("details", {}, el("summary", {class: "muted"}, "Text" + (f.text_truncated ? " (first 64 KB)" : "")), el("pre", {class: "details mono"}, f.text || ""))));
  }
  out.push(srcNote("Windows\\System32\\drivers\\etc\\hosts, or the folder SYSTEM's Tcpip\\Parameters\\DataBasePath names (where Windows takes hosts, " +
    "networks, protocol and services from; %SystemRoot%\\System32\\drivers\\etc unless changed), and any hosts.* file beside it (hosts.ics from " +
    "Internet Connection Sharing, backups left by tools that edit it), which Windows doesn't read as hosts. Windows ships hosts with every line " +
    "commented, localhost included, so any name mapped was added. Stands out: a name pointed at this machine (0.0.0.0, 127.x, ::1 -- blocking it), " +
    "a name redirected elsewhere, and names of Microsoft, update and security-vendor sites (a name match only). Modified is the file system's " +
    "time as collected: a copy that didn't keep times gives the copy's."));
  return out;
}

function security() {
  const out = [el("h2", {}, "Security settings")];
  const noteCol = col("note", "Note", {render: r => r.note ? badge(r.note, "warn") : dash()});
  if (multi()) {
    const keys = [...new Set(CASE.hosts.flatMap(h => h.security.map(s => s.area + "\u0001" + s.setting)))];
    out.push(compare(keys.map(k => {
      const [area, setting] = k.split("\u0001");
      return [`${area}: ${setting}`, h => {
        const items = h.security.filter(s => s.area === area && s.setting === setting);
        if (!items.length) return null;
        return el("span", {}, items.map(s => el("div", {}, val(s.value), s.meaning ? el("span", {class: "muted"}, " · " + s.meaning) : null,
          s.note ? [" ", badge(s.note, "warn")] : null)));
      }];
    })));
    return out;
  }
  for (const h of hosts()) {
    out.push(table(h.security, [col("area", "Area"), col("setting", "Setting"), col("value", "Value"), col("meaning", "Meaning"),
      noteCol, tcol("key_time", "Key last written"), col("key", "Key", {cls: "mono"})]));
    out.push(el("p", {class: "src"}, "Settings the parsers found set. A setting that isn't listed wasn't present in the hive, which usually means the Windows default."));
  }
  return out;
}

function software() {
  const out = [el("h2", {}, "Software")];
  if (multi()) {
    const roll = new Map();
    for (const h of CASE.hosts) for (const p of h.software.programs) {
      if (!p.name) continue;
      const k = (p.name + "\u0001" + (p.version || "")).toLowerCase();
      if (!roll.has(k)) roll.set(k, {name: p.name, version: p.version, publisher: p.publisher, hosts: []});
      if (!roll.get(k).hosts.includes(h.name)) roll.get(k).hosts.push(h.name);
    }
    const rows = [...roll.values()].map(r => ({...r, count: r.hosts.length}));
    out.push(el("h3", {}, "Installed programs across hosts"), table(rows, [col("name", "Name"), col("version", "Version"),
      col("publisher", "Publisher"), col("count", "Hosts", {render: r => `${r.count} of ${CASE.hosts.length}`}), col("hosts", "On")],
      {sort: "count", toggles: [{label: `Only programs not on every host`, keep: r => r.count < CASE.hosts.length, default: false}]}));
  }
  const progs = withHost(h => h.software.programs);
  out.push(el("h3", {}, "Installed programs (Uninstall keys)"), table(progs, [...hostCol(),
    col("name", "Name", {render: r => r.name ? r.name : el("span", {class: "muted"}, `(no DisplayName) ${r.key || ""}`)}),
    col("version", "Version"), col("publisher", "Publisher"), tcol("installed", "Install date"),
    col("scope", "Scope"), col("location", "Location", {cls: "brk"}), tcol("key_time", "Key last written")],
    {toggles: [{label: "Hide keys without a DisplayName", keep: r => !!r.name}]}));
  const appx = withHost(h => h.software.appx || []);
  const appxBadge = r => /^(Sideloaded|Unsigned|Line of business)/.test(r.how || "") && !r.provisioned ? badge(r.how, "warn")
    : r.how === "Store, installed by a user" ? badge(r.how, "ok") : el("span", {}, r.how || "");
  out.push(el("h3", {}, "Store and AppX apps (StateRepository, AppxAllUserStore)"),
    el("p", {class: "src"}, "Each app package Windows has registered, with how it came: Inbox (part of Windows); Store, provisioned " +
      "(in the image, every new user gets it); Store, installed by a user (from the Store, not in the image); sideloaded " +
      "(developer-signed or unsigned), line of business. Install times are when the package was registered for each user. " +
      "Read by th_appx_parser.py from ProgramData\\Microsoft\\Windows\\AppRepository\\StateRepository-Machine.srd and SOFTWARE's " +
      "Appx\\AppxAllUserStore; without the database (most triage collections), the registry's per-user lists only."),
    table(appx, [...hostCol(),
      col("name", "App", {render: r => el("span", {}, r.name || r.package, r.package && r.package !== r.name ? el("div", {class: "muted"}, r.package) : null)}),
      col("version", "Version"), col("how", "How it came", {cls: "nw", render: appxBadge}),
      col("users", "Users", {render: r => r.users.length ? r.users.map(u => el("span", {class: "chip",
        title: (u.sid || "") + (u.in_profile_list === false ? " · not in ProfileList (account removed?)" : "")},
        (u.user || u.sid || "?") + (u.installed ? " " + t(u.installed) : ""))) : dash()}),
      tcol("first_installed", "First installed"), col("publisher", "Publisher", {cls: "brk"}),
      col("location", "Folder", {cls: "brk"})],
    {sort: "first_installed", asc: false, toggles: [
      {label: "Hide Inbox and provisioned apps", keep: r => !(r.how === "Inbox" || r.provisioned), default: false},
      {label: "Hide frameworks", keep: r => !r.framework, default: true}]}));
  const dep = withHost(h => (h.software.deployments || {rows: []}).rows);
  const depResult = r => r.result === "failed" ? el("span", {title: r.error_text || ""}, badge("failed " + (r.error || ""), "bad"))
    : r.result === "ok" ? el("span", {}, "ok") : el("span", {class: "muted"}, r.result);
  out.push(el("h3", {}, "Package deployments (AppXDeploymentServer log)"),
    el("p", {class: "src"}, "Each package operation the AppX deployment service logged: one row per operation, its start (603), " +
      "the user it ran for (607) and how it ended (400 finished, 401 failed, 404 the error text), joined by their ActivityID. " +
      "Operation names are Windows' own (the provider's manifest). \"By\" is the calling process: svchost services are Windows " +
      "and the Store; PowerShell or App Installer adding a package is a sideload. \"Not installed now\" compares the package family " +
      "with StateRepository's packages (only when that database was read). Housekeeping (DeStage, StageUserData, " +
      "PreRegisterPackage, volume operations) is hidden by default."),
    table(dep, [...hostCol(), tcol("time", "Time"), col("operation", "Operation", {cls: "nw"}),
      col("package", "Package", {cls: "brk", render: r => el("span", {}, r.package || dash(),
        r.parameter && r.parameter !== r.package ? el("div", {class: "muted"}, r.parameter) : null,
        r.not_installed ? el("div", {}, badge("not installed now", "none")) : null)}),
      col("users", "For user", {render: r => r.users.length ? r.users.map(u => el("span", {class: "chip", title: u.sid}, u.user || u.sid)) : dash()}),
      col("caller", "By", {cls: "brk", render: r => el("span", {}, r.caller_kind === "script" || r.caller_kind === "installer" || r.app_installer
        ? badge(r.caller || r.operation, "warn") : (r.caller || dash()), r.via ? el("div", {class: "muted"}, r.via) : null,
        r.source ? el("div", {class: "muted brk"}, r.source) : null)}),
      col("result", "Result", {cls: "nw", render: depResult})],
    {sort: "time", asc: false, toggles: [
      {label: "Hide housekeeping", keep: r => !r.routine},
      {label: "Only failures", keep: r => r.result === "failed", default: false},
      {label: "Only removals and packages not installed now", keep: r => r.kind === "remove" || r.not_installed, default: false}]}));
  const ama = withHost(h => h.software.amcache);
  out.push(el("h3", {}, "Applications in Amcache (InventoryApplication)"), table(ama, [...hostCol(),
    col("name", "Name"), col("version", "Version"), col("publisher", "Publisher", {cls: "brk"}), col("source", "Source"),
    tcol("installed", "Install time"), col("root", "Folder", {cls: "brk"}), tcol("key_time", "Key last written")],
    {toggles: [{label: "Hide built-in Store apps", keep: r => !r.inbox}]}));
  const msi = withHost(h => h.software.msi);
  out.push(el("h3", {}, "MSI products (Installer\\Products)"), table(msi, [...hostCol(),
    col("name", "Product"), col("product_code", "Product code", {cls: "mono"}), col("package", "Package"),
    col("source", "Last used source", {cls: "brk"}), tcol("key_time", "Key last written")]));
  return out;
}

function memberList(g) {
  if (!g.members.length) return dash();
  return g.members.map(m => el("span", {class: "chip", title: m.sid + (m.how ? " · named from " + m.how : "")},
    m.name || m.sid));
}

function users() {
  const out = [el("h2", {}, "Users & groups")];
  const acc = withHost(h => h.users.accounts);
  out.push(el("h3", {}, "Local accounts (SAM)"), table(acc, [...hostCol(),
    col("username", "Account", {render: r => el("span", {}, r.username, r.full_name ? el("div", {class: "muted"}, r.full_name) : null)}),
    col("rid", "RID"), col("enabled", "Status", {render: r => r.enabled ? badge("Enabled", "ok") : badge("Disabled", "none")}),
    col("groups", "Groups"), tcol("created", "Created"), tcol("last_logon", "Last logon"), tcol("password_last_set", "Password set"),
    tcol("last_failed_logon", "Last failed logon"), col("logons", "Logons"), col("failed_count", "Failed count"),
    col("flags", "Flags"), col("comment", "Comment", {cls: "brk"}), col("password_hint", "Password hint")], {sort: "rid"}));
  const grp = withHost(h => h.users.groups);
  out.push(el("h3", {}, "Local groups and their members"), table(grp, [...hostCol(),
    col("name", "Group"), col("domain", "Domain"), col("members", "Members", {render: memberList, text: r => r.members.map(m => (m.name || "") + " " + m.sid)}),
    col("comment", "Description", {cls: "brk"}), tcol("key_time", "Key last written")],
    {toggles: [{label: "Hide empty groups", keep: r => r.members.length > 0}]}));
  out.push(el("p", {class: "src"}, "Hover a member for its SID and where its name came from (SAM, profile folder, event logs, or Microsoft's well-known SID table). An unnamed SID wasn't found in any of them."));
  const prof = withHost(h => h.users.profiles);
  out.push(el("h3", {}, "User profiles (ProfileList)"), table(prof, [...hostCol(),
    col("name", "Name"), col("type", "Type"), col("sid", "SID", {cls: "mono"}), col("path", "Profile path", {cls: "brk"}),
    tcol("key_time", "Key last written")], {sort: "key_time", asc: false}));
  return out;
}

function tasks() {
  const out = [el("h2", {}, "Scheduled tasks")];
  const notes = r => r.notes.length ? r.notes.map(n => badge(n, "warn")) : dash();
  const status = r => el("span", {}, r.enabled === false ? badge("Disabled", "none") : r.enabled ? badge("Enabled", "ok") : dash(),
    r.hidden ? [" ", el("span", {class: "chip"}, "hidden")] : null);
  const rows = withHost(h => h.tasks.tasks);
  out.push(el("h3", {}, "Tasks (Tasks folder XML and TaskCache registry)"), table(rows, [...hostCol(),
    col("path", "Task", {cls: "brk", render: r => el("span", {}, r.path, r.description ? el("div", {class: "muted clamp", title: r.description}, r.description) : null)}),
    col("enabled", "Status", {render: status, sort: r => String(r.enabled)}),
    col("actions", "Actions", {cls: "brk mono"}), fsCol(), col("triggers", "Triggers"),
    col("run_as", "Runs as", {render: r => el("span", {}, val(r.run_as), r.run_level === "HighestAvailable" ? el("div", {class: "muted"}, "highest privileges") : null)}),
    col("registered", "Registered (XML)", {cls: "nw", render: r => r.registered ? t(r.registered) : val(r.registered_local && t(r.registered_local) + " (local)"),
      sort: r => r.registered || r.registered_local}),
    tcol("last_run", "Last run (TaskCache)"),
    col("runs", "Runs (event log)", {render: r => r.runs ? el("span", {}, String(r.runs), el("div", {class: "muted nw"}, "last " + t(r.last_run_event))) : dash()}),
    col("sources", "Found in"), col("notes", "Note", {render: notes, text: r => r.notes.join(" ")}),
    tcol("key_time", "Key last written")],
    {sort: "path", toggles: [{label: "Hide \\Microsoft\\ tasks", keep: r => !r.microsoft},
                             {label: "Only tasks with a note", keep: r => r.notes.length > 0, default: false}, fsToggle]}));
  out.push(el("p", {class: "src"}, "Registered is the XML RegistrationInfo date (local time in the file, converted with the host's time zone). " +
    "Last run is the TaskCache DynamicInfo time; Runs counts Task Scheduler event 200 (action started) in the Operational log. " +
    "Tree only: a Tree key with no Tasks key, usually a task Windows removed. On disk is the program the first command action starts."), ...fsNote());
  for (const h of hosts()) if (!h.tasks.runs_counted && h.tasks.tasks.length)
    out.push(el("p", {class: "src"}, `${h.name}: no Task Scheduler event 200 in the event logs (the Operational log is off by default on client Windows).`));
  const ev = withHost(h => h.tasks.events);
  out.push(el("h3", {}, "Task changes in the event logs"), table(ev, [...hostCol(), tcol("time", "Time"),
    col("event", "Event", {render: r => el("span", {}, r.event, el("div", {class: "muted"}, `${r.event_id} · ${r.channel === "Security" ? "Security" : "TaskScheduler"}`)), sort: r => r.event}),
    col("task", "Task", {cls: "brk"}), col("user", "User"), col("commands", "Command (from the event's task XML)", {cls: "brk mono"})],
    {sort: "time", asc: false, toggles: [{label: "Hide \\Microsoft\\ tasks", keep: r => !r.microsoft}]}));
  out.push(el("p", {class: "src"}, "Task Scheduler/Operational 106 registered, 140 updated, 141 deleted, 142 disabled; Security 4698-4702 (needs Other Object Access auditing). A deleted task's command survives only in 4698/4702."));
  return out;
}

function rdpUsers(h) {
  const g = h.users.groups.find(g => g.rid === 555 && g.domain === "Builtin");
  return g ? g.members.map(m => m.name || m.sid) : [];
}

function rdp() {
  const out = [el("h2", {}, "Remote Desktop")];
  const setting = (h, name) => h.security.find(s => s.area === "Remote Desktop" && s.setting === name);
  const show = s => s ? el("span", {}, val(s.value), s.meaning ? el("span", {class: "muted"}, " · " + s.meaning) : null, s.note ? [" ", badge(s.note, "warn")] : null) : null;
  const fields = [["Remote Desktop", h => rdpState(h)], ["fDenyTSConnections", h => show(setting(h, "fDenyTSConnections"))],
    ["fDenyTSConnections (policy)", h => show(setting(h, "fDenyTSConnections (policy)"))],
    ["Port", h => show(setting(h, "PortNumber"))], ["Network Level Authentication", h => show(setting(h, "UserAuthentication"))],
    ["Remote Desktop Users group", h => rdpUsers(h)], ["Peers in the event logs", h => rdpPeers(h)]];
  if (multi()) out.push(compare(fields));
  else for (const h of hosts()) out.push(el("div", {class: "card"}, kv(fields.map(([l, g]) => [l, g(h)]))));
  const dir = r => badge(r.direction === "inbound" ? "In" : "Out", r.direction === "inbound" ? "warn" : "none");
  const peers = withHost(h => h.rdp.peers);
  out.push(el("h3", {}, "Addresses (inbound: connected from; outbound: connected to)"), table(peers, [...hostCol(),
    col("direction", "Direction", {render: dir}), col("address", "Address", {cls: "mono"}), col("users", "Users"),
    col("events", "Events"), tcol("first", "First"), tcol("last", "Last")]));
  const ev = withHost(h => h.rdp.events);
  out.push(el("h3", {}, "RDP events"), table(ev, [...hostCol(), tcol("time", "Time"), col("direction", "Dir.", {render: dir}),
    col("event", "Event", {render: r => el("span", {}, r.event, el("div", {class: "muted"}, `${r.event_id} · ${r.channel.replace(/^Microsoft-Windows-/, "").replace(/\/Operational$/, "")}`)), sort: r => r.event}),
    col("user", "User"), col("address", "Address", {cls: "mono"}), col("session", "Session"), col("logon_id", "Logon ID", {cls: "mono"}),
    col("client", "Client name"), col("detail", "Detail")],
    {sort: "time", asc: false, toggles: [{label: "Hide local console sessions", keep: r => !r.local}]}));
  out.push(el("p", {class: "src"}, "Inbound: Security 4624/4625 (logon type 10), 4778/4779; LocalSessionManager 21/23/24/25; RemoteConnectionManager 1149; RdpCoreTS 131. " +
    "Outbound: RDPClient 1024/1102, written in the profile of the user who ran the client."));
  const hist = withHost(h => h.rdp.client_history);
  out.push(el("h3", {}, "RDP client history (NTUSER Terminal Server Client)"), table(hist, [...hostCol(),
    col("user", "Profile"), col("server", "Server", {cls: "mono"}), col("username_hint", "Username hint"), col("source", "Key"),
    col("entry", "MRU entry"), tcol("key_time", "Key last written")]));
  out.push(...rdpCache());
  return out;
}

// ---- RDP connections across the case (rdp_map.py): a diagram of who connected to whom, and the list ----
// Each connection keeps its evidence per host that recorded it: a host removed from the summary takes its evidence
// with it, and one host chosen in the menu shows the connections to and from it, whoever recorded them.
const RDPMAP = {sel: null};
function rdpMapData() {
  const m = CASE.rdp_map || {nodes: [], edges: [], skipped: {}};
  const shown = new Set(CASE.hosts.map(h => h.name));
  const nodes = Object.fromEntries((m.nodes || []).map(n => [n.id, n]));
  const isShown = id => nodes[id] && (nodes[id].kind !== "host" || shown.has(nodes[id].label));
  const rows = [];
  for (const e of m.edges || []) {
    const parts = Object.entries(e.parts).filter(([h]) => shown.has(h));
    if (!parts.length || !isShown(e.from) || !isShown(e.to)) continue;
    if (state.host !== "*" && ![e.from, e.to].includes("host:" + state.host)) continue;
    const sum = k => parts.reduce((a, [, p]) => a + (p[k] || 0), 0);
    const by = {};
    for (const [, p] of parts) for (const [id, n] of Object.entries(p.by_event)) by[id] = (by[id] || 0) + n;
    const times = parts.flatMap(([, p]) => [p.first, p.last]).filter(Boolean).sort();
    const src = nodes[e.from], dst = nodes[e.to];
    const users = [];
    for (const [, p] of parts) for (const u of p.users) if (!users.some(x => x.toLowerCase() === u.toLowerCase())) users.push(u);
    rows.push({from: src.label, to: dst.label, from_id: e.from, to_id: e.to,
      from_kind: src.kind, to_kind: dst.kind, from_scope: src.scope, to_scope: dst.scope,
      users, events: sum("events"), signed_in: sum("signed_in"), failed: sum("failed"), attempts: sum("attempts"),
      outbound: sum("outbound"), history: parts.flatMap(([h, p]) => p.client_history.map(c => ({...c, host: h}))),
      event_ids: Object.entries(by).sort((a, b) => b[1] - a[1]).map(([id, n]) => `${id} ×${n}`),
      first: times[0] || null, last: times[times.length - 1] || null, recorded_by: parts.map(([h]) => h),
      _rec: parts.flatMap(([, p]) => p._rec || []).slice(0, 10)});
  }
  return {nodes, rows, skipped: m.skipped || {}};
}
// ---- Lateral movement (lateral.py): the case's edges, each recording host's part kept apart (hosts left out of the
// summary leave their parts out), as rdpMapData does ----
function lateralData() {
  const m = CASE.lateral_map || {nodes: [], edges: [], skipped: {}};
  const shown = new Set(CASE.hosts.map(h => h.name));
  const nodes = Object.fromEntries((m.nodes || []).map(n => [n.id, n]));
  const isShown = id => nodes[id] && (nodes[id].kind !== "host" || shown.has(nodes[id].label));
  const rows = [];
  for (const e of m.edges || []) {
    const parts = Object.entries(e.parts).filter(([h]) => shown.has(h));
    if (!parts.length || !isShown(e.from) || !isShown(e.to)) continue;
    if (state.host !== "*" && ![e.from, e.to].includes("host:" + state.host)) continue;
    const accounts = [], details = [];
    for (const [, p] of parts) {
      for (const a of p.accounts) if (!accounts.some(x => x.toLowerCase() === a.toLowerCase())) accounts.push(a);
      for (const d of p.details) if (!details.includes(d)) details.push(d);
    }
    const times = parts.flatMap(([, p]) => [p.first, p.last]).filter(Boolean).sort();
    const src = nodes[e.from], dst = nodes[e.to];
    rows.push({from: src.label, to: dst.label, from_id: e.from, to_id: e.to, from_kind: src.kind, to_kind: dst.kind,
      from_scope: src.scope, to_scope: dst.scope, method: e.method, accounts, details,
      count: parts.reduce((a, [, p]) => a + p.count, 0), first: times[0] || null, last: times[times.length - 1] || null,
      recorded_by: parts.map(([h]) => h), _rec: parts.flatMap(([, p]) => p._rec || []).slice(0, 10)});
  }
  return {nodes, rows, skipped: m.skipped || {}};
}
const LATERAL_KIND = {"run in a network logon": "warn", "explicit credentials": "none", "admin share": "none",
  "network logon": "none", "service ticket": "none", "RDP": "none"};
function lateral() {
  const out = [el("h2", {}, "Lateral movement")];
  const data = lateralData();
  out.push(el("p", {class: "muted"}, "Who reached which host, how and when: every host's network logons, explicit credentials, " +
    "administrative shares, what remote sessions ran, a domain controller's service tickets for computers, and RDP, joined " +
    "across the case. Each row is one path (from, to, method) with the accounts and times of every host that recorded it."));
  if (!data.rows.length) {
    out.push(el("p", {class: "muted"}, "No connections between hosts in the event logs of the hosts shown " +
      "(or this summary was written before this page: option 6 rebuilds it)."));
    return out;
  }
  const between = data.rows.filter(r => r.from_kind === "host" && r.to_kind === "host");
  const ran = data.rows.filter(r => r.method === "run in a network logon");
  out.push(el("div", {class: "card"}, el("div", {class: "grid"}, stat("Paths", data.rows.length), stat("Between case hosts", between.length),
    stat("Remote sessions that ran something", ran.length),
    stat("Accounts", new Set(data.rows.flatMap(r => r.accounts.map(a => a.toLowerCase()))).size))));
  const end = (label, kind, scope) => el("span", {}, label, " ",
    kind === "host" ? badge("case host", "ok") : scope === "public" ? badge("public", "bad") : scope ? badge(scope, "none") : badge("name", "none"));
  out.push(table(data.rows, [
    col("first", "First", {cls: "nw", render: r => r._rec.length ? recordLink(r._rec[0], t(r.first)) : val(t(r.first))}), tcol("last", "Last"),
    col("from", "From", {cls: "brk", render: r => end(r.from, r.from_kind, r.from_scope)}),
    col("to", "To", {cls: "brk", render: r => end(r.to, r.to_kind, r.to_scope)}),
    col("method", "Method", {cls: "nw", render: r => badge(r.method, LATERAL_KIND[r.method] || "none")}),
    col("accounts", "Accounts", {cls: "brk", render: r => r.accounts.join(", "), text: r => r.accounts.join(" ")}), col("count", "Times"),
    col("details", "Details", {cls: "brk mono", render: r => r.details.length ? r.details.map(d => el("div", {}, d)) : dash(), text: r => r.details.join(" ")}),
    col("recorded_by", "Recorded by", {render: r => r.recorded_by.join(", "), text: r => r.recorded_by.join(" ")})],
    {sort: "first", asc: true, toggles: [
      {label: "Only between case hosts", keep: r => r.from_kind === "host" && r.to_kind === "host", default: false},
      {label: "Leave out service tickets", keep: r => r.method !== "service ticket", default: false}]}));
  out.push(srcNote("Network logon: Security 4624 of type 3 or 8, by source address and workstation name. Explicit credentials: " +
    "4648 to another server. Admin share: 5140 for ADMIN$, C$ and other drive shares (IPC$ left out). Run in a network logon: " +
    "4697 (service installed), 4698 (task created) or 4688 (process) whose logon ID is a type 3 logon's from another address on " +
    "that host: what the remote session ran (PsExec, smbexec, Impacket and remote management do this). Service ticket: a domain " +
    "controller's 4769 for a computer's service, requested by a user account from an address (that computer may not be in the " +
    "case; tickets for the DC itself left out). RDP: the Remote Desktop page's events. Machine accounts and ANONYMOUS LOGON are " +
    "left out. An address is named as on the RDP map: a case host when a workstation or client name seen with it names one, or " +
    "when it is that host's own address; otherwise it stays an address." +
    (data.skipped.local ? ` ${data.skipped.local.toLocaleString("en-US")} local or to-itself rows left out.` : "")));
  return out;
}
const rdpLink = r => r.from_scope === "public" ? "bad" : r.failed && !r.signed_in ? "warn" : r.from_kind === "host" && r.to_kind === "host" ? "lateral" : "plain";
const RDP_LINK_LABEL = {bad: "from a public address", warn: "failed sign-ins only", lateral: "between case hosts", plain: "other"};
function svgEl(tag, attrs, ...kids) {
  const n = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs || {})) if (v != null) n.setAttribute(k, v);
  for (const k of kids.flat()) if (k != null) n.append(k instanceof Node ? k : document.createTextNode(String(k)));
  return n;
}
// Three columns: outside addresses that connected in (left), the case's hosts (middle), what the hosts connected out
// to (right); host-to-host connections as arcs to the right of the middle column. Line width grows with the events.
// opts (the case timeline's map of hosts uses it for every lateral movement path): sel (the picked box, else
// RDPMAP.sel), kind(r) (a line's class, else rdpLink), title(r) (its hover text), label (the picture's name), weight(r)
function rdpDiagram(data, rows, onPick, opts = {}) {
  const picked = "sel" in opts ? opts.sel : RDPMAP.sel;
  const linkKind = opts.kind || rdpLink, wOf = opts.weight || (r => r.events + (r.history.length ? 1 : 0));
  const LIMIT = 40, ROW = 46, BOX_W = 230, BOX_H = 34, X = [10, 330, 650], W = 960;
  const weight = {};
  for (const r of rows) for (const id of [r.from_id, r.to_id]) weight[id] = (weight[id] || 0) + wOf(r);
  const byWeight = ids => [...ids].sort((a, b) => weight[b] - weight[a] || data.nodes[a].label.localeCompare(data.nodes[b].label));
  const hostIds = new Set(), left = new Set(), right = new Set();
  for (const r of rows) {
    for (const id of [r.from_id, r.to_id]) if (data.nodes[id].kind === "host") hostIds.add(id);
    if (data.nodes[r.from_id].kind !== "host") left.add(r.from_id);
  }
  for (const r of rows) if (data.nodes[r.to_id].kind !== "host" && !left.has(r.to_id)) right.add(r.to_id);
  const cols = [byWeight(left), [...hostIds].sort((a, b) => data.nodes[a].label.localeCompare(data.nodes[b].label)), byWeight(right)];
  const more = cols.map(c => Math.max(0, c.length - LIMIT));
  cols.forEach((c, i) => { cols[i] = c.slice(0, LIMIT); });
  const tall = Math.max(...cols.map((c, i) => c.length + (more[i] ? 1 : 0)), 1);
  const H = 40 + tall * ROW;
  const pos = {};
  cols.forEach((c, i) => {
    const top = 34 + (tall - c.length - (more[i] ? 1 : 0)) * ROW / 2;
    c.forEach((id, j) => { pos[id] = {x: X[i], y: top + j * ROW, col: i}; });
  });
  const svg = svgEl("svg", {width: W, height: H, viewBox: `0 0 ${W} ${H}`, class: "rdpmap", role: "img",
    "aria-label": opts.label || "RDP connections: who connected to whom"});
  const defs = svgEl("defs", {});
  for (const k of Object.keys(RDP_LINK_LABEL)) defs.append(svgEl("marker", {id: "rdp-arrow-" + k, viewBox: "0 0 10 10", refX: "9", refY: "5",
    markerUnits: "userSpaceOnUse", markerWidth: "9", markerHeight: "9", orient: "auto-start-reverse"}, svgEl("path", {d: "M0,0 L10,5 L0,10 z", class: "rdp-head rl-" + k})));
  svg.append(defs);
  ["Connected from (outside the case)", "Case hosts", "Connected to (outside the case)"].forEach((label, i) =>
    svg.append(svgEl("text", {x: X[i], y: 18, class: "rdp-colhead"}, label)));
  const lines = svgEl("g", {}), boxes = svgEl("g", {});
  // Each box's line ends spread along its height, in the order of the box at the other end (fewer crossings)
  const ends = {};
  for (const r of rows) {
    if (!pos[r.from_id] || !pos[r.to_id]) continue;
    (ends[r.from_id + ">"] = ends[r.from_id + ">"] || []).push(r);
    (ends[r.to_id + "<"] = ends[r.to_id + "<"] || []).push(r);
  }
  const endY = (id, side, r) => {
    const other = x => pos[side === ">" ? x.to_id : x.from_id].y;
    const list = ends[id + side].slice().sort((x, y) => other(x) - other(y));
    const i = list.indexOf(r), n = list.length;
    return pos[id].y + (n === 1 ? BOX_H / 2 : 7 + (BOX_H - 14) * i / (n - 1));
  };
  let arcs = 0;
  for (const r of rows) {
    const a = pos[r.from_id], b = pos[r.to_id];
    if (!a || !b) continue;
    const kind = linkKind(r), w = (1.2 + Math.log10(r.events + 1) * 1.6).toFixed(1);
    let d;
    if (a.col === 1 && b.col === 1) {   // host to host: an arc out to the right and back
      const x = X[1] + BOX_W, y1 = endY(r.from_id, ">", r), y2 = endY(r.to_id, "<", r), bulge = 40 + Math.abs(y2 - y1) * 0.35 + (arcs++ % 4) * 14;
      d = `M${x},${y1} C${x + bulge},${y1} ${x + bulge},${y2} ${x + 2},${y2}`;
    } else {
      const x1 = a.x + BOX_W, y1 = endY(r.from_id, ">", r), x2 = b.x - 2, y2 = endY(r.to_id, "<", r), mid = (x1 + x2) / 2;
      d = `M${x1},${y1} C${mid},${y1} ${mid},${y2} ${x2},${y2}`;
    }
    const sel = picked && (picked === r.from_id || picked === r.to_id);
    const path = svgEl("path", {d, class: `rdp-link rl-${kind}${picked && !sel ? " rdp-dim" : ""}`, "stroke-width": w,
      "marker-end": `url(#rdp-arrow-${kind})`},
      svgEl("title", {}, opts.title ? opts.title(r) : `${r.from} → ${r.to}: ${r.events} events, ${r.signed_in} sign-ins, ${r.failed} failed` +
        (r.history.length ? `, in ${r.history.length} RDP client history entr${r.history.length === 1 ? "y" : "ies"}` : "") +
        (r.users.length ? `\nusers: ${r.users.join(", ")}` : "") + (r.first ? `\n${t(r.first)} – ${t(r.last)}` : "")));
    lines.append(path);
  }
  for (const [id, p] of Object.entries(pos)) {
    const n = data.nodes[id];
    const kind = n.kind === "host" ? "host" : n.kind === "ids" ? "ids" : n.scope === "public" ? "public" : "outside";
    const sub = n.kind === "host" ? "case host" + (n.addresses.length ? " · " + n.addresses[0] : "")
      : n.kind === "ids" ? `${n.names.length} ID${n.names.length === 1 ? "" : "s"}`
      : [n.addresses[0] !== n.label ? n.addresses[0] : null, n.scope].filter(Boolean).join(" · ") || "a name, no address";
    const cut = s => s.length > 28 ? s.slice(0, 27) + "…" : s;
    const g = svgEl("g", {class: `rdp-node rn-${kind}${picked === id ? " rdp-picked" : ""}${picked && picked !== id ? " rdp-dim" : ""}`,
      transform: `translate(${p.x},${p.y})`, tabindex: "0", role: "button",
      "aria-label": `${n.label} (${sub}): show only its connections`},
      svgEl("title", {}, [n.label, sub, ...(n.names.length && n.kind !== "ids" ? ["client names: " + n.names.join(", ")] : []), ...(n.notes || [])].join("\n")),
      svgEl("rect", {width: BOX_W, height: BOX_H, rx: 5}),
      svgEl("text", {x: 9, y: 14, class: "rdp-label"}, cut(n.label)),
      svgEl("text", {x: 9, y: 28, class: "rdp-sub"}, cut(sub)),
      n.notes && n.notes.length && n.kind !== "ids" ? svgEl("text", {x: BOX_W - 16, y: 15, class: "rdp-note"}, "!") : null);
    const pick = () => onPick(picked === id ? null : id);
    g.addEventListener("click", pick);
    g.addEventListener("keydown", e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pick(); } });
    boxes.append(g);
  }
  more.forEach((n, i) => {
    if (n) svg.append(svgEl("text", {x: X[i] + 9, y: 34 + (tall - 1) * ROW + 20, class: "rdp-sub"}, `+ ${n} more (in the list below)`));
  });
  svg.append(lines, boxes);
  return svg;
}
function rdpmap() {
  const out = [el("h2", {}, "RDP connections")];
  const data = rdpMapData();
  const box = el("div", {});
  out.push(el("p", {class: "muted"}, "Who connected to whom over Remote Desktop, from every host's event logs and RDP client " +
    "history, joined across the case. Click a box to show only its connections; hover a line for its counts."), box);
  function render() {
    const rows = RDPMAP.sel ? data.rows.filter(r => r.from_id === RDPMAP.sel || r.to_id === RDPMAP.sel) : data.rows;
    const parts = [];
    if (!data.rows.length) {
      parts.push(el("p", {class: "muted"}, "No RDP connections in the event logs or RDP client history of the hosts shown" +
        (data.skipped.local || data.skipped.self ? ` (${(data.skipped.local || 0) + (data.skipped.self || 0)} local or to-itself events left out).` : ".")));
      box.replaceChildren(...parts);
      return;
    }
    const outside = new Set(data.rows.flatMap(r => [r.from_id, r.to_id]).filter(id => data.nodes[id].kind !== "host"));
    const pub = [...outside].filter(id => data.nodes[id].scope === "public");
    const lateral = data.rows.filter(r => r.from_kind === "host" && r.to_kind === "host").length;
    parts.push(el("div", {class: "card"}, el("div", {class: "grid"}, stat("Connections", data.rows.length),
      stat("Between case hosts", lateral), stat("Outside addresses and names", outside.size), stat("Public addresses", pub.length),
      stat("Failed sign-ins", data.rows.reduce((a, r) => a + r.failed, 0)))));
    if (RDPMAP.sel) parts.push(el("p", {}, "Showing the connections of ", el("strong", {}, data.nodes[RDPMAP.sel].label), " ",
      el("button", {type: "button", onclick: () => { RDPMAP.sel = null; render(); }}, "Show all")));
    parts.push(el("div", {class: "scroll rdpmap-box"}, rdpDiagram(data, rows, id => { RDPMAP.sel = id; render(); })));
    parts.push(el("p", {class: "rdp-legend"}, ...Object.entries(RDP_LINK_LABEL).map(([k, label]) =>
      el("span", {}, el("span", {class: "rdp-swatch rl-" + k}), label))));
    const kindBadge = (label, kind, scope) => el("span", {}, label, " ",
      kind === "host" ? badge("case host", "ok") : kind === "ids" ? badge("IDs", "none") : scope === "public" ? badge("public", "bad") : scope ? badge(scope, "none") : badge("name", "none"));
    parts.push(el("h3", {}, "Connections"), table(rows, [
      col("from", "From", {render: r => kindBadge(r.from, r.from_kind, r.from_scope)}),
      col("to", "To", {render: r => kindBadge(r.to, r.to_kind, r.to_scope)}),
      col("users", "Users"), col("events", "Events"), col("signed_in", "Sign-ins"),
      col("failed", "Failed", {render: r => r.failed ? badge(String(r.failed), "warn") : val(0)}),
      col("attempts", "Connection attempts"), col("outbound", "Client events"),
      col("history", "Client history", {render: r => r.history.length ? r.history.map(c => el("div", {},
        `${c.user || "?"}: ${c.server}`, el("span", {class: "muted"}, ` · ${c.source}${c.username_hint ? " · hint " + c.username_hint : ""}${c.key_time ? " · key " + t(c.key_time) : ""}`))) : dash(),
        text: r => r.history.map(c => `${c.user} ${c.server} ${c.username_hint || ""}`).join(" "), sort: r => r.history.length}),
      tcol("first", "First"), tcol("last", "Last"), col("event_ids", "Event IDs"), col("recorded_by", "Recorded by")],
      {sort: "events", asc: false}));
    const nodeRows = [...outside].map(id => {
      const n = data.nodes[id], mine = data.rows.filter(r => r.from_id === id || r.to_id === id);
      return {name: n.label, kind: n.kind, scope: n.scope, addresses: n.addresses, names: n.kind === "ids" ? [] : n.names,
        ids: n.kind === "ids" ? n.names : [], hosts: [...new Set(mine.map(r => r.from_id === id ? r.to : r.from))],
        events: mine.reduce((a, r) => a + r.events, 0), notes: n.notes || []};
    });
    parts.push(el("h3", {}, "Outside the case"), table(nodeRows, [
      col("name", "Name", {render: r => kindBadge(r.name, r.kind, r.scope)}), col("addresses", "Address", {cls: "mono"}),
      col("names", "Client names seen"), col("hosts", "Case hosts"), col("events", "Events"),
      col("ids", "IDs", {cls: "mono"}), col("notes", "Notes")], {sort: "events", asc: false}));
    parts.push(srcNote("Inbound: each host's Security 4624/4625 (logon type 10), 4778/4779, LocalSessionManager 21/23/24/25, " +
      "RemoteConnectionManager 1149 and RdpCoreTS 131 (a connection's source address, counted as an attempt). Sign-ins: 4624, " +
      "21, 25, 4778 and 1149. Outbound: RDPClient 1024/1102 and the RDP client history (NTUSER Terminal Server Client: the " +
      "MRU and Servers keys, with no time but the key's last write). An address is a case host when a client name seen with " +
      "it (4778/4779 ClientName; 4624/4625 WorkstationName when it isn't the server's own name) names one, or when it is " +
      "that host's address and no other name is seen with it: addresses are reused across networks, so a name wins, and " +
      "the node says when they disagree (\"!\"). Local console sessions and connections to the host itself are left out" +
      (data.skipped.local || data.skipped.self ? ` (${data.skipped.local || 0} local, ${data.skipped.self || 0} to itself).` : ".")));
    box.replaceChildren(...parts);
  }
  if (RDPMAP.sel && !data.rows.some(r => r.from_id === RDPMAP.sel || r.to_id === RDPMAP.sel)) RDPMAP.sel = null;
  render();
  return out;
}
// ---- RDP bitmap cache (rdp_cache.py): images by path relative to the case folder ----
// Served: the case server's /image (PNG) and Case files page (the tiles' zip); a file on disk: beside this page.
function caseFileHref(file, kind) {
  if (PIVOT_SERVED) return `${location.origin + servedBase()}/${kind === "image" ? "image" : "jsonl"}?${new URLSearchParams(
    kind === "zip" ? {zip: file} : {file})}`;
  return file.split("/").map(encodeURIComponent).join("/");
}
function rdpCacheSummary(h) {
  const s = (h.rdp_cache || {}).summary;
  if (!s || !s.files) return null;
  return s.tiles ? `${s.tiles.toLocaleString()} tiles in ${s.files} cache file${s.files === 1 ? "" : "s"} (${s.users.join(", ")}); last written ${t(s.last_modified)}`
    : `${s.files} cache file${s.files === 1 ? "" : "s"}, no tiles`;
}
function rdpCache() {
  const out = [el("h3", {}, "Bitmap cache (what this machine's users saw over RDP)")];
  const files = withHost(h => (h.rdp_cache || {}).files || []);
  if (!files.length) {
    out.push(el("p", {class: "muted"}, "No RDP bitmap cache (no Terminal Server Client\\Cache in any profile, or the rdpcache step didn't run)."));
    return out;
  }
  for (const h of hosts()) { const line = rdpCacheSummary(h); if (line) out.push(el("p", {}, `${h.name}: ${line}`)); }
  out.push(table(files, [...hostCol(), col("user", "Profile"), col("file", "File", {cls: "mono"}), col("format", "Format",
      {render: r => el("span", {}, r.format || "?", r.bpp ? el("span", {class: "muted"}, ` · ${r.bpp} bpp`) : null)}),
    col("size", "Size", {render: r => bytes(r.size), sort: r => r.size}), tcol("modified", "Modified"),
    col("tiles", "Tiles", {render: r => el("span", {}, (r.tiles || 0).toLocaleString(), r.solid_tiles ? el("div", {class: "muted"}, `${r.solid_tiles} one colour`) : null,
      r.old_data_tiles ? el("div", {class: "muted"}, `${r.old_data_tiles} with old data`) : null), sort: r => r.tiles}),
    col("images", "Images", {render: r => r.collages.length || r.tiles_zip ? el("span", {},
      ...r.collages.map((c, i) => [el("a", {href: caseFileHref(c, "image"), target: "_blank", rel: "noopener"}, `page ${i + 1}`), " "]),
      r.tiles_zip ? el("div", {}, el("a", {href: caseFileHref(r.tiles_zip, "zip"), target: "_blank", rel: "noopener"}, "tiles (zip)")) : null)
      : (r.images_missing ? badge("images not found", "warn") : dash())}),
    col("problems", "Problems", {render: r => r.problems.length ? el("span", {}, badge(`${r.problems.length}`, "warn"), " ", r.problems.slice(0, 3).join("; ")) : dash()})],
    {sort: "modified", asc: false}));
  for (const f of files.filter(f => f.collages.length)) {
    const shown = el("div", {class: "rdpcache"});
    const box = el("details", {class: "card"}, el("summary", {}, `${multi() ? f.host + " · " : ""}${f.user} · ${f.file}: ${f.tiles.toLocaleString()} tiles, ` +
      `${f.collages.length} page${f.collages.length === 1 ? "" : "s"}`), shown);
    // the images load when opened: a page is a few MB
    box.addEventListener("toggle", () => {
      if (!box.open || shown.childElementCount) return;
      f.collages.forEach((c, i) => shown.append(el("figure", {}, el("a", {href: caseFileHref(c, "image"), target: "_blank", rel: "noopener"},
        el("img", {src: caseFileHref(c, "image"), loading: "lazy", alt: `${f.file} tiles, page ${i + 1}`})),
        el("figcaption", {class: "muted"}, `Page ${i + 1}: tiles ${(i * 2048).toLocaleString()}-${(Math.min((i + 1) * 2048, f.tiles) - 1).toLocaleString()}, actual size (scroll; click opens it alone)`))));
    });
    out.push(box);
  }
  out.push(srcNote("Cache????.bin (RDP 8+) and bcache*.bmc (older clients) in each profile's AppData\\Local\\Microsoft\\Terminal Server Client\\Cache, " +
    "read by th_rdp_bitmap_cache_parser.py. Tiles are 64x64 pieces of the remote screens in the order the cache kept them, 64 a row; " +
    "neighbours often join up, but a screen is put back together by eye. A file's time is its last write (the last session that added to it); " +
    "tiles have no time of their own. The zip has every tile as its own PNG, numbered as BMC-Tools numbers them."));
  return out;
}

const hideWin = {label: "Hide Windows\\ paths", keep: r => !r.windows, default: false};
function srcNote(text) { return el("p", {class: "src"}, text); }

// ---- each page's source files: the .jsonl files its records came from (the host's `sources`) ----
// A pattern is an artifact type, "prefix*", and optionally "@log" -- only files of that event log (the evtx_dump
// file's name starts with the log's: Security.evtx, Microsoft-Windows-TaskScheduler%4Operational.evtx).
const srcEvtx = (ids, log) => ids.map(id => `evtx:event_id_${id}@${log}`);
const LSM = "Microsoft-Windows-TerminalServices-LocalSessionManager%4Operational", RCM = "Microsoft-Windows-TerminalServices-RemoteConnectionManager%4Operational";
const PAGE_SOURCES = {
  detections: ["hayabusa:*", "sigma*", "defender:mpdetection"],
  highlights: [...srcEvtx([7045, 104], "System"), ...srcEvtx([4697, 1102], "Security"), ...srcEvtx([4104], "Microsoft-Windows-PowerShell%4Operational"),
    "evtx:*@Microsoft-Windows-Windows Defender%4Operational"],
  users: ["sam:*", "security:user_profile"],
  dcauth: srcEvtx([4768, 4769, 4770, 4771, 4776, 4706, 4707, 4716, 4865, 4866, 4867], "Security"),
  logons: srcEvtx([4624, 4625, 4634, 4647, 4648, 4672, 4720, 4722, 4723, 4724, 4725, 4726, 4728, 4729, 4732, 4733, 4738, 4740, 4756, 4757, 4767, 4781], "Security"),
  sessions: ["evtx:*@Security", "evtx:*@Microsoft-Windows-Sysmon%4Operational"],
  credentials: ["lsa_secrets:*", "sam:user_account"],
  rdp: ["network:rdp_client_*", "rdp_bitmap_cache:*", ...srcEvtx([4624, 4625, 4778, 4779], "Security"), `evtx:*@${LSM}`, `evtx:*@${RCM}`,
    "evtx:*@Microsoft-Windows-RemoteDesktopServices-RdpCoreTS%4Operational", "evtx:*@Microsoft-Windows-TerminalServices-RDPClient%4Operational"],
  ssh: ["ssh:*"], usb: ["usb:*", "setupapi:*"],
  lxsystem: ["linux:system", "linux:collection", "linux:account", "linux:account_event", "linux:sudo_rule"],
  lxlogins: ["utmp:*", "lastlog:*"], lxpersist: ["linux_persistence:*"], lxhistory: ["shell_history:*"], lxfiles: ["linux:file"],
  lxaudit: ["netlog:message"], lxlive: ["linux:process", "linux:connection", "linux:interface", "linux:route", "linux:neighbor", "linux:firewall_rule", "linux:dns"],
  lxpkgs: ["linux:package", "linux:package_check", "linux:container", "linux:container_change", "linux:container_image", "linux:mount", "linux:block_device"],
  lxgtfo: ["linux:file", "linux:sudo_rule", "shell_history:*", "linux:process"],
  lxsigma: ["netlog:message", "journal:entry", "shell_history:*", "linux:file", "linux:process", "linux:connection"],
  lxtracks: ["linux:file", "utmp:*", "lastlog:*", "netlog:message", "linux:process"],
  netsources: ["netlog:*"], netconn: ["netlog:connection", "netlog:vpn", "netlog:connection_summary"],
  netbeacons: ["netlog:connection", "netlog:vpn", "netlog:web_request", "netlog:connection_summary"], netdenied: ["netlog:connection"], nettransfers: ["netlog:*"],
  netweb: ["netlog:web_request"], netusers: ["netlog:*"],
  lateral: srcEvtx([4624, 4648, 5140, 4697, 4698, 4688, 4769], "Security"),
  rdpmap: ["network:rdp_client_*", ...srcEvtx([4624, 4625, 4778, 4779], "Security"), `evtx:*@${LSM}`, `evtx:*@${RCM}`,
    "evtx:*@Microsoft-Windows-RemoteDesktopServices-RdpCoreTS%4Operational", "evtx:*@Microsoft-Windows-TerminalServices-RDPClient%4Operational"],
  weblogs: ["web_log:*", "iis_log_file", "iis_log_run", "iis_request", "httperr_entry"],
  prefetch: ["prefetch_*"], amcache: ["amcache:file"], bam: ["bam", "dam"], shimcache: ["shimcache"], pca: ["pca:*"],
  powershell: ["powershell:*"],
  lolbas: ["prefetch_*", "bam", "amcache:file", "shimcache", "user_activity:userassist", "pca:*", ...srcEvtx([4688], "Security"),
    ...srcEvtx([1], "Microsoft-Windows-Sysmon%4Operational"), "srum:application_resource_usage"],
  otherexec: ["amcache:driver_binary", "execution:*", "thirdparty:sysinternals_tool_usage", "user_activity:audio_policy_app", "usrclass:muicache"],
  autostart: ["autostart:*"], services: ["windows_service*"],
  tasks: ["scheduled_task:*", "evtx:*@Microsoft-Windows-TaskScheduler%4Operational", ...srcEvtx([4698, 4699, 4700, 4701, 4702], "Security")],
  wmi: ["wmi:*"], bits: ["bits:*"],
  recent: ["user_activity:recent_doc", "user_activity:recent_app_item", "user_activity:comdlg32", "user_activity:typed_path",
    "user_activity:wordwheel_query", "user_activity:ie_typed_url", "user_activity:mountpoints2", "applications:office_mru",
    "applications:regedit_last_key", "applications:word_reading_location", "autostart:runmru", "thirdparty:sevenzip_history"],
  lnk: ["lnk_*"], jumplists: ["jumplist_*"], shellbags: ["shellbag*"], recyclebin: ["recyclebin:*"],
  shadowcopies: ["mft_entry", "windows_service", "system_config:backup_restore_exclusion", "other:vss_diag_systemrestore", "thirdparty:spp_licensing_clients",
    "thirdparty:system_restore_config", "prefetch_*", "powershell:history_command", "evtx:*@Microsoft-Windows-VolumeSnapshot-Driver%4Operational",
    "evtx:*@Application", "evtx:*@System", ...srcEvtx([4904, 4905, 8222, 4688], "Security")],
  browser: ["chrome:history:*", "chrome:extension:installed", "webcache:container", "firefox:*"],
  timeline: ["activitiescache:*"], userassist: ["user_activity:userassist"], featureusage: ["user_activity:feature_usage*"], srum: ["srum:*"], writable: ["mft_entry"],
  system: ["system_config:*", ...srcEvtx([12, 13, 27, 41, 42, 1074, 6006, 6008], "System"), "evtx:event_id_1@System"], network: ["network:*"], hostsfile: ["hosts_file:*"], security: ["security:*"], audit: ["security:audit_policy"],
  software: ["software:installed_program", "software:msi_product", "amcache:application", "appx:*",
    "evtx:*@Microsoft-Windows-AppXDeploymentServer%4Operational"],
  regdeleted: ["registry_deleted:*"], regreplay: ["registry_replay:*"],
  grouppolicy: ["group_policy:*", "dns_server:*", "other:group_policy_history"], certificates: ["adcs:*"], webfiles: ["web_root:*", "mft_entry"],
  memoverview: ["memory_system"], memproc: ["memory_process"], memevil: ["memory_findevil"], memtimeline: ["memory_timeline"],
  memnet: ["memory_network", "memory_dns_cache"], memhandles: ["memory_handle"], memmods: ["memory_module", "memory_unloaded_module"],
  memexec: ["memory_prefetch", "memory_timeline"], mempersist: ["memory_service", "memory_driver", "memory_scheduled_task"],
  eventlog: ["evtx:*"], symbols: ["pdb_symbol", "memory_module"],
};
function sourceMatch(pattern) {
  const [type, log] = pattern.split("@");
  const isType = type.endsWith("*") ? (at => at.startsWith(type.slice(0, -1))) : (at => at === type);
  if (!log) return [isType, () => true];
  const low = log.toLowerCase() + ".evtx";
  // The parser's file (.../Security.evtx-HOST.jsonl) or its Normalized/ copy (..._HOST__Security.evtx-HOST.jsonl).
  return [isType, f => { const name = f.toLowerCase().split("/").pop(); return name.startsWith(low) || name.includes("__" + low); }];
}
// [{file, records, types: {artifact_type: records}}] of a host for a page, the file with most records first.
function pageSources(h, section) {
  const src = h.sources, patterns = PAGE_SOURCES[section];
  if (!src || !patterns) return [];
  const matchers = patterns.map(sourceMatch), byFile = new Map();
  for (const [at, list] of Object.entries(src.types)) {
    for (const [i, n] of list) {
      const f = src.files[i];
      if (!matchers.some(([t, l]) => t(at) && l(f))) continue;
      const x = byFile.get(f) || {file: f, records: 0, types: {}};
      x.records += n; x.types[at] = (x.types[at] || 0) + n;
      byFile.set(f, x);
    }
  }
  return [...byFile.values()].sort((a, b) => b.records - a.records || a.file.localeCompare(b.file));
}
// Served: the case server's JSONL page for the file; a file on disk: the file itself, beside this page.
function sourceHref(file) {
  if (PIVOT_SERVED) return `${location.origin + servedBase()}/jsonl?${new URLSearchParams({file})}`;
  return file.split("/").map(encodeURIComponent).join("/");
}
function sourceFiles(section) {
  const out = [];
  for (const h of hosts()) {
    const files = pageSources(h, section);
    if (!files.length) continue;
    const total = files.reduce((n, f) => n + f.records, 0);
    const items = files.map(f => el("li", {},
      el("a", {href: sourceHref(f.file), target: "_blank", rel: "noopener", class: "mono brk"}, f.file),
      el("span", {class: "muted"}, ` · ${f.records.toLocaleString("en-US")} records: ` +
        Object.entries(f.types).sort((a, b) => b[1] - a[1]).map(([at, n]) => `${at} (${n.toLocaleString("en-US")})`).join(", "))));
    out.push(el("details", {class: "srcfiles"}, el("summary", {},
      `Source files${multi() ? ` · ${h.name}` : ""}: ${files.length} .jsonl file${files.length === 1 ? "" : "s"}, ${total.toLocaleString("en-US")} records`),
      el("p", {class: "muted"}, PIVOT_SERVED ? "Each opens in the case server's JSONL files page, to read or search." :
        "Each link is the file beside this page (served by th_case_query.py, it opens in its JSONL files page, to read or search)."),
      el("ul", {}, ...items)));
  }
  return out;
}

// A .pf file's loaded files: indexes into its host's prefetch_files (summaries written before it have neither).
// Kept off the rows, so a row's flag ID (a hash of the row) stays what it was.
function prefetchFiles(h, r) { return (r.files || []).map(i => (h.prefetch_files || [])[i]).filter(Boolean); }
// The loaded files in a dialog (a .pf file lists up to ~1,000): filter, copy; text only, never markup. An entry is a
// path, or {path, text}: the line shown (filtered and copied) with its path linked.
let filesDialog = null;
// A file's $MFT entries and USN changes on the pivot server (/file); the server takes the path as written
// (drive, \\?\ and a leading backslash dropped) and looks it up on the Windows volume.
function fileLink(host, path, text) {
  return el("a", {href: `${pivotBase()}/file?${new URLSearchParams({host, path})}`, target: "_blank", rel: "noopener",
    title: "$MFT and USN for this file"}, text || path);
}
const fileLine = f => typeof f === "string" ? f : f.path + f.text;
function showLoadedFiles(title, files, host, note) {
  if (!filesDialog) {
    const list = el("div", {class: "recjson filelist mono"}), head = el("div", {class: "rechead mono brk"}), count = el("span", {class: "muted nw"});
    const filter = el("input", {type: "search", placeholder: "Filter…", class: "dlgfilter", oninput: () => draw()});
    const copyBtn = el("button", {type: "button", onclick: e => copyText(filesDialog.shown.map(fileLine).join("\n"), e.currentTarget)}, "Copy list");
    const close = el("button", {type: "button", onclick: () => filesDialog.el.close()}, "Close");
    const note = el("div", {class: "muted filenote"});
    const d = el("dialog", {class: "recdlg", "aria-label": "Files loaded"},
      el("div", {class: "recbar"}, head, copyBtn, close), el("div", {class: "recbar"}, filter, count), list, note);
    d.addEventListener("click", e => { if (e.target === d) d.close(); });  // the backdrop
    document.body.append(d);
    function draw() {
      const tree = parseQuery(filter.value), all = filesDialog.files, h = filesDialog.host;
      const shown = tree ? all.filter(f => queryMatch(tree, fileLine(f).toLowerCase())) : all;
      filesDialog.shown = shown;
      list.replaceChildren(...shown.map(f => {
        const p = typeof f === "string" ? f : f.path, rest = typeof f === "string" ? "" : f.text;
        return el("div", {}, PIVOTS && h ? fileLink(h, p) : p, rest ? el("span", {class: "muted"}, rest) : null);
      }));
      count.textContent = shown.length === all.length ? `${all.length.toLocaleString("en-US")} files` : `${shown.length} of ${all.length.toLocaleString("en-US")} files`;
    }
    filesDialog = {el: d, list, head, filter, note, draw, files: [], shown: [], host: null};
  }
  filesDialog.head.textContent = title;
  filesDialog.files = files;
  filesDialog.host = host || null;
  filesDialog.note.textContent = note !== undefined ? note : PIVOTS && host ? "A file opens its $MFT entries and USN changes on " + (PIVOT_SERVED ? "this server" :
    `th_case_query.py at ${pivotBase()}`) + ", looked up on the Windows volume (a .pf file names a file's volume by its GUID, " +
    "which isn't kept: a file on another volume shows as not found there, or as the Windows volume's file at that path)." : "";
  filesDialog.filter.value = "";
  filesDialog.draw();
  filesDialog.el.showModal();
  filesDialog.list.scrollTop = 0;
}
function loadedFilesCell(r, files) {
  if (!files.length) return dash();
  return el("button", {type: "button", class: "reclink nw", title: "Every file this .pf file lists",
    onclick: () => showLoadedFiles(`${r.prefetch_file || r.name}: files loaded`, files, r.host)}, `${files.length.toLocaleString("en-US")} files`);
}

function prefetch() {
  const out = [el("h2", {}, "Prefetch")];
  const loaded = new WeakMap();
  const rows = hosts().flatMap(h => h.prefetch.map(({files, ...x}) => { const r = {host: h.name, ...x}; loaded.set(r, prefetchFiles(h, {files})); return r; }));
  const filesOf = r => loaded.get(r) || [];
  out.push(table(rows, [...hostCol(), col("name", "Executable"), col("path", "Path", {cls: "brk mono wide"}), fsCol(),
    col("run_count", "Runs"), tcol("last_run", "Last run"),
    col("previous_runs", "Earlier runs", {cls: "nw", render: r => r.previous_runs.length ? el("div", {class: "muted", title: r.previous_runs.map(t).join("\n")},
      r.previous_runs.slice(0, 3).map(x => el("div", {}, t(x))), r.previous_runs.length > 3 ? el("div", {}, `+${r.previous_runs.length - 3} more`) : null) : dash(),
      sort: r => r.previous_runs[0]}),
    tcol("pf_created", ".pf created"), col("prefetch_file", "Prefetch file", {cls: "mono"}), col("volumes", "Volume serial"),
    col("loaded_files", "Files loaded", {render: r => loadedFilesCell(r, filesOf(r)), sort: r => filesOf(r).length, text: r => filesOf(r).length || null})],
    {sort: "last_run", asc: false, toggles: [hideWin, fsToggle], extraText: r => filesOf(r).join(" ")}));
  out.push(srcNote("Last run and earlier runs are the up to 8 run times stored in the .pf file; Runs is its run counter. " +
    "The path is the loaded-file entry named like the executable (Op-*.pf launch-optimization files have none). " +
    "Files loaded: every file the .pf file lists (the executable, DLLs, data files), in its order -- what Windows saw the program " +
    "open in about its first 10 seconds, kept across its runs, so not tied to one run time; the filter also matches them. " +
    ".pf created, when known, approximates the first run within the file's lifetime."), ...fsNote());
  for (const h of hosts()) if (!h.prefetch.length) out.push(el("p", {class: "muted"}, `${h.name}: no Prefetch records (Prefetch is off by default on Windows Server).`));
  return out;
}

function amcache() {
  const out = [el("h2", {}, "Amcache files (InventoryApplicationFile, or File on Windows 8-era hives)")];
  const rows = withHost(h => h.amcache_files);
  out.push(table(rows, [...hostCol(), col("path", "Path", {cls: "brk mono wide",
      render: r => r.hash_only ? el("span", {class: "muted"}, "(hash only, no path)") : val(r.path)}), fsCol(),
    col("sha1", "SHA1", {cls: "mono"}),
    col("publisher", "Publisher"), col("product", "Product"), col("version", "Version", {cls: "brk"}),
    col("original_name", "Original name"), col("binary_type", "Type"), tcol("key_time", "Key last written"),
    col("link_time", "PE link time", {cls: "nw", render: r => val(t(r.link_time))})],
    {sort: "key_time", asc: false, toggles: [hideWin, {label: "Hide hash-only entries", keep: r => !r.hash_only, default: true}, fsToggle]}));
  out.push(srcNote("Amcache records that Windows inventoried the file (often because it ran, but also installs and scans). " +
    "Key last written is when the entry was last written; the PE link time is when the binary was built, not anything on this machine. " +
    "Hash-only entries (the older Windows 8-era layout) have a SHA1 and program but no path."), ...fsNote());
  const extra = withHost(h => h.amcache_extra.orphans);
  if (extra.length) {
    out.push(el("h3", {}, "Orphan entries (Windows 8-era Root\\Orphan)"));
    out.push(table(extra, [...hostCol(), col("reference", "File reference", {cls: "mono"}), col("mft_entry", "MFT entry"), col("mft_sequence", "Sequence"),
      col("state", "$MFT now", {render: r => badge(r.state, r.state === "same file" ? "ok" : r.state === "deleted file" ? "bad" : "none")}),
      col("path", "Path", {cls: "brk mono wide"}), col("volume_id", "Volume", {cls: "mono muted"}),
      col("values", "Values", {render: r => kv(Object.entries(r.values)), text: r => JSON.stringify(r.values)}), tcol("key_time", "Key last written")]));
  }
  const gen = withHost(h => h.amcache_extra.generic);
  if (gen.length) {
    out.push(el("h3", {}, "Generic file IDs (Windows 8-era Root\\Generic)"));
    out.push(table(gen, [...hostCol(), col("sha1", "SHA1", {cls: "mono", render: r => r.sha1 ? r.sha1 : el("span", {class: "muted"}, r.id)}),
      col("only_here", "Elsewhere in Amcache", {render: r => !r.sha1 ? dash() : r.only_here ? badge("only here", "warn") : "also a file entry",
        text: r => r.only_here ? "only here" : ""}),
      col("values", "Values", {render: r => kv(Object.entries(r.values)), text: r => JSON.stringify(r.values)}), tcol("key_time", "Key last written")],
      {toggles: [{label: "Only hashes Amcache has nowhere else", keep: r => r.only_here, default: false}]}));
  }
  if (extra.length || gen.length) out.push(srcNote("Root\\Orphan keys are named VolumeGuid@FileRef (Yogesh Khatri, Amcache.hve - Part 2): the " +
    "file reference splits as File keys' do, so the Windows volume's $MFT entry with that number is shown -- the same file when the sequence " +
    "still matches, else the entry has been reused. Root\\Generic\\0 keys are \"0000\" + SHA1 file IDs (or GUIDs). The single DWORD each " +
    "holds (\"c\", \"0\") is undocumented and shown as written. Neither key is read by AmcacheParser, Plaso or dissect.target."));
  return out;
}

function bam() {
  const out = [el("h2", {}, "BAM / DAM (Background Activity Moderator)")];
  const rows = withHost(h => h.bam);
  out.push(table(rows, [...hostCol(), col("user", "User", {render: r => el("span", {title: r.sid || null}, val(r.user))}),
    col("path", "Program", {cls: "brk mono wide"}), fsCol(), tcol("last_run", "Last run"), col("source", "Key"), tcol("key_time", "Key last written")],
    {sort: "last_run", asc: false, toggles: [hideWin, {label: "Hide packaged apps", keep: r => !r.packaged, default: false}, fsToggle]}));
  out.push(srcNote("One entry per program per user, with the last time it ran (UTC), kept roughly a week by Windows. " +
    "\\Device\\HarddiskVolumeN is the volume the program ran from."), ...fsNote());
  return out;
}

function pca() {
  const out = [el("h2", {}, "Program Compatibility Assistant (Windows 11 22H2+)")];
  const rows = withHost(h => h.pca);
  out.push(table(rows, [...hostCol(), tcol("time", "Time"), col("path", "Path", {cls: "brk mono wide"}), fsCol(), col("source", "File"),
    col("description", "Description"), col("vendor", "Vendor"), col("version", "Version"), col("message", "Message", {cls: "brk"})],
    {sort: "time", asc: false, toggles: [fsToggle]}));
  out.push(srcNote("PcaAppLaunchDic.txt holds each program's last launch; PcaGeneralDb0/1.txt holds entries with a message (abnormal exits, compatibility resolutions). Times are UTC."), ...fsNote());
  for (const h of hosts()) if (!h.pca.length) out.push(el("p", {class: "muted"}, `${h.name}: no PCA records (Windows 11 22H2 and later only).`));
  return out;
}

const notesCol = col("notes", "Note", {render: r => r.notes.length ? r.notes.map(n => badge(n, "warn")) : dash(), text: r => r.notes.join(" ")});

function autostart() {
  const out = [el("h2", {}, "Autostart locations")];
  const rows = withHost(h => h.autostart);
  out.push(table(rows, [...hostCol(), col("category", "Category"), col("name", "Entry", {cls: "brk"}),
    col("value", "Command / value", {cls: "brk mono wide"}), fsCol(), col("user", "User"), notesCol,
    col("time", "Time", {cls: "nw", render: r => r.time ? el("span", {}, t(r.time), r.time_desc && r.time_desc !== "Key Last Written" ? el("div", {class: "muted"}, r.time_desc) : null) : dash()}),
    col("location", "Location", {cls: "brk mono"})],
    {toggles: [{label: "Hide long system lists (KnownDLLs, Drivers32, Netsh helpers, cached shell extensions)", keep: r => !r.common},
                                 {label: "Only entries with a note", keep: r => r.notes.length > 0, default: false}, fsToggle]}));
  out.push(srcNote("Registry autostart locations (Run/RunOnce and their StartupApproved state, Winlogon, IFEO, Active Setup, AppInit, LSA, BootExecute, " +
    "print monitors, ...) and the Startup folders. Time is the holding key's last write unless labelled otherwise. " +
    "Notes mark states every autoruns tool reports: a Shell other than explorer.exe, extra Userinit or BootExecute entries, loaded AppInit DLLs, an IFEO debugger. " +
    "On disk is the program the command starts."), ...fsNote());
  return out;
}

function services() {
  const out = [el("h2", {}, "Services")];
  const rows = withHost(h => h.services);
  out.push(table(rows, [...hostCol(),
    col("name", "Service", {cls: "brk", render: r => el("span", {}, r.name, r.display ? el("div", {class: "muted"}, r.display) : null)}),
    col("image_path", "Image path", {cls: "brk mono wide"}), col("service_dll", "ServiceDll", {cls: "brk mono"}), fsCol(),
    col("start", "Start", {render: r => el("span", {}, val(r.start), r.delayed ? el("div", {class: "muted"}, "delayed") : null)}),
    col("type", "Type"), col("account", "Account"),
    col("failure_command", "Failure command", {cls: "brk mono", render: r => r.failure_command ? badge(r.failure_command, "warn") : dash()}),
    tcol("key_time", "Key last written")],
    {sort: "key_time", asc: false, toggles: [{label: "Hide drivers", keep: r => !r.driver},
      {label: "Only automatic / boot / system start", keep: r => r.autostart, default: false},
      {label: "Hide Windows\\ image paths", keep: r => !r.windows, default: false}, fsToggle]}));
  out.push(srcNote("SYSTEM\\<current control set>\\Services. ServiceDll is the Parameters value (svchost services). " +
    "The failure command is what the Service Control Manager runs when the service fails -- an attacker can hide a command there. " +
    "On disk is the ServiceDll when there is one, else the image path's program."), ...fsNote());
  return out;
}

function wmi() {
  const out = [el("h2", {}, "WMI event subscriptions")];
  const rows = withHost(h => h.wmi);
  out.push(table(rows, [...hostCol(), col("kind", "Kind"), col("consumer", "Consumer"), col("consumer_type", "Consumer type"),
    col("action", "Action", {cls: "brk mono wide"}), col("filter", "Filter"), col("query", "Filter query", {cls: "brk mono"}),
    col("known", "Note", {render: r => el("span", {}, r.known ? el("span", {class: "chip"}, "well-known Windows binding") : null,
      r.unresolved.length ? badge(r.unresolved.join(" and ") + " not resolved", "warn") : null)})]));
  out.push(srcNote("From OBJECTS.DATA (keyword search, as PyWMIPersistenceFinder): filter-to-consumer bindings and filters or consumers with no binding. " +
    "SCM Event Log Consumer is present on every Windows install."));
  for (const h of hosts()) if (!h.wmi.length) out.push(el("p", {class: "muted"}, `${h.name}: no WMI subscription records.`));
  return out;
}

function bits() {
  const out = [el("h2", {}, "BITS jobs (Background Intelligent Transfer Service)")];
  const SOURCE = {live: ["qmgr.db", "ok"], carved: ["carved", "none"], BitsParser: ["BitsParser", "none"]};
  const lines = key => r => r[key].length ? r[key].map(x => el("div", {}, x)) : dash();
  // BitsParser prints a value it has no name for as a number: a garbled carved fragment.
  const coded = v => typeof v === "number" ? el("span", {class: "muted", title: "not a known BITS value: a garbled carved fragment"}, String(v)) : val(v);
  out.push(table(withHost(h => h.bits), [...hostCol(),
    col("source", "Source", {render: r => badge(...(SOURCE[r.source] || [r.source, "none"]))}),
    col("name", "Job", {cls: "brk", render: r => el("span", {}, r.name || el("span", {class: "muted"}, r.kind === "file entry" ? "(file entry, no job)" : "(no name)"),
      r.description ? el("div", {class: "muted clamp", title: r.description}, r.description) : null)}),
    col("state", "State", {render: r => coded(r.state)}), col("type", "Type", {render: r => coded(r.type)}),
    col("owner", "Owner", {render: r => el("span", {title: r.sid || null}, val(r.owner))}),
    col("urls", "Source URL", {cls: "brk mono wide", render: lines("urls")}),
    col("files", "Destination", {cls: "brk mono", render: lines("files")}), fsCol(),
    col("command", "Notify command", {cls: "brk mono", render: r => r.command ? badge(r.command, "warn") : dash()}),
    tcol("created", "Created"), tcol("modified", "Modified"), col("copies", "Copies")],
    {sort: "modified", asc: false, toggles: [{label: "Hide carved records", keep: r => r.source !== "carved", default: false},
      {label: "Only jobs with a notify command", keep: r => !!r.command, default: false}, fsToggle]}));
  out.push(srcNote("qmgr.db (ProgramData\\Microsoft\\Network\\Downloader, Windows 10 1607+): live jobs and file entries no job references (th_bits_parser.py), " +
    "and records BitsParser.py carved from the database and the folder's other files (deleted or older copies of jobs; identical copies are one row, counted). " +
    "BITS downloads files for Windows Update and many programs; attackers use it to download tools and, with a notify command, to run a program when a job completes. " +
    "Event log side: Microsoft-Windows-Bits-Client/Operational 3, 59, 60 (Event log overview). On disk is the first destination file."), ...fsNote());
  for (const h of hosts()) if (!h.bits.length) out.push(el("p", {class: "muted"}, `${h.name}: no BITS job records.`));
  return out;
}

function bytes(n) {
  if (n == null || n === "") return dash();
  n = Number(n); const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return `${n.toFixed(i ? 1 : 0)} ${u[i]}`;
}
const bcol = (key, label) => col(key, label, {cls: "nw", render: r => bytes(r[key]), sort: r => Number(r[key] || 0)});

// ---- on disk: each listed file's $MFT entries and USN changes (file_history; rows carry its key as `fs`) ----
const FS_STATE = {present: ["on disk", "ok"], renamed: ["renamed or moved", "warn"], deleted: ["deleted", "bad"],
  gone: ["deleted, entry reused", "bad"], missing: ["not in $MFT", "warn"], unknown: ["not found by this path", "none"],
  elsewhere: ["at another path (renamed, moved or a hard link)", "warn"]};
const FS_ORDER = ["gone", "deleted", "renamed", "elsewhere", "missing", "unknown", "present"];
const fsHost = r => (CASE.hosts.find(h => h.name === r.host) || {}).file_history;
// $MFT output from before hard_links names a hard-linked file once, often by its WinSxS copy: a Windows\ file
// not found at its path may be there under its other name, and one found elsewhere may be that hard link.
function fsInfo(r) {
  const fh = fsHost(r);
  if (!r.fs || !fh || !fh.mft || fh.error) return null;
  const f = fh.files[r.fs] || {state: "missing", files: []};
  if (!fh.hard_links && r.fs.startsWith("windows\\") && f.state !== "present") return {...f, state: "unknown", old: true};
  return {...f, state: !fh.hard_links && f.state === "renamed" ? "elsewhere" : f.state, old: !fh.hard_links};
}
function fsText(r) {
  const f = fsInfo(r);
  if (!f) return "";
  return [FS_STATE[f.state][0], f.files.length > 1 ? `${f.files.length} files at this path` : "",
    ...f.files.flatMap(x => x.u && x.u.names.length > 1 ? ["renamed", ...x.u.names] : [])].filter(Boolean).join(" ");
}
// One line for a kept alert: Hayabusa's AllFieldInfo, or THOR's Details.
function alertSummary(a) {
  const d = a.data || {};
  const f = d.AllFieldInfo || d.Details;
  const text = f && typeof f === "object" ? Object.entries(f).filter(([k, v]) => k !== "#attributes" && v != null && v !== "" && v !== "-")
    .map(([k, v]) => `${k}: ${typeof v === "object" ? JSON.stringify(v) : v}`).join(" ¦ ") : String(f || "");
  return text.length > 160 ? text.slice(0, 159) + "\u2026" : text;
}
// The file paths an alert names (Image, TargetFilename, ServiceFileName, a command line's program, ...): every
// string field's C:\, \SystemRoot\ or %SystemRoot%\ path ending in a file extension, in field order, once each.
// Another drive's paths are left out: the pivot looks a path up on the Windows volume.
const ALERT_PATH = /(?:\b[cC]:\\|\\SystemRoot\\|%SystemRoot%\\|%windir%\\)[^"'<>|*?:\u00a6\r\n\t]*?\.[A-Za-z0-9]{1,5}(?=$|[\s"',;)\]}])/gi;
function alertPaths(a) {
  const d = a.data || {};
  const fields = d.AllFieldInfo || d.Details || {};
  const out = [], seen = new Set();
  const walk = (v, k) => {
    if (typeof v === "string") {
      for (const x of v.matchAll(ALERT_PATH)) {
        const path = x[0].replace(/^(\\SystemRoot|%SystemRoot%|%windir%)\\/i, "C:\\Windows\\");
        if (!seen.has(path.toLowerCase())) { seen.add(path.toLowerCase()); out.push({field: k, path}); }
      }
    } else if (v && typeof v === "object") for (const [kk, vv] of Object.entries(v)) if (kk !== "#attributes") walk(vv, Array.isArray(v) ? k : kk);
  };
  walk(fields, "");
  return out;
}
// The alert dialog's links: each path's $MFT and USN, and the record on the server (/record, by doc_id).
function alertLinks(host, a) {
  if (!PIVOTS) return [];
  const paths = alertPaths(a).slice(0, 12);
  const out = paths.map(p => el("div", {class: "brk"}, el("span", {class: "muted"}, (p.field || "path") + ": "), fileLink(host, p.path)));
  if (a.doc_id) out.push(el("div", {}, el("a", {href: `${pivotBase()}/record?${new URLSearchParams({doc_id: a.doc_id})}`, target: "_blank", rel: "noopener"},
    "The record on the server (JSON) \u2197")));
  return out;
}
// A record as the parser wrote it ($MFT, or one the Ask panel cites), in a dialog; text only, never markup.
let recDialog = null;
function showRecord(title, rec, extra) {
  if (!recDialog) {
    const pre = el("pre", {class: "recjson"}), head = el("div", {class: "rechead mono brk"}), links = el("div", {class: "reclinks"});
    const copyBtn = el("button", {type: "button", onclick: e => copyText(pre.textContent, e.currentTarget)}, "Copy JSON");
    const close = el("button", {type: "button", onclick: () => recDialog.el.close()}, "Close");
    const d = el("dialog", {class: "recdlg", "aria-label": "Record"}, el("div", {class: "recbar"}, head, copyBtn, close), links, pre);
    d.addEventListener("click", e => { if (e.target === d) d.close(); });  // the backdrop
    document.body.append(d);
    recDialog = {el: d, pre, head, links};
  }
  recDialog.links.replaceChildren(...(extra || []));
  recDialog.links.hidden = !(extra && extra.length);
  recDialog.head.textContent = title;
  recDialog.pre.textContent = JSON.stringify(rec, null, 2);
  recDialog.el.showModal();
  recDialog.pre.scrollTop = 0;
}
function fsFile(x, many, old, fh, host) {
  const m = x.m, u = x.u, lines = [], state = old && x.state === "renamed" ? "elsewhere" : x.state;
  if (many) lines.push(el("div", {}, badge(...FS_STATE[state])));
  if (m) {
    const id = `${m.e}-${m.s}`, rec = fh.records && fh.records[id];
    const label = rec ? el("button", {type: "button", class: "reclink", title: "Show the $MFT record",
      onclick: () => showRecord(`${host} · $MFT ${id} · ${rec.full_path || ""}`, rec)}, `$MFT ${id}`) : `$MFT ${id}`;
    lines.push(el("div", {class: "muted"}, label, m.fn ? ` · $FN created ${t(m.fn)}` : ""));
  }
  else lines.push(el("div", {class: "muted"}, `$MFT entry ${x.e} now holds another file`));
  if (m && m.p) lines.push(el("div", {class: "mono brk"}, "now " + m.p));
  if (u) {
    const what = [u.c ? "created " + t(u.c) : null, u.x ? "deleted " + t(u.x) : null].filter(Boolean);
    if (what.length) lines.push(el("div", {}, "USN: " + what.join(" · ")));
    if (u.names.length > 1) lines.push(el("div", {class: "mono brk"}, u.names.join(" \u2192 ")));
    const chain = u.chain.map(c => c ? el("tr", {}, el("td", {class: "nw muted"}, t(c[0])), el("td", {}, c[1]), el("td", {class: "mono"}, c[2] || ""))
      : el("tr", {}, el("td", {class: "muted", colspan: 3}, `\u2026 ${u.omitted.toLocaleString("en-US")} more \u2026`)));
    lines.push(el("details", {}, el("summary", {class: "muted"}, `${u.n.toLocaleString("en-US")} USN records, ${t(u.first)} to ${t(u.last)}`),
      el("table", {class: "fschain"}, el("tbody", {}, chain))));
  }
  return el("div", {class: many ? "fsfile" : null}, lines);
}
function fsCell(r) {
  const f = fsInfo(r);
  if (!f) return dash();
  const many = f.files.length > 1, fh = fsHost(r);
  return el("div", {}, badge(...FS_STATE[f.state]), many ? el("span", {class: "muted"}, ` ${f.files.length} files at this path`) : null,
    f.files.map(x => fsFile(x, many, f.old, fh, r.host)));
}
const fsCol = () => col("fs", "On disk ($MFT, USN)", {cls: "fs", render: fsCell, text: fsText,
  sort: r => { const f = fsInfo(r); return f ? FS_ORDER.indexOf(f.state) : 99; }});
const fsToggle = {label: "Only files no longer at this path", keep: r => { const f = fsInfo(r); return !!f && !["present", "unknown"].includes(f.state); }, default: false};
function fsNote() {
  return hosts().map(h => {
    const fh = h.file_history;
    if (!fh || !fh.mft) return srcNote(`${h.name}: no $MFT records, so no file-system state.`);
    if (fh.error) return srcNote(`${h.name}: $MFT and USN not read (${fh.error}).`);
    const usn = fh.usn.count ? `$UsnJrnl:$J holds ${fh.usn.count.toLocaleString("en-US")} records, ${t(fh.usn.first)} to ${t(fh.usn.last)}: ` +
      "a change before that is gone from it" : "no $UsnJrnl:$J records";
    const links = fh.hard_links ? "" : " Its $MFT output predates hard_links (re-run th_mft_parser.py): a Windows\\ file found only by its other " +
      "name (System32 files are hard links to WinSxS) shows as not found by this path.";
    return srcNote(`${h.name}: on disk is the Windows volume's $MFT entry at the path (or a hard link's), and every file USN recorded there; ${usn}.${links}`);
  });
}

function userassist() {
  const out = [el("h2", {}, "UserAssist (programs started from the Windows shell)")];
  out.push(table(withHost(h => h.userassist), [...hostCol(), col("user", "User"), col("program", "Program", {cls: "brk mono wide"}),
    col("run_count", "Runs"), col("focus_count", "Focus count"), col("focus_seconds", "Focus (s)"), tcol("last_run", "Last run"),
    tcol("key_time", "Key last written")], {sort: "last_run", asc: false}));
  out.push(srcNote("NTUSER.DAT UserAssist, ROT13-decoded: programs and shortcuts a user started from Explorer, the Start menu or the taskbar. " +
    "A leading {FOLDERID_...} is the known folder the path starts in (FOLDERID_ProgramFilesX86 = Program Files (x86), FOLDERID_SystemX86 = SysWOW64)."));
  return out;
}

function timeline() {
  const out = [el("h2", {}, "Windows Timeline (ActivitiesCache.db)")];
  out.push(table(withHost(h => h.timeline), [...hostCol(), col("user", "User"), tcol("start", "Start"), col("type", "Activity"),
    col("app", "Application", {cls: "brk mono wide"}), col("text", "Display text", {cls: "brk"}), col("content", "Content", {cls: "brk mono"}),
    col("active_seconds", "Active (s)"), tcol("end", "End"), col("time_zone", "User time zone")],
    {sort: "start", asc: false, toggles: [{label: "Hide other activity types (system data)", keep: r => r.known}]}));
  out.push(srcNote("Each user's ConnectedDevicesPlatform ActivitiesCache.db: apps and files opened (5), time an app was in focus (6, with active seconds), " +
    "copy/paste and clipboard activity (16, 10). Type names and the application/display-text rules follow Eric Zimmerman's WxTCmd. " +
    "Copied text (ClipboardPayload) isn't extracted. Windows 11 keeps this database but has stopped adding most activity."));
  for (const h of hosts()) if (!h.timeline.length) out.push(el("p", {class: "muted"}, `${h.name}: no ActivitiesCache records.`));
  return out;
}

function recent() {
  const out = [el("h2", {}, "Recent files, searches and MRU lists")];
  out.push(table(withHost(h => h.recent), [...hostCol(), col("user", "User"), col("list", "List"), col("value", "Entry", {cls: "brk mono wide"}),
    col("detail", "Detail", {cls: "brk"}), col("position", "MRU #"), tcol("time", "Time")],
    {sort: "time", asc: false}));
  out.push(srcNote("RecentDocs, Open/Save dialogs (ComDlg32), Explorer typed paths and searches (WordWheelQuery), IE typed URLs, RecentApps and MountPoints2 from each NTUSER.DAT. " +
    "Only the newest entry of an MRU list (# 0) has a time: its key's last write."));
  return out;
}

function lnk() {
  const out = [el("h2", {}, "LNK files (shortcuts)")];
  out.push(table(withHost(h => h.lnk), [...hostCol(), col("user", "User"), col("lnk", "Shortcut", {cls: "brk", render: r => el("span", {title: r.lnk_path}, r.lnk)}),
    col("target", "Target", {cls: "brk mono wide", render: r => val(r.target || r.workdir)}), fsCol(), col("args", "Arguments", {cls: "brk mono"}),
    tcol("lnk_created", "LNK created"), tcol("lnk_modified", "LNK modified"),
    tcol("target_created", "Target created"), tcol("target_modified", "Target modified"), tcol("target_accessed", "Target accessed"),
    col("drive_type", "Drive", {render: r => el("span", {}, val(r.drive_type), r.serial ? el("div", {class: "muted mono"}, r.serial) : null,
      r.volume_label ? el("div", {class: "muted"}, r.volume_label) : null)}), col("net_name", "Share", {cls: "brk"}), col("machine", "Machine ID")],
    {sort: "lnk_modified", asc: false, toggles: [{label: "Only the Recent folder", keep: r => r.recent},
      {label: "Only removable, network or non-C: targets", keep: r => /REMOVABLE|REMOTE|NETWORK/i.test(r.drive_type || "") || !!r.net_name || /^[a-bd-z]:/i.test(r.target || ""), default: false}, fsToggle]}));
  out.push(srcNote("Recent-folder shortcuts are created when a user opens a file or folder: LNK created is about the first open, LNK modified the last. " +
    "Target times are the target's own times when the shortcut was written. Machine ID is the NetBIOS name of the machine the target was on."), ...fsNote());
  return out;
}

function jumplists() {
  const out = [el("h2", {}, "Jump lists")];
  out.push(table(withHost(h => h.jumplists), [...hostCol(), col("user", "User"), col("app_id", "AppID", {cls: "mono"}),
    col("path", "Item", {cls: "brk mono wide"}), fsCol(), col("args", "Arguments", {cls: "brk mono"}), tcol("last_modified", "Last used"),
    col("interactions", "Uses"), col("pinned", "Pinned", {render: r => r.pinned ? "yes" : ""}), col("type", "Type"), col("hostname", "Host")],
    {sort: "last_modified", asc: false, toggles: [fsToggle]}));
  out.push(srcNote("AutomaticDestinations (DestList entry time) and CustomDestinations. The AppID is a hash of the application's ID; " +
    "the item's path and host show which file, folder or URL the application opened."), ...fsNote());
  return out;
}

function recyclebin() {
  const out = [el("h2", {}, "Recycle Bin")];
  out.push(table(withHost(h => h.recyclebin), [...hostCol(), col("user", "User"), col("path", "Original path", {cls: "brk mono wide"}), fsCol(),
    bcol("size", "Size"), tcol("deleted", "Deleted"), col("present", "Content in bin", {render: r => r.present ? "yes" : r.present === false ? "no" : dash()}),
    col("item", "$I file", {cls: "mono"})], {sort: "deleted", asc: false}));
  out.push(srcNote("On disk at the original path: a file moved to the bin is renamed to $R\u2026 there, so USN shows the rename (and the delete, if the bin was emptied)."),
    ...fsNote());
  return out;
}

// ---- IP addresses in the event logs (ip_addresses.py: the ip_addresses saved query) ----
function ipSummary(h) {
  const ip = h.ip_addresses;
  if (!ip) return null;
  const s = ip.summary;
  if (!s.addresses) return "none found";
  return `${s.addresses} address(es): ${s.public} public` + (s.ipv6 ? `, ${s.ipv6} IPv6` : "") + (s.own.length ? `; own: ${s.own.join(", ")}` : "");
}
const IP_SCOPE = {"public": "warn", "private": "none", "unique local (private)": "none", "loopback": "none", "link-local": "none",
  "multicast": "none", "broadcast": "none", "unspecified / this network": "none", "shared (CGNAT)": "none", "Teredo": "warn", "6to4": "warn",
  "NAT64": "warn", "documentation": "none", "reserved": "none"};
// An address's first record in the record dialog: the whole record when served, else the row the summary kept
async function ipRecord(r) {
  const title = `${r.host} · ${r.address} · first named ${t(r.first) || "(no time)"}`;
  const about = el("div", {class: "muted"}, `Fields: ${r.fields.join(", ")} · logs: ${r.logs.join(", ")}`);
  let note = null;
  if (PIVOT_SERVED && r.first_doc_id) {
    try { showRecord(title, await askJson(`/record?doc_id=${encodeURIComponent(r.first_doc_id)}`), [about]); return; }
    catch (e) { note = el("div", {class: "warn"}, `The case server didn't return the record (${e.message}): what the summary kept is below.`); }
  }
  const link = r.first_doc_id && PIVOTS && !PIVOT_SERVED ? el("div", {}, el("a", {href: `${pivotBase()}/record?${new URLSearchParams({doc_id: r.first_doc_id})}`,
    target: "_blank", rel: "noopener"}, "The whole record on the case server (JSON) ↗")) : null;
  const {host, ...kept} = r;
  showRecord(title, kept, [about, note, link].filter(Boolean));
}
function ipaddresses() {
  const out = [el("h2", {}, "IP addresses in the event logs")];
  for (const h of hosts()) {
    const ip = h.ip_addresses;
    if (!ip) { out.push(el("p", {class: "muted"}, `${h.name}: this summary was written before this page (option 6 rebuilds it).`)); continue; }
    out.push(el("p", {}, `${h.name}: ${ipSummary(h)}` + (ip.summary.noted ? ` (${ip.summary.noted} more noted: version numbers and the like, hidden by default).` : ".")));
  }
  const rows = withHost(h => (h.ip_addresses || {}).rows || []);
  if (rows.length) out.push(table(rows, [...hostCol(),
    col("address", "Address", {cls: "mono brk", render: r => el("span", {}, r.address, r.version === 6 ? el("span", {class: "muted"}, " v6") : null)}),
    col("scope", "Scope", {render: r => badge(r.scope, IP_SCOPE[r.scope] || "none")}),
    col("role", "Role on the host", {render: r => r.role ? badge(r.role, "ok") : dash()}),
    col("events", "Events", {render: r => el("button", {type: "button", class: "reclink", title: "Show its first record", onclick: () => ipRecord(r)},
      r.events.toLocaleString("en-US"))}),
    tcol("first", "First"), tcol("last", "Last"),
    col("fields", "Fields", {cls: "brk", render: r => r.fields.join(", ")}),
    col("logs", "Logs", {cls: "brk", render: r => r.logs.map(l => l.replace(/^Microsoft-Windows-/, "")).join(", "),
      text: r => r.logs.join(" ")}),
    col("event_ids", "Event IDs", {cls: "brk", render: r => r.event_ids.join(", ")}),
    col("notes", "Notes", {cls: "brk", render: r => r.notes ? el("span", {class: "muted"}, r.notes) : dash()}),
    col("first_value", "First value", {cls: "brk mono wide", render: r => (r.first_value || "").replace(/\\{2,}/g, "\\")})],
    {toggles: [{label: "Only public", keep: r => r.scope === "public", default: false},
               {label: "Hide noted (versions and the like)", keep: r => r.events_without_note > 0, default: true}]}));
  out.push(srcNote("Every IPv4 and IPv6 address named in the event logs' fields (EventData, UserData), from the ip_addresses saved query " +
    "when the summary was built -- the Ask panel and th_case_mcp.py --query ip_addresses give the same rows. Public addresses first. " +
    "Role: the host's own TCP/IP settings in the registry (IPv4). Notes: a value that looks like an address but is probably a version " +
    "(MsiInstaller, Windows Update, a field named version, a folder in a path), or the IPv4 address a Teredo/6to4/NAT64 address carries. " +
    "Click a count for the first record that names the address."));
  return out;
}

// ---- Keyword hits (keyword_hits.py) ----
function kwSummary(h) {
  const k = h.keyword_hits;
  if (!k) return null;
  const s = k.summary, parts = [];
  if (s.ioc_terms != null) parts.push(`this case's IOCs: ${s.ioc_found} of ${s.ioc_terms} found`);
  if (s.terms_found) parts.push(`${s.terms_found} term(s) found: ` + s.top.map(([l, n]) => `${l} ${n}`).join(", "));
  return parts.length ? parts.join(" · ") : "none of the lists' terms found";
}
// A sample record in the record dialog. Served: the whole record from the case server (/record), as the Ask panel's
// citations. Opened as a file (the server is another origin, which the page can't read): what the summary kept --
// the time, type, the matched term and the text around it -- and a link to the whole record on the server.
async function kwRecord(host, term, x) {
  const title = `${host} \u00b7 ${x.type} \u00b7 ${t(x.time) || "no time"}`;
  const matched = el("div", {class: "muted"}, `Matched: ${term}`);
  let note = null;
  if (PIVOT_SERVED && x.doc_id) {
    try { showRecord(title, await askJson(`/record?doc_id=${encodeURIComponent(x.doc_id)}`), [matched]); return; }
    catch (e) { note = el("div", {class: "warn"}, `The case server didn't return the record (${e.message}): what the summary kept is below.`); }
  }
  const link = x.doc_id && PIVOTS && !PIVOT_SERVED ? el("div", {}, el("a", {href: `${pivotBase()}/record?${new URLSearchParams({doc_id: x.doc_id})}`,
    target: "_blank", rel: "noopener"}, "The whole record on the case server (JSON) \u2197")) : null;
  showRecord(title, {doc_id: x.doc_id, time: x.time, artifact_type: x.type, matched_term: term,
    text_around_the_match: (x.context || "").replace(/\\{2,}/g, "\\"), message: x.message},
    [matched, note, link].filter(Boolean));
}
function kwSamples(r) {
  if (!r.samples.length) return dash();
  return el("details", {}, el("summary", {}, `${r.samples.length} newest`),
    el("ul", {class: "kwsamples"}, ...r.samples.map(x => el("li", {},
      el("button", {type: "button", class: "alertrow", title: "Show the record", onclick: () => kwRecord(r.host, r.term, x)},
        el("span", {class: "nw"}, t(x.time) || "no time"), " ", el("span", {class: "muted"}, x.type)),
      // the data's JSON escaping shows as runs of backslashes (C:\\\\Users): one, for reading
      el("div", {class: "brk mono"}, (x.context || x.message || "").replace(/\\{2,}/g, "\\"))))));
}
function keywordhits() {
  const out = [el("h2", {}, "Keyword & IOC hits")];
  const lists = new Map();
  for (const h of hosts()) {
    const k = h.keyword_hits;
    if (!k) { out.push(el("p", {class: "muted"}, `${h.name}: no keyword hits in this summary (written before this page, or post-processed with --no-keywords; option 6 rebuilds it).`)); continue; }
    const s = k.summary;
    if (s.ioc_found) out.push(el("div", {class: "problem"}, `${h.name}: ${s.ioc_found} of this case's ${s.ioc_terms} IOC(s) found in its records. Listed first.`));
    out.push(el("p", {}, `${h.name}: ${kwSummary(h)}.`));
    for (const l of k.lists) {
      if (!lists.has(l.id)) lists.set(l.id, {title: l.title, scope: l.scope, terms: l.terms, rows: []});
      lists.get(l.id).rows.push(...l.found.map(r => ({host: h.name, ...r})));
    }
  }
  const none = [];
  for (const [, l] of lists) {
    if (!l.rows.length) { none.push(`${l.title} (${l.terms})`); continue; }
    const terms = new Set(l.rows.map(r => r.term.toLowerCase())).size;
    out.push(el("h3", {}, `${l.title} · ${terms} of ${l.terms} term(s) found`));
    out.push(table(l.rows, [...hostCol(), col("term", "Term", {cls: "mono brk"}), col("records", "Records"),
      col("types", "Record types", {cls: "brk", render: r => r.types.slice(0, 4).map(([k, n]) => `${k} ${n}`).join(", ") + (r.types.length > 4 ? ", ..." : ""),
        text: r => r.types.map(([k]) => k).join(" ")}),
      tcol("first", "First"), tcol("last", "Last"),
      col("samples", "Newest records", {cls: "wide", render: kwSamples, sort: r => r.last,
        text: r => r.samples.map(x => `${x.type} ${x.context || x.message || ""}`).join(" ")})]));
  }
  if (none.length) out.push(el("p", {class: "muted"}, "No term found from: " + none.join(", ") + "."));
  out.push(srcNote("Each line of a keyword list is searched for as written, ignoring case, in a record's message, source path and " +
    "data -- the record search's test, so a term's count is what searching \"term\" there gives (on the case server: Keyword " +
    "lists). File listings ($MFT, USN, the registry key timeline, CLSID registrations) are left out: there a program's name only " +
    "says its file is on the volume. Run when the summary was built: the case's IOC list (saved on the case server's Keyword " +
    "lists page), theramin's stock lists, and saved lists given to th_postprocess.py --keyword-list. The newest records of each " +
    "term open on the case server."));
  return out;
}

// ---- Deleted registry entries (registry_deleted.py) ----
function regDeletedSummary(h) {
  const s = (h.registry_deleted || {}).summary;
  if (!s || !(s.keys + s.values)) return null;
  const parts = [`${s.deleted_keys} deleted key(s)`];
  if (s.partial_path_keys) parts.push(`${s.partial_path_keys} with a partial path`);
  parts.push(`${s.values} value(s)`);
  if (s.notable) parts.push(`${s.notable} notable (${s.notable_kinds.slice(0, 3).join(", ")}${s.notable_kinds.length > 3 ? ", ..." : ""})`);
  return parts.join(" · ");
}
const REGDEL_STATUS = {"deleted": "warn", "partial path": "none", "older copy": "none", "other data (a live value has this name)": "none"};
function regdeleted() {
  const out = [el("h2", {}, "Deleted registry entries")];
  for (const h of hosts()) {
    const rd = h.registry_deleted;
    if (!rd) { out.push(el("p", {class: "muted"}, `${h.name}: this summary was written before the deleted registry page (option 6 rebuilds it).`)); continue; }
    const s = rd.summary;
    if (!(s.keys + s.values)) { out.push(el("p", {class: "muted"}, `${h.name}: nothing recovered (or the regdeleted step didn't run).`)); continue; }
    if (s.notable) out.push(el("div", {class: "problem"}, `${h.name}: ${s.notable} recovered entr${s.notable === 1 ? "y" : "ies"} in places worth a look: ` +
      `${s.notable_kinds.join(", ")}. Listed first.`));
    out.push(el("p", {}, `${h.name}: ${regDeletedSummary(h)}; ${s.older_copies} older cop${s.older_copies === 1 ? "y" : "ies"} of live keys` +
      `${s.log_only ? `; ${s.log_only} found only after replaying the transaction logs (deleted after the hive was last written to disk)` : ""}` +
      ` (${s.hives.join(", ")}).`));
    if (rd.truncated) out.push(el("p", {class: "muted"}, `${h.name}: the first ${rd.rows.length.toLocaleString("en-US")} are listed; the JSONL has all of them (Source files).`));
  }
  out.push(table(withHost(h => (h.registry_deleted || {}).rows || []), [...hostCol(),
    col("notable", "Notable", {render: r => r.notable ? badge(r.notable, "bad") : dash()}),
    col("kind", "Kind"), col("hive", "Hive", {render: r => r.user ? el("span", {}, r.hive, el("div", {class: "muted"}, r.user)) : r.hive,
      text: r => `${r.hive} ${r.user || ""}`}),
    col("path", "Key", {cls: "brk mono wide", render: r => r.path ? el("span", {}, r.path_complete ? "" : "\u2026\\", r.path) : dash(),
      text: r => r.path || ""}),
    col("name", "Value", {cls: "brk mono"}), col("data", "Data", {cls: "brk mono wide"}),
    col("status", "Status", {cls: "nw", render: r => el("span", {}, badge(r.status || "?", REGDEL_STATUS[r.status] || "none"),
      r.log_only ? el("div", {class: "muted"}, "only after log replay") : null)}),
    tcol("time", "Key last written"), tcol("deleted_by", "Deleted by (parent written)")]));
  out.push(srcNote("Recovered by yarp (th_registry_deleted_parser.py) from the image's own hives: free cells, data past the last hive bin, " +
    "cell slack, and values a live key's value list still points past; each hive as on disk and again after replaying its transaction " +
    "logs in memory. A deleted key's time is its last write before it was deleted; deleting a key or value writes its parent, so " +
    "\"Deleted by\" (a live parent's last write) is the latest the deletion can have been. A key whose parent chain is gone keeps a " +
    "partial path (\u2026\\). Free cells can be partly reused: check a value's data before relying on it. " +
    "\"Older copy\": a live key at the same path has another time (Windows rewrote it). Values of a value list's slack are " +
    "timed by their live key's last write. 8-byte values that fall in 2000-2100 as FILETIMEs are shown as times."));
  return out;
}

// ---- Volume shadow copies (shadow.py) ----
const SHADOW_EMPTY = {copies: [], stores: [], events: [], event_total: 0, commands: [], tools: [], services: [], protected: [], restore: null,
  diag: [], exclusions: [], summary: null};
const shadowOf = h => h.shadow || SHADOW_EMPTY;  // a summary's data from before this page
const SHADOW_CAT = {deleted: ["deleted", "bad"], command: ["command", "warn"], path: ["path in a shadow copy", "warn"], hive: ["hive in a shadow copy", "none"], created: ["created", "ok"],
  listed: ["listed at boot", "none"], error: ["error", "warn"], service: ["service", "none"], routine: ["routine", "none"], other: ["other", "none"]};
function shadowSummary(h, long) {
  const s = shadowOf(h).summary;
  if (!s) return null;
  const parts = [];
  if (s.present) parts.push(`${s.present} on the volume${s.newest ? `, newest ${t(s.newest)}` : ""}`);
  else if (s.mft_parsed) parts.push("none on the volume ($MFT)");
  if (s.gone) parts.push(`${s.gone} no longer there`);
  if (s.delete_commands) parts.push(`${s.delete_commands} deletion command(s)`);
  if (s.disabled_services.length) parts.push(`${s.disabled_services.join(", ")} disabled`);
  if (long && s.deletion_events) parts.push(`${s.deletion_events} deletion event(s)`);
  if (long && s.path_events) parts.push(`${s.path_events} event(s) naming a path in a shadow copy`);
  if (long && s.hive_events) parts.push(`${s.hive_events} registry hive(s) opened in a shadow copy (Kernel-General 11)`);
  return parts.length ? parts.join(" · ") : null;
}
function shadowcopies() {
  const out = [el("h2", {}, "Volume shadow copies")];
  for (const h of hosts()) {
    const sh = shadowOf(h), s = sh.summary;
    if (!s) { out.push(el("p", {class: "muted"}, `${h.name}: this summary was written before the shadow copy page (option 6 rebuilds it).`)); continue; }
    if (s.delete_commands) out.push(el("div", {class: "problem"}, `${h.name}: ${s.delete_commands} command(s) delete shadow copies, resize their storage or delete the backup catalog ` +
      "-- what ransomware and intruders run to stop files being restored. See Commands."));
    if (s.disabled_services.length) out.push(el("div", {class: "problem"}, `${h.name}: ${s.disabled_services.join(", ")} disabled (Start 4): no shadow copies can be made.`));
    if (s.path_events) out.push(el("div", {class: "problem"}, `${h.name}: ${s.path_events} event(s) name a file inside a shadow copy (\\Device\\HarddiskVolumeShadowCopyN\\... or ` +
      "\\\\?\\GLOBALROOT\\...): a program opened it there -- System Restore, a backup, or someone copying a locked file (ntds.dit, SAM, SYSTEM) out of a snapshot. See Events."));
    const bits = [shadowSummary(h, true) || "no shadow copies found"];
    if (s.last_count) bits.push(`at the last boot logged (${t(s.last_count.time)}) the driver counted ${s.last_count.count} on a volume`);
    if (!s.mft_parsed) bits.push("no $MFT records, so what is still on the volume isn't known");
    out.push(el("p", {}, `${h.name}: ${bits.join(" · ")}.`));
  }
  out.push(el("h3", {}, "Shadow copies"));
  const lvl = {ok: "ok", bad: "bad", warn: "warn", none: "none"};
  out.push(table(withHost(h => shadowOf(h).copies), [...hostCol(), col("volume", "Volume"),
    col("created", "Created", {cls: "nw", render: r => r.created ? el("span", {}, recordLink(r.doc_id, t(r.created)),
      r.created_local ? el("div", {class: "muted"}, `${t(r.created_local)} local (CommitTime)`) : null)
      : r.created_local ? `${t(r.created_local)} (local)` : r.store_created ? el("span", {}, t(r.store_created), el("div", {class: "muted"}, "store file created")) : dash(),
      sort: r => r.created || r.store_created}),
    col("state", "State", {cls: "nw", render: r => badge(r.state, lvl[r.level] || "none"), sort: r => r.level}),
    col("listed", "Listed at boot", {cls: "nw", render: r => r.listed ? el("span", {}, `${r.listed}×, last ${t(r.last_listed)}`,
      r.gone_by ? el("div", {class: "muted"}, `not listed from ${t(r.gone_by)}`) : r.listed_at_last_boot ? el("div", {class: "muted"}, "listed at the last boot logged") : null) : dash(),
      sort: r => r.last_listed}),
    col("removed", "Removed (event)", {cls: "nw", render: r => r.removed ? el("span", {}, recordLink(r.removed.doc_id, t(r.removed.time)), el("div", {class: "muted"}, r.removed.event)) : dash(),
      sort: r => r.removed && r.removed.time, text: r => r.removed ? `${r.removed.time} ${r.removed.event}` : ""}),
    bcol("size", "Store size"), tcol("store_created", "Store file created ($SI)"), tcol("store_modified", "Store file modified ($SI)"),
    col("guid", "Shadow copy ID", {cls: "mono"})], {sort: "created", asc: false}));

  out.push(el("h3", {}, "Commands"));
  const cmds = withHost(h => shadowOf(h).commands);
  if (!cmds.length) out.push(el("p", {class: "muted"}, "No vssadmin, wmic shadowcopy, Win32_ShadowCopy, diskshadow, wbadmin, ntdsutil IFM or esentutl /vss commands " +
    "in the process-creation, PowerShell events or PowerShell history read."));
  else out.push(table(cmds, [...hostCol(), col("time", "Time", {cls: "nw", render: r => r.time ? recordLink(r.doc_id, t(r.time)) : dash(), sort: r => r.time}),
    col("kind", "What it does", {render: r => badge(r.kind, r.level)}), col("command", "Command", {cls: "brk mono wide"}), col("user", "User"), col("source", "Source")],
    {sort: "time", asc: false}));

  out.push(el("h3", {}, "Events"));
  for (const h of hosts()) if (shadowOf(h).event_total > shadowOf(h).events.length)
    out.push(el("p", {class: "muted"}, `${h.name}: the newest ${shadowOf(h).events.length.toLocaleString("en-US")} of ${shadowOf(h).event_total.toLocaleString("en-US")} events are listed.`));
  out.push(table(withHost(h => shadowOf(h).events), [...hostCol(), col("time", "Time", {cls: "nw", render: r => recordLink(r.doc_id, t(r.time)), sort: r => r.time}),
    col("event", "Event", {render: r => el("span", {}, r.event, el("div", {class: "muted"}, `${r.event_id} · ${r.provider} · ${(r.channel || "").replace(/^Microsoft-Windows-/, "")}`)),
      text: r => `${r.event} ${r.event_id} ${r.provider} ${r.channel}`}),
    col("category", "Kind", {render: r => badge(...(SHADOW_CAT[r.category] || [r.category, "none"])), text: r => (SHADOW_CAT[r.category] || [r.category])[0]}),
    col("device", "Device", {cls: "mono nw", render: r => r.device ? el("span", {}, r.device, r.copy ? el("div", {class: "muted", title: r.copy}, `copy ${r.copy.slice(0, 8)}`) : null) : dash(),
      text: r => [r.device, r.copy].filter(Boolean).join(" ")}), col("detail", "Detail", {cls: "brk mono wide"})],
    {sort: "time", asc: false, toggles: [{label: "Hide each shadow copy's arrival as a volume (VolumeSnapshot-Driver, Ntfs) and the boot listings", keep: r => !["routine", "listed"].includes(r.category)},
      {label: "Hide VSS service starts and stops", keep: r => r.category !== "service", default: false}]}));

  out.push(el("h3", {}, "Programs (Prefetch)"));
  out.push(table(withHost(h => shadowOf(h).tools), [...hostCol(), col("exe", "Program", {cls: "mono"}), col("what", "What it does"),
    col("run_count", "Runs (run count)"), tcol("last_run", "Last run"),
    col("runs", "Run times kept", {cls: "brk", render: r => r.runs.length ? r.runs.map(x => el("div", {class: "nw"}, t(x))) : dash(), text: r => r.runs.join(" ")})]));

  out.push(el("h3", {}, "Settings"));
  out.push(table(withHost(h => shadowOf(h).services), [...hostCol(), col("service", "Service", {cls: "mono"}), col("what", "What it is"),
    col("start_type", "Start", {render: r => r.disabled ? badge("Disabled", "bad") : val(r.start_type)}), tcol("key_time", "Key last written"), col("key", "Key", {cls: "brk mono"})],
    {flags: false}));
  for (const h of hosts()) {
    const sh = shadowOf(h);
    if (!sh.summary) continue;
    const pairs = [["System Protection (SPP\\Clients)", sh.protected.length ? sh.protected.map(p => el("div", {}, p.volume || p.value, el("span", {class: "muted"}, ` (key written ${t(p.key_time)})`)))
      : "no volume listed (System Protection off, or SOFTWARE not parsed)"]];
    if (sh.restore) pairs.push(["SystemRestore key", Object.entries(sh.restore).filter(([k]) => !["key_path", "key_last_write_time"].includes(k)).map(([k, v]) => `${k} = ${v}`).join(" · ") || dash()]);
    for (const d of sh.diag) pairs.push([`VSS\\Diag\\SystemRestore: ${d.name}`, d.time ? `${t(d.time)}` : dash()]);
    out.push(el("div", {class: "card"}, el("h4", {}, h.name), kv(pairs)));
  }
  out.push(el("h4", {}, "Files and keys excluded (Control\\BackupRestore)"));
  out.push(table(withHost(h => shadowOf(h).exclusions), [...hostCol(), col("list", "List"), col("name", "Entry"), col("value", "Paths", {cls: "brk mono wide", render: r => r.value.map(v => el("div", {}, v)), text: r => r.value.join(" ")}),
    tcol("key_time", "Key last written")], {toggles: [{label: "Only FilesNotToSnapshot (left out of shadow copies)", keep: r => r.list === "FilesNotToSnapshot"}]}));

  out.push(el("h3", {}, "Store files in System Volume Information ($MFT)"));
  out.push(table(withHost(h => shadowOf(h).stores), [...hostCol(), col("kind", "Kind"), col("path", "Path", {cls: "brk mono wide"}),
    col("deleted", "Deleted", {render: r => r.deleted ? badge("deleted", "bad") : dash(), sort: r => r.deleted ? 1 : 0}), bcol("size", "Size"),
    tcol("created", "Created ($SI)"), tcol("modified", "Modified ($SI)"), tcol("fn_created", "Created ($FN)"), col("entry", "$MFT entry")], {sort: "created", asc: false}));

  out.push(srcNote("Each shadow copy keeps its changed blocks in System Volume Information\\{shadow copy ID}{3808876b-c176-4e48-b7ae-04046e6cc752} " +
    "({3808876b-...} alone is the catalog): a live store file means the volume still holds that copy, so older versions of files can be read from it. " +
    "From the image: vshadowinfo lists them, vshadowmount mounts them (ermount); a KAPE or CyLR collection has the $MFT entry but not the copy. " +
    "Created is CommitTime from Microsoft-Windows-VolumeSnapshot-Driver/Operational 106, which lists every shadow copy each time its volume comes up (boot); " +
    "Windows writes it in local time, though it ends in Z, converted here with the host's time zone (on the samples checked it falls within seconds of the " +
    "store file's $SI creation and System Restore's 8300). Its SnapshotGuid is the store file's ID. A copy listed at a boot and not at the next was " +
    "removed in between. HarddiskVolumeShadowCopyN is numbered afresh at each boot; Removed names the Volsnap event that deleted a copy only when an " +
    "Ntfs event of the same boot names both the device and the copy (VolumeCorrelationId) -- at boot Windows mounts only the newest copy, so most " +
    "deletions can't be tied to a copy this way. Volsnap 25/33/35/36 remove copies when their storage runs out or hits its limit (33 is routine on a full disk). " +
    "System-Restore 8300-8303 and VolumeSnapshot-Driver events are named here after their fields, not their messages. VSSAudit's 4904/4905 " +
    "(Security) come with the copies VSS makes (on the three sample hosts a 4904 falls 1-6 s after each of 9 copies' creation); 8222 is written only with object-access auditing on. Kernel-General 11 naming a hive in a shadow copy " +
    "(\\??\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopyN\\...\\config\\SYSTEM, status 0xc00000a2) is a hive opened read-only inside a snapshot: seen on " +
    "TESTPC01 and DESKTOP-TEST001 with nothing else pointing to a tool, so it is listed but not raised; other events naming a path inside a copy are. The VSS\\Diag times are bytes 8-15 of each value read " +
    "as a FILETIME (they match the key's last write on the samples). System Protection: SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SPP\\Clients " +
    "{09F7EDC5-294E-4180-AF6A-FB0E6A0E9513} lists the protected volumes. Commands: process creation (4688, Sysmon 1), PowerShell (4103/4104, 400/800) " +
    "and PSReadLine history."));
  return out;
}

function writable() {
  const out = [el("h2", {}, "Programs in user-writable folders")];
  const RAN = new Set(["Prefetch", "BAM", "DAM", "PCA"]);
  const count = key => col(key, {files: "Files", programs: "Programs", deleted: "Deleted", ran: "Ran", recorded: "Recorded only",
    persistence: "Persistence", listed: "Listed"}[key], {render: r => r[key] ? (["ran", "persistence"].includes(key) ? badge(String(r[key]), "warn") : String(r[key])) : dash(),
    sort: r => r[key]});
  out.push(el("h3", {}, "Folders"));
  // each folder's files of every kind (folder_files, beside the rows: summaries written before it have none)
  const inFolder = new WeakMap();
  const folderRows = hosts().flatMap(h => h.writable.folders.map((x, i) => {
    const r = {host: h.name, ...x};
    inFolder.set(r, ((h.writable.folder_files || [])[i] || []).map(([path, created, modified, size, deleted]) => ({path,
      text: (created ? "  · created " + t(created) : "") + (modified && modified !== created ? " · modified " + t(modified) : "") +
            (size != null ? " · " + bytes(size) : "") + (deleted ? " · deleted" : "")})));
    return r;
  }));
  const filesCell = r => {
    const fs = inFolder.get(r) || [];
    if (!fs.length) return r.files ? String(r.files) : dash();
    const more = r.files > fs.length;
    return el("button", {type: "button", class: "reclink nw", title: "Every file in this folder" + (more ? `: the newest ${fs.length}` : ""),
      onclick: () => showLoadedFiles(`${r.folder}${multi() ? ` (${r.host})` : ""}`, fs, r.host,
        (more ? `The newest ${fs.length.toLocaleString("en-US")} of ${r.files.toLocaleString("en-US")} files (by $SI created). ` : "") +
        "Every kind of file, live and deleted, from the $MFT" + (PIVOTS ? "; a path opens its $MFT entries and USN changes." : "."))},
      r.files.toLocaleString("en-US"));
  };
  out.push(table(folderRows, [...hostCol(), col("kind", "Kind"), col("folder", "Folder", {cls: "brk mono wide"}),
    col("files", "Files", {render: filesCell, sort: r => r.files}), count("programs"), count("deleted"), count("ran"), count("recorded"), count("persistence"), count("listed"),
    tcol("newest", "Newest file created")], {toggles: [{label: "Only folders with programs", keep: r => r.programs > 0, default: false}],
    extraText: r => (inFolder.get(r) || []).map(f => f.path).join(" ")}));
  out.push(el("h3", {}, "Programs, scripts, archives and shortcuts"));
  const runs = r => r.runs.length ? r.runs.map(x => el("div", {title: x.time ? t(x.time) : null},
    badge(x.source, RAN.has(x.source) ? "warn" : "none"), x.time ? el("span", {class: "muted"}, " " + t(x.time)) : null)) : dash();
  out.push(table(withHost(h => h.writable.files), [...hostCol(), col("kind", "Kind"), col("path", "Path", {cls: "brk mono wide"}),
    col("user", "User"), bcol("size", "Size"),
    col("deleted", "Deleted", {render: r => r.deleted ? badge("deleted", "bad") : dash(), sort: r => r.deleted ? 1 : 0}),
    tcol("created", "Created ($SI)"), tcol("modified", "Modified ($SI)"), tcol("fn_created", "Created ($FN)"),
    col("runs", "Execution records", {render: runs, text: r => r.runs.map(x => x.source), sort: r => (r.ran ? 2 : r.runs.length ? 1 : 0)}),
    col("persistence", "Persistence", {cls: "brk", render: r => r.persistence.length ? r.persistence.map(p => el("div", {}, badge(p.page, "warn"), " " + p.entry)) : dash(),
      text: r => r.persistence.map(p => `${p.page} ${p.entry}`), sort: r => r.persistence.length}), fsCol()],
    {toggles: [{label: "Only files that ran (Prefetch, BAM/DAM, PCA)", keep: r => r.ran, default: false},
      {label: "Only files with an execution record or persistence entry", keep: r => r.runs.length || r.persistence.length, default: false},
      {label: "Hide deleted", keep: r => !r.deleted, default: false}, fsToggle]}));
  out.push(srcNote("$MFT entries, live and deleted, in folders a normal user can write to by default: Users\\Public, each user's AppData\\Local\\Temp " +
    "and Downloads, ProgramData (not Windows' own subfolders there, which users can't write to), Windows\\Temp, Tasks, Tracing, Registration\\CRMLog, " +
    "System32\\Tasks, spool\\PRINTERS, SERVERS and drivers\\color, com\\dmp and the rest of the AppLocker-bypass list, files at the volume root, and folders " +
    "at the root that Windows doesn't create (Authenticated Users may create them). The folders were checked against the real permissions of a Windows 11 " +
    "and a Server 2019 image; a folder an installer created can differ either way. Every file is counted; the list holds programs, scripts, archives, " +
    "shortcuts and disk images, all with an execution record or persistence entry and up to 200 others per folder, newest first. " +
    "A folder's Files count opens every file in it, of any kind (the newest 500 when there are more). " +
    "Ran: a Prefetch, BAM/DAM or PCA entry names the path. Recorded only: Amcache or Shimcache, which also list programs that were installed or scanned. " +
    "Persistence: an autostart entry, service, scheduled task, WMI consumer or BITS job whose text contains the path. " +
    "$SI times can be set by any program (archive tools and installers keep the original times; timestomping); " +
    "a $FN creation time later than $SI's is common after unpacking, and worth a second look on a lone file."), ...fsNote());
  for (const h of hosts()) if (!h.writable.mft_entries) out.push(el("p", {class: "muted"}, `${h.name}: no $MFT records in this case.`));
  return out;
}

function certificates() {
  const out = [el("h2", {}, "Certificates (AD CS)")];
  for (const h of hosts()) {
    const a = h.adcs;
    if (!a.total) { out.push(el("p", {class: "muted"}, `${h.name}: no AD CS database (not a certification authority, or System32\\CertLog not collected).`)); continue; }
    out.push(el("p", {class: "src"}, `${h.name}: CA ${a.cas.join(", ")}, ${a.total.toLocaleString("en-US")} requests` +
      (a.total > a.requests.length ? `; the ${a.requests.length} listed are those that stand out, then the newest.` : ".")));
    const odd = a.requests.filter(r => r.notes.includes("UPN names another account"));
    if (odd.length) out.push(el("div", {class: "problem"}, `${h.name}: ${odd.length} certificate(s) carry a UPN for an account other than ` +
      "the requester's -- how a template that lets the enrollee supply the subject (ESC1) is abused to log on as someone else."));
  }
  const list = v => v && v.length ? v.map(x => el("div", {}, x)) : dash();
  out.push(table(withHost(h => h.adcs.requests), [...hostCol(), tcol("submitted", "Submitted"), col("request_id", "Request"),
    col("requester", "Requester", {cls: "brk", render: r => el("span", {}, r.requester || dash(), r.caller && r.caller.toLowerCase() !== (r.requester || "").toLowerCase()
      ? el("div", {class: "muted"}, "via " + r.caller) : null), text: r => [r.requester, r.caller].join(" ")}),
    col("template", "Template", {cls: "brk"}), col("disposition", "Result", {render: r => el("span", {title: r.message || null}, r.disposition)}),
    col("subject", "Subject", {cls: "brk"}), col("upn", "UPN (SAN)", {cls: "brk", render: r => list(r.upn), text: r => r.upn.join(" ")}),
    col("dns", "DNS names (SAN)", {cls: "brk", render: r => list(r.dns), text: r => r.dns.join(" ")}),
    col("eku", "Key usage", {cls: "brk", render: r => list(r.eku), text: r => r.eku.join(" ")}), tcol("not_after", "Valid to"),
    col("notes", "Stands out", {render: r => r.notes.length ? r.notes.map(n => badge(n, n === "UPN names another account" || n === "revoked" ? "bad" : "warn")) : dash(),
      text: r => r.notes.join(" "), sort: r => r.notes.length})],
    {sort: "submitted", asc: false, toggles: [{label: "Only requests that stand out", keep: r => r.notes.length > 0, default: false}]}));
  out.push(srcNote("The CA database (System32\\CertLog\\<CA name>.edb, ESE): every request with its requester (RequesterName; CallerName when " +
    "someone else submitted it), template (the request's CertificateTemplate attribute, else the certificate's), result (Disposition as " +
    "certsrv.h numbers it; the CA's message on hover), and the issued certificate as its own DER says: subject, SAN UPNs and DNS names, extended " +
    "key usages (Microsoft's own as dotted OIDs), validity. Templates named by OID are version-2+ templates whose names live in Active Directory. " +
    "Stands out: a UPN whose account isn't the requester's; on behalf of; denied, error or revoked."));
  return out;
}

function grouppolicy() {
  const out = [el("h2", {}, "Group Policy & DNS server")];
  const SRC = {sysvol: "SYSVOL", history: "History cache", local: "Local policy"};
  const src = col("source", "From", {render: r => SRC[r.source] || r.source, text: r => SRC[r.source] || r.source});
  const gpo = col("gpo", "GPO", {cls: "brk", render: r => el("span", {title: r.guid || null}, r.gpo || r.guid || dash(),
    r.scope ? el("div", {class: "muted"}, r.scope) : null), text: r => [r.gpo, r.guid, r.scope].join(" ")});
  const gp = h => h.group_policy;
  for (const h of hosts()) {
    if (gp(h).passwords.length) out.push(el("div", {class: "problem"}, `${h.name}: ${gp(h).passwords.length} Group Policy Preferences ` +
      "item(s) carry a cpassword. Any domain user can read SYSVOL and decrypt it (the key is published): treat the account as compromised."));
    if (gp(h).dns && gp(h).dns.plugin_dll) out.push(el("div", {class: "problem"}, `${h.name}: the DNS Server loads a plugin DLL ` +
      `(ServerLevelPluginDll = ${gp(h).dns.plugin_dll}). The DNS service runs it as SYSTEM at start; it is rarely legitimate.`));
  }
  out.push(el("h3", {}, "GPOs"));
  out.push(table(withHost(h => gp(h).gpos), [...hostCol(), src, col("name", "Name", {render: r => r.name || dash()}),
    col("guid", "GUID", {cls: "mono"}), col("version", "Version"), tcol("modified", "GPT.INI modified"), col("items", "Items")]));
  out.push(el("h3", {}, "Passwords in preference items (cpassword)"));
  out.push(el("div", {class: "tablebar"}, el("label", {}, el("input", {type: "checkbox", checked: state.reveal,
    onchange: e => { state.reveal = e.target.checked; draw(); }}), "Show secret values")));
  out.push(table(withHost(h => gp(h).passwords), [...hostCol(), src, gpo, col("file", "File"), col("name", "Item"),
    col("account", "Account"), col("password", "Password", {render: r => r.decrypted ? secret(r.password) : badge("not decryptable", "warn"),
      text: r => state.reveal ? r.password || "" : ""}), col("changed", "Changed (as written)", {cls: "nw"}), col("path", "File path", {cls: "brk mono"})],
    {sort: "changed", asc: false}));
  out.push(el("h3", {}, "Preference items"));
  out.push(table(withHost(h => gp(h).preferences), [...hostCol(), src, gpo, col("file", "File"), col("name", "Item", {cls: "brk"}),
    col("action", "Action"), col("target", "Target", {cls: "brk mono"}), col("account", "Account"),
    col("commands", "Command", {cls: "brk mono", render: r => r.commands.length ? r.commands.map(c => el("div", {}, c)) : dash(), text: r => r.commands.join(" ")}),
    col("members", "Members", {cls: "brk"}), col("changed", "Changed (as written)", {cls: "nw"}),
    col("details", "Properties", {cls: "brk", render: r => el("details", {}, el("summary", {class: "muted"}, `${Object.keys(r.details).length} properties`),
      kv(Object.entries(r.details))), text: r => Object.entries(r.details).map(([k, v]) => `${k} ${v}`).join(" ")})]));
  out.push(el("h3", {}, "Scripts"));
  out.push(table(withHost(h => gp(h).scripts), [...hostCol(), src, gpo, col("phase", "When"), col("kind", "Kind"), col("order", "Order"),
    col("cmdline", "Script", {cls: "brk mono"}), col("parameters", "Parameters", {cls: "brk mono"}), tcol("modified", "File modified")]));
  out.push(el("h3", {}, "Files in SYSVOL and policy folders"));
  out.push(table(withHost(h => gp(h).files), [...hostCol(), src, col("path", "Path", {cls: "brk mono wide"}), bcol("size", "Size"),
    tcol("modified", "Modified"),
    col("text", "Script text", {cls: "brk", render: r => r.text ? el("details", {}, el("summary", {class: "muted"}, r.text.split(/\r?\n/)[0].slice(0, 80) || "(text)"),
      el("pre", {class: "details mono"}, r.text + (r.truncated ? "\n[...first 64 KB]" : ""))) : dash(), text: r => r.text || ""})],
    {toggles: [{label: "Only programs and scripts", keep: r => /\.(exe|dll|msi|bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|hta|kix|sh|py)$/i.test(r.path || ""), default: false}]}));
  out.push(el("h3", {}, "Registry.pol settings"));
  out.push(table(withHost(h => gp(h).registry), [...hostCol(), src, gpo, col("key", "Key", {cls: "brk mono"}), col("value", "Value", {cls: "brk mono"}),
    col("type", "Type"), col("data", "Data", {cls: "brk mono", render: r => val(Array.isArray(r.data) ? r.data.join(", ") : r.data)})]));
  out.push(el("h3", {}, "Security template (GptTmpl.inf)"));
  out.push(table(withHost(h => gp(h).template), [...hostCol(), src, gpo, col("section", "Section"), col("key", "Setting", {cls: "brk mono"}),
    col("value", "Value", {cls: "brk mono"})]));
  out.push(el("h3", {}, "DNS server"));
  for (const h of hosts()) {
    const d = gp(h).dns;
    if (!d) { out.push(el("p", {class: "muted"}, `${h.name}: not a DNS server (no Services\\DNS\\Parameters in SYSTEM).`)); continue; }
    const lg = d.log;
    out.push(el("div", {class: "card"}, el("h4", {}, h.name),
      kv([["ServerLevelPluginDll", d.plugin_dll || "not set"], ["Debug log", (lg.log_path_as_written || "") + (lg.configured ? "" : " (default)")],
        ["Debug logging level", lg.log_level == null ? "not set" : String(lg.log_level)],
        ["Debug log file", lg.found ? `${(lg.size || 0).toLocaleString("en-US")} bytes, modified ${t(lg.modified)}` : "not found on the Windows volume"],
        ["Log started", lg.creation_line || dash()], ["First entry (local time)", lg.first_entry || dash()], ["Last entry (local time)", lg.last_entry || dash()],
        ["Parameters key written", t(d.key_time)]]),
      el("details", {}, el("summary", {class: "muted"}, `All ${Object.keys(d.values).length} Parameters values`),
        kv(Object.entries(d.values).map(([k, v]) => [k, Array.isArray(v) ? v.join(", ") : String(v)])))));
  }
  out.push(srcNote("Group Policy from SYSVOL (domain controllers; SYSVOL\\sysvol\\<domain> is a junction to SYSVOL\\domain, read once), " +
    "the Group Policy history cache every domain member keeps of the preference files it applied (ProgramData\\Microsoft\\Group Policy\\History, " +
    "per GPO and per user SID or Machine), and local policy (System32\\GroupPolicy). GPO names: the registry's GPO history, GPT.INI's displayName, " +
    "and Microsoft's fixed GUIDs for the two default GPOs. cpassword: AES-256 with the key Microsoft published in MS-GPPREF, as Impacket's " +
    "Get-GPPPassword decrypts it; hidden until Show secret values (shared with the Credentials page). Changed times are as written in the XML. " +
    "Files: everything in the SYSVOL share and policy folders that isn't one of the parsed policy files, with the text of scripts. " +
    "A KAPE collection holds these only with its ActiveDirectorySysvol and GroupPolicy targets (GroupPolicy is in !SANS_Triage; SYSVOL isn't). " +
    "DNS server: SYSTEM Services\\DNS\\Parameters, and the debug log's place, size and first and last entries (local time, as written); " +
    "the log's entries aren't parsed."));
  return out;
}

function weblogs() {
  const out = [el("h2", {}, "Web server logs")];
  const STATUS = {"files found": "ok", "no log files": "none", "not in the configuration": "warn", "volume not processed": "bad",
    "no $MFT in the case": "bad", "path not worked out": "warn", "logging off": "warn", "ETW only (no files)": "warn"};
  const SRC = {iis_site: "IIS site", iis_central: "IIS central log", httperr: "HTTP.sys errors", exchange: "Exchange", found: "Found by name", given: "Given", scan: "Scanned (first line)"};
  for (const h of hosts()) {
    for (const r of h.weblogs.run) {
      out.push(el("p", {}, `${h.name}: window ${t(r.window_since) || "start"} to ${t(r.window_until) || "the newest entry"} (${r.window_basis}); ` +
        `${r.files_read} of ${r.log_files} log files read, ${Number(r.requests_kept).toLocaleString("en-US")} of ` +
        `${Number(r.entries_in_window).toLocaleString("en-US")} requests in the window kept` + (r.all_requests ? " (every request)." : " (those that stand out).")));
      for (const p of r.problems || []) out.push(el("div", {class: "problem"}, `${h.name}: ${p}`));
    }
    if (!h.weblogs.run.length && h.weblogs.folders.some(f => f.files)) out.push(el("p", {class: "muted"}, `${h.name}: log files are listed from the $MFT; ` +
      "their requests weren't read (the iis_logs parser is off by default: select it, or theramin's menu option 4)."));
  }
  out.push(el("h3", {}, "Log folders"));
  out.push(table(withHost(h => h.weblogs.folders), [...hostCol(), col("source", "From", {render: r => SRC[r.source] || r.source, text: r => SRC[r.source] || r.source}),
    col("name", "Site", {render: r => r.name ? el("span", {}, r.name, r.site_id ? el("span", {class: "muted"}, ` (id ${r.site_id})`) : null) : dash(),
      text: r => [r.name, r.site_id].join(" ")}),
    col("path", "Folder", {cls: "brk mono wide"}),
    col("status", "Status", {render: r => badge(r.status, STATUS[r.status] || "none"), sort: r => r.status}),
    col("files", "Files ($MFT)", {render: r => r.files ? r.files.toLocaleString("en-US") + (r.deleted ? ` (${r.deleted} deleted)` : "") : dash(), sort: r => r.files}),
    bcol("size", "Size"), tcol("first", "First created"), tcol("last", "Last modified")],
    {toggles: [{label: "Only folders with a problem", keep: r => STATUS[r.status] !== "ok", default: false}]}));
  for (const h of hosts()) {
    const missing = h.weblogs.folders.filter(f => f.status === "volume not processed");
    if (missing.length) out.push(el("div", {class: "problem"}, `${h.name}: logs are written to ${[...new Set(missing.map(f => f.drive))].join(", ")}, ` +
      "whose $MFT isn't in the case, so they weren't found or read. Collect that volume (a KAPE collection with that drive, or the full disk)."));
  }
  const days = withHost(h => h.weblogs.days);
  if (days.length) {
    out.push(el("h3", {}, "Requests per site and day"));
    out.push(table(days, [...hostCol(), col("site", "Site"), col("day", "Day", {cls: "nw"}),
      col("requests", "Requests", {render: r => r.requests.toLocaleString("en-US")}), col("not_get", "Not GET/HEAD"),
      col("4xx", "4xx"), col("5xx", "5xx"), col("kept", "Kept")], {sort: "day", asc: false}));
  }
  const files = withHost(h => h.weblogs.files);
  if (files.length) {
    out.push(el("h3", {}, "Log files"));
    out.push(table(files, [...hostCol(), col("path", "File", {cls: "brk mono wide"}),
      col("read", "Read", {render: r => r.read ? badge("read", "ok") : badge(r.not_read_because || "not read", r.deleted ? "bad" : "none"),
        text: r => r.read ? "read" : r.not_read_because, sort: r => r.read ? "" : r.not_read_because}),
      col("found_by", "Found by", {render: r => el("span", {}, r.found_by === "mft" ? "$MFT" : r.found_by, r.in_config_folder ? null : el("span", {class: "muted"}, " (not a configured folder)"))}),
      bcol("size", "Size"), tcol("first_entry", "First entry"), tcol("last_entry", "Last entry"),
      col("in_window", "In window", {render: r => r.in_window != null ? r.in_window.toLocaleString("en-US") : dash()}),
      col("kept", "Kept", {render: r => r.kept != null ? r.kept.toLocaleString("en-US") : dash()})],
      {sort: "last_entry", asc: false, toggles: [{label: "Only files not read", keep: r => !r.read, default: false}]}));
  }
  const reqs = withHost(h => h.weblogs.requests);
  if (reqs.length || hosts().some(h => h.weblogs.requests_total)) {
    out.push(el("h3", {}, "Requests"));
    for (const h of hosts()) if (h.weblogs.requests_total > h.weblogs.requests.length) out.push(el("p", {class: "muted"},
      `${h.name}: ${h.weblogs.requests.length.toLocaleString("en-US")} of ${h.weblogs.requests_total.toLocaleString("en-US")} kept requests listed ` +
      "(every one for a file that stands out and from its client IPs, then the newest); every one is in DuckDB and the query server's search."));
    out.push(table(reqs, [...hostCol(), tcol("time", "Time (UTC)"), col("client", "Client IP", {cls: "mono nw"}), col("method", "Method"),
      col("uri", "URL", {cls: "brk mono wide", render: r => el("span", {}, r.uri || "", r.query ? el("span", {class: "muted"}, "?" + r.query) : null),
        text: r => [r.uri, r.query].join("?")}),
      col("status", "Status"), col("user", "User"), col("agent", "User agent", {cls: "brk"}),
      col("for_file", "Stands out", {render: r => r.for_file ? badge((r.by === "name" ? "same name as " : "") + r.for_file, "bad")
        : r.pivot ? badge("client also asked for a file that stands out", "warn") : r.reason ? el("span", {class: "muted"}, r.reason) : dash(),
        text: r => [r.for_file, r.pivot ? "pivot" : "", r.reason].join(" "), sort: r => (r.for_file ? 2 : 0) + (r.pivot ? 1 : 0)}),
      col("site", "Site"), col("log", "Log file", {cls: "brk mono", render: r => el("span", {}, r.log || "", el("span", {class: "muted"}, ":" + r.line))})],
      {sort: "for_file", asc: false, toggles: [{label: "Only requests for files that stand out, and their clients", keep: r => r.for_file || r.pivot, default: false}]}));
  }
  out.push(srcNote("Log folders: where applicationHost.config tells each IIS site to log (<logFile directory>\\W3SVC<site id>; IIS's schema " +
    "default %SystemDrive%\\inetpub\\logs\\LogFiles), HTTP.sys's HTTPERR folder and Exchange's Logging folder, on whichever drive, and every file " +
    "with an IIS or HTTP.sys log name (u_ex*.log, httperr*.log, ...) in each volume's $MFT, so moved folders, old locations and deleted logs show. " +
    "Exchange's own logs (HttpProxy and the like) are counted, not read. Requests (the iis_logs parser, off by default): read in a window, by " +
    "default from 30 days before the first web content file that stands out on the Web server files page; requests that stand out are kept " +
    "(anything but GET/HEAD, a 5xx, a script asked for with a query, a tool's user agent, a long or command-like query; never a static file " +
    "answered 200/304), plus every request for a file that stands out (by the site's virtual directories, else by file name) and every request " +
    "from the client IPs that made one. Every request is counted per site and day. W3C times are UTC."));
  return out;
}

function webfiles() {
  const out = [el("h2", {}, "Web server files")];
  const STATUS = {"checked": "ok", "folder not found": "none", "volume not processed": "bad", "no $MFT in the case": "bad", "path not worked out": "warn"};
  const SRC = {iis_site: "IIS site", iis_default: "IIS default root", exchange: "Exchange", sharepoint: "SharePoint"};
  const roots = withHost(h => h.webfiles.roots);
  out.push(el("h3", {}, "Web roots"));
  out.push(table(roots, [...hostCol(), col("source", "From", {render: r => SRC[r.source] || r.source || dash(), text: r => SRC[r.source] || r.source}),
    col("name", "Site / product", {cls: "brk", render: r => el("span", {}, r.name, r.vdir && r.vdir !== "/" ? el("span", {class: "muted"}, " " + r.vdir) : null,
      ...r.also.map(a => el("div", {class: "muted"}, "also " + a))), text: r => [r.name, r.vdir, ...r.also].join(" ")}),
    col("path", "Folder", {cls: "brk mono wide"}),
    col("status", "$MFT", {render: r => badge(r.status, STATUS[r.status] || "none"), sort: r => r.status}),
    col("files", "Files", {render: r => r.status === "checked" ? r.files.toLocaleString("en-US") : dash(), sort: r => r.files}),
    col("web_files", "Web content", {render: r => r.web_files ? String(r.web_files) : dash(), sort: r => r.web_files})],
    {toggles: [{label: "Only roots with a problem", keep: r => r.status !== "checked", default: false}]}));
  for (const h of hosts()) {
    const missing = h.webfiles.roots.filter(r => r.status === "volume not processed");
    if (missing.length) out.push(el("div", {class: "problem"}, `${h.name}: ${[...new Set(missing.map(r => r.drive))].join(", ")} holds web content ` +
      "but its $MFT isn't in the case, so nothing there was checked. Collect that volume's $MFT (a KAPE collection with that drive, or the full disk) and process it."));
    if (!h.webfiles.roots.length) out.push(el("p", {class: "muted"}, `${h.name}: no web roots -- no IIS site, Exchange or SharePoint in its records, ` +
      "and none of their default folders on the Windows volume" + (Object.keys(h.webfiles.volumes).length ? "." : " (no $MFT in the case).")));
    else if (!h.webfiles.from_records) out.push(el("p", {class: "muted"}, `${h.name}: no web root records (web_roots parser), ` +
      "so only the default IIS, Exchange and SharePoint locations on the Windows volume were looked at; sites elsewhere aren't known."));
  }
  out.push(el("h3", {}, "Web content files"));
  out.push(table(withHost(h => h.webfiles.files), [...hostCol(), tcol("created", "Created ($FN)"), col("path", "Path", {cls: "brk mono wide"}),
    col("root", "Root", {cls: "brk"}), bcol("size", "Size"), tcol("si_created", "Created ($SI)"),
    col("signals", "Stands out", {render: r => r.signals.length ? r.signals.map(x => badge(x, x === "deleted" ? "bad" : "warn")) : dash(),
      text: r => r.signals.join(" "), sort: r => r.signals.length})],
    {sort: "signals", asc: false, toggles: [{label: "Only files that stand out", keep: r => r.signals.length > 0, default: false}]}));
  out.push(srcNote("Web roots: every IIS site's virtual directories from applicationHost.config, IIS's default root (InetStp), and the Exchange " +
    "(MsiInstallPath: FrontEnd\\HttpProxy, ClientAccess) and SharePoint (TEMPLATE\\LAYOUTS) folders from the SOFTWARE hive, on whichever drive " +
    "they are. Each is looked up in its own volume's $MFT: a root on another drive is only checked when that volume's $MFT was processed. " +
    "Web content: .aspx, .ashx, .asmx, .cshtml, .asp, .php, .jsp, .cfm and web.config files, live and deleted; every one with something that stands out " +
    "and up to 500 others per root, newest first. Stands out: the only file in the root created that day (sites are usually " +
    "deployed in batches; a web shell is usually one file); a script of a different kind from the rest of the site (an .aspx in a PHP site); $SI " +
    "created earlier than $FN (copied with its times kept, or timestomped); deleted. Leads, not verdicts: updates, hand edits and copied files " +
    "do the same."));
  return out;
}

function browser() {
  const out = [el("h2", {}, "Browser history")];
  for (const h of hosts()) {
    const b = h.browser;
    if (b.visit_total > b.visit_limit) out.push(srcNote(`${h.name}: the newest ${b.visit_limit} of ${b.visit_total.toLocaleString("en-US")} visits are listed; domains count all of them.`));
  }
  out.push(el("h3", {}, "Domains and local files"), table(withHost(h => h.browser.domains), [...hostCol(), col("domain", "Domain or file path", {cls: "brk mono"}),
    col("visits", "Visits"), tcol("first", "First"), tcol("last", "Last"), col("users", "Users"), col("browsers", "Browser")],
    {sort: "visits", asc: false}));
  // The $MFT key (fs) is kept off the row's own fields (not enumerable): flag IDs, a hash of the row, are what they
  // were before downloads had one.
  const downloads = withHost(h => h.browser.downloads).map(({fs, ...r}) => fs ? Object.defineProperty(r, "fs", {value: fs, enumerable: false}) : r);
  out.push(el("h3", {}, "Downloads"), table(downloads, [...hostCol(), tcol("time", "Time"), col("user", "User"),
    col("target", "Saved as", {cls: "brk mono wide"}), fsCol(), col("url", "URL", {cls: "brk mono"}), bcol("received", "Size"),
    col("referrer", "Referrer", {cls: "brk"}), col("browser", "Browser")],
    {sort: "time", asc: false, toggles: [{label: "Hide the browser's own downloads (Chrome internal API)", keep: r => !r.internal}, fsToggle]}));
  if (downloads.length) out.push(...fsNote());
  out.push(el("h3", {}, "Visits"), table(withHost(h => h.browser.visits), [...hostCol(), tcol("time", "Time"), col("user", "User"),
    col("url", "URL", {cls: "brk mono wide"}), col("title", "Title", {cls: "brk"}), col("visit_count", "Count"), col("browser", "Browser")],
    {sort: "time", asc: false}));
  const ext = withHost(h => h.browser.extensions);
  if (ext.length) out.push(el("h3", {}, "Extensions"), table(ext, [...hostCol(), col("user", "User"), col("name", "Name"), col("version", "Version"),
    col("id", "ID", {cls: "mono"}), col("description", "Description", {cls: "brk"}), col("browser", "Browser")]));
  out.push(srcNote("Chromium browsers from Hindsight (or the native Chrome parser when Hindsight didn't run), and IE/legacy Edge history from WebCacheV01.dat (History and daily MSHist containers). " +
    "Visit times are the last visit to each URL. The complete history is in DuckDB and the query server's search."));
  return out;
}

// SRUM's saved queries on the case server (srum_programs, srum_program_sessions, srum_program_hours): served, this
// server; opened as a file, the pivot server this page uses; neither, no link
function srumQuery(name, params) {
  const base = PIVOT_SERVED ? location.origin + servedBase() : (PIVOTS ? pivotBase() : null);
  return base ? `${base}/queries?${new URLSearchParams({name, ...params, run: "1"})}` : null;
}
function srumSessionsCol() {
  return col("sessions", "Sessions", {cls: "nw", text: () => "", render: r => {
    const program = (r.application || "").replace(/\s+\[[^\]]*\]$/, "").split("\\").pop();
    const href = !r.total_row && program && !program.startsWith("(") ? srumQuery("srum_program_sessions", {host: r.host || (hosts()[0] || {}).name || "", text: program}) : null;
    return href ? el("a", {href, target: "_blank", rel: "noopener", title: "When this program ran, in runs of consecutive hours, and what it sent in each (saved query srum_program_sessions)"}, "sessions") : dash();
  }});
}
function srum() {
  const out = [el("h2", {}, "SRUM (System Resource Usage Monitor)")];
  const programs = srumQuery("srum_programs", state.host && state.host !== "*" ? {host: state.host} : {});
  out.push(el("details", {class: "card", open: true}, el("summary", {}, "Reading SRUM"),
    el("ul", {},
      el("li", {}, "Windows writes a row per program about once an hour, stamped when it is written and holding roughly the hour before. " +
        "First and last are hours, not process start and end; the data covers the last 30-60 days."),
      el("li", {}, "Network data by application says how much each program sent and received; Application resource usage how much it read and wrote to disk. " +
        "The user is the account the program ran as."),
      el("li", {}, "What to look for: a program in a user folder (Downloads, Desktop, AppData, Temp) that sent data; more sent than received (an upload); " +
        "a steady amount every hour around the clock (a VPN, tunnel or beacon -- or a sync client); a program with no other execution record (it may have been deleted)."),
      el("li", {}, programs ? el("span", {}, el("a", {href: programs, target: "_blank", rel: "noopener"}, "Every program, readable, with notes"),
          " (saved query srum_programs: paths as C:\\, account names, MB, why each may matter). Each program's ", el("b", {}, "sessions"),
          " link below shows when it ran, in runs of hours.")
        : "On the case server, the saved queries srum_programs (every program with notes), srum_program_sessions and srum_program_hours (one program over time) make this readable.")),
    el("p", {class: "muted"}, "Not proof alone: a lead to check against Prefetch, Amcache, the event logs and the file system.")));
  out.push(el("h3", {}, "Network data by application"), table(withHost(h => h.srum.net_apps), [...hostCol(), col("application", "Application", {cls: "brk mono wide"}),
    col("user", "User"), col("instances", "Instances"), bcol("sent", "Sent"), bcol("received", "Received"), bcol("total", "Total"), col("networks", "Networks"),
    tcol("first", "First"), tcol("last", "Last"), srumSessionsCol()], {sort: "total", asc: false,
    toggles: [{label: "Hide the per-interface total (SRUM id 1)", keep: r => !r.total_row}]}));
  const ncol = (key, label) => col(key, label, {cls: "nw", render: r => r[key] == null ? dash() : Number(r[key]).toLocaleString("en-US"), sort: r => Number(r[key] ?? -1)});
  out.push(el("h3", {}, "Application resource usage (disk I/O and CPU)"), table(withHost(h => h.srum.apps), [...hostCol(), col("application", "Application", {cls: "brk mono wide"}),
    col("user", "User"), col("instances", "Instances"), bcol("fg_read", "Foreground read"), bcol("fg_written", "Foreground written"), bcol("bg_read", "Background read"),
    bcol("bg_written", "Background written"), bcol("total", "Total I/O"), ncol("fg_cycles", "ForegroundCycleTime"), ncol("bg_cycles", "BackgroundCycleTime"),
    ncol("face_time", "FaceTime"), tcol("first", "First"), tcol("last", "Last"), srumSessionsCol()], {sort: "total", asc: false}));
  out.push(el("h3", {}, "Network connections"), table(withHost(h => h.srum.networks), [...hostCol(), col("profile", "Network (SSID / profile)"),
    col("interface_luid", "Interface LUID", {cls: "mono"}), col("seconds", "Connected", {render: r => r.seconds == null ? dash() : `${Math.round(r.seconds / 3600).toLocaleString("en-US")} h`, sort: r => r.seconds}),
    tcol("first", "First connected"), tcol("last", "Last record"), col("records", "Records")], {sort: "last", asc: false}));
  const hours = ms => ms == null ? dash() : `${(ms / 3600000).toLocaleString("en-US", {maximumFractionDigits: 1})} h`;
  const scol = (key, label) => col(key, label, {cls: "nw", render: r => r[key] == null ? dash() : `${Math.round(r[key] / 60).toLocaleString("en-US")} min`,
    sort: r => Number(r[key] ?? -1)});
  out.push(el("h3", {}, "App Timeline"), table(withHost(h => h.srum.timeline), [...hostCol(), col("application", "Application", {cls: "brk mono wide"}),
    col("user", "User"), col("duration_ms", "DurationMS (sum)", {cls: "nw", render: r => hours(r.duration_ms), sort: r => Number(r.duration_ms || 0)}),
    scol("in_focus_s", "In focus"), scol("user_input_s", "User input"), scol("keyboard_input_s", "Keyboard"), scol("mouse_input_s", "Mouse"),
    scol("audio_in_s", "Audio in"), scol("audio_out_s", "Audio out"),
    col("records", "Records"), tcol("first", "First"), tcol("last", "Last"), tcol("last_end", "Last EndTime")], {sort: "duration_ms", asc: false}));
  out.push(el("h3", {}, "Push notifications"), table(withHost(h => h.srum.push), [...hostCol(), col("application", "Application", {cls: "brk mono wide"}),
    col("user", "User"), col("records", "Notifications"), bcol("payload", "Payload"), col("types", "NotificationType", {cls: "mono"}),
    tcol("first", "First"), tcol("last", "Last")], {sort: "last", asc: false}));
  const capacity = [col("designed_capacity", "Designed capacity"), col("full_charged_capacity", "Full charge capacity"), col("cycle_count", "Cycles")];
  out.push(el("h3", {}, "Energy usage"), table(withHost(h => h.srum.energy.filter(e => !e.long_term)), [...hostCol(), tcol("recorded", "Recorded"),
    tcol("event_timestamp", "EventTimestamp"), col("state_transition", "StateTransition", {cls: "mono"}), col("charge_level", "ChargeLevel"),
    ...capacity], {sort: "recorded", asc: false}));
  out.push(el("h3", {}, "Energy usage (long term)"), table(withHost(h => h.srum.energy.filter(e => e.long_term)), [...hostCol(), tcol("recorded", "Recorded"),
    ...capacity, col("active_ac_time", "Active AC time"), col("active_dc_time", "Active DC time"), col("active_discharge_time", "Active discharge time"),
    col("active_energy", "Active energy"), col("cs_ac_time", "CS AC time"), col("cs_dc_time", "CS DC time"),
    col("cs_discharge_time", "CS discharge time"), col("cs_energy", "CS energy")], {sort: "recorded", asc: false,
    toggles: [{label: "Hide rows whose values are all 0", keep: r => !r.all_zero}]}));
  const appUser = [col("application", "Application", {cls: "brk mono wide"}), col("user", "User")];
  out.push(el("h3", {}, "vfuprov"), table(withHost(h => h.srum.vfuprov), [...hostCol(), ...appUser,
    tcol("first_start", "First StartTime"), tcol("last_end", "Last EndTime"), col("records", "Records"), tcol("last", "Last record")], {sort: "last_end", asc: false}));
  out.push(el("h3", {}, "Energy Estimation Provider"), table(withHost(h => h.srum.estimation), [...hostCol(), ...appUser,
    col("records", "Records"), tcol("first", "First"), tcol("last", "Last")], {sort: "last", asc: false}));
  out.push(el("h3", {}, "Tagged Energy Provider"), table(withHost(h => h.srum.tagged), [...hostCol(), ...appUser,
    col("tag", "Tag", {cls: "brk mono"}), col("records", "Records"), tcol("first", "First"), tcol("last", "Last")], {sort: "last", asc: false}));
  const sdp = k => withHost(h => h.srum.sdp[k]);
  if (["volumes", "disks", "cpu"].some(k => sdp(k).length)) {
    out.push(el("h3", {}, "SDP Volume (server)"), table(sdp("volumes"), [...hostCol(), col("volume", "Volume"), col("guid", "Volume GUID", {cls: "mono"}),
      bcol("total", "Total (newest)"), bcol("used", "Used (newest)"), col("records", "Records"), tcol("first", "First"), tcol("last", "Last")], {sort: "volume"}));
    out.push(el("h3", {}, "SDP Physical Disk (server)"), table(sdp("disks"), [...hostCol(), bcol("size", "SizeInBytes"),
      col("ids", "AppIds"), col("records", "Records"), tcol("first", "First"), tcol("last", "Last")], {sort: "last", asc: false}));
    out.push(el("h3", {}, "SDP Cpu (server)"), table(sdp("cpu"), [...hostCol(), col("application", "AppId", {cls: "brk mono wide"}),
      col("processor_time", "ProcessorTime (sum)"), col("records", "Records"), tcol("first", "First"), tcol("last", "Last")], {sort: "last", asc: false}));
  }
  out.push(srcNote("SRUDB.dat, summed per application and user over every hourly record (Windows keeps about 30-60 days). " +
    "Large uploads by an unexpected program are the classic exfiltration lead. SRUM id 1 has no name in SruDbIdMapTable on any Windows version here: " +
    "it is the record that belongs to no application, and in network usage it is the interface's total (at least the sum of every named application in each hour), " +
    "so it is hidden from the ranking by default. \"SRUM id N, unresolved\" is any other id without a SruDbIdMapTable name. " +
    "App Timeline, Push Notifications and Energy Usage show their columns as SrumECmd names them, undecoded: no reference here says what " +
    "DurationMS covers, or what the NotificationType and StateTransition codes mean. Long-term energy rows that are all 0 (no battery) are hidden by default. " +
    "svc.ownproc.s0.uc0.host<n>_... applications are recorded once per instance, mostly each under its own logon-session SID (S-1-5-5-x-y): " +
    "they are folded into one row per name and account (logon sessions together), with Instances counting the rows summed. The rows themselves are in DuckDB and the query server's search. " +
    "Cycle times and FaceTime are summed as stored (no reference here gives their units); a program with 0 bytes of I/O can still have run -- " +
    "every TESTDC02 row has 0 bytes but CPU cycles. " +
    "App Timeline's per-state columns are seconds in each state during the span (SrumECmd), summed; most rows hold the \"no value\" marker in them, shown as -. " +
    "vfuprov, Energy Estimation and Tagged Energy are named as Windows registers them (SRUM\\Extensions); their data blobs are undecoded by any reference, " +
    "so only what ran and when is shown -- vfuprov's AppIds (U, C101, ...) are as stored, with its StartTime/EndTime. " +
    "The SDP tables exist on Windows Server only. SDP Physical Disk rows change AppId every few records, so disks are grouped by size; SDP Network is left out because its values are not plausible byte counts."));
  return out;
}

function otherexec() {
  const out = [el("h2", {}, "Other execution evidence")];
  out.push(table(withHost(h => h.other_execution.rows), [...hostCol(), col("source", "Source"), col("user", "User"),
    col("program", "Program", {cls: "brk mono wide"}), col("detail", "Detail", {cls: "brk"}),
    col("time", "Time", {cls: "nw", render: r => r.time ? el("span", {}, t(r.time), el("div", {class: "muted"}, r.time_desc || "")) : dash()})],
    {sort: "time", asc: false}));
  out.push(srcNote("MUICache (UsrClass.dat: programs run from the shell, by file description), the audio mixer (NTUSER: programs that played sound, " +
    "with their volume path), RADAR heap-leak detections (SOFTWARE: programs Windows diagnosed, with the detection time), Sysinternals EULA keys " +
    "(a tool was run once by that user) and Microsoft\\Tracing keys (a program loaded RAS/networking DLLs; tool names like kape show here). " +
    "Key Last Written dates the key, which is the last time any entry under it changed."));
  out.push(el("h3", {}, "Drivers (Amcache InventoryDriverBinary)"), table(withHost(h => h.other_execution.drivers), [...hostCol(),
    col("name", "Driver"), col("path", "Path", {cls: "brk mono wide"}), col("company", "Company"), col("product", "Product", {cls: "brk"}),
    col("version", "Version"), col("service", "Service"),
    col("signed", "Signed", {render: r => r.signed === false ? badge("unsigned", "warn") : r.signed ? "yes" : dash()}),
    col("kernel", "Kernel", {render: r => r.kernel ? "yes" : r.kernel === false ? "no" : dash()}),
    tcol("file_modified", "File modified"), tcol("key_time", "Key last written")],
    {sort: "key_time", asc: false, toggles: [{label: "Hide in-box Windows drivers", keep: r => !r.in_box},
      {label: "Only unsigned", keep: r => r.signed === false, default: false}]}));
  out.push(srcNote("Every driver Windows inventoried. A vulnerable or malicious driver loaded to disable security tools (BYOVD) shows here even after it is deleted."));
  return out;
}

// ---- LOLBAS binaries (lolbas.py: the lolbas_binaries saved query and the LOLBAS catalogue) ----
function lolbasSummary(h) {
  const s = (h.lolbas || {}).summary;
  if (!s) return null;
  if (!s.binaries) return "none in the execution evidence";
  const outside = new Set([...s.unexpected_ran, ...s.unexpected].map(([n]) => n)).size;
  return `${s.binaries} in the execution evidence, ${s.ran} ran` + (s.with_commands ? `, ${s.with_commands} with command lines` : "") +
    (outside ? `; ${outside} outside their usual folders` : "");
}
function lolbasPaths(r) {
  return el("ul", {class: "plain"}, ...r.paths.map(p => el("li", {},
    el("span", {class: "mono brk"}, p.path), " ",
    p.outside ? badge("outside its usual folders", p.ran ? "warn" : "none")
      : p.expected ? badge("listed", "ok") : p.usual ? el("span", {class: "muted", title: "Not in the catalogue's list: theramin's rule"}, `(${p.usual})`)
      : el("span", {class: "muted"}, "(location not known)"),
    el("div", {class: "muted"}, Object.entries(p.sources).map(([s, n]) => `${s} ${fmtN(n)}`).join(" · ") +
      (p.first ? ` · ${t(p.first)}${p.last && p.last !== p.first ? ` – ${t(p.last)}` : ""}` : "")))),
    r.sha1s.length ? el("li", {class: "muted"}, "Amcache SHA-1: ", el("span", {class: "mono brk"}, r.sha1s.join(" "))) : null);
}
function lolbasCommands(r) {
  if (!r.command_lines.length) return dash();
  const more = r.more_commands ? " (more on the server: saved query lolbas_binaries)" : "";
  return el("details", {}, el("summary", {}, `${nOf(r.commands_total > r.command_lines.length ? r.commands_total : r.command_lines.length, "command line")}${more}`),
    el("ul", {class: "kwsamples"}, ...r.command_lines.map(c => el("li", {},
      el("div", {class: "mono brk"}, c.command_line),
      el("div", {class: "muted"}, [c.parent ? `parent ${c.parent}` : null, `${fmtN(c.count)}×`, c.last ? `last ${t(c.last)}` : null].filter(Boolean).join(" · "))))));
}
function lolbas() {
  const out = [el("h2", {}, "LOLBAS binaries")];
  for (const h of hosts()) {
    if (!h.lolbas) { out.push(el("p", {class: "muted"}, `${h.name}: this summary was written before this page (option 6 rebuilds it).`)); continue; }
    out.push(el("p", {}, `${h.name}: ${lolbasSummary(h)}.`));
  }
  const rows = withHost(h => (h.lolbas || {}).rows || []);
  if (rows.length) out.push(table(rows, [...hostCol(),
    col("name", "Binary", {render: r => el("span", {},
      r.url ? el("a", {href: r.url, target: "_blank", rel: "noopener", title: r.description || ""}, r.name) : r.name,
      r.kind ? el("div", {class: "muted"}, r.kind === "Binaries" ? "Windows" : r.kind === "OtherMSBinaries" ? "other Microsoft" : r.kind) : null,
      r.mitre.length ? el("div", {class: "muted", title: "MITRE ATT&CK techniques the catalogue gives"}, r.mitre.join(", ")) : null),
      text: r => `${r.name} ${r.kind || ""} ${r.description || ""} ${r.mitre.join(" ")}`}),
    col("categories", "Can be used to", {render: r => r.categories.length ? r.categories.map(c => badge(c, "none")) : dash(),
      text: r => r.categories.join(" ") + " " + r.use_cases.join(" ")}),
    col("ran", "Ran", {cls: "nw", sort: r => r.last_run || "", render: r => r.ran
      ? el("span", {}, t(r.last_run) || "yes", r.first_run && r.first_run !== r.last_run ? el("div", {class: "muted"}, `first ${t(r.first_run)}`) : null)
      : el("span", {class: "muted"}, r.shim_executed ? "Shimcache: executed" : "present only")}),
    col("run_count", "Prefetch runs", {cls: "nw", sort: r => Number(r.run_count ?? -1), render: r => r.run_count == null ? dash() : fmtN(r.run_count)}),
    col("paths", "Paths and evidence", {cls: "wide", render: lolbasPaths,
      text: r => r.paths.map(p => `${p.path} ${p.outside ? "outside" : ""} ${Object.keys(p.sources).join(" ")}`).join(" ") + " " + r.sha1s.join(" ")}),
    col("users", "Users", {cls: "brk", render: r => val(r.users)}),
    col("command_lines", "Command lines", {cls: "brk wide", render: lolbasCommands, sort: r => r.commands_total,
      text: r => r.command_lines.map(c => `${c.command_line} ${c.parent || ""}`).join(" ")})],
    {toggles: [{label: "Only binaries that ran", keep: r => r.ran, default: false},
               {label: "Only outside their usual folders", keep: r => r.unexpected.length > 0, default: false},
               {label: "Only with command lines", keep: r => r.command_lines.length > 0, default: false}]}));
  const cat = CASE.lolbas_catalogue || {};
  out.push(srcNote("Every program the LOLBAS catalogue (lolbas-project.github.io) lists that the execution evidence names: Prefetch, BAM, PCA, " +
    "UserAssist, Security 4688, Sysmon 1 and SRUM show it ran; Amcache and Shimcache only that it was on disk (their times aren't runs). " +
    "Most of these are ordinary Windows use: being listed isn't a finding. Read the command lines (4688 and Sysmon 1 only: other sources " +
    "don't keep them), and any path marked outside its usual folders. A path counts as usual when the catalogue lists it, or by " +
    "theramin's rule (in brackets): the program's install folder, its per-user app folder, the 32/64-bit twin of a listed folder, a Store app's " +
    "package folder, or Windows' component store. A same-named program of another product (Unity's csc.exe) shows as outside too. " +
    "The saved query lolbas_binaries gives the same rows by path and source, with a time range." +
    (cat.fetched ? ` Catalogue: ${cat.entries} entries, fetched ${t(cat.fetched)}` + (cat.lolbas_commit ? ` (LOLBAS commit ${cat.lolbas_commit.slice(0, 12)})` : "") + "." : "")));
  return out;
}

// A lead: a host's alerts close in time (case_leads.py, in post-processing: no model), scored from its records.
// Its window opens in the case server's time and records pivots, centred on the window with half its length either side.
function leadLinks(r) {
  if (!PIVOTS || !r.window) return dash();
  const s = Date.parse(r.window[0]), e = Date.parse(r.window[1]);
  const q = {host: r.host, t: new Date((s + e) / 2).toISOString().replace(/\.\d+Z$/, "Z"), w: Math.max(1, Math.ceil((e - s) / 120000))};
  const link = (path, text) => el("a", {href: `${pivotBase()}/${path}?${new URLSearchParams(q)}`, target: "_blank", rel: "noopener",
    title: `${t(r.window[0])} to ${t(r.window[1])}` + (PIVOT_SERVED ? "" : ` on ${pivotBase()}`)}, text);
  return el("span", {class: "muted"}, link("time", "Alerts & EVTX \u2197"), " \u00b7 ", link("records", "Every record \u2197"));
}
function leadRules(r) {
  const item = ([n, c]) => el("li", {}, n, c > 1 ? el("span", {class: "muted"}, ` \u00d7${fmtN(c)}`) : null);
  if (r.rules.length <= 5) return el("ul", {class: "plain"}, ...r.rules.map(item));
  return el("div", {}, el("ul", {class: "plain"}, ...r.rules.slice(0, 4).map(item)),
    el("details", {}, el("summary", {}, `${r.rules.length - 4} more`), el("ul", {class: "plain"}, ...r.rules.slice(4).map(item))));
}
function leads() {
  const out = [el("h2", {}, "Leads")];
  for (const h of hosts()) if (!h.leads) out.push(el("p", {class: "muted"}, `${h.name}: this summary was written before this page (option 6 rebuilds it).`));
  const rows = withHost(h => (h.leads || {}).rows || [])
    .sort((a, b) => b.score - a.score || String(a.start).localeCompare(String(b.start)));
  if (rows.length) out.push(table(rows, [...hostCol(),
    col("score", "Score", {cls: "nw", sort: r => r.score, render: r => el("b", {}, String(r.score))}),
    col("start", "Time (UTC) and its window", {cls: "nw", sort: r => r.start, render: r => el("span", {}, t(r.start),
      r.end !== r.start ? el("div", {class: "muted"}, `to ${t(r.end)}`) : null, el("div", {}, leadLinks(r)))}),
    col("rules", "Alerts", {cls: "wide", render: leadRules, text: r => r.rules.map(([n]) => n).join(" ")}),
    col("reasons", "Why this score", {cls: "brk wide", render: r => el("ul", {class: "plain"}, ...r.reasons.map(x => el("li", {}, x))),
      text: r => r.reasons.join(" ")})],
    {sort: "score", asc: false, toggles: [{label: "Only score 3 or more", keep: r => r.score >= 3, default: false}]}));
  else if (hosts().some(h => h.leads)) out.push(el("p", {class: "muted"}, "No leads: no high or critical alert, no rare medium one, no rare low-noise event."));
  if (PIVOT_SERVED) out.push(el("p", {}, "Ask AI explains the leads, each from its window: the summary's Ask AI page (its Leads panel), or ",
    el("a", {href: location.origin + servedBase() + "/playbook", target: "_blank", rel: "noopener"}, "the Playbook page \u2197"), "."));
  out.push(srcNote("A lead is a host's alerts close in time: every Hayabusa or THOR match of level high or critical, medium rules with 20 " +
    "matches or fewer on the host, and the events the bundled event reference (windows-forensic-reference.com) rates \"Very Low\" noise when " +
    "rare on the host; a gap of over 30 minutes starts a new lead. Its score comes from its records, not a model: the highest alert level " +
    "(critical 4, high 3, medium 1; reference events alone 1), a public IP address in an alert, event or browser history (3), a program or " +
    "script written to a folder users can write to (2), a service or task run from such a folder or through a shell (2), and 3 off when every " +
    "alert matches a known pattern (an installer's temporary uninstaller, a troubleshooting pack, VMware Tools, FTK Imager ...). A burst counts " +
    "once, however many alerts it holds. Its window runs from 15 minutes before its first alert to 30 after its last. A score ranks what to " +
    "read first; it isn't a verdict."));
  return out;
}

// An activity cluster (an incident in incidents.py): leads on several hosts joined by lateral movement between them in the leads' windows and by what the
// leads share (incidents.py, in post-processing: no model), scored with its reasons. Hosts left out of the summary
// leave their leads out; an incident left with leads on one host and no tie to another isn't shown.
function incidentRows() {
  const shown = new Set(hosts().map(h => h.name));
  const out = [];
  for (const i of CASE.incidents || []) {
    const leads = i.leads.filter(l => shown.has(l.host));
    const names = [...new Set(leads.map(l => l.host))];
    if (!leads.length || (names.length < 2 && !i.outside.length)) continue;
    const keys = new Set(leads.map(l => l.key));
    const ties = i.ties.filter(x => keys.has(x.a) && keys.has(x.b));
    const methods = {};
    for (const e of i.edges) methods[e.method] = (methods[e.method] || 0) + 1;
    out.push({...i, leads, hosts: names, ties, methods, n_leads: leads.length});
  }
  return out;
}
const incidentNode = id => { const n = ((CASE.lateral_map || {}).nodes || []).find(x => x.id === id); return n ? n.label : id.replace(/^[a-z]+:/, ""); };
function incidentDetail(r) {
  const lead = l => el("li", {}, el("b", {}, `${l.score}`), ` ${l.host} \u00b7 ${t(l.start)}`, l.end !== l.start ? ` to ${t(l.end)}` : "", " \u00b7 ",
    el("span", {class: "muted"}, l.rules.join("; ")), " ", leadLinks(l));
  const tie = x => el("li", {}, `${x.a.replace("|", " ")} \u2194 ${x.b.replace("|", " ")}: `, el("span", {class: "muted"}, x.by.join("; ")));
  const edge = e => el("li", {}, `${t(e.first)}${e.last && e.last !== e.first ? " to " + t(e.last) : ""}: ${incidentNode(e.from)} \u2192 ${incidentNode(e.to)} `,
    badge(e.method, LATERAL_KIND[e.method] || "none"), ` as ${e.accounts.join(", ") || "?"}, \u00d7${fmtN(e.count || 0)}, recorded by ${e.recorder}`,
    e.details.length ? el("div", {class: "mono muted brk"}, e.details.slice(0, 2).join(" \u00b7 ")) : null,
    e._rec.length ? el("span", {}, " ", recordLink(e._rec[0], "record")) : null);
  return el("div", {},
    el("details", {}, el("summary", {}, `${r.n_leads} lead(s)`), el("ul", {class: "plain"}, ...r.leads.map(lead))),
    r.ties.length ? el("details", {}, el("summary", {}, `What ties them (${r.ties.length})`), el("ul", {class: "plain"}, ...r.ties.map(tie))) : null,
    r.edges.length ? el("details", {}, el("summary", {}, `Lateral movement in the leads' windows (${r.edges.length})`),
      el("ul", {class: "plain"}, ...r.edges.map(edge))) : null);
}
function incidents() {
  const out = [el("h2", {}, "Activity clusters")];
  if (!CASE.incidents) {
    out.push(el("p", {class: "muted"}, "This summary was written before this page (option 6 rebuilds it)."));
    return out;
  }
  let rows = incidentRows();
  if (state.host !== "*") rows = rows.filter(r => r.hosts.includes(state.host));
  out.push(el("p", {class: "muted"}, "Leads on different hosts joined into one activity cluster: by lateral movement between those hosts " +
    "during both leads, or by an account, address, service or program both leads name. Read the highest first: what ties its leads " +
    "together, then each lead's window."));
  if (!rows.length) {
    out.push(el("p", {class: "muted"}, "No activity clusters: no leads on different hosts tied together, and no lead on a host reached from " +
      "outside it in its window."));
    return out;
  }
  out.push(el("div", {class: "card"}, el("div", {class: "grid"}, stat("Activity clusters", rows.length),
    stat("Hosts in them", new Set(rows.flatMap(r => r.hosts)).size),
    stat("With a remote session that ran something", rows.filter(r => r.methods["run in a network logon"]).length))));
  out.push(table(rows, [
    col("score", "Score", {cls: "nw", sort: r => r.score, render: r => el("b", {}, String(r.score))}),
    col("start", "Time (UTC)", {cls: "nw", sort: r => r.start, render: r => el("span", {}, t(r.start),
      r.end !== r.start ? el("div", {class: "muted"}, `to ${t(r.end)}`) : null)}),
    col("hosts", "Hosts", {cls: "brk", render: r => el("span", {}, r.hosts.join(", "),
      r.outside.length ? el("div", {class: "muted"}, "reached from " + r.outside.join(", ")) : null),
      text: r => r.hosts.join(" ") + " " + r.outside.join(" ")}),
    col("reasons", "Why this score", {cls: "brk", render: r => el("ul", {class: "plain"}, ...r.reasons.map(x => el("li", {}, x))),
      text: r => r.reasons.join(" ")}),
    col("shared", "Shared", {render: r => r.shared.length ? el("ul", {class: "plain"}, ...r.shared.slice(0, 8).map(s =>
      el("li", {class: "brk"}, `${s.kind.replace(/s$/, "")} `, el("span", {class: "mono"}, s.value)))) : dash(),
      text: r => r.shared.map(s => s.value).join(" ")}),
    col("detail", "Leads, ties and lateral movement", {cls: "brk wide", render: incidentDetail,
      text: r => r.leads.map(l => l.host + " " + l.rules.join(" ")).join(" ")})],
    {sort: "score", asc: false, toggles: [
      {label: "Only leads on two hosts or more", keep: r => r.hosts.length > 1, default: false},
      {label: "Only with lateral movement", keep: r => r.edges.length > 0, default: false}]}));
  if (PIVOT_SERVED) out.push(el("p", {}, "Ask AI explains each activity cluster from its leads' accounts after the leads (the Ask AI page's Leads panel): ",
    el("a", {href: location.origin + servedBase() + "/playbook?name=incidents", target: "_blank", rel: "noopener"}, "the Playbook page \u2197"), "."));
  out.push(srcNote("A lead (the Leads page) joins another host's lead when lateral movement between the two hosts (the Lateral movement " +
    "page: network logons, admin shares, explicit credentials, RDP, what remote sessions ran) falls in both leads' windows (the time " +
    "each lead's account is read from, not its last alert, which can be days later), widened by an hour; a group of logons that spans more than a day counts only where it starts. It also joins when both leads name the same account, " +
    "IP address, service or task, or program written to a user-writable folder within 24 hours, unless leads on more than a third of the " +
    "hosts (at least 3) name it; leads sharing more than three programs, services and tasks are an installer's, not tied by them. " +
    "Service tickets and a machine account's explicit credentials are shown but tie nothing. Leads whose every alert matches a known " +
    "pattern join nothing. A lead on one host counts as an activity cluster when a host or address with no lead reached it in its window by a " +
    "remote session that ran something, an admin share, explicit credentials or RDP. Score: the highest lead's, 2 more for each more host " +
    "tied in by lateral movement and 1 for each tied by what it shares (6 at most), 2 when a remote session ran something, 1 for an admin " +
    "share or explicit credentials, 1 when only shared names tie it. A score ranks what to read first; it isn't a verdict."));
  return out;
}

// The case timeline (lateral movement, step 4): one row per host, time left to right; each lead a dot (bigger and
// redder for a higher score) over its window, each lateral movement path an arrow between rows at its first time, each
// incident a shaded band on its hosts' rows. Everything comes from the summary already (leads, lateral_map, incidents).
// Zoom with the buttons, an incident, or by dragging across the chart; click anything for its details below.
const CTL = {t0: null, t1: null, methods: new Set(["run in a network logon", "admin share", "explicit credentials", "RDP"]),
  sel: null, view: "timeline", mapSel: null};
// the map of hosts (the page's second view): a line's class in rdpDiagram, by method
const CTL_MAP_KIND = {"run in a network logon": "warn", "admin share": "lateral", "explicit credentials": "lateral", "RDP": "lateral",
  "network logon": "plain", "service ticket": "plain"};
const CTL_METHODS = ["run in a network logon", "admin share", "explicit credentials", "RDP", "network logon", "service ticket"];
const CTL_KIND = {"run in a network logon": "warn", "admin share": "accent", "explicit credentials": "accent", "RDP": "accent",
  "network logon": "muted", "service ticket": "muted"};
const CTL_STEPS = [60e3, 300e3, 900e3, 3600e3, 3 * 3600e3, 6 * 3600e3, 12 * 3600e3, 864e5, 2 * 864e5, 7 * 864e5, 30 * 864e5,
  91 * 864e5, 365 * 864e5];
function caseTimelineData() {
  const m = CASE.lateral_map || {nodes: [], edges: []};
  const shown = new Set(CASE.hosts.map(h => h.name));
  const nodes = Object.fromEntries((m.nodes || []).map(n => [n.id, n]));
  const lane = id => !nodes[id] ? null : nodes[id].kind === "host" ? (shown.has(nodes[id].label) ? nodes[id].label : null) : "\u2026outside";
  const leads = [];
  for (const h of CASE.hosts) for (const r of (h.leads || {}).rows || []) {
    const s = Date.parse(r.start), e = Date.parse(r.end || r.start);
    if (isNaN(s)) continue;
    const w = r.window ? r.window.map(Date.parse) : [s, e];
    leads.push({...r, host: h.name, s, e, w0: w[0], w1: w[1]});
  }
  const edges = [];
  for (const e of m.edges || []) {
    const a = lane(e.from), b = lane(e.to);
    if (!a || !b || a === b) continue;
    for (const [rec, p] of Object.entries(e.parts || {})) {
      const f = Date.parse(p.first);
      if (!shown.has(rec) || isNaN(f)) continue;
      edges.push({from: a, to: b, from_id: e.from, to_id: e.to, from_label: nodes[e.from].label, to_label: nodes[e.to].label,
        method: e.method, recorder: rec,
        first: p.first, last: p.last, t: f, count: p.count, accounts: p.accounts || [], details: p.details || [], _rec: p._rec || []});
    }
  }
  return {leads, edges, nodes, incidents: CASE.incidents ? incidentRows() : []};
}
// a tick's label: the time when ticks are under a day apart, else the date (the month when a year or more)
function ctlTick(t, step) {
  const iso = new Date(t).toISOString();
  return step < 864e5 ? iso.slice(5, 16).replace("T", " ") : step < 365 * 864e5 ? iso.slice(0, 10) : iso.slice(0, 7);
}
function casetimeline() {
  const out = [el("h2", {}, "Case timeline")];
  const data = caseTimelineData();
  out.push(el("p", {class: "muted"}, "Every host's leads and the lateral movement between hosts on one time line, with the activity clusters " +
    "that join them: the order in which things happened across the case. Drag across the chart to zoom in on a period; click a " +
    "dot, arrow or band for its details. The map shows who reached whom in the same period, with the same methods."));
  if (!data.leads.length && !data.edges.length) {
    out.push(el("p", {class: "muted"}, "No leads or lateral movement in this summary (or it was written before these pages: " +
      "option 6 rebuilds it)."));
    return out;
  }
  const all = [...data.leads.flatMap(l => [l.w0, l.w1]), ...data.edges.map(e => e.t)].filter(x => !isNaN(x));
  const full = [Math.min(...all), Math.max(...all)];
  if (CTL.t0 === null) {
    const w0 = WINDOW.from ? Date.parse(WINDOW.from + ":00Z") : NaN, w1 = WINDOW.to ? Date.parse(WINDOW.to + ":59Z") : NaN;
    CTL.t0 = isNaN(w0) ? full[0] : w0; CTL.t1 = isNaN(w1) ? full[1] : w1;
  }
  const box = el("div", {}), detail = el("div", {class: "ctl-detail"});
  const setRange = (a, b) => {
    const pad = Math.max(60e3, (b - a) * 0.04);
    CTL.t0 = a - pad; CTL.t1 = b + pad; CTL.sel = null; render();
  };
  const zoom = f => { const c = (CTL.t0 + CTL.t1) / 2, h = Math.max(60e3, (CTL.t1 - CTL.t0) * f / 2); CTL.t0 = c - h; CTL.t1 = c + h; render(); };
  const pan = f => { const d = (CTL.t1 - CTL.t0) * f; CTL.t0 += d; CTL.t1 += d; render(); };
  const incs = [...data.incidents].sort((a, b) => b.score - a.score || a.start.localeCompare(b.start)).slice(0, 40);
  const pick = el("select", {onchange: e => { const i = incs[+e.target.value]; if (i) setRange(Date.parse(i.start), Date.parse(i.end)); }},
    el("option", {value: ""}, incs.length ? "Go to an activity cluster\u2026" : "No activity clusters"),
    ...incs.map((i, n) => el("option", {value: String(n)}, `${i.score} \u00b7 ${t(i.start).slice(0, 16)} \u00b7 ${i.hosts.slice(0, 4).join(", ")}` +
      (i.hosts.length > 4 ? ` +${i.hosts.length - 4}` : ""))));
  const methods = el("span", {class: "ctl-methods"}, ...CTL_METHODS.map(mth => el("label", {},
    el("input", {type: "checkbox", checked: CTL.methods.has(mth) ? true : null,
      onchange: e => { e.target.checked ? CTL.methods.add(mth) : CTL.methods.delete(mth); render(); }}),
    el("span", {class: "ctl-swatch ctl-" + CTL_KIND[mth]}), mth)));
  const tabs = el("div", {class: "cftabs ctl-tabs"});
  const drawTabs = () => tabs.replaceChildren(...[["timeline", "Timeline"], ["map", "Map of hosts"]].map(([v, label]) =>
    el("a", {href: "#", class: CTL.view === v ? "on" : "", onclick: e => { e.preventDefault(); CTL.view = v; CTL.sel = null; drawTabs(); render(); }}, label)));
  drawTabs();
  out.push(tabs, el("div", {class: "tablebar ctl-bar"},
    el("button", {type: "button", onclick: () => setRange(...full)}, "Whole case"),
    el("button", {type: "button", onclick: () => zoom(0.5), title: "Zoom in"}, "+"),
    el("button", {type: "button", onclick: () => zoom(2), title: "Zoom out"}, "\u2212"),
    el("button", {type: "button", onclick: () => pan(-0.5), title: "Earlier"}, "\u25c0"),
    el("button", {type: "button", onclick: () => pan(0.5), title: "Later"}, "\u25b6"), pick), el("div", {class: "tablebar"}, methods), box, detail);

  function show(parts) { CTL.sel = true; detail.replaceChildren(el("div", {class: "card"}, ...parts)); }
  function render() {
    const t0 = CTL.t0, t1 = CTL.t1, span = Math.max(1, t1 - t0);
    const inR = x => x >= t0 && x <= t1;
    const leads = data.leads.filter(l => l.w1 >= t0 && l.w0 <= t1);
    const edges = data.edges.filter(e => CTL.methods.has(e.method) && inR(e.t));
    const incs = data.incidents.filter(i => Date.parse(i.end) >= t0 && Date.parse(i.start) <= t1);
    if (CTL.view === "map") { renderMap(edges, t0, t1); return; }
    // rows: the hosts with something in view, by their first time in view; addresses outside the case on top
    const first = {};
    const seen = (h, x) => { if (first[h] === undefined || x < first[h]) first[h] = x; };
    for (const l of leads) seen(l.host, Math.max(l.s, t0));
    for (const e of edges) { seen(e.from, e.t); seen(e.to, e.t); }
    const lanes = Object.keys(first).sort((a, b) => (a === "\u2026outside" ? -1 : b === "\u2026outside" ? 1 : first[a] - first[b] || a.localeCompare(b)));
    if (!lanes.length) {
      box.replaceChildren(el("p", {class: "muted"}, `Nothing between ${t(new Date(t0).toISOString())} and ${t(new Date(t1).toISOString())}` +
        " with the methods chosen: zoom out, or choose more methods."));
      return;
    }
    const W = 1000, L = 150, R = 12, ROW = 24, TOP = 34, H = TOP + lanes.length * ROW + 8;
    const x = v => L + (Math.min(Math.max(v, t0), t1) - t0) / span * (W - L - R);
    const y = h => TOP + lanes.indexOf(h) * ROW + ROW / 2;
    const svg = svgEl("svg", {viewBox: `0 0 ${W} ${H}`, class: "ctl", role: "img", "aria-label": "Case timeline"});
    const defs = svgEl("defs", {});
    for (const k of ["warn", "accent", "muted"]) defs.append(svgEl("marker", {id: "ctl-arrow-" + k, viewBox: "0 0 10 10", refX: "9", refY: "5",
      markerUnits: "userSpaceOnUse", markerWidth: "8", markerHeight: "8", orient: "auto"}, svgEl("path", {d: "M0,0 L10,5 L0,10 z", class: "ctl-head ctl-" + k})));
    svg.append(defs);
    // the time axis: about eight ticks of a round step
    // a month or more apart: on the first of a month (every 1, 3 or 12 months), so a year's tick is its January
    const step = CTL_STEPS.find(st => span / st <= 8) || CTL_STEPS[CTL_STEPS.length - 1];
    const ticks = [];
    if (step >= 30 * 864e5) {
      const months = step >= 365 * 864e5 ? 12 * Math.max(1, Math.round(span / 8 / (365 * 864e5))) : step >= 91 * 864e5 ? 3 : 1;
      const d = new Date(t0);
      let v = Date.UTC(d.getUTCFullYear(), Math.ceil(d.getUTCMonth() / months) * months, 1);
      if (v < t0) v = Date.UTC(new Date(v).getUTCFullYear(), new Date(v).getUTCMonth() + months, 1);
      for (; v <= t1; v = Date.UTC(new Date(v).getUTCFullYear(), new Date(v).getUTCMonth() + months, 1)) ticks.push(v);
    } else {
      for (let v = Math.ceil(t0 / step) * step; v <= t1; v += step) ticks.push(v);
    }
    for (const v of ticks) {
      svg.append(svgEl("line", {x1: x(v), x2: x(v), y1: TOP - 6, y2: H - 4, class: "ctl-grid"}),
        svgEl("text", {x: x(v), y: TOP - 12, class: "ctl-tick", "text-anchor": "middle"}, ctlTick(v, step)));
    }
    lanes.forEach((h, i) => {
      svg.append(svgEl("line", {x1: L, x2: W - R, y1: y(h), y2: y(h), class: "ctl-lane"}),
        svgEl("text", {x: L - 8, y: y(h) + 4, class: "ctl-host", "text-anchor": "end"},
          svgEl("title", {}, h === "\u2026outside" ? "addresses and names that aren't case hosts" : h),
          h === "\u2026outside" ? "outside the case" : (h.length > 20 ? h.slice(0, 19) + "\u2026" : h)));
    });
    // incidents: a band on each of their hosts' rows
    for (const inc of incs) {
      const a = x(Date.parse(inc.start)), b = Math.max(x(Date.parse(inc.end)), a + 4);
      for (const h of inc.hosts) {
        if (!lanes.includes(h)) continue;
        const band = svgEl("rect", {x: a, y: y(h) - ROW / 2 + 2, width: b - a, height: ROW - 4, rx: 3, class: "ctl-inc"},
          svgEl("title", {}, `Activity cluster, score ${inc.score}: ${inc.reasons.join("; ")}`));
        band.addEventListener("click", () => show([el("h3", {}, `Activity cluster, score ${inc.score}`),
          el("p", {}, `${t(inc.start)} to ${t(inc.end)} \u00b7 ${inc.hosts.join(", ")}` + (inc.outside.length ? ` \u00b7 reached from ${inc.outside.join(", ")}` : "")),
          el("ul", {class: "plain"}, ...inc.reasons.map(r => el("li", {}, r))),
          el("p", {}, el("button", {type: "button", onclick: () => setRange(Date.parse(inc.start), Date.parse(inc.end))}, "Zoom to it"), " ",
            el("button", {type: "button", onclick: () => go({section: "incidents"})}, "Open Activity clusters"))]));
        svg.append(band);
      }
    }
    // lateral movement: an arrow from the source's row (a dot where it starts) to the target's at its first time; arrows
    // in the same few pixels are spread 3 px apart, so a burst of them stays countable
    const used = {};
    for (const e of edges) {
      const k = CTL_KIND[e.method], y1 = y(e.from), y2 = y(e.to);
      const px = Math.round(x(e.t) / 3), n = used[px] = (used[px] || 0) + 1;
      const ex = x(e.t) + ((n - 1) % 6) * 3;
      svg.append(svgEl("circle", {cx: ex, cy: y1, r: 2.2, class: "ctl-start ctl-" + k}));
      const line = svgEl("line", {x1: ex, x2: ex, y1: y1 + (y2 > y1 ? 5 : -5), y2: y2 + (y2 > y1 ? -6 : 6), class: "ctl-edge ctl-" + k,
        "marker-end": `url(#ctl-arrow-${k})`},
        svgEl("title", {}, `${e.from_label} \u2192 ${e.to_label}: ${e.method}, ${t(e.first)}` + (e.last && e.last !== e.first ? ` to ${t(e.last)}` : "") +
          `, \u00d7${e.count}, as ${e.accounts.slice(0, 3).join(", ") || "?"} (recorded by ${e.recorder})`));
      line.addEventListener("click", () => show([el("h3", {}, `${e.from_label} \u2192 ${e.to_label}`),
        el("p", {}, badge(e.method, LATERAL_KIND[e.method] || "none"), ` ${t(e.first)}` + (e.last && e.last !== e.first ? ` to ${t(e.last)}` : "") +
          `, \u00d7${fmtN(e.count || 0)}, recorded by ${e.recorder}`),
        el("p", {}, "Accounts: ", e.accounts.join(", ") || "\u2014"),
        e.details.length ? el("div", {class: "mono muted brk"}, e.details.slice(0, 4).join(" \u00b7 ")) : null,
        e._rec.length ? el("p", {}, ...e._rec.slice(0, 5).flatMap((d, n) => [n ? " \u00b7 " : "", recordLink(d, `record ${n + 1}`)])) : null]));
      svg.append(line);
    }
    // leads: the window as a bar, the first alert as a dot sized and coloured by its score
    for (const l of leads) {
      const k = l.score >= 7 ? "bad" : l.score >= 3 ? "warn" : "muted", cy = y(l.host);
      svg.append(svgEl("rect", {x: x(l.w0), y: cy - 2, width: Math.max(2, x(l.w1) - x(l.w0)), height: 4, class: "ctl-win ctl-" + k}));
      const dot = svgEl("circle", {cx: x(l.s), cy, r: 3 + Math.min(l.score, 12) * 0.5, class: "ctl-lead ctl-" + k},
        svgEl("title", {}, `${l.host} ${t(l.start)}, score ${l.score}: ${l.rules.slice(0, 3).map(([n]) => n).join("; ")}`));
      dot.addEventListener("click", () => show([el("h3", {}, `${l.host}: lead, score ${l.score}`),
        el("p", {}, `${t(l.start)}` + (l.end !== l.start ? ` to ${t(l.end)}` : ""), " ", leadLinks(l)),
        leadRules(l), el("ul", {class: "plain muted"}, ...l.reasons.map(r => el("li", {}, r)))]));
      svg.append(dot);
    }
    // drag across the chart to zoom to that period
    let drag = null;
    const svgX = ev => { const b = svg.getBoundingClientRect(); return (ev.clientX - b.left) / b.width * W; };
    const toT = px => t0 + (Math.min(Math.max(px, L), W - R) - L) / (W - L - R) * span;
    const shade = svgEl("rect", {x: 0, y: TOP - 6, width: 0, height: H - TOP, class: "ctl-drag"});
    svg.append(shade);
    svg.addEventListener("mousedown", ev => { if (ev.button === 0 && svgX(ev) >= L) { drag = svgX(ev); ev.preventDefault(); } });
    svg.addEventListener("mousemove", ev => {
      if (drag === null) return;
      const a = Math.min(drag, svgX(ev)), b = Math.max(drag, svgX(ev));
      shade.setAttribute("x", a); shade.setAttribute("width", b - a);
    });
    svg.addEventListener("mouseup", ev => {
      if (drag === null) return;
      const a = Math.min(drag, svgX(ev)), b = Math.max(drag, svgX(ev));
      drag = null;
      if (b - a > 6) { CTL.t0 = toT(a); CTL.t1 = toT(b); render(); } else shade.setAttribute("width", 0);
    });
    box.replaceChildren(
      el("p", {class: "muted"}, `${t(new Date(t0).toISOString()).slice(0, 16)} to ${t(new Date(t1).toISOString()).slice(0, 16)} (UTC) \u00b7 ` +
        `${lanes.length} row(s), ${leads.length} lead(s), ${edges.length} path(s), ${incs.length} activity cluster(s)`),
      el("div", {class: "scroll ctl-box"}, svg),
      el("p", {class: "rdp-legend"}, el("span", {}, el("span", {class: "ctl-dot ctl-bad"}), "lead, score 7 or more"),
        el("span", {}, el("span", {class: "ctl-dot ctl-warn"}), "score 3-6"), el("span", {}, el("span", {class: "ctl-dot ctl-muted"}), "lower"),
        el("span", {}, el("span", {class: "ctl-band"}), "activity cluster")));
    if (!CTL.sel) detail.replaceChildren();
  }
  // The map of hosts: the paths in view (the chosen methods, the period shown), one line per from, to and method,
  // drawn as the RDP map is: addresses and names outside the case that reached a host on the left, case hosts in the
  // middle (a path between two of them an arc), outside ones reached on the right. Click a box for its paths only.
  function renderMap(edges, t0, t1) {
    const agg = new Map();
    for (const e of edges) {
      const k = `${e.from_id}|${e.to_id}|${e.method}`;
      const r = agg.get(k) || {from_id: e.from_id, to_id: e.to_id, from: e.from_label, to: e.to_label, method: e.method, events: 0,
        history: [], signed_in: 0, failed: 0, users: [], first: e.first, last: e.last || e.first, recorders: []};
      r.events += e.count || 0;
      for (const a of e.accounts) if (!r.users.includes(a)) r.users.push(a);
      if (!r.recorders.includes(e.recorder)) r.recorders.push(e.recorder);
      if (e.first < r.first) r.first = e.first;
      if ((e.last || e.first) > r.last) r.last = e.last || e.first;
      agg.set(k, r);
    }
    const all = [...agg.values()];
    if (CTL.mapSel && !all.some(r => r.from_id === CTL.mapSel || r.to_id === CTL.mapSel)) CTL.mapSel = null;
    const rows = CTL.mapSel ? all.filter(r => r.from_id === CTL.mapSel || r.to_id === CTL.mapSel) : all;
    const range = el("p", {class: "muted"}, `${t(new Date(t0).toISOString()).slice(0, 16)} to ${t(new Date(t1).toISOString()).slice(0, 16)} (UTC) \u00b7 ` +
      `${all.length} path(s) between ${new Set(all.flatMap(r => [r.from_id, r.to_id])).size} host(s) and address(es)`);
    if (!all.length) {
      box.replaceChildren(range, el("p", {class: "muted"}, "No paths in this period with the methods chosen: zoom out, or choose more methods."));
      return;
    }
    const svg = rdpDiagram({nodes: data.nodes}, rows, id => { CTL.mapSel = id; render(); }, {
      sel: CTL.mapSel, kind: r => CTL_MAP_KIND[r.method] || "plain", weight: r => r.events,
      label: "Lateral movement: who reached whom",
      title: r => `${r.from} \u2192 ${r.to}: ${r.method}, \u00d7${fmtN(r.events)}` + (r.users.length ? `\nas ${r.users.slice(0, 6).join(", ")}` : "") +
        `\n${t(r.first)}` + (r.last !== r.first ? ` to ${t(r.last)}` : "") + `\nrecorded by ${r.recorders.join(", ")}`});
    box.replaceChildren(range,
      CTL.mapSel ? el("p", {}, "Showing the paths of ", el("strong", {}, data.nodes[CTL.mapSel].label), " ",
        el("button", {type: "button", onclick: () => { CTL.mapSel = null; render(); }}, "Show all")) : null,
      el("div", {class: "scroll rdpmap-box"}, svg),
      el("p", {class: "rdp-legend"}, el("span", {}, el("span", {class: "rdp-swatch rl-warn"}), "a remote session ran something"),
        el("span", {}, el("span", {class: "rdp-swatch rl-lateral"}), "admin share, explicit credentials, RDP"),
        el("span", {}, el("span", {class: "rdp-swatch rl-plain"}), "network logon, service ticket"),
        el("span", {class: "muted"}, "line width: how many times")));
    detail.replaceChildren();
  }
  render();
  out.push(srcNote("Rows: the hosts with a lead or a chosen path in view, in the order they first show up, and one row for " +
    "addresses and names that aren't case hosts. A dot is a lead's first alert, its size and colour by score, the bar behind it the " +
    "window its account is read from (the Leads page). An arrow is one path of the Lateral movement page as one host recorded it, at its " +
    "first time; network logons and service tickets are off at first (there are many). A band is an activity cluster (the Activity clusters page) on each " +
    "of its hosts' rows. The time window in the header, when set, is where the chart starts."));
  return out;
}

function powershell() {
  const out = [el("h2", {}, "PowerShell console history (PSReadLine)")];
  out.push(table(withHost(h => h.powershell), [...hostCol(), col("user", "User"), col("line", "#"),
    col("command", "Command", {cls: "brk mono wide"}),
    col("notes", "Note", {render: r => r.notes.length ? r.notes.map(n => badge(n, n === "history tampering" ? "bad" : "warn")) : dash(), text: r => r.notes.join(" ")}),
    col("host", "Host")],
    {toggles: [{label: "Only commands with a note", keep: r => r.notes.length > 0, default: false}]}));
  out.push(srcNote("Each user's ConsoleHost_history.txt in the order PowerShell wrote it (oldest first). The file has no times; the file's own modified time is the last command. " +
    "Notes mark shapes worth a second look -- history settings, encoded commands, downloads, Invoke-Expression, execution policy, log clearing, Defender settings, remoting."));
  for (const h of hosts()) if (!h.powershell.length) out.push(el("p", {class: "muted"}, `${h.name}: no PowerShell history records.`));
  return out;
}

function ssh() {
  const out = [el("h2", {}, "SSH (OpenSSH client and server files in user profiles)")];
  const s = withHost(h => h.ssh.known_hosts), a = withHost(h => h.ssh.authorized_keys), c = withHost(h => h.ssh.config);
  if (!s.length && !a.length && !c.length) { out.push(el("p", {class: "muted"}, "No .ssh known_hosts, authorized_keys or config files.")); return out; }
  out.push(el("h3", {}, "known_hosts (hosts this user connected to)"), table(s, [...hostCol(), col("user", "User"),
    col("host", "Host", {cls: "mono brk", render: r => r.hashed ? el("span", {class: "muted", title: r.host}, "(hashed host name)") : val(r.host)}),
    col("key_type", "Key type"), col("marker", "Marker")]));
  out.push(el("h3", {}, "authorized_keys (keys that can log on as this user)"), table(a, [...hostCol(), col("user", "User"),
    col("key_type", "Key type"), col("comment", "Comment"), col("options", "Options", {cls: "brk mono"}), col("key", "Key (start)", {cls: "mono brk"})]));
  out.push(el("h3", {}, "config"), table(c, [...hostCol(), col("user", "User"), col("type", "Block"), col("pattern", "Pattern"),
    col("settings", "Settings", {cls: "mono"})]));
  return out;
}

function shimcache() {
  const out = [el("h2", {}, "Shimcache (AppCompatCache)")];
  for (const h of hosts()) if (h.shimcache.key_time) out.push(el("p", {class: "src"}, `${h.name}: AppCompatCache value last written ${t(h.shimcache.key_time)}.`));
  const rows = withHost(h => h.shimcache.entries);
  const flag = r => r.executed === true ? badge("Yes", "warn") : r.executed === false ? "No" : r.flag == null ? dash() : el("span", {class: "muted", title: "older output: last 4 bytes of Data, not 0 or 1"}, String(r.flag));
  const MACHINES = {"0x14C": "x86", "0x8664": "x64", "0xAA64": "ARM64", "0x1C4": "ARM"};
  out.push(table(rows, [...hostCol(), col("position", "#"),
    col("path", "Path", {cls: "brk mono", render: r => el("span", {title: r.package || null}, r.path, r.packaged ? el("span", {class: "chip"}, "packaged app" + (r.arch ? " · " + r.arch : "")) : null)}),
    tcol("last_modified", "File last modified"), col("executed", "Executed tag", {render: flag, sort: r => String(r.executed)}),
    col("machine_type", "Machine", {render: r => r.machine_type ? (MACHINES[r.machine_type] || r.machine_type) : dash()}), fsCol()],
    {sort: "position", toggles: [{label: "Hide Windows\\ paths", keep: r => !r.windows, default: false},
                                 {label: "Hide packaged apps", keep: r => !r.packaged, default: false}, fsToggle]}));
  out.push(el("p", {class: "src"}, "Position 0 is the most recent entry. Shimcache shows Windows saw the file, not that it ran; the time is the file's own " +
    "modified time, not an execution time. Executed tag: a tag 0x100 record in the entry's Data (Windows 10/11, as AppCompatCacheParser 2026.10 reads it); " +
    "databases built from older output show the last 4 bytes of Data instead, only when they read 0 or 1."), ...fsNote());
  return out;
}

const SRUM_WRITABLE = /\\(users|programdata|perflogs|\$recycle\.bin)\\|\\windows\\temp\\/i;
const SHELLBAG_DISK = {yes: "on disk", deleted: "deleted entry", no: "not in $MFT"};
function shellbags() {
  const out = [el("h2", {}, "ShellBags (folders opened in Explorer)")];
  const rows = withHost(h => h.shellbags);
  out.push(table(rows, [...hostCol(), col("user", "User"), col("path", "Folder", {cls: "brk mono wide"}), col("kind", "Item"),
    col("disk", "On disk ($MFT)", {cls: "nw", text: r => SHELLBAG_DISK[r.disk] || "", render: r => !r.disk ? el("span", {class: "muted"}, "—") :
      r.disk === "yes" ? el("span", {}, SHELLBAG_DISK.yes) : badge(SHELLBAG_DISK[r.disk] + (r.new_folder ? " (New folder)" : ""), r.new_folder ? "" : "warn")}),
    tcol("last_interacted", "Last interacted"), tcol("created", "Folder created"), tcol("modified", "Folder modified"),
    tcol("accessed", "Folder accessed"), col("hive", "Hive"), tcol("key_time", "Key last written")],
    {sort: "last_interacted", asc: false, toggles: [{label: "Only network and non-C: drive folders", keep: r => r.remote, default: false},
      {label: "Only folders no longer on disk", keep: r => r.disk === "no" || r.disk === "deleted", default: false}]}));
  out.push(el("p", {class: "src"}, "Last interacted is the BagMRU key's last write, which dates only the most recently used entry under it (MRU position 0). " +
    "Folder created/modified/accessed are the times stored in the shell item when it was written (UTC), not the folder's current times. " +
    "A ShellBag can outlive the folder it names: On disk looks the Windows volume's folders up in its $MFT -- not in the $MFT means " +
    "the folder is gone and its record reused (or it was on other media given the same letter), a deleted entry that it was deleted. " +
    "A missing \"New folder\" was usually just renamed."));
  return out;
}

function detections() {
  const out = [el("h2", {}, "Alerts")];
  // This case's IOC list first: what the analyst asked to look for, found in the records (Keyword hits' data)
  const iocRows = hosts().flatMap(h => (iocHits(h) || {found: []}).found);
  for (const h of hosts()) {
    const ioc = iocHits(h);
    if (ioc && ioc.found.length) out.push(el("div", {class: "problem"}, `${h.name}: ${ioc.found.length} of this case's ${ioc.terms} IOC(s) ` +
      `found: ${ioc.found.slice(0, 8).map(r => r.term).join(", ")}${ioc.found.length > 8 ? ", ..." : ""}.`));
  }
  if (iocRows.length) {
    out.push(el("h3", {}, "This case's IOCs"), table(iocRows, [...hostCol(), col("term", "IOC", {cls: "mono brk"}),
      col("records", "Records"),
      col("types", "Record types", {cls: "brk", render: r => r.types.slice(0, 4).map(([k, n]) => `${k} ${n}`).join(", ") + (r.types.length > 4 ? ", ..." : ""),
        text: r => r.types.map(([k]) => k).join(" ")}),
      tcol("first", "First"), tcol("last", "Last"),
      col("samples", "Newest records", {cls: "wide", render: kwSamples, sort: r => r.last,
        text: r => r.samples.map(x => `${x.type} ${x.context || x.message || ""}`).join(" ")})]));
    out.push(srcNote("The case's IOC list (saved on the case server's Keyword lists page), searched for in every record when the summary " +
      "was built, as the Keyword & IOC hits page: a case-insensitive substring of a record's message, path and data, file listings left out. " +
      "Click a record's time for the record."));
  }
  const lvl = r => badge(r.level || "?", LEVEL_KIND[r.level] || "none");
  const eng = r => ENGINE[r.engine] || r.engine;
  for (const h of hosts()) {
    const d = h.detections;
    if (!d.rules.length && !(d.mpdetection || []).length && !(h.mpdetection_logs || []).length && !(iocHits(h) || {found: []}).found.length)
      out.push(el("p", {class: "muted"}, `${h.name}: no Hayabusa, THOR or Defender detection-log records, and no case IOC found.`));
  }
  const evt = col("channel", "Event", {render: r => el("span", {}, val(r.event_id), el("div", {class: "muted"}, (r.channel || "").replace(/^Microsoft-Windows-/, ""))), sort: r => r.channel});
  // Each rule's newest alerts, whole (summaries written before it have none); kept off the rows, so a row's
  // flag ID (a hash of the row) stays what it was.
  const kept = new WeakMap();
  const rules = hosts().flatMap(h => h.detections.rules.map(({samples, ...x}) => { const r = {host: h.name, ...x}; kept.set(r, samples || []); return r; }));
  const alertList = r => {
    const s = kept.get(r) || [], n = r.count.toLocaleString("en-US");
    if (!s.length) return el("span", {}, n);
    const list = el("div", {class: "alertlist"});
    // Filled when opened: up to 25 records per rule.
    const d = el("details", {ontoggle: () => {
      if (!d.open || list.childElementCount) return;
      list.append(...s.map(a => el("button", {type: "button", class: "alertrow", title: "Show the alert's record",
        onclick: () => showRecord(`${r.rule} -- ${t(a.time)}`, a, alertLinks(r.host, a))}, el("span", {class: "nw"}, t(a.time)), " ", el("span", {class: "muted"}, alertSummary(a)))));
    }}, el("summary", {}, n, el("span", {class: "muted"}, s.length < r.count ? ` (newest ${s.length})` : "")), list);
    return d;
  };
  // The rule file's own words; false positives, references and provenance on a click.
  const link = (url, text) => url && url.startsWith("https://") ? el("a", {href: url, target: "_blank", rel: "noopener noreferrer"}, text) : text;
  const about = r => {
    const a = r.about;
    if (!a) return dash();
    const who = [a.author, a.status, a.date && `created ${a.date}`, a.modified && `modified ${a.modified}`].filter(x => x).join(", ");
    const notes = a.falsepositives.length || a.references.length || a.file;
    return el("div", {},
      a.description ? el("div", {}, a.description) : null,
      notes ? el("details", {}, el("summary", {class: "muted"}, "Notes"),
        ...a.falsepositives.map(f => el("div", {class: "muted"}, `False positive: ${f}`)),
        ...a.references.map(u => el("div", {class: "muted brk"}, link(u, u))),
        who ? el("div", {class: "muted"}, who) : null,
        a.file ? el("div", {class: "muted brk mono"}, link(a.url, a.file), a.rules ? ` (${a.rules})` : "") : null) : null);
  };
  const aboutText = r => r.about ? [r.about.description || "", ...r.about.falsepositives].join(" ") : "";
  if (rules.length) {
  out.push(el("h3", {}, "Detections by rule"), table(rules, [...hostCol(), col("level", "Level", {render: lvl, sort: r => ({critical: 0, high: 1, medium: 2, low: 3, informational: 4})[r.level] ?? 9}),
    col("rule", "Rule", {cls: "brk", render: r => el("span", {title: r.reference || null}, r.rule)}),
    col("count", "Alerts", {render: alertList}), evt,
    tcol("first", "First"), tcol("last", "Last"),
    col("about", "What it is / what to look at", {cls: "wide", render: about, text: aboutText, sort: r => r.about ? 1 : 0}),
    col("tags", "MITRE / tags"), col("engine", "Engine", {render: eng})],
    {sort: "level", toggles: [{label: "Hide low and informational", keep: r => !["low", "informational"].includes(r.level)}]}));
  const keptLimit = (hosts().find(h => h.detections.rule_alert_limit) || {detections: {}}).detections;
  if (keptLimit.rule_alert_limit) out.push(srcNote(`Alerts: open a count for the rule's newest ${keptLimit.rule_alert_limit} alerts ` +
    `(at most ${keptLimit.rule_alert_host_limit.toLocaleString("en-US")} per host, the most severe rules first); click one for its whole record.`));
  // Identical alerts (same rule, event and details) collapse to one row; its alerts are kept off the row (as the
  // rules' samples are), so a row's flag ID stays what it was.
  const groups = new Map(), occurrences = new WeakMap();
  for (const a of withHost(h => h.detections.alerts)) {
    const k = [a.host, a.engine, a.rule, a.channel, a.event_id, a.details].join("\u0001");
    let g = groups.get(k);
    if (!g) { const {doc_id, ...row} = a; g = {...row, count: 1, first: a.time, last: a.time}; groups.set(k, g); occurrences.set(g, []); }
    else { g.count++; if (a.time && (!g.first || a.time < g.first)) g.first = a.time; if (a.time && (!g.last || a.time > g.last)) g.last = a.time; }
    occurrences.get(g).push(a);
  }
  // An alert's whole record: the rule's sample of it when the summary kept one, else the case server's, else the row
  const sampleOf = new Map();
  for (const r of rules) for (const x of kept.get(r) || []) if (x.doc_id) sampleOf.set(x.doc_id, x);
  const openAlert = async a => {
    const title = `${a.rule} -- ${t(a.time)}`, kept_ = a.doc_id && sampleOf.get(a.doc_id);
    if (kept_) return showRecord(title, kept_, alertLinks(a.host, kept_));
    let note = null;
    if (PIVOT_SERVED && a.doc_id) {
      try { return showRecord(title, await askJson(`/record?doc_id=${encodeURIComponent(a.doc_id)}`), alertLinks(a.host, a)); }
      catch (e) { note = el("div", {class: "warn"}, `The case server didn't return the record (${e.message}): what the summary kept is below.`); }
    }
    const {host, ...row} = a;
    showRecord(title, row, [note, ...alertLinks(a.host, a)].filter(Boolean));
  };
  const occurrenceList = g => {
    const s = occurrences.get(g) || [], n = String(g.count);
    const list = el("div", {class: "alertlist"});
    const d = el("details", {ontoggle: () => {
      if (!d.open || list.childElementCount) return;
      list.append(...s.map(a => el("button", {type: "button", class: "alertrow", title: "Show the alert's record",
        onclick: () => openAlert(a)}, el("span", {class: "nw"}, t(a.time)), " ", el("span", {class: "muted"}, a.computer || ""))));
    }}, el("summary", {}, n, g.count > 1 ? el("span", {class: "muted nw"}, ` from ${t(g.first)}`) : null), list);
    return d;
  };
  const described = new Map(rules.filter(r => r.about && r.about.description).map(r => [[r.host, r.engine, r.rule].join("\u0001"), r.about.description]));
  out.push(el("h3", {}, "Critical and high alerts"), table([...groups.values()], [...hostCol(), tcol("last", "Last"),
    col("level", "Level", {render: lvl, sort: r => r.level}),
    col("rule", "Rule", {cls: "brk", render: r => el("span", {title: described.get([r.host, r.engine, r.rule].join("\u0001")) || null}, r.rule)}), evt,
    col("details", "Details", {cls: "brk mono"}), col("count", "Times", {render: occurrenceList}),
    col("engine", "Engine", {render: eng})], {sort: "last", asc: false}));
  for (const h of hosts()) for (const [engine, n] of Object.entries(h.detections.listed_total))
    if (n > h.detections.listed_limit) out.push(el("p", {class: "src"}, `${h.name}: the newest ${h.detections.listed_limit} of ${n.toLocaleString("en-US")} critical/high ${ENGINE[engine] || engine} alerts are listed; all are counted by rule above.`));
  }
  const mpd = withHost(h => h.detections.mpdetection || []), mpLogs = withHost(h => h.mpdetection_logs || []);
  if (mpd.length || mpLogs.length) out.push(el("h3", {}, "Microsoft Defender detection log (MPDetection)"));
  for (const h of hosts()) {
    const logs = h.mpdetection_logs || [], n = (h.detections.mpdetection || []).length;
    if (!logs.length) continue;
    const read = logs.filter(l => l.read);
    out.push(el("p", {}, `${h.name}: ${nOf(logs.length, "MPDetection log")}` +
      (read.length ? `, ${read.length === logs.length ? "all" : read.length} read: ${n ? nOf(n, "detection") : "no detections"}.`
                   : ": the host was processed before theramin recorded the logs it read (process it again).")));
  }
  if (mpd.length) {
    const openMpd = r => {
      const {host, data, ...row} = r;
      showRecord(`${r.threat} -- ${t(r.time)}`, {...row, data}, r.doc_id && PIVOTS ? [el("div", {}, recordLink(r.doc_id, "The record on the server (JSON) \u2197"))] : []);
    };
    out.push(table(mpd, [...hostCol(),
      col("time", "Time", {cls: "nw", render: r => el("button", {type: "button", class: "alertrow", title: "Show the record", onclick: () => openMpd(r)}, t(r.time))}),
      col("threat", "Threat", {cls: "brk", render: r => badge(r.threat || "?", "bad"), text: r => r.threat || ""}),
      col("resource_type", "In"), col("resource", "Resource", {cls: "brk mono wide"}),
      col("process_start", "Process started", {cls: "nw", render: r => r.process_start ? val(t(r.process_start)) : dash()}),
      col("log_file", "Log file", {cls: "brk muted"})], {sort: "time", asc: false}));
    out.push(srcNote("Microsoft Defender's own detection logs (ProgramData\\Microsoft\\Windows Defender\\Support\\MPDetection-*.log): " +
      "each DETECTION line, a threat and one resource it was found in (a file, a process, a registry key, a scheduled task). " +
      "Defender writes them apart from the event logs, so they keep its detections when the Defender event log was cleared or " +
      "rolled over. A process's start is its ProcessStart value (a FILETIME). The logs' service and signature-version lines aren't kept."));
  }
  if (mpLogs.length) {
    // each log as the evidence zip holds it: opened on the case server, else the zip beside this page
    const logHref = r => !r.zip ? null : PIVOT_SERVED ? `${location.origin + servedBase()}/jsonl?${new URLSearchParams({zip: r.zip, member: r.member})}`
      : PIVOTS ? `${pivotBase()}/jsonl?${new URLSearchParams({zip: r.zip, member: r.member})}` : caseFileHref(r.zip, "zip");
    out.push(table(mpLogs, [...hostCol(),
      col("log_file", "Log file", {cls: "brk", render: r => { const href = logHref(r);
        return href ? el("a", {href, target: PIVOT_SERVED ? null : "_blank", rel: "noopener"}, r.log_file) : r.log_file; }}),
      col("detections", "Detections", {render: r => !r.read ? el("span", {class: "muted"}, "not recorded") : r.detections ? badge(String(r.detections), "bad") : "0",
        sort: r => r.read ? r.detections : -1}),
      col("entries", "Entries", {render: r => r.read ? String(r.entries) : dash()}),
      tcol("first_entry", "First entry"), tcol("last_entry", "Last entry"),
      col("size", "Size", {render: r => r.size != null ? `${r.size.toLocaleString("en-US")} B` : dash(), sort: r => r.size || 0}),
      col("zip", "In", {cls: "brk muted", render: r => r.zip ? r.zip.split("/").pop() : "not in an evidence zip"})], {sort: "log_file"}));
    out.push(srcNote("Every MPDetection log the host's evidence zip holds (its manifest), each opened from the zip on the case " +
      "server; detections and entries are what the parser read in it. Besides DETECTION lines a log holds Defender's service " +
      "starts and stops and its signature versions."));
  }
  out.push(el("p", {class: "src"}, "Hayabusa's alerts are Sigma rule matches on the event logs; THOR's are its own scan's findings. " +
    "Leads, not verdicts. A Hayabusa rule's description, false positives and references are read from its rule file by " +
    "rule ID when the page is built (Hayabusa's rules folder): the rules installed then, which may be newer than the run " +
    "that raised the alert."));
  return out;
}

function secret(v) {
  if (v == null || v === "") return dash();
  return el("span", {class: "secret"}, state.reveal ? String(v) : "\u2022".repeat(Math.min(12, String(v).length)) + (String(v).length > 12 ? "\u2026" : ""));
}

// The archived event logs (Archive-<log>-<date>.evtx) a run left out (theramin without --evtx-archives), with the
// commands that process each host again with them: evtx_archives_section (overview.py).
function evtxArchivesCard() {
  const withArch = hosts().filter(h => h.evtx_archives && (h.evtx_archives.files || []).length);
  if (!withArch.length) return null;
  const files = withHost(h => (h.evtx_archives && h.evtx_archives.files) || []);
  const total = withArch.reduce((a, h) => a + (h.evtx_archives.bytes || 0), 0);
  const href = r => !r.zip ? null : PIVOT_SERVED ? `${location.origin + servedBase()}/download?${new URLSearchParams({zip: r.zip, member: r.member})}`
    : PIVOTS ? `${pivotBase()}/download?${new URLSearchParams({zip: r.zip, member: r.member})}` : caseFileHref(r.zip, "zip");
  const commands = withArch.map(h => h.evtx_archives.command).join("\n");
  const copy = el("button", {type: "button", onclick: e => copyText(commands, e.currentTarget)}, withArch.length > 1 ? "Copy the commands" : "Copy the command");
  return el("div", {class: "card"},
    el("h3", {}, `Archived event logs not parsed · ${nOf(files.length, "file")}, ${bytes(total)}`),
    el("p", {}, `${withArch.length > 1 ? "These hosts'" : "This host's"} event logs were set to archive when full: Windows kept the older events in Archive-<log>-<date>.evtx ` +
      "files beside the live log. They weren't parsed (theramin leaves them out unless asked), so their events aren't in search, " +
      "the pages or the alerts. Each is kept in the host's evidence zip."),
    table(files, [...hostCol(),
      col("name", "File", {cls: "brk mono", render: r => { const u = href(r);
        return u ? el("a", {href: u, target: PIVOT_SERVED ? null : "_blank", rel: "noopener"}, r.name) : r.name; }}),
      col("channel", "Log"), tcol("archived", "Archived (its newest event)"), bcol("size", "Size"),
      col("zip", "In", {cls: "brk muted", render: r => r.zip ? r.zip.split("/").pop() : "not in an evidence zip"})], {sort: "archived", asc: false}),
    el("p", {}, `To parse them, process ${withArch.length > 1 ? "each host" : "the host"} again with --evtx-archives. ` +
      "This replaces the host's folder (--overwrite) and runs every parser again, so it takes as long as the first run and longer for the archives:"),
    el("pre", {class: "details mono"}, commands), copy,
    srcNote("From WindowsEventLogs/evtx_archives_<HOST>.json, written by the run that left them out. The source is the one that run " +
      "read: give its path on this machine if it has moved. A run with a BitLocker recovery key needs it again in place of KEY."));
}

function eventlog() {
  const out = [el("h2", {}, "Event log overview")];
  const arch = evtxArchivesCard();
  if (arch) out.push(arch);
  const st = hosts().map(h => h.event_log.stats);
  const sum = k => st.reduce((a, s) => a + s[k], 0);
  out.push(el("div", {class: "card grid"}, stat("Event types", sum("types").toLocaleString("en-US")),
    stat("Described by the reference", sum("described").toLocaleString("en-US")),
    stat("Records described", `${sum("records_described").toLocaleString("en-US")} of ${sum("records").toLocaleString("en-US")}`),
    stat("Appendix L types", sum("appendix_l")), stat("High criticality types", sum("high"))));
  const crit = r => r.criticality ? badge(r.criticality, r.criticality === "High" ? "bad" : r.criticality === "Medium" ? "warn" : "none") : dash();
  // Notes and rule lists are long: one line per row, the rest on a click.
  const about = r => r.described ? el("div", {},
    ...r.descriptions.map(d => el("div", {}, d)),
    r.notes.length || r.fields ? el("details", {}, el("summary", {class: "muted"}, "Notes"),
      ...r.notes.map(n => el("div", {class: "muted"}, n)),
      r.fields ? el("div", {class: "muted"}, `Fields: ${r.fields}`) : null) : null) : dash();
  const sigma = r => r.sigma && r.sigma.length ? el("details", {},
    el("summary", {class: "muted nw"}, `${r.sigma.length} rule${r.sigma.length === 1 ? "" : "s"}`),
    ...r.sigma.map(s => el("div", {},
      s.url ? el("a", {href: s.url, target: "_blank", rel: "noopener noreferrer"}, s.title) : s.title,
      s.level ? el("span", {class: "muted"}, ` (${s.level})`) : null))) : dash();
  out.push(table(withHost(h => h.event_log.types), [...hostCol(), col("channel", "Channel", {cls: "brk"}), col("event_id", "Event ID"),
    col("provider", "Provider", {cls: "brk muted"}), col("name", "Name"), col("criticality", "Criticality", {render: crit, sort: r => _CRIT[r.criticality] || 0}),
    col("appendix_l", "App. L", {render: r => r.appendix_l ? badge("Appendix L", "warn") : dash(), text: r => r.appendix_l ? "Appendix L" : ""}),
    col("count", "Count"), tcol("first", "First"), tcol("last", "Last"),
    col("descriptions", "What it is / what to look at", {cls: "wide", render: about, text: r => [...(r.descriptions || []), ...(r.notes || []), r.fields || ""].join(" ")}),
    col("sigma", "Sigma rules (site)", {render: sigma, text: r => (r.sigma || []).map(s => s.title).join(" "), sort: r => (r.sigma || []).length})],
    {sort: "count", asc: false, toggles: [{label: "Only types the reference describes", keep: r => r.described},
      {label: "Only Appendix L", keep: r => r.appendix_l, default: false},
      {label: "Only High / Medium criticality", keep: r => r.criticality === "High" || r.criticality === "Medium", default: false}]}));
  const src = CASE.hosts.map(h => h.event_log.source).find(s => s);
  out.push(srcNote("Every event type (channel, provider, event ID) in the event logs, with what the dfir-scripts.github.io event pages say about it: " +
    "the security event-ID page (category, criticality, Microsoft's Appendix L \"Events to Monitor\"), the topic pages (RDP, scheduled tasks, Defender, PowerShell, SMB, BITS, WMI, firewall, System) and Sysmon. " +
    "Matched by channel and ID, and by provider where the site's event is only one provider's (System and Application IDs repeat across providers). " +
    "Undescribed types are hidden by default; most are diagnostics. The Sigma rules are the ones the site links to the event type -- what could match it, not what did (see Detections)." +
    (src ? ` Reference: ${src.repo} @ ${String(src.commit).slice(0, 7)} (${src.commit_date}).` : " The reference file wasn't found, so nothing is described.")));
  return out;
}

const _CRIT = {High: 3, Medium: 2, Low: 1};

function regref() {
  const out = [el("h2", {}, "Registry reference")];
  const hs = hosts(), sum = k => hs.reduce((a, h) => a + h.registry_ref[k], 0);
  out.push(el("div", {class: "grid"}, stat("Registry records", sum("registry_records").toLocaleString("en-US")),
    stat("Tagged with an entry", sum("tagged").toLocaleString("en-US")),
    stat("Entries matched", new Set(hs.flatMap(h => h.registry_ref.entries.map(e => e.name))).size)));
  const about = r => r.description || r.forensic_value || r.keys.length ? el("div", {},
    r.description ? el("div", {}, r.description) : null,
    el("details", {}, el("summary", {class: "muted"}, "Forensic value and keys"),
      r.forensic_value ? el("div", {class: "muted"}, r.forensic_value) : null,
      r.hives.length ? el("div", {class: "muted"}, `Hives: ${r.hives.join(", ")}`) : null,
      ...r.keys.map(k => el("div", {class: "muted mono brk"}, k)))) : dash();
  const sigma = r => r.sigma.length ? el("details", {},
    el("summary", {class: "muted nw"}, `${r.sigma.length} rule${r.sigma.length === 1 ? "" : "s"}`),
    ...r.sigma.map(s => el("div", {},
      s.url ? el("a", {href: s.url, target: "_blank", rel: "noopener noreferrer"}, s.title) : s.title,
      s.level ? el("span", {class: "muted"}, ` (${s.level})`) : null))) : dash();
  out.push(table(withHost(h => h.registry_ref.entries), [...hostCol(), col("name", "Entry"), col("category", "Category"),
    col("count", "Records"), col("types", "Artifact types", {cls: "brk mono muted", render: r => r.types.join(", ")}), tcol("first", "First"), tcol("last", "Last"),
    col("description", "What it is", {cls: "wide", render: about, text: r => [r.description || "", r.forensic_value || "", ...r.hives, ...r.keys].join(" ")}),
    col("sigma", "Sigma rules (site)", {render: sigma, text: r => r.sigma.map(s => s.title).join(" "), sort: r => r.sigma.length})],
    {sort: "count", asc: false}));
  const page = hs.map(h => h.registry_ref.page).find(p => p);
  out.push(el("p", {class: "src"}, "Registry records (those with a key path) tagged with the entry of the dfir-scripts.github.io registry schema whose key is the record's own key, " +
    "in the hive the record came from (a * in the schema stands for one key name). An entry's description is the site's; " +
    "First and Last span the records' own times (most are their key's last write). The Sigma rules are the ones the site links to the entry -- what could match it, not what did (see Detections). " +
    (hs.some(h => h.registry_ref.reference) ? "" : "The registry schema file wasn't found, so entries have no description. "),
    page ? el("a", {href: page, target: "_blank", rel: "noopener noreferrer"}, "Registry reference page") : null, "."));
  return out;
}

function symbols() {
  const out = [el("h2", {}, "Symbols reference (MemProcFS, Volatility 3)")];
  const mp = CASE.memprocfs || {}, hs = hosts();
  const rows = withHost(h => (h.symbols || {}).pdbs || []);
  const yn = v => v == null ? dash() : (v ? "yes" : el("span", {class: "muted"}, "no"));
  const vol = mp.volatility3 || "/usr/local/src/volatility3";
  const parent = p => p.slice(0, p.lastIndexOf("/"));
  // Run where the downloaded file is (under its own name): pdbconv.py writes Volatility 3's file there, then it's copied in.
  const convert = r => {
    const name = r.volatility_dest.slice(r.volatility_dest.lastIndexOf("/") + 1);
    return `PYTHONPATH=${vol} python3 -m volatility3.framework.symbols.windows.pdbconv -f ${r.pdb} -o ${name}\n` +
      `sudo mkdir -p ${parent(r.volatility_dest)} && sudo cp ${name} ${r.volatility_dest}`;
  };
  out.push(el("div", {class: "grid"}, stat("PDBs", rows.length),
    stat("In MemProcFS's Symbols", mp.dir ? rows.filter(r => r.cached).length : "—"),
    stat("In Volatility 3's symbols", mp.volatility3 ? rows.filter(r => r.in_volatility).length : "—"),
    stat("Offline offsets in MemProcFS's info.db", mp.infodb ? rows.filter(r => r.infodb).length : "—")));
  for (const h of hs) {
    const s = h.symbols || {};
    if (!s.disk_records && !s.memory && !h.memory_only)
      out.push(el("p", {class: "muted"}, `${h.name}: no pdb_symbol records (th_pdb_symbols_parser.py reads them from the image's Windows folder).`));
  }
  const uses = r => el("div", {class: "brk"},
    el("div", {}, el("span", {class: "muted"}, "MemProcFS uses it for: "), r.memprocfs_use || "—"),
    el("div", {}, el("span", {class: "muted"}, "Volatility 3: "), r.volatility_use || "—"));
  const inPlace = v => v == null ? "—" : (v ? "yes" : "no");
  const label = text => el("div", {class: "muted"}, text);
  const where = r => el("div", {},
    label("Download link"), el("div", {class: "mono brk"}, el("a", {href: r.url, target: "_blank", rel: "noopener noreferrer"}, r.url)),
    label(`MemProcFS: copy to (in place: ${inPlace(r.cached)} · info.db: ${inPlace(r.infodb)})`), el("div", {class: "mono brk"}, r.memprocfs_dest),
    label(`Volatility 3: convert to (in place: ${inPlace(r.in_volatility)})`), el("div", {class: "mono brk"}, r.volatility_dest),
    el("details", {}, el("summary", {class: "muted"}, "Volatility 3 convert command"), el("pre", {class: "script"}, convert(r))));
  out.push(table(rows, [...hostCol(),
    col("pdb", "PDB", {render: r => el("div", {}, el("div", {class: "mono"}, r.pdb), el("div", {class: "mono muted brk"}, r.pdb_id),
      el("div", {class: "muted"}, `from ${r.sources.join(" and ")}: `, el("span", {class: "mono"}, r.binaries.join(", "))), uses(r)),
      text: r => [r.pdb, r.pdb_id, ...r.sources, ...r.binaries, r.memprocfs_use || "", r.volatility_use || ""].join(" ")}),
    col("url", "Download, then copy to", {cls: "wide", render: where, text: r => [r.url, r.memprocfs_dest, r.volatility_dest].join(" ")})],
    {sort: null, toggles: [{label: "Only files not in place yet", keep: r => !(r.cached && r.in_volatility), default: false}]}));
  out.push(el("h3", {}, "Downloading on another system"), el("ol", {},
    el("li", {}, "On a system with internet access, open each Download link (or ", el("code", {}, "curl -fLO <link>"),
      "). The file keeps its own name, e.g. ntkrnlmp.pdb. Bring the files to this machine with the table (the ID tells two files of the same name apart)."),
    el("li", {}, "MemProcFS uses the .pdb as it is: copy it to its \"MemProcFS: copy to\" path, creating the folders (",
      el("code", {}, "sudo mkdir -p <folder> && sudo cp ntkrnlmp.pdb <path>"), "). That's the Symbols folder beside the memprocfs program. " +
      "Run MemProcFS with ", el("code", {}, "-disable-symbolserver"), " so it doesn't try the internet; with ", el("code", {}, "-v"),
      " it prints the link and folder of any PDB it still needs. If the user MemProcFS runs as can't write to Symbols, it looks in /tmp instead."),
    el("li", {}, "Volatility 3 can't read a .pdb: convert it with Volatility 3's own pdbconv.py into its \"Volatility 3: convert to\" path. " +
      "In the folder holding the downloaded file, run the row's Convert command (it works offline). Then run vol.py with ",
      el("code", {}, "--offline"), "; it indexes new symbol files at every start."),
    el("li", {}, "Without the PDB, MemProcFS falls back to the offsets in its info.db (\"Partial offline fallback symbols in use\"): " +
      "\"info.db: yes\" means that fallback covers that file. Volatility 3 has no fallback: without the kernel's file, its Windows plugins don't run."),
    el("li", {}, "Both folders survive theramin's install-forensic-tools.sh: it keeps MemProcFS's Symbols when it reinstalls MemProcFS, and " +
      "Volatility 3's symbols/windows is git-ignored, so git pull leaves it alone.")));
  out.push(srcNote("PDB IDs \"From disk\" are read from the image's own binaries (th_pdb_symbols_parser.py: the kernel, ntdll and its WoW64 copy, tcpip.sys, " +
    "dnsrslvr.dll, services.exe, win32k.sys, cryptdll.dll). They match a memory image of the same machine only when Windows wasn't updated between the boot " +
    "the memory came from and the disk image. \"From memory\" IDs are the modules MemProcFS found in the memory image itself, so they're exact. " +
    "The paths and file names follow MemProcFS 5.19's source (vmm/pdb.c: <pdb>/<GUID><age>/<pdb>) and Volatility 3's (pdbutil.py: windows/<pdb>/<GUID>-<age>.json.xz). " +
    (mp.dir || mp.volatility3 ? `"In place" describes ${[mp.dir, mp.volatility3].filter(Boolean).join(" and ")} on the machine that built this page. ` : "") +
    (mp.dir ? "" : "MemProcFS wasn't found on the machine that built this page (/usr/local/src/MemProcFS, or the folder THERAMIN_MEMPROCFS names). ") +
    (mp.volatility3 ? "" : "Volatility 3 wasn't found there (/usr/local/src/volatility3, or THERAMIN_VOLATILITY3).")));
  return out;
}

function highlights() {
  const out = [el("h2", {}, "Notable events")];
  const evtNo = r => el("span", {class: "muted"}, `${r.event_id}`);
  const svc = withHost(h => h.highlights.services);
  out.push(el("h3", {}, "Services installed (System 7045, Security 4697)"), table(svc, [...hostCol(), tcol("time", "Time"),
    col("name", "Service"), col("image", "Image path / command", {cls: "brk mono wide"}),
    col("notes", "Note", {render: r => r.notes.length ? r.notes.map(n => badge(n, "warn")) : dash(), text: r => r.notes.join(" ")}),
    col("start", "Start"), col("account", "Account"), col("by", "Installed by"), col("event_id", "Event", {render: evtNo})],
    {sort: "time", asc: false, toggles: [{label: "Only installs with a note", keep: r => r.notes.length > 0, default: false}]}));
  out.push(srcNote("Every service installation the System and Security logs recorded (4697 needs Security System Extension auditing). " +
    "Notes are facts about the command: an admin-share or UNC path, cmd or PowerShell, a script/DLL host, a Temp or user folder -- the shapes of PsExec, smbexec and Cobalt Strike service installs."));
  const clears = withHost(h => h.highlights.log_clears);
  out.push(el("h3", {}, "Event logs cleared (Security 1102, System 104)"), clears.length ? table(clears, [...hostCol(), tcol("time", "Time"),
    col("log", "Log"), col("by", "Cleared by"), col("backup", "Backup path", {cls: "brk"}), col("event_id", "Event", {render: evtNo})], {sort: "time", asc: false})
    : el("p", {class: "muted"}, "No log-clear events."));
  const def = withHost(h => h.highlights.defender);
  out.push(el("h3", {}, "Microsoft Defender"), table(def, [...hostCol(), tcol("time", "Time"),
    col("event", "Event", {render: r => el("span", {}, r.event, el("div", {class: "muted"}, String(r.event_id)))}),
    col("threat", "Threat", {render: r => r.threat ? el("span", {}, badge(r.threat, "bad"), r.severity ? el("div", {class: "muted"}, `${r.severity} \u00b7 ${r.category || ""}`) : null) : dash()}),
    col("path", "Path / change", {cls: "brk mono wide", render: r => val(r.path || r.change)}), col("process", "Process", {cls: "brk"}),
    col("user", "User"), col("action", "Action / result", {render: r => val([r.action, r.error].filter(x => x && x.trim()).join(" \u00b7 "))})],
    {sort: "time", asc: false, toggles: [{label: "Hide routine configuration changes (keep exclusions, Disable* = 1, tamper protection)", keep: r => r.notable},
      {label: "Only detections", keep: r => r.detection, default: false}]}));
  out.push(srcNote("Microsoft-Windows-Windows Defender/Operational: detections and actions (1006-1008, 1015, 1116-1119), protection turned off or failing (5001, 5008, 5010, 5012, 3002), " +
    "tamper protection (5013) and configuration changes (5007, old -> new value). Event names follow the dfir-scripts Defender reference."));
  const scripts = withHost(h => h.highlights.scripts);
  for (const h of hosts()) if (h.highlights.script_total > h.highlights.script_limit)
    out.push(srcNote(`${h.name}: the newest ${h.highlights.script_limit} of ${h.highlights.script_total} distinct scripts are listed.`));
  out.push(el("h3", {}, "PowerShell script blocks (4104)"), table(scripts, [...hostCol(), tcol("last", "Last run"),
    col("text", "Script", {cls: "brk mono wide", render: r => el("details", {}, el("summary", {}, r.text.slice(0, 160).replace(/\s+/g, " ")),
      el("pre", {class: "script"}, r.text), r.truncated ? el("div", {class: "muted"}, `first ${r.text.length.toLocaleString("en-US")} of ${r.length.toLocaleString("en-US")} characters`) : null)}),
    col("runs", "Runs"), col("warning", "Level", {render: r => r.warning ? badge("Warning", "warn") : "Verbose"}),
    col("users", "User"), col("paths", "Script file", {cls: "brk mono"}), tcol("first", "First run"),
    col("complete", "Parts", {render: r => r.complete ? "all" : badge("missing parts", "none")})],
    {sort: "last", asc: false, toggles: [{label: "Only Warning-level (logged by PowerShell's suspicious-content check)", keep: r => r.warning, default: false}]}));
  out.push(srcNote("Microsoft-Windows-PowerShell/Operational 4104, each script joined from its parts (ScriptBlockId, MessageNumber) and identical scripts merged. " +
    "Without script-block logging turned on, PowerShell still logs blocks matching its list of suspicious keywords, at Warning level -- that list also catches many of Microsoft's own module scripts."));
  return out;
}

function logons() {
  const out = [el("h2", {}, "Logons (Security log)")];
  const sys = {label: "Hide system, service and machine accounts", keep: r => !r.system};
  out.push(el("h3", {}, "Successful logons (4624) by account, type and source"), table(withHost(h => h.logons.logons), [...hostCol(),
    col("user", "Account", {render: r => el("span", {title: r.sid || null}, [r.domain, r.user].filter(Boolean).join("\\"))}),
    col("type_name", "Logon type", {render: r => `${r.type_name} (${r.logon_type})`}), col("ip", "Source address", {cls: "mono"}),
    col("workstation", "Workstation"), col("process", "Logon process"), col("package", "Auth package"),
    col("count", "Count"), tcol("first", "First"), tcol("last", "Last")],
    {sort: "last", asc: false, toggles: [sys, {label: "Only logons from another address", keep: r => r.remote, default: false}]}));
  const fails = withHost(h => h.logons.failures);
  out.push(el("h3", {}, "Failed logons (4625)"), fails.length ? table(fails, [...hostCol(),
    col("user", "Account", {render: r => [r.domain, r.user].filter(Boolean).join("\\")}), col("reason", "Reason", {render: r => r.reason ? badge(r.reason, "warn") : val(r.sub_status || r.status)}),
    col("type_name", "Logon type"), col("ip", "Source address", {cls: "mono"}), col("workstation", "Workstation"),
    col("process", "Process", {cls: "brk mono"}), col("count", "Count"), tcol("first", "First"), tcol("last", "Last")], {sort: "count", asc: false})
    : el("p", {class: "muted"}, "No failed logons in the Security log."));
  out.push(el("h3", {}, "Logons with explicit credentials (4648, runas and the like)"), table(withHost(h => h.logons.explicit), [...hostCol(),
    col("subject", "By"), col("target", "As"), col("server", "Target server"), col("process", "Process", {cls: "brk mono"}),
    col("ip", "Address", {cls: "mono"}), col("count", "Count"), tcol("first", "First"), tcol("last", "Last")],
    {sort: "last", asc: false, toggles: [{label: "Hide machine-account-only rows", keep: r => !r.system}]}));
  const acct = withHost(h => h.logons.account_events);
  out.push(el("h3", {}, "Account and group changes"), acct.length ? table(acct, [...hostCol(), tcol("time", "Time"),
    col("event", "Event", {render: r => el("span", {}, r.event, el("div", {class: "muted"}, String(r.event_id)))}),
    col("target", "Account / group"), col("member", "Member"), col("by", "Changed by")], {sort: "time", asc: false})
    : el("p", {class: "muted"}, "No account-management events (4720-4781) in the Security log."));
  out.push(srcNote("Logon types and 4625 status codes as Microsoft documents them for events 4624 and 4625. " +
    "Counts cover the whole Security log as collected; how far back it reaches depends on its size limit."));
  return out;
}

const SESSION_NOISE = new Set(["Security 4656", "Security 4658", "Security 4690", "Security 5379"]);
function duration(s) {
  if (s == null) return dash();
  const h = Math.floor(s / 3600), m = Math.floor(s % 3600 / 60);
  return h ? `${h} h ${m} min` : m ? `${m} min ${s % 60} s` : `${s} s`;
}
function sessionLink(host, key, label) {
  return el("button", {class: "hitlink", onclick: () => go({section: "sessions", session: {host, key}})}, label);
}
function sessions() {
  const out = [el("h2", {}, "Logon sessions")];
  const sel = state.session, h = sel && CASE.hosts.find(x => x.name === sel.host);
  if (h && h.sessions.events[sel.key]) return out.concat(sessionDetail(h, sel.key));
  const rows = withHost(h => h.sessions.sessions.map(s => ({...s, host: h.name})));
  for (const h of hosts()) if (h.sessions.error) out.push(el("div", {class: "problem"}, `${h.name}: logon sessions could not be read: ${h.sessions.error}`));
  if (!rows.length) {
    out.push(el("p", {class: "muted"}, "No logon sessions: they are built from the Security log's logons (4624), which this case doesn't have."));
    return out;
  }
  out.push(table(rows, [...hostCol(), col("key", "", {render: r => sessionLink(r.host, r.key, "Open"), sort: r => r.start}),
    tcol("start", "Logon"), tcol("end", "Logoff"), col("seconds", "Duration", {cls: "nw", render: r => duration(r.seconds)}),
    col("user", "Account", {render: r => el("span", {title: r.sid || null}, val(r.user || r.account || r.sid))}),
    col("type_name", "Logon type", {render: r => `${r.type_name} (${r.logon_type})`}),
    col("ip", "Source address", {cls: "mono"}), col("workstation", "Workstation"),
    col("admin", "Admin rights", {render: r => r.admin ? badge("admin", "warn") : dash()}),
    col("processes", "Processes"), col("events", "Linked events"), col("logon_ids", "Logon IDs", {cls: "mono"})],
    {sort: "start", asc: false, toggles: [{label: "Hide unlocks that ran no processes", keep: r => r.logon_type !== "7" || r.processes > 0},
      {label: "Only sessions that ran processes", keep: r => r.processes > 0, default: false}]}));
  if (state.prefill) {
    const evs = hosts().flatMap(h => h.sessions.sessions.flatMap(s => (h.sessions.events[s.key] || []).map(r => ({host: h.name, key: s.key, account: s.user, ...r}))));
    out.push(el("h3", {}, "Linked events matching the search"), table(evs, [...hostCol(),
      col("key", "", {render: r => sessionLink(r.host, r.key, "Session"), sort: r => r.time}), tcol("time", "Time"), col("account", "Account"),
      col("source", "Source", {cls: "nw"}), col("process", "Process", {cls: "brk mono"}), col("detail", "Detail", {cls: "brk mono wide"})],
      {sort: "time", asc: true}));
  }
  out.push(srcNote("A session is a 4624 logon of type 2, 7, 10, 11, 12 or 13, or a network (3), network-cleartext (8: IIS basic authentication, LDAP simple binds) or new-credentials (9) logon that ran processes " +
    "(how PsExec, WMI and other remote execution show up). The two logons Windows records for one administrator sign-in (elevated and filtered " +
    "token) are one row: linked by TargetLinkedLogonId on Windows 10/Server 2016 and later, or on older systems by the same account, type and " +
    "address in the same second. Admin rights: a 4672 or an elevated token in the session."));
  return out;
}
function sessionDetail(h, key) {
  const s = h.sessions.sessions.find(x => x.key === key);
  const out = [el("p", {}, el("button", {class: "hitlink", onclick: () => go({section: "sessions", session: null})}, "\u2190 All logon sessions")),
    el("h3", {}, `${s.user || s.sid} \u2014 ${s.type_name} logon, ${t(s.start)}` + (multi() ? ` on ${h.name}` : "")),
    kv([["Account", s.user], ["SID", s.sid], ["Logon type", `${s.type_name} (${s.logon_type})`], ["Source address", s.ip],
      ["Workstation", s.workstation], ["Logon process / package", [s.process, s.package].filter(Boolean).join(" / ") || null],
      ["Logon", t(s.start)], ["Logoff", t(s.end) || "not recorded"], ["Duration", duration(s.seconds)],
      ["Logon IDs", s.logon_ids.join(", ")], ["Admin rights", s.admin ? "yes" : "no"], ["Processes", s.processes], ["Linked events", s.events]])];
  const rows = h.sessions.events[key];
  out.push(table(rows, [tcol("time", "Time"), col("source", "Source", {cls: "nw"}), col("event", "Event"), col("kind", "Kind"),
    col("process", "Process", {cls: "brk mono"}), col("detail", "Detail", {cls: "brk mono wide"}), col("parent", "Parent", {cls: "brk mono"}),
    col("how", "Linked by", {cls: "nw"})],
    {sort: "time", asc: true, toggles: [{label: "Hide handle and credential-read events (4656, 4658, 4690, 5379)", keep: r => !SESSION_NOISE.has(r.source)},
      {label: "Only processes", keep: r => r.kind === "process", default: false}]}));
  if (s.shown < s.events) out.push(srcNote(`${s.events.toLocaleString("en-US")} linked events; the page keeps ${s.shown.toLocaleString("en-US")}, ` +
    "dropping handle and credential-read events first. DuckDB has all of them."));
  out.push(srcNote("Linked by logon ID: Security events whose subject or target logon is this session, and Sysmon process creations under it, " +
    "between the logon and its logoff (logon IDs restart at boot). Linked by process: other Sysmon events (files, network, DNS, registry) " +
    "from a process started in the session. Linked by user + time: browser history of the same user name while the session was open -- " +
    "the same account in another session at the same time would show here too."));
  return out;
}

function usb() {
  const out = [el("h2", {}, "USB and storage devices")];
  out.push(el("h3", {}, "Physical devices"), table(withHost(h => h.usb.devices), [...hostCol(),
    col("name", "Device", {cls: "brk", render: r => el("span", {}, val(r.name), r.device_class ? el("div", {class: "muted mono"}, r.device_class) : null)}),
    col("vid_pid", "VID / PID", {cls: "mono"}), col("serial", "Serial", {cls: "mono brk", render: r => val(r.serial)}),
    col("letters", "Drive"), tcol("first_install", "First installed"), tcol("last_arrival", "Last connected"), tcol("last_removal", "Last removed"),
    col("nodes", "Registry nodes")],
    {sort: "last_arrival", asc: false, toggles: [{label: "Only storage and portable devices", keep: r => r.storage},
      {label: "Hide hubs and internal IDE disks", keep: r => !r.hub && !r.ide}]}));
  out.push(srcNote("SYSTEM Enum\\USB, USBSTOR, SWD\\WPDBUSENUM and IDE nodes grouped by ContainerID (one physical device). " +
    "Times are the device's Properties 0064/0065/0066/0067 values (install, first install, last arrival, last removal). " +
    "A serial generated by Windows (its second character is &) means the device reported none."));
  out.push(el("h3", {}, "MountedDevices"), table(withHost(h => h.usb.mounts), [...hostCol(), col("mount", "Mount", {cls: "mono"}),
    col("bus", "Kind"), col("vendor", "Vendor"), col("product", "Product"), col("serial", "Serial", {cls: "mono brk"}),
    col("letters", "Same volume as"), tcol("volume_created", "Volume GUID created"), col("volume_node", "GUID node (MAC)", {cls: "mono"}),
    tcol("key_time", "Key last written")],
    {toggles: [{label: "Only removable (USBSTOR) volumes", keep: r => r.removable, default: false}]}));
  out.push(srcNote("SYSTEM\\MountedDevices keeps every volume Windows assigned a GUID or letter -- including devices whose Enum keys are gone. " +
    "Vendor/product/serial are read from the stored device path. A version-1 volume GUID holds its creation time and the MAC address of the machine that made it."));
  const setup = withHost(h => h.setupapi);
  out.push(el("h3", {}, "Device installs (setupapi.dev.log)"), setup.length ? table(setup, [...hostCol(),
    col("start", "Started", {cls: "nw", render: r => r.start ? t(r.start) : val(r.start_local && t(r.start_local) + " (local)"), sort: r => r.start || r.start_local}),
    col("title", "Section", {cls: "brk"}), col("instance", "Device / INF", {cls: "brk mono wide"}), col("status", "Exit status")],
    {sort: "start", asc: false, toggles: [{label: "Only USB, storage and Bluetooth device installs", keep: r => r.device && r.install}]})
    : el("p", {class: "muted"}, "No setupapi.dev.log records."));
  out.push(srcNote("The first Device Install section for a device instance is the first time Windows installed it -- for USB storage, the first time it was plugged in."));
  const bt = withHost(h => h.usb.bluetooth);
  if (bt.length) out.push(el("h3", {}, "Bluetooth paired devices"), table(bt, [...hostCol(), col("name", "Name"), col("mac", "Address", {cls: "mono"}),
    tcol("last_seen", "Last seen"), tcol("last_connected", "Last connected"), tcol("key_time", "Key last written")]));
  return out;
}

function credentials() {
  const out = [el("h2", {}, "Credentials")];
  const sw = el("input", {type: "checkbox", checked: state.reveal, onchange: e => { state.reveal = e.target.checked; draw(); }});
  out.push(el("div", {class: "tablebar"}, el("label", {}, sw, "Show secret values"),
    el("span", {}, "Hashes and secrets are in this page's file whether shown or not -- handle it as credential material.")));
  for (const h of hosts()) {
    const c = h.credentials;
    if (!c.source) { out.push(el("p", {class: "muted"}, `${h.name}: no secretsdump output and no SAM/LSA parser records.`)); continue; }
    out.push(el("p", {class: "src"}, `${h.name}: from ${c.source}`));
    for (const e of c.errors || []) out.push(el("div", {class: "problem"}, `${h.name}: secretsdump: ${e}`));
  }
  const sam = withHost(h => h.credentials.sam || []);
  out.push(el("h3", {}, "Local account hashes (SAM)"), table(sam, [...hostCol(), col("user", "Account"), col("rid", "RID"),
    col("lm", "LM hash", {secret: true, render: r => r.lm === "aad3b435b51404eeaad3b435b51404ee" ? el("span", {class: "muted"}, "empty") : secret(r.lm)}),
    col("nt", "NT hash", {secret: true, render: r => secret(r.nt)}),
    col("notes", "Note", {render: r => el("span", {}, r.notes.map(n => badge(n, n.startsWith("differs") ? "bad" : "none")),
      r.checked && !r.notes.some(n => n.startsWith("differs")) ? el("span", {class: "muted"}, " matches th_sam_parser.py") : null), text: r => r.notes.join(" ")})],
    {sort: "rid"}));
  const cached = withHost(h => h.credentials.cached || []);
  out.push(el("h3", {}, "Cached domain logons (DCC2)"), cached.length ? table(cached, [...hostCol(), col("value", "Entry (hashcat 2100 format)", {secret: true, render: r => secret(r.value)})])
    : el("p", {class: "muted"}, "None: no domain account has logged on interactively, or the cache was cleared."));
  const lsa = withHost(h => h.credentials.lsa || []);
  out.push(el("h3", {}, "LSA secrets"), table(lsa, [...hostCol(), col("name", "Secret", {cls: "mono"}),
    col("values", "Value", {cls: "brk", secret: true, render: r => r.values.length ? el("div", {}, r.values.map(v => el("div", {}, secret(v)))) : dash(), text: r => r.name})]));
  out.push(el("h3", {}, "Copies of credential stores"));
  for (const h of hosts()) {
    const c = h.store_copies;
    if (c.copies.length) out.push(el("div", {class: "problem"}, `${h.name}: ${c.copies.length} file(s) named like ntds.dit or the SAM / SECURITY / ` +
      "SYSTEM hives outside where Windows keeps them -- the usual output of ntdsutil IFM, reg save or a shadow-copy pull, which hold every password hash."));
  }
  out.push(table(withHost(h => h.store_copies.copies), [...hostCol(), col("kind", "Store"), col("path", "Path", {cls: "brk mono wide"}),
    col("deleted", "Deleted", {render: r => r.deleted ? badge("deleted", "bad") : dash(), sort: r => r.deleted ? 1 : 0}), bcol("size", "Size"),
    tcol("fn_created", "Created ($FN)"), tcol("si_created", "Created ($SI)"), tcol("modified", "Modified ($SI)"),
    col("note", "Note", {render: r => r.note ? badge(r.note, "warn") : dash()})], {sort: "fn_created", asc: false}));
  out.push(srcNote("$MFT entries, live and deleted, on every volume processed, named ntds.dit or exactly SAM, SECURITY or SYSTEM " +
    "(optionally .hiv/.hive/.save/.sav/.bak/.old), outside the places Windows keeps them: the AD database (NTDS's DSA Database file, else " +
    "Windows\\NTDS), Windows\\System32\\ntds.dit (the promotion template), WinSxS and Windows Update's staging copies; the hives in a config " +
    "or RegBack folder. A renamed copy isn't found by name. " +
    CASE.hosts.map(h => `${h.name}: ${h.store_copies.usual} in their usual places` + (h.store_copies.dsa ? ` (AD database: ${h.store_copies.dsa})` : "") + ".").join(" ")));
  out.push(srcNote("Impacket secretsdump.py LOCAL on the SAM, SYSTEM and SECURITY hives, as theramin runs it (the last dump in the file when it ran more than once). " +
    "The NT hash 31d6cfe0... is the hash of an empty password, which secretsdump also prints when no hash is stored. " +
    "DefaultPassword holds an autologon password; _SC_<service> a service account's password; DPAPI_SYSTEM and NL$KM are keys for decrypting other secrets."));
  return out;
}

function audit() {
  const out = [el("h2", {}, "Audit policy (SECURITY\\Policy\\PolAdtEv)")];
  const cls = s => !s ? "none" : s === "No Auditing" ? "none" : s === "Success and Failure" ? "ok" : "warn";
  const cell = s => s ? badge(s, cls(s)) : dash();
  if (multi()) {
    const keys = [];
    for (const h of CASE.hosts) for (const s of h.audit.settings) { const k = s.category + "\u0001" + s.subcategory; if (!keys.includes(k)) keys.push(k); }
    // A subcategory only some hosts have (a newer Windows release) goes with its category.
    const cats = [...new Set(keys.map(k => k.split("\u0001")[0]))];
    keys.sort((a, b) => cats.indexOf(a.split("\u0001")[0]) - cats.indexOf(b.split("\u0001")[0]));
    out.push(compare(keys.map(k => { const [c, sc] = k.split("\u0001");
      return [`${c}: ${sc}`, h => { const s = h.audit.settings.find(x => x.category === c && x.subcategory === sc); return s ? cell(s.setting) : null; }]; })));
    return out;
  }
  for (const h of hosts()) {
    if (!h.audit.settings.length) { out.push(el("p", {class: "muted"}, `No audit policy record for ${h.name}.`)); continue; }
    out.push(el("p", {class: "src"}, `Key last written ${t(h.audit.key_time)}. "No Auditing" means the subcategory writes no Security events.`));
    out.push(table(h.audit.settings, [col("category", "Category"), col("subcategory", "Subcategory"),
      col("setting", "Setting", {render: r => cell(r.setting)})],
      {toggles: [{label: "Only subcategories not audited", keep: r => r.setting === "No Auditing", default: false}]}));
  }
  return out;
}

// ---- Memory (MemProcFS's forensic JSON, memprocfs_parser.py) ----
function memHosts(out) {
  const hs = hosts().filter(h => h.memory.present);
  if (!hs.length) out.push(el("p", {class: "muted"}, "No memory image for " + (multi() ? "these hosts" : hosts().map(h => h.name).join(", ")) +
    ": run theramin's MemProcFS option on the forensic/json folder MemProcFS writes."));
  return hs;
}
function memHeader(h) {
  const s = h.memory.system, r = h.memory.run;
  const card = el("div", {class: "card"}, kv([["Host", h.name], ["Computer name (memory)", s.computer_name], ["Windows version", s.version],
    ["Booted", t(s.boot_time)], ["Captured (MemProcFS's current time)", t(s.capture_time)], ["Time zone", s.time_zone],
    ["MemProcFS", s.memprocfs_version], ["Timeline / registry read", [r.timeline_read ? "timeline" : null, r.registry_read ? "registry" : null].filter(Boolean)]]));
  const probs = (r.problems || []).map(p => el("div", {class: "problem"}, `${h.name}: ${p}`));
  return [card, ...probs];
}
const fpBadge = fp => fp ? badge(`${fp} false positives`, fp === "high" ? "none" : (fp === "low" ? "bad" : "warn")) : dash();

function memproc() {
  const out = [el("h2", {}, "Processes (memory)")];
  const hs = memHosts(out);
  for (const h of hs) out.push(...memHeader(h));
  const rows = hs.flatMap(h => h.memory.processes.map(p => ({host: h.name, ...p})));
  const evilChips = r => Object.keys(r.findevil).length ? Object.entries(r.findevil).sort((a, b) => b[1] - a[1])
    .map(([k, n]) => el("span", {class: "chip", title: k}, `${k} ×${n}`)) : dash();
  out.push(table(rows, [...hostCol(), col("pid", "PID", {sort: r => r.pid}),
    col("order", "Process (tree)", {cls: "brk", sort: r => r.order, text: r => [r.name, r.kernel_path].join(" "),
      render: r => el("div", {style: `padding-left:${Math.min(r.depth, 12) * 14}px`}, el("b", {}, r.name || "?"),
        r.kernel_path && r.kernel_path !== r.name ? el("div", {class: "muted mono"}, r.kernel_path) : null)}),
    col("notes", "Stands out", {render: r => r.notes.length ? r.notes.map(n => badge(n, n.startsWith("YARA") || n === "unlinked" ? "bad" : "warn")) : dash(),
      text: r => r.notes.join(" "), sort: r => r.notes.length}),
    col("ppid", "Parent", {render: r => el("span", {}, val(r.ppid), el("div", {class: "muted"}, r.parent || (r.ppid ? "not in memory" : ""))),
      text: r => [r.ppid, r.parent].join(" ")}),
    col("user", "User"), col("integrity", "Integrity"), tcol("created", "Started"), tcol("exited", "Exited"),
    col("command_line", "Command line", {cls: "brk mono wide"}),
    col("findevil", "FindEvil", {render: evilChips, text: r => Object.keys(r.findevil).join(" "),
      sort: r => Object.values(r.findevil).reduce((a, b) => a + b, 0)}),
    col("connections", "Connections", {render: r => r.connections || dash()})],
    {sort: "order", toggles: [{label: "Only branches with a process that stands out", keep: r => r.in_flagged_branch, default: false},
      {label: "Hide exited processes", keep: r => !r.exited, default: false}]}));
  out.push(srcNote("MemProcFS's process list (general.json \"process\"), indented under each parent; sort by Process (tree) to get the tree back. " +
    "Parent \"not in memory\": the parent had exited and its EPROCESS is gone. Stands out: not in the kernel's process list (unlinked, " +
    "MemProcFS's PROC_NOLINK); an image under Users\\, Windows\\Temp\\, PerfLogs\\ or the Recycle Bin; a YARA match; a FindEvil type " +
    "MemProcFS's wiki rates low for false positives. FindEvil counts are per type (see FindEvil). Start times: the process list is " +
    "complete where a copied timeline.json lost lines."));
  return out;
}

function memevil() {
  const out = [el("h2", {}, "FindEvil (memory)")];
  const hs = memHosts(out);
  for (const h of hs) {
    out.push(el("p", {class: "src"}, `${h.name}: ${h.memory.findevil_total.toLocaleString("en-US")} findings in ${h.memory.findevil.length} groups -- `),
      el("div", {}, Object.entries(h.memory.findevil_by_type).map(([k, n]) => el("span", {class: "chip"}, `${k} ${n.toLocaleString("en-US")}`))));
  }
  const rows = hs.flatMap(h => h.memory.findevil.map(g => ({host: h.name, ...g})));
  out.push(table(rows, [...hostCol(), col("rank", "#", {render: r => val(r.rank)}),
    col("finding", "Finding", {render: r => badge(r.finding, r.finding.startsWith("YR_") || r.false_positives === "low" ? "bad" : "warn")}),
    col("rule", "Rule / detail", {cls: "brk mono", render: r => r.rule ? r.rule : (r.samples.length ? el("span", {class: "muted"}, r.samples[0]) : dash()),
      text: r => [r.rule, ...r.samples].join(" ")}),
    col("process", "Process", {cls: "brk", render: r => r.pid != null ? el("span", {}, `${r.process || "?"} (${r.pid})`,
      r.process_path ? el("div", {class: "muted mono"}, r.process_path) : null) : el("span", {class: "muted"}, "no process"),
      text: r => [r.process, r.pid, r.process_path].join(" ")}),
    col("count", "Count", {sort: r => r.count}), col("addresses", "Addresses (first)", {cls: "mono", render: r => r.addresses.length ? r.addresses.join(" ") : dash(),
      text: r => r.addresses.join(" ")}),
    col("false_positives", "MemProcFS's wiki", {render: r => fpBadge(r.false_positives), sort: r => ({low: 0, medium: 1, high: 2})[r.false_positives] ?? 3}),
    col("meaning", "What it flags", {cls: "brk"})],
    {sort: "rank", toggles: [{label: "Hide types the wiki rates high for false positives", keep: r => r.false_positives !== "high", default: true},
      {label: "Only YARA matches", keep: r => r.finding.startsWith("YR_"), default: false}]}));
  out.push(srcNote("MemProcFS's FindEvil (general.json \"evil\"), one row per finding type, rule (YARA) or detail, and process. # is MemProcFS's " +
    "own order (most severe first). FindEvil is MemProcFS's verdict, not a fact read from the image: its wiki (FS_FindEvil) says it " +
    "detects user-mode malware only, misses some and has false positives; 'What it flags' and the false-positive rating are the wiki's. " +
    "Page-level findings (PRIVATE_RX, PE_PATCHED, ...) show the first page's MemProcFS text; MemProcFS reports at most 4 pages per region."));
  return out;
}

function memnet() {
  const out = [el("h2", {}, "Connections & DNS cache (memory)")];
  const hs = memHosts(out);
  const ep = (ip, port) => ip == null && port == null ? dash() : `${ip == null ? "*" : (ip.includes(":") ? `[${ip}]` : ip)}:${port == null ? "*" : port}`;
  out.push(el("h3", {}, "Connections"), table(hs.flatMap(h => h.memory.connections.map(c => ({host: h.name, ...c}))), [...hostCol(),
    col("protocol", "Protocol", {render: r => `${r.protocol || "?"}v${r.ip_version || "?"}`}), col("state", "State"),
    col("src_ip", "Local", {cls: "mono", render: r => ep(r.src_ip, r.src_port), text: r => [r.src_ip, r.src_port].join(" ")}),
    col("dst_ip", "Remote", {cls: "mono", render: r => ep(r.dst_ip, r.dst_port), text: r => [r.dst_ip, r.dst_port].join(" ")}),
    col("process", "Process", {cls: "brk", render: r => el("span", {}, val(r.process), r.pid ? ` (${r.pid})` : null,
      r.process_path ? el("div", {class: "muted mono"}, r.process_path) : null), text: r => [r.process, r.pid, r.process_path].join(" ")}),
    tcol("created", "Created")],
    {sort: "created", asc: false, toggles: [{label: "Only remote endpoints", keep: r => r.remote, default: false},
      {label: "Hide listening and unbound", keep: r => r.dst_ip, default: false}]}));
  out.push(el("h3", {}, "DNS cache"), table(hs.flatMap(h => h.memory.dns.map(d => ({host: h.name, ...d}))), [...hostCol(),
    col("name", "Name", {cls: "brk mono"}), col("type", "Type"), col("data", "Answer", {cls: "brk mono"}), col("ttl", "TTL (s)", {sort: r => r.ttl})],
    {sort: "name"}));
  out.push(srcNote("TCP/UDP endpoints from kernel memory (general.json \"net\"): created is the endpoint's creation time; closed ones are " +
    "still listed while their memory is. The DNS cache is the DNS Client service's (\"netdns\"): names this host resolved recently."));
  return out;
}

function mempersist() {
  const out = [el("h2", {}, "Services, drivers & tasks (memory)")];
  const hs = memHosts(out);
  out.push(el("h3", {}, "Services"), table(hs.flatMap(h => h.memory.services.map(s => ({host: h.name, ...s}))), [...hostCol(),
    col("name", "Service", {cls: "brk", render: r => el("span", {}, r.name || el("span", {class: "muted"}, "(no name)"),
      r.display_name ? el("div", {class: "muted"}, r.display_name) : null)}),
    col("state", "State"), col("start", "Start"), col("type", "Type"), col("user", "Account"),
    col("image_path", "ServiceDll / ImagePath", {cls: "brk mono wide", render: r => el("span", {}, val(r.image_path),
      r.truncated ? badge("cut at 259 characters", "none") : null)}),
    col("path", "Binary path (SCM)", {cls: "brk mono"}),
    col("process", "Process", {render: r => r.pid ? `${r.process || "?"} (${r.pid})` : dash()})],
    {sort: "name", toggles: [{label: "Only running", keep: r => r.state === "RUNNING", default: false},
      {label: "Hide Windows\\ image paths", keep: r => !r.windows, default: false}]}));
  out.push(el("h3", {}, "Drivers"), table(hs.flatMap(h => h.memory.drivers.map(d => ({host: h.name, ...d}))), [...hostCol(),
    col("name", "Driver", {render: r => el("span", {}, r.name, r.findevil ? badge("FindEvil DRIVER_PATH", "bad") : null)}),
    col("service", "Service"), col("path", "Object path", {cls: "brk mono"}), col("size", "Size", {sort: r => r.size})],
    {sort: "name", toggles: [{label: "Only FindEvil drivers", keep: r => r.findevil, default: false}]}));
  out.push(el("h3", {}, "Scheduled tasks"), table(hs.flatMap(h => h.memory.tasks.map(x => ({host: h.name, ...x}))), [...hostCol(),
    col("path", "Task", {cls: "brk"}), col("user", "Run as"), col("command", "Command", {cls: "brk mono wide"}),
    col("arguments", "Arguments", {cls: "brk mono"})],
    {sort: "path", toggles: [{label: "Hide \\Microsoft\\ tasks", keep: r => !/^\\Microsoft(\\|$)/i.test(r.path || ""), default: true},
      {label: "Hide tasks with no command", keep: r => r.command, default: true}]}));
  out.push(srcNote("As the running system had them (general.json \"service\", \"driver\", \"shtask\"): the Service Control Manager's list " +
    "(binary path: the SCM's own record; ServiceDll / ImagePath: MemProcFS's lookup in the SYSTEM hive in memory, ControlSet001, " +
    "ServiceDll first -- none when the service's name wasn't read), " +
    "the kernel's driver objects, and the task cache in the registry in memory. MemProcFS cuts service and task text at 259 characters. " +
    "A driver FindEvil flagged for its path (DRIVER_PATH) is marked; the path is on the FindEvil page."));
  return out;
}

const pidName = r => r.pid != null ? `${r.process || "?"} (${r.pid})` : dash();
const goBtn = (section, label) => el("button", {class: "hitlink", onclick: () => go({section})}, label);

function memoverview() {
  const out = [el("h2", {}, "Memory overview")];
  const hs = memHosts(out);
  for (const h of hs) {
    const m = h.memory, tl = m.timeline;
    out.push(...memHeader(h));
    const odd = m.processes.filter(p => p.notes.length), groups = m.findevil.filter(g => g.false_positives !== "high");
    out.push(el("div", {class: "card"}, el("div", {class: "grid"},
      stat("Processes", m.processes.length), stat("Processes that stand out", odd.length),
      stat("FindEvil findings (types not rated high for false positives)", groups.reduce((a, g) => a + g.count, 0)),
      stat("Processes with a YARA match", new Set(m.findevil.filter(g => g.finding.startsWith("YR_") && g.pid != null).map(g => g.pid)).size),
      stat("Connections to remote addresses", m.connections.filter(c => c.remote).length),
      stat("Drivers FindEvil flagged", m.drivers.filter(d => d.findevil).length),
      stat("Written in bulk (timeline window)", tl ? [...tl.mass.map(x => `.${x.extension} ×${x.count.toLocaleString("en-US")}`),
        ...tl.notes.map(x => `${x.name} in ${x.folders} folders`)] : null))));
    if (tl && (tl.mass.length || tl.notes.length)) {
      out.push(el("h3", {}, "Files written in bulk"), el("p", {class: "src"}, `${h.name}, ${t(tl.start)} to ${t(tl.end)}: an extension ` +
        "created or modified more than 500 times (mass encryption or renaming), and a file name written in 50 folders or more (a ransom note)."));
      if (tl.mass.length) out.push(table(tl.mass, [col("extension", "Extension", {render: r => "." + r.extension}), col("count", "Files written", {sort: r => r.count}),
        tcol("first", "First"), tcol("last", "Last"), col("folders", "Folders", {sort: r => r.folders})], {sort: "count", asc: false, flags: false}));
      if (tl.notes.length) out.push(table(tl.notes, [col("name", "File name", {cls: "mono"}), col("folders", "Folders", {sort: r => r.folders}),
        tcol("first", "First"), tcol("last", "Last"), col("sample", "For example", {cls: "brk mono"})], {sort: "folders", asc: false, flags: false}));
    }
    out.push(el("h3", {}, "Processes that stand out ", goBtn("memproc", "(all processes)")));
    out.push(table(odd.map(p => ({host: h.name, ...p})), [col("pid", "PID"), col("name", "Process", {cls: "brk", render: r => el("span", {}, el("b", {}, r.name),
      r.image_path || r.kernel_path ? el("div", {class: "muted mono"}, r.image_path || r.kernel_path) : null), text: r => [r.name, r.image_path].join(" ")}),
      col("notes", "Stands out", {render: r => r.notes.map(n => badge(n, n.startsWith("YARA") || n === "unlinked" ? "bad" : "warn")), text: r => r.notes.join(" ")}),
      col("parent", "Parent", {render: r => `${r.parent || "not in memory"} (${r.ppid})`}), tcol("created", "Started"), col("command_line", "Command line", {cls: "brk mono wide"})],
      {sort: "created", toggles: [{label: "Hide processes started at boot (first 10 minutes)", default: true,
        keep: r => !m.system.boot_time || !r.created || (new Date(r.created) - new Date(m.system.boot_time)) > 600000}]}));
    out.push(el("h3", {}, "Most severe FindEvil findings ", goBtn("memevil", "(all findings)")));
    out.push(table(groups.slice(0, 15), [col("rank", "#"), col("finding", "Finding", {render: r => badge(r.finding, r.finding.startsWith("YR_") || r.false_positives === "low" ? "bad" : "warn")}),
      col("rule", "Rule / detail", {cls: "brk mono", render: r => r.rule || (r.samples[0] ? el("span", {class: "muted"}, r.samples[0]) : dash())}),
      col("process", "Process", {render: pidName}), col("count", "Count")], {sort: "rank", flags: false}));
    const remote = m.connections.filter(c => c.remote);
    out.push(el("h3", {}, "Remote connections ", goBtn("memnet", "(all connections)")));
    out.push(table(remote, [col("state", "State"), col("dst_ip", "Remote", {cls: "mono", render: r => `${r.dst_ip}:${r.dst_port}`}),
      col("process", "Process", {render: pidName}), tcol("created", "Created")], {sort: "created", asc: false, flags: false}));
  }
  return out;
}

function memtimeline() {
  const out = [el("h2", {}, "Timeline around the incident (memory)")];
  const hs = memHosts(out).filter(h => {
    if (h.memory.timeline) return true;
    out.push(el("p", {class: "muted"}, `${h.name}: no timeline (MemProcFS's timeline.json wasn't read, or nothing gives a window).`)); return false; });
  for (const h of hs) {
    const tl = h.memory.timeline;
    out.push(el("p", {class: "src"}, `${h.name}: ${t(tl.start)} to ${t(tl.end)}: 30 minutes before to 90 after the first of ${tl.basis}. ` +
      `${tl.total.toLocaleString("en-US")} entries listed` + (tl.total > tl.rows.length ? ` (the first ${tl.rows.length.toLocaleString("en-US")} shown: the rest are in DuckDB and the query server's search)` : "") +
      `; ${tl.reads_left_out.toLocaleString("en-US")} file reads left out; thread starts counted per process below.`));
    if (tl.mass.length) out.push(el("div", {class: "problem"}, `${h.name}: written in bulk, listed as a count, not file by file: ` +
      tl.mass.map(x => `.${x.extension} (${x.count.toLocaleString("en-US")} files written, ${t(x.first)} to ${t(x.last)}, ${x.folders} folders)`).join("; ") +
      (tl.notes.length ? ". Written in many folders: " + tl.notes.map(x => `${x.name} (${x.folders} folders)`).join(", ") : "")));
  }
  out.push(table(hs.flatMap(h => h.memory.timeline.rows.map(r => ({host: h.name, ...r}))), [...hostCol(),
    col("time", "Time", {cls: "nw", render: r => el("span", {}, t(r.time), el("div", {class: "muted"}, r.time_desc || ""))}),
    col("type", "Type", {render: r => `${r.type} ${r.action}`}), col("process", "Process", {render: r => r.pid ? el("span", {}, pidName(r), r.flagged ? badge("stands out", "warn") : null) : dash(),
      text: r => [r.process, r.pid].join(" ")}),
    col("text", "What", {cls: "brk mono wide"}), col("event_id", "Event ID / size", {render: r => val(r.event_id ?? r.size)})],
    {sort: "time", toggles: [{label: "Hide file events (NTFS)", keep: r => r.type !== "NTFS", default: false},
      {label: "Hide event log records (EVTX)", keep: r => r.type !== "EVTX", default: false},
      {label: "Only processes that stand out", keep: r => r.flagged, default: false}]}));
  out.push(el("h3", {}, "Threads started in the window, per process"), table(hs.flatMap(h => h.memory.timeline.threads.map(r => ({host: h.name, ...r}))), [...hostCol(),
    col("process", "Process", {render: r => el("span", {}, pidName(r), r.flagged ? badge("stands out", "warn") : null)}), col("count", "Threads started", {sort: r => r.count}),
    tcol("first", "First"), tcol("last", "Last")], {sort: "count", asc: false}));
  out.push(srcNote("MemProcFS's timeline (timeline.json), read from the case's DuckDB for the window only. Each time's meaning is MemProcFS's: " +
    "for files the $MFT entry's created/modified time as memory held it, for event logs the record's time, for tasks MemProcFS's " +
    "registry write / created / last run / last completed. Entries lost from a copied timeline.json (see the Processes page) aren't here."));
  return out;
}

function memhandles() {
  const out = [el("h2", {}, "Handles (memory)")];
  const hs = memHosts(out);
  for (const h of hs) if (!h.memory.handles_read) out.push(el("p", {class: "muted"}, `${h.name}: no handles -- this memory image was parsed before ` +
    "handles were kept; run theramin's option 4 on it again."));
  out.push(table(hs.flatMap(h => h.memory.handles.map(r => ({host: h.name, ...r}))), [...hostCol(),
    col("process", "Process", {render: r => el("span", {}, pidName(r), r.flagged ? badge("stands out", "warn") : null), text: r => [r.process, r.pid].join(" ")}),
    col("type", "Type"), col("name", "Object", {cls: "brk mono wide", render: r => el("span", {}, val(r.name), r.target_flagged ? badge("stands out", "warn") : null)}),
    col("access", "Access", {cls: "mono"}),
    col("notes", "Note", {render: r => r.notes.length ? r.notes.map(n => badge(n, n.startsWith("can") ? "bad" : "none")) : dash(), text: r => r.notes.join(" ")})],
    {sort: "process", toggles: [{label: "Only processes that stand out", keep: r => r.flagged, default: true},
      {label: "Only handles to other processes", keep: r => r.notes.includes("another process"), default: false},
      {label: "Only handles that can write another process's memory", keep: r => r.notes.some(n => n.startsWith("can")), default: false}]}));
  out.push(srcNote("Named File, Key, Mutant, Process and Section handles each process held (general.json \"handle\"; threads, events and " +
    "the rest only with th_memprocfs_parser.py --types handle). Access is the granted access mask; for a handle to another process, " +
    "PROCESS_VM_WRITE + PROCESS_VM_OPERATION (+ PROCESS_CREATE_THREAD), winnt.h, is what writing code into it (and starting it) takes. " +
    "Many system processes (csrss, services, lsass, security tools) hold such handles for legitimate reasons."));
  return out;
}

function memmods() {
  const out = [el("h2", {}, "Modules (memory)")];
  const hs = memHosts(out);
  out.push(table(hs.flatMap(h => h.memory.modules.map(r => ({host: h.name, ...r}))), [...hostCol(),
    col("name", "Module", {render: r => el("span", {}, el("b", {}, r.name), r.wow64 ? el("div", {class: "muted"}, "32-bit") : null)}),
    col("company", "Version info", {cls: "brk", render: r => r.company || r.description ? el("span", {}, val(r.company), el("div", {class: "muted"}, [r.description, r.version].filter(Boolean).join(" · "))) : dash(),
      text: r => [r.company, r.description, r.version].join(" ")}), col("pdb", "PDB", {cls: "mono"}),
    col("process_count", "Processes", {sort: r => r.process_count, render: r => el("span", {}, String(r.process_count),
      el("div", {class: "muted"}, r.processes.join(", ") + (r.more_processes ? ` and ${r.more_processes} more` : ""))), text: r => r.processes.join(" ")}),
    col("notes", "Note", {render: r => r.notes.length ? r.notes.map(n => badge(n, n === "in a process that stands out" ? "warn" : "none")) : dash(), text: r => r.notes.join(" ")})],
    {sort: "process_count", toggles: [{label: "Only modules in one process", keep: r => r.process_count === 1, default: false},
      {label: "Only modules in a process that stands out", keep: r => r.flagged_pids.length, default: false},
      {label: "Hide Microsoft modules", keep: r => !/^Microsoft/i.test(r.company || ""), default: false}]}));
  out.push(el("h3", {}, "Unloaded modules"), table(hs.flatMap(h => h.memory.unloaded.map(r => ({host: h.name, ...r}))), [...hostCol(),
    col("name", "Module"), col("process", "Process", {render: r => el("span", {}, pidName(r), r.flagged ? badge("stands out", "warn") : null)}),
    col("count", "Times unloaded"), col("size", "Size", {sort: r => r.size})],
    {sort: "name", toggles: [{label: "Only processes that stand out", keep: r => r.flagged, default: false}]}));
  out.push(srcNote("Loaded modules per process (general.json \"module\" with its version info and PDB name), one row per module name: " +
    "MemProcFS's JSON gives no module paths. No version or PDB info is common for Microsoft DLLs whose pages weren't in memory, so it " +
    "stands out only next to a module loaded in one process. Unloaded modules are what each process's loader recorded as unloaded."));
  return out;
}

function memexec() {
  const out = [el("h2", {}, "Prefetch & Amcache (memory)")];
  const hs = memHosts(out);
  out.push(el("h3", {}, "Prefetch"), table(hs.flatMap(h => h.memory.prefetch.map(r => ({host: h.name, ...r}))), [...hostCol(),
    col("executable", "Executable"), col("run_count", "Runs", {sort: r => r.run_count}), tcol("last_run", "Last run"),
    col("run_times", "Run times (up to 8)", {cls: "mono", render: r => r.run_times.length ? r.run_times.map(x => el("div", {}, t(x))) : dash(), text: r => r.run_times.join(" ")}),
    col("file", "Prefetch file", {cls: "mono"})], {sort: "last_run", asc: false}));
  out.push(el("h3", {}, "Amcache inventory updates"), table(hs.flatMap(h => h.memory.amcache.map(r => ({host: h.name, ...r}))), [...hostCol(),
    tcol("time", "Key last written"), col("inventory", "Inventory"), col("entry", "Entry", {cls: "brk mono wide"})],
    {sort: "time", asc: false, toggles: [{label: "Only file entries", keep: r => r.inventory === "file", default: false}]}));
  out.push(srcNote("As memory held them: Windows' prefetch files MemProcFS found in memory (general.json \"prefetch\": run count and the " +
    "last 8 run times), and Amcache.hve's inventory keys with their last-write times (MemProcFS's AMCA timeline entries). With a disk " +
    "image of the same host, its own Prefetch and Amcache pages read the files themselves."));
  return out;
}

function featureusage() {
  const out = [el("h2", {}, "Taskbar use (FeatureUsage)")];
  const created = withHost(h => (h.feature_usage || {}).created || []);
  if (created.length) out.push(table(created, [...hostCol(), col("user", "User"), tcol("created", "FeatureUsage key created")],
    {sort: "created", flags: false}));
  out.push(table(withHost(h => (h.feature_usage || {}).rows || []), [...hostCol(), col("user", "User"), col("category", "Category"),
    col("app", "App", {cls: "brk mono wide"}), col("count", "Count"), col("meaning", "What it counts", {cls: "muted"}),
    tcol("key_time", "Category key last written")]));
  out.push(srcNote("NTUSER.DAT Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FeatureUsage: how many times each app " +
    "was launched from, switched to with, or had its jump list opened from its taskbar button, per user. Counts only: " +
    "the one time is the category key's last write, the newest change to any app in it, not this app's last use. " +
    "\"Key created\" (KeyCreationTime) is about when the profile first used the taskbar. " +
    "A leading {FOLDERID_...} is the known folder the path starts in."));
  return out;
}

// ---- case-wide search ----
// Section -> the host data it shows. Credentials values are searched only while they are shown.
// ---- Registry transaction logs (registry_replay.py) ----
const REGREPLAY_CHANGE = {added: "warn", deleted: "warn", changed: "none"};
function regreplay() {
  const out = [el("h2", {}, "Registry transaction logs")];
  for (const h of hosts()) {
    const rr = h.registry_replay;
    if (!rr) { out.push(el("p", {class: "muted"}, `${h.name}: this summary was written before the transaction logs page (option 6 rebuilds it; the records come from processing the host again).`)); continue; }
    const s = rr.summary;
    if (!s.keys) { out.push(el("p", {class: "muted"}, `${h.name}: no hive's transaction logs held changes that weren't in the hive file (or the host was processed before theramin recorded them).`)); continue; }
    if (s.notable) out.push(el("div", {class: "problem"}, `${h.name}: ${s.notable} of the logged changes in places worth a look: ${s.notable_kinds.join(", ")}. Listed first.`));
    const hv = s.hives.map(x => `${x.hive}${x.user ? ` (${x.user})` : ""}: ${[x.keys_added && `${x.keys_added} added`, x.keys_changed && `${x.keys_changed} changed`,
      x.keys_deleted && `${x.keys_deleted} deleted`].filter(Boolean).join(", ")} key(s), ${x.values} value change(s)`);
    out.push(el("p", {}, `${h.name}: ${s.keys} key(s) and ${s.values} value(s) the logs changed${s.newest ? `, the newest written ${s.newest.slice(0, 19).replace("T", " ")} UTC` : ""}. ${hv.join(" · ")}.`));
    if (rr.truncated) out.push(el("p", {class: "muted"}, `${h.name}: the first ${rr.rows.length.toLocaleString("en-US")} keys are listed; the JSONL has all of them (Source files).`));
  }
  out.push(table(withHost(h => (h.registry_replay || {}).rows || []), [...hostCol(),
    col("notable", "Notable", {render: r => r.notable ? badge(r.notable, "bad") : dash()}),
    col("hive", "Hive", {render: r => r.user ? el("span", {}, r.hive, el("div", {class: "muted"}, r.user)) : r.hive,
      text: r => `${r.hive} ${r.user || ""}`}),
    col("path", "Key", {cls: "brk mono wide"}),
    col("change", "Change", {cls: "nw", render: r => badge(r.change || "?", REGREPLAY_CHANGE[r.change] || "none")}),
    col("values", "Values (+ added, - deleted, ~ changed)", {cls: "brk mono wide"}),
    tcol("time", "Time"), tcol("before", "Last written, hive file"), tcol("after", "Last written, after the logs")]));
  out.push(srcNote("What replaying each hive's transaction logs (.LOG1, .LOG2) with yarp changed (th_yarp_hive_flush.py): writes Windows " +
    "had logged but not yet put into the hive file when the disk was acquired, so usually the last minutes or hours before it. " +
    "The registry parsers read the replayed hives; this page shows what the hive files alone would have missed. An added or changed " +
    "key is timed by its last write after replay; a deleted key by its parent's, the latest the deletion can have been. " +
    "registry_<HOST>.zip (Evidence files) keeps both: each hive as on the disk with its logs (Original/) and replayed (Replayed/)."));
  return out;
}
// ---- Domain controller authentication (domain_controller.py) ----
const STATUS_KIND = code => /^0x18$|^0xc000006a$/i.test(code || "") ? "warn" : /^0x6$|^0xc0000064$/i.test(code || "") ? "warn" : "none";
function dcauth() {
  const out = [el("h2", {}, "Domain controller authentication")];
  const dcs = hosts().filter(h => h.domain_controller);
  if (!dcs.length) {
    out.push(el("p", {class: "muted"}, "No domain controller: no host logged Kerberos ticket events (Security 4768, 4769, 4771), " +
      "which only a domain controller writes (or this summary was written before this page: option 6 rebuilds it)."));
    return out;
  }
  const th = dcs[0].domain_controller.thresholds;
  for (const h of dcs) {
    const d = h.domain_controller, s = d.summary, c = d.counts;
    out.push(el("p", {}, `${h.name}: ${(c["4768"] || 0).toLocaleString("en-US")} TGT requests (4768), ${(c["4769"] || 0).toLocaleString("en-US")} service tickets (4769), ` +
      `${(c["4771"] || 0).toLocaleString("en-US")} pre-authentication failures (4771), ${(c["4776"] || 0).toLocaleString("en-US")} NTLM validations (4776); ` +
      `${s.failures.toLocaleString("en-US")} failed user authentications, ${s.machine_failures.toLocaleString("en-US")} for machine accounts.`));
    const flags = [];
    if (s.spray.length) flags.push(`possible password spray from ${s.spray.join(", ")}`);
    if (s.asrep.length) flags.push(`TGTs without pre-authentication for ${s.asrep.join(", ")}`);
    if ((s.trusts_created || []).length) flags.push(`trust created with ${s.trusts_created.join(", ")}`);
    if ((s.trusts_changed || []).length) flags.push(`trust removed or changed with ${s.trusts_changed.join(", ")}`);
    if (s.kerberoast_services.length) flags.push(`RC4 service tickets for ${s.kerberoast_services.join(", ")}`);
    if (s.brute_force.length) flags.push(`repeated failures for ${s.brute_force.join(", ")}`);
    if (s.enumeration.length) flags.push(`unknown names tried from ${s.enumeration.join(", ")}`);
    if (flags.length) out.push(el("div", {class: "problem"}, `${h.name}: ${flags.join("; ")}.`));
  }
  // the time opens the record on the case server (a link only when there is one)
  const rec = (r, k) => r[k] ? recordLink(r.doc_id, t(r[k])) : dash();
  const first = col("first", "First", {cls: "nw", render: r => rec(r, "first")});
  const trusts = withHost(h => h.domain_controller ? h.domain_controller.trusts || [] : []);
  out.push(el("h3", {}, "Trusts created, removed or changed"), table(trusts, [...hostCol(), col("time", "Time", {cls: "nw", render: r => rec(r, "time")}),
    col("change", "Change", {cls: "nw", render: r => badge(r.change, r.eid === 4706 || r.eid === 4865 ? "bad" : "warn")}),
    col("name", "Domain", {cls: "brk mono"}), col("direction_text", "Direction", {cls: "brk"}), col("type_text", "Type", {cls: "brk"}),
    col("attributes_text", "Attributes", {cls: "brk"}), col("entry_text", "Forest entry"), col("domain_sid", "Domain SID", {cls: "brk mono"}),
    col("by", "By", {cls: "brk"})], {sort: "time", asc: true}));
  const spray = withHost(h => h.domain_controller ? h.domain_controller.spray : []);
  if (spray.length) {
    out.push(el("h3", {}, "Possible password spray"), table(spray, [...hostCol(), col("source", "Source", {cls: "mono"}),
      col("max_window", `Most accounts within ${th.spray_minutes} min`), col("accounts", "Accounts failing in all"), tcol("first", "First"), tcol("last", "Last")]));
  }
  const fail = withHost(h => h.domain_controller ? h.domain_controller.failures : []);
  out.push(el("h3", {}, "Failed authentication"), table(fail, [...hostCol(),
    col("account", "Account", {cls: "brk", render: r => el("span", {}, r.account || "?", r.machine ? el("div", {class: "muted"}, "machine account") : null)}),
    col("protocol", "Protocol"), col("source", "Source", {cls: "mono brk"}),
    col("meaning", "Failure", {cls: "brk", render: r => el("span", {}, badge(r.meaning || r.status, STATUS_KIND(r.status)), el("div", {class: "muted mono"}, r.status))}),
    col("count", "Times"), col("max_window", `Account's most within ${th.brute_minutes} min (all sources)`, {render: r => r.brute_force ? badge(String(r.max_window), "bad") : String(r.max_window)}),
    first, tcol("last", "Last")], {sort: "count", asc: false, toggles: [{label: "Hide machine accounts", keep: r => !r.machine}]}));
  const kr = withHost(h => h.domain_controller ? h.domain_controller.kerberoast : []);
  out.push(el("h3", {}, "RC4 service tickets (Kerberoasting pattern)"), table(kr, [...hostCol(), col("service", "Service", {cls: "brk mono"}),
    col("account", "Requested by", {cls: "brk"}), col("ip", "From", {cls: "mono"}), col("encryption", "Encryption"),
    col("options", "Ticket options", {cls: "mono"}), col("count", "Tickets"), first, tcol("last", "Last")], {sort: "count", asc: false}));
  const tt = withHost(h => h.domain_controller ? h.domain_controller.trust_tickets || [] : []);
  if (tt.length) {
    out.push(el("h3", {}, "RC4 tickets across a trust"), table(tt, [...hostCol(), col("service", "Trusted domain", {cls: "brk mono"}),
      col("account", "Requested by", {cls: "brk"}), col("ip", "From", {cls: "mono"}), col("encryption", "Encryption"),
      col("options", "Ticket options", {cls: "mono"}), col("count", "Tickets"), first, tcol("last", "Last")], {sort: "count", asc: false}),
      el("p", {class: "muted"}, "Referral tickets to a domain this DC logged a trust with (the table above): not Kerberoasting. RC4 means the trust " +
        "has no AES keys set. Who uses a new trust, and when, is the thing to read."));
  }
  const asrep = withHost(h => h.domain_controller ? h.domain_controller.asrep : []);
  out.push(el("h3", {}, "TGTs without pre-authentication (AS-REP roasting)"), table(asrep, [...hostCol(), col("account", "Account", {cls: "brk"}),
    col("ip", "From", {cls: "mono"}), col("encryption", "Encryption"), col("count", "TGTs"), first, tcol("last", "Last")]));
  const rc4 = withHost(h => h.domain_controller ? h.domain_controller.rc4_tgt : []);
  out.push(el("h3", {}, "RC4 TGTs for user accounts"), table(rc4, [...hostCol(), col("account", "Account", {cls: "brk"}),
    col("ip", "From", {cls: "mono"}), col("count", "TGTs"), first, tcol("last", "Last")]));
  const en = withHost(h => h.domain_controller ? h.domain_controller.enumeration : []);
  out.push(el("h3", {}, "Unknown account names"), table(en, [...hostCol(), col("source", "Source", {cls: "mono brk"}), col("protocol", "Protocol"),
    col("accounts", "Names"), col("names", "Tried", {cls: "brk mono", render: r => (r.names || []).join(", "), text: r => (r.names || []).join(" ")}),
    col("count", "Attempts"), first, tcol("last", "Last")], {sort: "accounts", asc: false}));
  const acc = withHost(h => h.domain_controller ? h.domain_controller.accounts : []);
  out.push(el("h3", {}, "TGTs by user account"), table(acc, [...hostCol(), col("account", "Account", {cls: "brk"}), col("tgts", "TGTs"),
    col("sources", "Sources"), col("ips", "From", {cls: "brk mono", render: r => (r.ips || []).join(", "), text: r => (r.ips || []).join(" ")}),
    col("rc4", "RC4", {render: r => r.rc4 ? badge(String(r.rc4), "warn") : "0"}), tcol("first", "First"), tcol("last", "Last")], {sort: "tgts", asc: false}));
  out.push(srcNote("Security events only a domain controller logs: 4768 (TGT requested), 4769 (service ticket), 4771 (pre-authentication " +
    "failed), 4776 (NTLM credentials validated), with 4770 (ticket renewed) counted. Codes decoded as Microsoft documents them " +
    "(0x18 bad password, 0x6 unknown user, 0x12 disabled, expired or locked out; 0xC000006A bad password, 0xC0000064 unknown user). " +
    `Checks as the bundled event reference defines them: RC4 (0x17, 0x18) service tickets for services that aren't machine accounts ` +
    `(Kerberoasting; legacy systems that only speak RC4 also do this); TGTs with pre-authentication type 0 (AS-REP roasting); ` +
    `RC4 TGTs for users; ${th.brute_count} or more failures for one account within ${th.brute_minutes} min; one source failing for ` +
    `${th.spray_accounts} or more accounts within ${th.spray_minutes} min (password spray). Machine accounts' failures are listed, not ` +
    "flagged: they come in bursts after password changes. A source is the client address (4768, 4771) or the workstation name (4776). " +
    "Trusts: 4706 (created), 4707 (removed), 4716 (changed), 4865-4867 (a forest trust's names), decoded as Microsoft documents " +
    "these events; an RC4 service ticket for a domain named in them is listed as a ticket across the trust. A trust that predates the " +
    "logs can't be recognised so: a service named like a domain in the Kerberoasting table is likely one. " +
    "Saved queries (case server) give the same per time window."));
  return out;
}
const SEARCH_SOURCES = {
  detections: h => ({...h.detections, ioc: ((iocHits(h) || {found: []}).found).map(({samples, ...r}) => ({...r,
    types: r.types.map(([k]) => k).join(" ")}))}), highlights: h => h.highlights, eventlog: h => h.event_log.types, regref: h => h.registry_ref.entries, logons: h => h.logons,
  sessions: h => ({sessions: h.sessions.sessions, events: Object.values(h.sessions.events).flat()}), usb: h => ({...h.usb, setupapi: h.setupapi}), system: h => h.system, network: h => h.network, hostsfile: h => (h.hosts_file || {entries: []}).entries,
  security: h => h.security, audit: h => h.audit.settings, software: h => h.software, users: h => h.users,
  credentials: h => state.reveal ? h.credentials : {sam: h.credentials.sam.map(a => ({user: a.user, rid: a.rid})), lsa: h.credentials.lsa.map(s => ({name: s.name}))},
  prefetch: h => h.prefetch.map(({files, ...r}) => ({...r, files: prefetchFiles(h, {files})})), amcache: h => h.amcache_files, bam: h => h.bam, pca: h => h.pca, userassist: h => h.userassist, featureusage: h => (h.feature_usage || {}).rows || [],
  regdeleted: h => (h.registry_deleted || {}).rows || [],
  regreplay: h => (h.registry_replay || {}).rows || [],
  dcauth: h => { const d = h.domain_controller; return d ? {failures: d.failures, kerberoast: d.kerberoast, asrep: d.asrep,
    rc4_tgt: d.rc4_tgt, enumeration: d.enumeration, spray: d.spray, accounts: d.accounts, trusts: d.trusts || [],
    trust_tickets: d.trust_tickets || []} : []; },
  ipaddresses: h => ((h.ip_addresses || {}).rows || []).filter(r => r.events_without_note),
  leads: h => ((h.leads || {}).rows || []).map(r => ({score: r.score, start: r.start, alerts: r.rules.map(([n]) => n).join(" "),
    why: r.reasons.join(" ")})),
  keywordhits: h => ((h.keyword_hits || {}).lists || []).flatMap(l => l.found.map(({samples, ...r}) => ({list: l.title, ...r,
    types: r.types.map(([k, n]) => `${k} ${n}`).join(", "), samples: samples.map(x => `${x.time || ""} ${x.type} ${x.context || x.message || ""}`).join(" ")}))),
  lolbas: h => ((h.lolbas || {}).rows || []).map(r => ({name: r.name, kind: r.kind, categories: r.categories.join(" "),
    paths: r.paths.map(p => p.path).join(" "), users: r.users.join(" "), commands: r.command_lines.map(c => `${c.command_line} ${c.parent || ""}`).join(" "),
    mitre: r.mitre.join(" ")})),
  timeline: h => h.timeline, shimcache: h => h.shimcache.entries, powershell: h => h.powershell, otherexec: h => h.other_execution,
  ssh: h => h.ssh, autostart: h => h.autostart, services: h => h.services,
  lxsystem: h => ({accounts: lx(h).accounts, sudo: lx(h).sudo_rules}),
  lxlogins: h => ({after_failures: lx(h).logon_after_failures, ssh: lx(h).ssh_accepted, failed: lx(h).ssh_failed, sudo: lx(h).sudo_commands, logins: lx(h).logins, btmp: lx(h).failed_logins, boots: lx(h).boots}),
  lxpersist: h => lx(h).persistence, lxhistory: h => lx(h).history,
  lxlive: h => ({processes: lx(h).processes, connections: lx(h).connections, interfaces: lx(h).interfaces, dns: lx(h).dns,
    routes: lx(h).routes, neighbors: lx(h).neighbors, firewall: lx(h).firewall}),
  lxpkgs: h => ({checks: lx(h).package_checks, containers: lx(h).containers, changes: lx(h).container_changes, images: lx(h).container_images,
    packages: lx(h).packages, mounts: lx(h).mounts, devices: lx(h).block_devices}),
  lxaudit: h => { const a = lxa(h); return {keystrokes: (a.keystrokes || []).map(k => typedSecret(k) ? {...k, keys: null} : k), commands: a.commands, logins: a.logins, failed: a.auth_failed,
    accounts: a.accounts, security: a.security, denials: a.denials}; },
  lxfiles: h => ({rootkits: lx(h).rootkits, temp: lx(h).temp_executables, suid: lx(h).suid, recent: lx(h).recent_changes}),
  lxgtfo: h => { const g = gtfo(h); return {suid: g.suid, sudo: g.sudo, commands: g.commands}; },
  lxtracks: h => { const k = trk(h); return {history: k.history, environment: k.history_env, logons: k.logons, logs: k.logs, sigma: k.sigma}; },
  lxsigma: h => (sig(h).hits || []).map(x => ({...x, rule_title: (sig(h).rules[x.rule] || {}).title, level: (sig(h).rules[x.rule] || {}).level})),
  netsources: h => nl(h).sources, netconn: h => ({connections: nl(h).connections, scanning: nl(h).scanning}),
  netbeacons: h => nl(h).beacons, netdenied: h => nl(h).denied,
  nettransfers: h => nl(h).transfers, netweb: h => ({domains: nl(h).web_domains, tools: nl(h).web_tools}),
  netusers: h => ({users: nl(h).users, vpn: nl(h).vpn}),
  tasks: h => h.tasks, wmi: h => h.wmi, bits: h => h.bits, webfiles: h => h.webfiles, weblogs: h => h.weblogs, certificates: h => h.adcs.requests, grouppolicy: h => ({...h.group_policy, passwords: state.reveal ? h.group_policy.passwords : h.group_policy.passwords.map(p => ({...p, password: null}))}), writable: h => h.writable.files, recent: h => h.recent, lnk: h => h.lnk, jumplists: h => h.jumplists,
  shellbags: h => h.shellbags, recyclebin: h => h.recyclebin, shadowcopies: h => { const s = shadowOf(h); return {copies: s.copies, commands: s.commands, events: s.events,
    tools: s.tools, services: s.services, exclusions: s.exclusions, stores: s.stores}; }, browser: h => h.browser, srum: h => h.srum, rdp: h => ({...h.rdp, cache: (h.rdp_cache || {}).files || []}),
  memproc: h => h.memory.processes, memevil: h => h.memory.findevil, memnet: h => ({connections: h.memory.connections, dns: h.memory.dns}),
  mempersist: h => ({services: h.memory.services, drivers: h.memory.drivers, tasks: h.memory.tasks}),
  memtimeline: h => h.memory.timeline ? h.memory.timeline.rows : [], memhandles: h => h.memory.handles,
  memmods: h => ({modules: h.memory.modules, unloaded: h.memory.unloaded}), memexec: h => ({prefetch: h.memory.prefetch, amcache: h.memory.amcache}),
};
const SECTION_LABEL = Object.fromEntries(NAV.flatMap(([, items]) => items));
// Rows of a section's data: every object in its arrays (one level of nesting), or the object itself.
function searchRows(data) {
  const rows = [];
  const walk = (v, depth) => {
    if (Array.isArray(v)) { for (const x of v) if (x && typeof x === "object" && !Array.isArray(x)) rows.push(("_rec" in x || "_doc" in x) ? JSON.parse(JSON.stringify(x, NO_REC)) : x); }
    else if (v && typeof v === "object" && depth < 2) {
      let own = false;
      for (const x of Object.values(v)) { if (Array.isArray(x) || (x && typeof x === "object")) walk(x, depth + 1); else own = true; }
      if (own && depth === 0) rows.push(Object.fromEntries(Object.entries(v).filter(([, x]) => x == null || typeof x !== "object")));
    }
  };
  walk(data, 0);
  return rows;
}
function rowText(r) {
  const parts = [];
  const add = v => { if (v == null || typeof v === "boolean") return; if (Array.isArray(v)) v.forEach(add); else if (typeof v === "object") Object.values(v).forEach(add); else parts.push(String(v)); };
  add(r);
  return parts.join("  \u00b7  ");
}
const searchCache = new Map();
function searchIndex(h) {
  const key = h.name + (state.reveal ? "+" : "");
  if (!searchCache.has(key)) {
    const out = [];
    for (const [section, get] of Object.entries(SEARCH_SOURCES)) {
      if (!inNav(section)) continue;
      let data; try { data = get(h); } catch (e) { continue; }
      for (const r of searchRows(data)) {
        const text = rowText(r);
        const time = Object.values(r).find(v => typeof v === "string" && /^\d{4}-\d\d-\d\dT\d\d:\d\d/.test(v)) || null;
        out.push({section, text, time, lower: text.toLowerCase()});
      }
    }
    searchCache.set(key, out);
  }
  return searchCache.get(key);
}
// Rows per page for the menu: the case search's rows, from a page's whole data where the search reads part of it.
// A row whose values are all empty, 0 or false doesn't count, so a page with nothing to show reads 0.
const COUNT_SOURCES = {...SEARCH_SOURCES, shadowcopies: h => { const s = shadowOf(h); return {copies: s.copies, commands: s.commands,
    events: s.events.filter(e => !['routine', 'listed', 'service'].includes(e.category))}; }, credentials: h => ({...h.credentials, store_copies: h.store_copies}), writable: h => h.writable,
  webfiles: h => h.webfiles, weblogs: h => h.weblogs,
  processing: h => ({runs: h.processing.runs, stages: (h.processing.postprocess || {}).stages || []})};
const blank = v => v == null || v === "" || v === 0 || v === false || (Array.isArray(v) && !v.length);
const countCache = new Map();
function navCount(section) {
  if (!COUNT_SOURCES[section]) return null;
  let n = 0;
  for (const h of hosts()) {
    const key = h.name + "|" + section;
    if (!countCache.has(key)) {
      let data; try { data = COUNT_SOURCES[section](h); } catch (e) { data = null; }
      countCache.set(key, searchRows(data).filter(r => Object.values(r).some(v => !blank(v))).length);
    }
    n += countCache.get(key);
  }
  return n;
}
let HIDE_EMPTY = false;
try { HIDE_EMPTY = localStorage.getItem("case-summary-hide-empty") === "1"; } catch (e) { /* storage unavailable */ }
function snippet(text, words) {
  if (!words.length) return text.length > 300 ? text.slice(0, 300) + "\u2026" : text;   // only excluded words: nothing to mark
  const lower = text.toLowerCase();
  const at = Math.max(0, Math.min(...words.map(w => lower.indexOf(w)).filter(i => i >= 0)));
  const start = Math.max(0, at - 80), end = Math.min(text.length, at + 220);
  const piece = (start ? "\u2026" : "") + text.slice(start, end) + (end < text.length ? "\u2026" : "");
  const re = new RegExp("(" + words.map(w => w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|") + ")", "ig");
  return piece.split(re).map((part, i) => i % 2 ? el("mark", {}, part) : part);
}
function search() {
  const tree = parseQuery(state.q), words = queryWords(tree);
  const out = [el("h2", {}, `Search: ${state.q}`)];
  if (!tree) { out.push(el("p", {class: "muted"}, "Type in the search box at the top and press Enter.")); return out; }
  const hits = [];
  for (const h of hosts()) for (const e of searchIndex(h)) if (queryMatch(tree, e.lower)) hits.push({host: h.name, ...e});
  const bySection = {};
  for (const x of hits) bySection[x.section] = (bySection[x.section] || 0) + 1;
  out.push(el("p", {class: "src"}, `${hits.length.toLocaleString("en-US")} matching rows` + (multi() ? ` across ${CASE.hosts.length} hosts` : "") +
    ". Every word must match; \"exact text\", -exclude, a OR b and ( ) as in the record search. Click a section to open it filtered on this search." + (state.reveal ? "" : " Hashes and secret values are searched only while they are shown (Credentials).")));
  out.push(el("div", {class: "tablebar"}, Object.entries(bySection).sort((a, b) => b[1] - a[1]).map(([sec, n]) =>
    el("button", {class: "chip hitlink", onclick: () => go({section: sec, prefill: state.q})}, `${SECTION_LABEL[sec] || sec} (${n})`))));
  const LIMIT = 1000;
  out.push(table(hits.slice(0, LIMIT), [...hostCol(),
    col("section", "Section", {render: r => el("button", {class: "hitlink", onclick: () => go({section: r.section, host: r.host, prefill: state.q})}, SECTION_LABEL[r.section] || r.section),
      sort: r => SECTION_LABEL[r.section]}),
    tcol("time", "Time"),
    col("text", "Match", {cls: "brk mono", render: r => el("span", {}, snippet(r.text, words))})], {flags: false}));
  if (hits.length > LIMIT) out.push(el("p", {class: "src"}, `First ${LIMIT} of ${hits.length.toLocaleString("en-US")} rows shown; open a section to see all of its matches.`));
  return out;
}

// ---- flags: rows the analyst marks, exported as CSV for the Spreadsheet of Doom ----
// Kept in this browser's local storage per case title; each flag is a snapshot of its row, so it
// survives the page being regenerated (the star comes back when the row's content is unchanged).
const MODE = CASE.mode || "case";
// CaseMemory.html keeps its own flags and hidden hosts: its sections aren't in case_summary.html.
const STORE_SUFFIX = MODE === "memory" ? " (memory)" : "";
const FLAG_KEY = "case-summary-flags:" + CASE.title + STORE_SUFFIX;
let FLAGS = {};
try { FLAGS = JSON.parse(localStorage.getItem(FLAG_KEY) || "{}") || {}; } catch (e) { /* storage unavailable */ }
function saveFlags() {
  try { localStorage.setItem(FLAG_KEY, JSON.stringify(FLAGS)); } catch (e) { /* storage unavailable: flags last until the page is closed */ }
  updateFlagCount();
}
// Who is flagging: the login name, when the case server behind its login serves the page (a flag's "by"); none opened as a file.
let ME = null;
if (PIVOT_SERVED) fetch(servedBase() + "/whoami").then(r => r.ok ? r.json() : null).then(j => { ME = (j && j.user) || null; }).catch(() => { /* an older server */ });
const flagBy = () => ME ? {by: ME} : {};
const flagCount = () => Object.keys(FLAGS).length;
const flagsLabel = () => flagCount() ? `My flags (${flagCount()})` : "My flags";
function updateFlagCount() {
  const n = flagCount();
  document.getElementById("flagsbtn").replaceChildren(flagIcon(true), ` ${n} flagged`);
  const nav = document.getElementById("navflags");
  if (nav) nav.textContent = flagsLabel();
}
// cyrb53: a short, stable id from a row's content.
function hash53(str) {
  let h1 = 0xdeadbeef, h2 = 0x41c6ce57;
  for (let i = 0; i < str.length; i++) { const c = str.charCodeAt(i); h1 = Math.imul(h1 ^ c, 2654435761); h2 = Math.imul(h2 ^ c, 1597334677); }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  return (4294967296 * (2097151 & h2) + (h1 >>> 0)).toString(36);
}
const rowIds = new WeakMap();
// "_rec" (a row's record IDs, case_report._common.rec) and "_doc" are left out: flags made before they existed stay valid
const NO_REC = (k, v) => (k === "_rec" || k === "_doc") ? undefined : v;
function rowId(r, section) {
  if (!rowIds.has(r)) rowIds.set(r, section + ":" + hash53(JSON.stringify(r, NO_REC)));
  return rowIds.get(r);
}
const ISO_TIME = /^\d{4}-\d\d-\d\dT\d\d:\d\d/;
function cellText(v) {
  if (v == null || v === "") return "";
  if (Array.isArray(v)) return v.map(cellText).filter(Boolean).join("; ");
  if (typeof v === "boolean") return v ? "yes" : "no";
  if (typeof v === "object") return JSON.stringify(v);
  return String(v);
}
// The heading a table sits under (the h3 before it), for the Artifact column.
function tableHeading(box) {
  for (let n = box.previousElementSibling; n; n = n.previousElementSibling) {
    if (n.tagName === "H3") return n.textContent;
    if (n.tagName === "H2") return null;
  }
  return null;
}
function flagRecord(r, columns, section, box) {
  const own = columns.filter(c => c.key !== "host");
  const cell = c => c.secret && !state.reveal ? "(hidden -- flag with Show secret values on to include it)" : cellText(c.text ? c.text(r) : r[c.key]);
  const timeCol = own.find(c => typeof r[c.key] === "string" && ISO_TIME.test(r[c.key]));
  const summary = own.filter(c => c !== timeCol && !c.secret).map(cell).filter(Boolean).slice(0, 3).join(" | ");
  const group = (NAV.find(([, items]) => items.some(([k]) => k === section)) || [null])[0];
  const heading = tableHeading(box);
  return {
    host: r.host || (state.host !== "*" ? state.host : CASE.hosts.length === 1 ? CASE.hosts[0].name : ""),
    time: timeCol ? r[timeCol.key] : null, time_desc: timeCol ? (r[timeCol.key + "_desc"] || timeCol.label) : null,
    category: group || SECTION_LABEL[section] || section,
    artifact: (SECTION_LABEL[section] || section) + (heading ? " - " + heading : ""),
    summary: summary.length > 300 ? summary.slice(0, 299) + "\u2026" : summary,
    details: own.map(c => [c.label, cell(c)]).filter(([, v]) => v).map(([k, v]) => `${k}: ${v}`).join("\n"),
    note: "", flagged: new Date().toISOString().replace(/\.\d+Z$/, "Z"), section, ...flagBy(),
  };
}
// ---- the time window (header): every table keeps the rows whose time, or span of times, overlaps it ----
// A row's times are its top-level values that are UTC ISO times (an event's time, a first/last pair, a key's last
// write...); from the earliest to the latest is its span. Rows without one are kept unless "undated" is off.
// Kept for this tab (sessionStorage), per case: it follows you between pages, not into the next session.
const WINDOW_KEY = "case-summary-window:" + CASE.title + STORE_SUFFIX;
let WINDOW = {from: "", to: "", undated: true};
try { WINDOW = {...WINDOW, ...(JSON.parse(sessionStorage.getItem(WINDOW_KEY) || "{}") || {})}; } catch (e) { /* storage unavailable */ }
const winOn = () => !!(WINDOW.from || WINDOW.to);
const winTimes = new WeakMap();
function rowSpan(r) {
  if (!winTimes.has(r)) {
    let lo = null, hi = null;
    for (const [k, v] of Object.entries(r)) {
      if (k === "_rec" || k === "_doc" || typeof v !== "string" || !ISO_TIME.test(v)) continue;
      const x = v.slice(0, 19).replace(" ", "T");
      if (lo === null || x < lo) lo = x;
      if (hi === null || x > hi) hi = x;
    }
    winTimes.set(r, lo === null ? null : [lo, hi]);
  }
  return winTimes.get(r);
}
function inWindow(r) {
  if (!winOn()) return true;
  const span = rowSpan(r);
  if (!span) return WINDOW.undated !== false;
  return (!WINDOW.to || span[0] <= WINDOW.to + ":59") && (!WINDOW.from || span[1] >= WINDOW.from + ":00");
}
function setWindow(w) {
  WINDOW = {...WINDOW, ...w};
  try { sessionStorage.setItem(WINDOW_KEY, JSON.stringify(WINDOW)); } catch (e) { /* storage unavailable: lasts until the page is closed */ }
  windowButton(); draw();
}
const winText = () => `${WINDOW.from ? WINDOW.from.replace("T", " ") : "the start"} \u2192 ${WINDOW.to ? WINDOW.to.replace("T", " ") : "the end"} (UTC)`;
// The header's button: "Time window", or the window when one is set; it opens the two fields and the options
function windowButton() {
  const b = document.getElementById("windowbtn");
  if (!b) return;
  b.textContent = winOn() ? `\u23F1 ${winText()}` : "\u23F1 Time window";
  b.classList.toggle("on", winOn());
}
function windowPanel() {
  const from = el("input", {type: "datetime-local", value: WINDOW.from || null, "aria-label": "From (UTC)"});
  const to = el("input", {type: "datetime-local", value: WINDOW.to || null, "aria-label": "To (UTC)"});
  const undated = el("input", {type: "checkbox", checked: WINDOW.undated !== false});
  const d = el("dialog", {class: "windowdlg", "aria-label": "Time window"},
    el("h3", {}, "Time window (UTC)"),
    el("p", {class: "muted"}, "Every table keeps the rows whose time, or first-to-last span, overlaps the window. Leave a field empty for an open end."),
    el("div", {class: "windowfields"}, el("label", {}, "From ", from), el("label", {}, "To ", to)),
    el("label", {}, undated, " Keep rows without a time (settings, accounts, programs)"),
    el("div", {class: "tablebar"},
      el("button", {type: "button", class: "primary", onclick: () => {
        if (from.value && to.value && from.value > to.value) { alert("From is after To."); return; }
        setWindow({from: from.value, to: to.value, undated: undated.checked}); d.close(); d.remove(); }}, "Apply"),
      el("button", {type: "button", onclick: () => { setWindow({from: "", to: ""}); d.close(); d.remove(); }}, "Clear"),
      el("button", {type: "button", onclick: () => { d.close(); d.remove(); }}, "Cancel")));
  d.addEventListener("close", () => d.remove());
  document.body.append(d); d.showModal(); from.focus();
}
// At the top of every page while a window is set: what is filtered, and a way out
function windowNote() {
  if (!winOn()) return null;
  return el("div", {class: "windownote"}, `Time window ${winText()}: tables show the rows inside it` +
    (WINDOW.undated === false ? ", and none without a time. " : " and those without a time. ") +
    "Counts in the menu, the Overview and Start here are for the whole case. ",
    el("button", {type: "button", class: "hitlink", onclick: () => windowPanel()}, "Change"), " \u00B7 ",
    el("button", {type: "button", class: "hitlink", onclick: () => setWindow({from: "", to: ""})}, "Clear"));
}

// ---- the locked search (header): the case search's words kept as every table's filter, page after page ----
// Without it a click in the menu opens a page unfiltered (go clears state.prefill); locked, each page's tables open
// filtered by the words (a table's own filter box still changes that table alone) until Unlock. Kept for this tab
// (sessionStorage), per case, as the time window is.
const LOCK_KEY = "case-summary-lock:" + CASE.title + STORE_SUFFIX;
let LOCK = "";
try { LOCK = String(JSON.parse(sessionStorage.getItem(LOCK_KEY) || '""') || ""); } catch (e) { /* storage unavailable */ }
function setLock(q) {
  LOCK = (q || "").trim();
  try { sessionStorage.setItem(LOCK_KEY, JSON.stringify(LOCK)); } catch (e) { /* storage unavailable: locked until the page is closed */ }
  state.prefill = LOCK;
  lockButton(); draw();
}
function lockButton() {
  const b = document.getElementById("lockbtn");
  if (!b) return;
  b.textContent = LOCK ? `\u{1F512} ${LOCK}` : "\u{1F513} Lock search";
  b.title = LOCK ? `Every page's tables are filtered by "${LOCK}": click to unlock` :
    "Keep the words in the search box as every table's filter while you move between pages";
  b.classList.toggle("on", !!LOCK);
}
function toggleLock() {
  if (LOCK) { setLock(""); return; }
  const q = (document.getElementById("caseq").value || state.q || "").trim();
  if (!q) { alert("Type the words to keep in the search box first, then lock them."); document.getElementById("caseq").focus(); return; }
  setLock(q);
}
function lockNote() {
  if (!LOCK) return null;
  return el("div", {class: "windownote"}, `Search locked on \u201C${LOCK}\u201D: every table opens filtered by these words, ` +
    "and its checkboxes start off so every match shows. A new search replaces the words. Counts in the menu are for the whole case. ",
    el("button", {type: "button", class: "hitlink", onclick: () => setLock("")}, "Unlock"));
}

// Rows hidden by the analyst, as flags are kept: in this browser, per case, by the row's content (rowId)
const HIDE_ROWS_KEY = "case-summary-hidden-rows:" + CASE.title + STORE_SUFFIX;
let HIDDEN_ROWS = {};
try { HIDDEN_ROWS = JSON.parse(localStorage.getItem(HIDE_ROWS_KEY) || "{}") || {}; } catch (e) { /* storage unavailable */ }
function saveHiddenRows() {
  try { localStorage.setItem(HIDE_ROWS_KEY, JSON.stringify(HIDDEN_ROWS)); } catch (e) { /* storage unavailable: hidden until the page is closed */ }
}
function hideButton(r, section, redraw) {
  const id = rowId(r, section), hidden = !!HIDDEN_ROWS[id];
  return el("button", {type: "button", class: "hide" + (hidden ? " on" : ""), "aria-pressed": hidden ? "true" : "false",
    title: hidden ? "Hidden -- click to show this row again" : "Hide this row (\"Show hidden\" above the table brings it back)",
    onclick: () => { if (HIDDEN_ROWS[id]) delete HIDDEN_ROWS[id]; else HIDDEN_ROWS[id] = new Date().toISOString().replace(/\.\d+Z$/, "Z");
      saveHiddenRows(); redraw(); }}, hideIcon(hidden));
}
function flagButton(r, columns, section, box) {
  const id = rowId(r, section);
  const b = el("button", {type: "button", class: "flag"});
  const paint = () => { const on = !!FLAGS[id]; b.replaceChildren(flagIcon(on)); b.classList.toggle("on", on);
    b.title = on ? "Flagged -- click to unflag" : "Flag for the Spreadsheet of Doom"; b.setAttribute("aria-pressed", on ? "true" : "false"); };
  b.addEventListener("click", () => {
    if (FLAGS[id]) delete FLAGS[id]; else FLAGS[id] = flagRecord(r, columns, section, box);
    saveFlags(); paint();
  });
  paint();
  return b;
}
// Spreadsheet of Doom timeline columns. UTC times as "YYYY-MM-DD HH:MM:SS", which Excel and Sheets read as dates.
const SOD_COLUMNS = [["Date/Time (UTC)", f => sodTime(f.time)], ["Time description", f => f.time_desc], ["Host", f => f.host],
  ["Category", f => f.category], ["Artifact", f => f.artifact], ["Summary", f => f.summary], ["Details", f => f.details],
  ["Analyst notes", f => f.note], ["Flagged (UTC)", f => sodTime(f.flagged)], ["Flagged by", f => f.by || ""], ["Case", () => CASE.title]];
function sodTime(v) {
  if (!v) return "";
  const m = /^(\d{4}-\d\d-\d\d)T(\d\d:\d\d:\d\d)(?:\.\d+)?Z$/.exec(v);
  return m ? `${m[1]} ${m[2]}` : String(v);
}
// Image data goes into a spreadsheet: a cell starting with = + - @ (or tab/CR) would be read as a formula.
function csvCell(v) {
  let s = v == null ? "" : String(v);
  if (/^[=+\-@\t\r]/.test(s) && !/^-?\d+(\.\d+)?$/.test(s)) s = "'" + s;
  return /[",\r\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
}
function byTime(a, b) {
  if (!a.time && !b.time) return a.flagged.localeCompare(b.flagged);
  if (!a.time) return 1; if (!b.time) return -1;
  return a.time.localeCompare(b.time);
}
function flagsCsv(list) {
  const lines = [SOD_COLUMNS.map(([h]) => csvCell(h)).join(",")];
  for (const f of [...list].sort(byTime)) lines.push(SOD_COLUMNS.map(([, get]) => csvCell(get(f))).join(","));
  return "\ufeff" + lines.join("\r\n") + "\r\n";
}
function download(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], {type}));
  const a = el("a", {href: url, download: name});
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
const fileSafe = s => String(s).replace(/[^A-Za-z0-9._-]+/g, "_");
function shownFlags() {
  return Object.entries(FLAGS).map(([id, f]) => ({id, ...f})).filter(f => state.host === "*" || f.host === state.host);
}
function flagsPage() {
  const out = [el("h2", {}, "My flags")];
  const list = shownFlags();
  const scope = state.host === "*" ? "" : "-" + state.host;
  const loader = el("input", {type: "file", accept: ".json,application/json", style: "display:none", onchange: e => {
    const file = e.target.files[0]; if (!file) return;
    file.text().then(text => {
      const data = JSON.parse(text), add = data.flags || data;
      if (data.case && data.case !== CASE.title &&
          !confirm(`This file holds flags from the case "${data.case}", not "${CASE.title}". Import them anyway?`)) return;
      // Merged, nothing here overwritten: flags this browser lacks are added, a note is filled in only where the
      // flag here has none, rows hidden in the file are hidden here too, and the report's text only where none is typed
      let n = 0, notes = 0, hid = 0;
      for (const [id, f] of Object.entries(add)) {
        if (!f || typeof f !== "object") continue;
        if (!FLAGS[id]) { FLAGS[id] = f; n++; }
        else if (!FLAGS[id].note && f.note) { FLAGS[id].note = f.note; notes++; }
      }
      if (data.hidden && typeof data.hidden === "object") {
        for (const [id, v] of Object.entries(data.hidden)) if (!HIDDEN_ROWS[id]) { HIDDEN_ROWS[id] = v; hid++; }
        saveHiddenRows();
      }
      if (data.report && typeof data.report === "object") { for (const [k, v] of Object.entries(data.report)) if (REPORT[k] == null) REPORT[k] = v; saveReport(); }
      saveFlags(); draw();
      alert([`${n} flag${n === 1 ? "" : "s"} added`, notes ? `${notes} note${notes === 1 ? "" : "s"} filled in` : "",
        hid ? `${hid} hidden row${hid === 1 ? "" : "s"}` : ""].filter(Boolean).join(", ") + ".");
    }).catch(err => alert("Not a flags file: " + err.message));
  }});
  out.push(el("div", {class: "tablebar flagbar"},
    el("button", {type: "button", class: "primary", disabled: !list.length,
      onclick: () => download(`${fileSafe(CASE.title)}${fileSafe(scope)}-flagged.csv`, flagsCsv(list), "text/csv;charset=utf-8")},
      `Export CSV (${list.length} row${list.length === 1 ? "" : "s"})`),
    el("button", {type: "button", disabled: !flagCount() && !Object.keys(HIDDEN_ROWS).length,
      title: "Every flag with its note, the hidden rows and the report's text, in one file: for another analyst, browser or computer, or to keep with the case",
      onclick: () => download(`${fileSafe(CASE.title)}-flags.json`, JSON.stringify({case: CASE.title, saved: new Date().toISOString(),
        flags: FLAGS, hidden: HIDDEN_ROWS, report: REPORT}, null, 1), "application/json")},
      "Export flags\u2026"),
    el("button", {type: "button", title: "Add the flags, notes and hidden rows of an exported file to this browser's (nothing here is overwritten)",
      onclick: () => loader.click()}, "Import flags\u2026"), loader,
    el("button", {type: "button", disabled: !list.length, onclick: () => {
      if (!confirm(`Remove ${list.length} flag${list.length === 1 ? "" : "s"}${scope ? " for " + state.host : ""}? Notes are lost unless saved.`)) return;
      for (const f of list) delete FLAGS[f.id];
      saveFlags(); draw();
    }}, "Clear")));
  if (!list.length) {
    out.push(el("p", {class: "muted"}, "Nothing flagged" + (scope ? " for " + state.host : "") + " yet. Click the ", flagIcon(false), " at the start of any table row to flag it, or the one in a table's header to flag every row it shows."));
  } else {
    out.push(table(list, [...hostCol(), col("time", "Time (UTC)", {cls: "nw", render: r => r.time ? el("span", {}, t(r.time), r.time_desc ? el("div", {class: "muted"}, r.time_desc) : null) : dash()}),
      col("artifact", "Artifact", {render: r => el("button", {class: "hitlink", title: "Open this section", onclick: () => go({section: r.section, host: r.host || state.host})}, r.artifact),
        text: r => r.artifact + " " + r.category}),
      col("summary", "Summary", {cls: "brk"}),
      col("details", "Details", {cls: "brk wide", render: r => el("pre", {class: "details mono"}, r.details)}),
      col("note", "Analyst notes", {cls: "wide", render: r => el("textarea", {class: "note", placeholder: "Why it matters, IOC, next step\u2026",
        oninput: e => { if (FLAGS[r.id]) { FLAGS[r.id].note = e.target.value; r.note = e.target.value; saveFlags(); } }}, r.note || "")}),
      ...(list.some(f => f.by) ? [col("by", "Flagged by", {cls: "nw", render: r => r.by || dash()})] : []),
      col("remove", "", {render: r => el("button", {type: "button", class: "flag on", title: "Unflag", onclick: () => { delete FLAGS[r.id]; saveFlags(); draw(); }}, flagIcon(true))})],
      {flags: false, sort: "time"}));
  }
  out.push(srcNote("The CSV is a Spreadsheet of Doom timeline: " + SOD_COLUMNS.map(([h]) => h).join(", ") +
    ". Rows are in time order (undated rows last); paste them into the timeline tab or import the file. " +
    "Flags are kept in this browser's storage for this case and come back when the page is regenerated; " +
    "Export flags writes them, with their notes, the hidden rows and the report's text, to a file; Import flags adds such a file's to this " +
    "browser's (another analyst's, or yours from another computer), overwriting nothing. Cells starting with = + - @ get a leading ' so a spreadsheet can't read image data as a formula."));
  return out;
}

// ---- client report: the analyst's findings (flagged rows and their notes), written up, printed to PDF ----
// What goes to a client is what a person chose: the flags (My flags, with their notes) and the text typed here.
// Start here's items are offered as flags to add, never included on their own. The report's own fields are kept in
// this browser with the flags (and in the flags file, Export flags / Import flags). Print -> Save as PDF.
const REPORT_KEY = "case-summary-report:" + CASE.title + STORE_SUFFIX;
let REPORT = {};
try { REPORT = JSON.parse(localStorage.getItem(REPORT_KEY) || "{}") || {}; } catch (e) { /* storage unavailable */ }
function saveReport() { try { localStorage.setItem(REPORT_KEY, JSON.stringify(REPORT)); } catch (e) { /* storage unavailable */ } }
const caseField = label => { const f = ((CASE.case_info || {}).fields || []).find(([l]) => l === label); return f ? f[1] : ""; };
const REPORT_FIELDS = [
  ["title", "Report title", () => `Forensic triage report: ${caseField("Case name") || CASE.title}`],
  ["prepared_for", "Prepared for", () => caseField("Client or organization")],
  ["prepared_by", "Prepared by", () => caseField("Examiner")],
  ["date", "Date", () => new Date().toISOString().slice(0, 10)],
];
const REPORT_TEXTS = [
  ["summary", "Executive summary", "What happened, what was found and what it means, for a reader who reads nothing else."],
  ["conclusions", "Conclusions and recommendations", "What the findings establish, what they don't, and what to do next."],
];
const reportValue = key => REPORT[key] != null ? REPORT[key] : ((REPORT_FIELDS.find(([k]) => k === key) || [])[2] || (() => ""))();
const reportFlags = () => shownFlags().filter(f => !(REPORT.excluded || {})[f.id]).sort(byTime);
// A Start here item as a flag: it then shows in My flags, the CSV and the report like any flagged row.
function startFlagId(x) { return "starthere:" + hash53(x.host + "\u0001" + x.text); }
function addStartFlag(x) {
  FLAGS[startFlagId(x)] = {host: x.host, time: null, time_desc: null, category: "Start here",
    artifact: SECTION_LABEL[x.section] || "Memory image", summary: x.text, details: x.text, note: "",
    flagged: new Date().toISOString().replace(/\.\d+Z$/, "Z"), section: x.section || "overview", ...flagBy()};
  saveFlags();
}

function reportDoc() {
  const doc = el("article", {class: "report"});
  const sect = (title, ...kids) => el("section", {}, el("h2", {}, title), ...kids);
  const para = text => text.split(/\n{2,}/).map(p => el("p", {class: "prewrap"}, p.trim())).filter(p => p.textContent);
  doc.append(el("div", {class: "rhead"}, el("h1", {}, reportValue("title")),
    kv([["Case", caseField("Case name") || CASE.title], ["Case or ticket number", caseField("Case or ticket number")],
        ["Incident date", caseField("Incident date")], ["Prepared for", reportValue("prepared_for")],
        ["Prepared by", reportValue("prepared_by")], ["Date", reportValue("date")]].filter(([, v]) => v))));
  if (reportValue("summary").trim()) doc.append(sect("Executive summary", ...para(reportValue("summary"))));
  // Scope: the systems examined and where their evidence came from
  const bg = caseField("Summary");
  const rows = hosts().map(h => {
    const run = ((h.processing || {}).runs || []).find(r => r.source === "theramin") || ((h.processing || {}).runs || [])[0] || {};
    return {host: h.name, os: [h.system.os, h.system.version, h.system.build && `build ${h.system.build}`].filter(Boolean).join(" "),
      domain: h.system.domain || "", tz: h.system.time_zone ? `${h.system.time_zone} (${h.system.utc_offset || "?"})` : "",
      source: run.detail || "", processed: t(run.finished || run.started) || ""};
  });
  const scope = el("table", {class: "rtable"}, el("colgroup", {}, [17, 20, 10, 16, 22, 15].map(w => el("col", {style: `width:${w}%`}))),
    el("thead", {}, el("tr", {}, ["System", "Windows", "Domain", "Time zone", "Evidence", "Processed (UTC)"].map(x => el("th", {}, x)))),
    el("tbody", {}, rows.map(r => el("tr", {}, [r.host, r.os, r.domain, r.tz, r.source, r.processed].map((v, i) => el("td", {class: i === 4 ? "path" : null}, v || "—"))))));
  doc.append(sect("Scope", ...(bg ? [el("h3", {}, "Background"), ...para(bg)] : []),
    el("p", {}, `${nOf(rows.length, "system")} examined:`), el("div", {class: "rscroll"}, scope)));
  // Findings: the flagged rows in time order (undated last), each with the analyst's note
  const flags = reportFlags();
  const findings = flags.map((f, i) => el("div", {class: "finding"},
    el("h3", {}, `${i + 1}. ${f.artifact}${f.host && CASE.hosts.length > 1 ? " — " + f.host : ""}`),
    f.time ? el("p", {class: "rwhen"}, `${t(f.time)}${f.time_desc ? " · " + f.time_desc : ""}`) : null,
    f.note && f.note.trim() ? para(f.note) : el("p", {class: "muted noprint"}, "No note yet: write why this matters on the left (or in My flags)."),
    f.details && f.details !== f.summary ? el("pre", {class: "rdetails"}, f.details) : el("p", {class: "rdetails-line"}, f.summary)));
  doc.append(sect("Findings", ...(findings.length ? findings
    : [el("p", {class: "muted"}, "No findings yet: flag rows on the pages (or add Start here's items), then write a note for each.")])));
  if (reportValue("conclusions").trim()) doc.append(sect("Conclusions and recommendations", ...para(reportValue("conclusions"))));
  if (REPORT.method !== false) {
    const steps = new Set(hosts().flatMap(h => ((h.processing || {}).parsers || []).map(p => p.parser)));
    const ver = (CASE.tools || {}).theramin_core;
    doc.append(sect("Method",
      el("p", {}, `The evidence was processed with theramin${ver ? ` (theramin-core ${ver})` : ""}: ${nOf(steps.size, "parser step")} read the ` +
        "registry, event logs, file system ($MFT, USN journal), execution artifacts (Prefetch, Amcache, BAM, Shimcache, SRUM), " +
        "persistence (services, scheduled tasks, autostart, WMI, BITS), browsers and user activity, and Hayabusa matched the " +
        "event logs against Sigma rules. The records were normalized into one database per system and summarized; the findings " +
        "above were chosen and described by the examiner from that summary."),
      el("p", {}, `All times are UTC. Summary built ${t(CASE.generated)}.`)));
  }
  return doc;
}

// The report as Markdown: the same sections and order as reportDoc()
function reportMarkdown() {
  const cell = v => String(v == null || v === "" ? "—" : v).replace(/\r?\n/g, " ").replace(/\|/g, "\\|");
  const fence = text => { const longest = Math.max(2, ...(String(text).match(/`+/g) || []).map(x => x.length)); return "`".repeat(longest + 1); };
  const md = [`# ${reportValue("title")}`, ""];
  for (const [k, v] of [["Case", caseField("Case name") || CASE.title], ["Case or ticket number", caseField("Case or ticket number")],
                        ["Incident date", caseField("Incident date")], ["Prepared for", reportValue("prepared_for")],
                        ["Prepared by", reportValue("prepared_by")], ["Date", reportValue("date")]])
    if (v) md.push(`- **${k}:** ${v}`);
  md.push("");
  if (reportValue("summary").trim()) md.push("## Executive summary", "", reportValue("summary").trim(), "");
  md.push("## Scope", "");
  const bg = caseField("Summary");
  if (bg) md.push("### Background", "", bg.trim(), "");
  const hs = hosts();
  md.push(`${nOf(hs.length, "system")} examined:`, "", "| System | Windows | Domain | Time zone | Evidence | Processed (UTC) |", "|---|---|---|---|---|---|");
  for (const h of hs) {
    const run = ((h.processing || {}).runs || []).find(r => r.source === "theramin") || ((h.processing || {}).runs || [])[0] || {};
    md.push("| " + [h.name, [h.system.os, h.system.version, h.system.build && `build ${h.system.build}`].filter(Boolean).join(" "),
      h.system.domain, h.system.time_zone ? `${h.system.time_zone} (${h.system.utc_offset || "?"})` : "", run.detail,
      t(run.finished || run.started)].map(cell).join(" | ") + " |");
  }
  md.push("", "## Findings", "");
  const flags = reportFlags();
  if (!flags.length) md.push("_No findings._", "");
  flags.forEach((f, i) => {
    md.push(`### ${i + 1}. ${f.artifact}${f.host && CASE.hosts.length > 1 ? " — " + f.host : ""}`, "");
    if (f.time) md.push(`*${t(f.time)}${f.time_desc ? " · " + f.time_desc : ""}*`, "");
    if (f.note && f.note.trim()) md.push(f.note.trim(), "");
    const details = f.details && f.details !== f.summary ? f.details : f.summary;
    if (details) { const fn = fence(details); md.push(fn, details, fn, ""); }
  });
  if (reportValue("conclusions").trim()) md.push("## Conclusions and recommendations", "", reportValue("conclusions").trim(), "");
  if (REPORT.method !== false) {
    const doc = reportDoc(), method = [...doc.querySelectorAll("section")].find(s => s.querySelector("h2").textContent === "Method");
    if (method) md.push("## Method", "", ...[...method.querySelectorAll("p")].map(p => p.textContent + "\n"));
  }
  return md.join("\n").replace(/\n{3,}/g, "\n\n").trim() + "\n";
}
function downloadBlob(name, blob) {
  const url = URL.createObjectURL(blob), a = el("a", {href: url, download: name});
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
// Download Markdown always; served by the case server, a PDF it makes and copies kept with the case
function reportCopies() {
  const box = el("div", {class: "rcopies"}), status = el("p", {class: "muted"}), list = el("div", {});
  const stem = () => fileSafe(reportValue("title") || CASE.title);
  const html = () => reportDoc().outerHTML;
  box.append(el("h3", {}, "Copies"));
  const bar = el("div", {class: "tablebar flagbar"},
    el("button", {type: "button", onclick: () => downloadBlob(stem() + ".md", new Blob([reportMarkdown()], {type: "text/markdown;charset=utf-8"}))}, "Download Markdown"));
  box.append(bar, status, list);
  if (!PIVOT_SERVED) {
    status.textContent = "Download PDF and Save to case need the case server (theramin option 5); opened as a file, Print / Save as PDF makes the PDF.";
    return box;
  }
  const busy = (b, on, label) => { b.disabled = on; b.textContent = on ? "Working…" : label; };
  const pdfBtn = el("button", {type: "button", onclick: async () => {
    busy(pdfBtn, true, "Download PDF"); status.textContent = "";
    try {
      const r = await fetch(servedBase() + "/report/pdf", {method: "POST", headers: {"Content-Type": "application/json"},
        body: JSON.stringify({title: reportValue("title"), html: html()})});
      if (!r.ok) { let j = null; try { j = await r.json(); } catch (e) { /* not JSON */ } throw new Error((j && j.error) || `HTTP ${r.status}`); }
      downloadBlob(stem() + ".pdf", await r.blob());
    } catch (e) { status.textContent = "PDF not made: " + e.message; }
    busy(pdfBtn, false, "Download PDF");
  }}, "Download PDF");
  const saveBtn = el("button", {type: "button", onclick: async () => {
    busy(saveBtn, true, "Save to case"); status.textContent = "";
    try {
      const j = await askJson("/report/save", {method: "POST", headers: {"Content-Type": "application/json"},
        body: JSON.stringify({title: reportValue("title"), markdown: reportMarkdown(), html: html(), pdf: !pdfBtn.disabled})});
      status.textContent = `Saved ${j.saved.join(" and ")}` + (j.pdf_error ? ` (no PDF: ${j.pdf_error})` : "") + ".";
      refresh();
    } catch (e) { status.textContent = "Not saved: " + e.message; }
    busy(saveBtn, false, "Save to case");
  }}, "Save to case");
  bar.append(pdfBtn, saveBtn);
  const refresh = () => askJson("/report/saved").then(j => {
    if (!j.pdf) { pdfBtn.disabled = true; pdfBtn.title = "This server has no chrome-headless-shell (install-forensic-tools.sh installs it); use Print / Save as PDF"; }
    list.replaceChildren(el("p", {class: "muted"}, j.saved.length ? `Saved with the case (${j.where}):` : `Nothing saved for this case yet. Save to case keeps the Markdown${j.pdf ? " and the PDF" : ""} in ${j.where}.`),
      j.saved.length ? el("ul", {class: "rsaved"}, j.saved.map(f => el("li", {}, el("a", {href: `${servedBase()}/report/file?${new URLSearchParams({name: f.name})}`}, f.name),
        el("span", {class: "muted"}, ` · ${(f.size / 1024).toFixed(0)} KB · ${t(f.modified)}`)))) : null);
  }).catch(e => { list.replaceChildren(el("p", {class: "muted"}, "Saved copies not listed: " + e.message)); });
  refresh();
  return box;
}

function reportPage() {
  const out = [el("h2", {class: "noprint"}, "Create Report")];
  const editor = el("div", {class: "card reportedit noprint"});
  const redraw = () => { const old = document.querySelector("article.report"); if (old) old.replaceWith(reportDoc()); };
  editor.append(el("p", {class: "muted"}, "The report is built from what you choose: the rows you flag (each with your note) and the text below. " +
    "Everything is kept in this browser with your flags (Export flags on My flags keeps it in a file too). Print → Save as PDF " +
    "writes the report on the right, nothing else."),
    el("div", {class: "tablebar flagbar"}, el("button", {type: "button", class: "primary", onclick: () => window.print()}, "Print / Save as PDF")));
  editor.append(reportCopies());
  for (const [key, label] of REPORT_FIELDS)
    editor.append(el("label", {class: "rfield"}, label, el("input", {type: "text", value: reportValue(key),
      oninput: e => { REPORT[key] = e.target.value; saveReport(); redraw(); }})));
  for (const [key, label, hint] of REPORT_TEXTS)
    editor.append(el("label", {class: "rfield"}, label, el("textarea", {rows: 6, placeholder: hint,
      oninput: e => { REPORT[key] = e.target.value; saveReport(); redraw(); }}, reportValue(key))));
  editor.append(el("label", {class: "rcheck"}, el("input", {type: "checkbox", checked: REPORT.method !== false,
    onchange: e => { REPORT.method = e.target.checked; saveReport(); redraw(); }}), "Include the Method section"));
  // Findings to include: the flags, each with its note (the same note as My flags)
  const flags = shownFlags().sort(byTime);
  editor.append(el("h3", {}, `Findings (${flags.length} flagged${state.host !== "*" ? " for " + state.host : ""})`));
  if (!flags.length) editor.append(el("p", {class: "muted"}, "Nothing flagged yet. Flag rows on the pages, or add items from Start here below."));
  for (const f of flags) {
    const on = !(REPORT.excluded || {})[f.id];
    editor.append(el("div", {class: "rfind"},
      el("label", {class: "rcheck"}, el("input", {type: "checkbox", checked: on, onchange: e => {
        REPORT.excluded = REPORT.excluded || {};
        if (e.target.checked) delete REPORT.excluded[f.id]; else REPORT.excluded[f.id] = true;
        saveReport(); redraw(); }}), el("strong", {}, f.artifact), f.host && CASE.hosts.length > 1 ? ` · ${f.host}` : "", f.time ? ` · ${t(f.time)}` : ""),
      el("div", {class: "muted brk"}, f.summary),
      el("textarea", {class: "note", rows: 3, placeholder: "Why it matters, what it shows (goes in the report)",
        oninput: e => { if (FLAGS[f.id]) { FLAGS[f.id].note = e.target.value; saveFlags(); redraw(); } }}, f.note || "")));
  }
  // Start here as suggestions
  const items = startItems();
  if (items.length) {
    editor.append(el("h3", {}, "Suggestions from Start here"),
      el("p", {class: "muted"}, "What the pages flag automatically. Add one to make it a finding (it becomes a flag), then say what it means."));
    const list = el("ul", {class: "starthere"});
    for (const x of items) {
      const added = !!FLAGS[startFlagId(x)];
      list.append(el("li", {}, badge(START_LEVEL[x.level][0], START_LEVEL[x.level][1]), " ",
        CASE.hosts.length > 1 ? el("span", {class: "chip"}, x.host) : null, " ", x.text, " ",
        added ? el("span", {class: "muted"}, "(added)") : el("button", {type: "button", class: "hitlink", onclick: () => { addStartFlag(x); draw(); }}, "Add as a finding")));
    }
    editor.append(list);
  }
  out.push(el("div", {class: "reportwrap"}, editor, reportDoc()));
  return out;
}

// ---- hiding a host: "Case hosts" takes it out of this page, in this browser, until the page is rebuilt ----
// Kept in local storage per case title for this build of the page only (CASE.generated): a rebuild brings every
// host back. The case database, ClickHouse and the host folder are not changed.
const HIDDEN_KEY = "case-summary-hidden:" + CASE.title + STORE_SUFFIX;
const ALL_HOSTS = CASE.hosts;
let HIDDEN = {};
try { HIDDEN = JSON.parse(localStorage.getItem(HIDDEN_KEY) || "{}") || {}; } catch (e) { /* storage unavailable */ }
for (const [name, generated] of Object.entries(HIDDEN)) if (generated !== CASE.generated) delete HIDDEN[name];
function applyHidden() {
  try { localStorage.setItem(HIDDEN_KEY, JSON.stringify(HIDDEN)); } catch (e) { /* storage unavailable: hidden until the page is closed */ }
  CASE.hosts = ALL_HOSTS.filter(h => !HIDDEN[h.name]);
  if (CASE.hosts.length === 1) state.host = CASE.hosts[0].name;
  else if (state.host !== "*" && !CASE.hosts.some(h => h.name === state.host)) state.host = "*";
}
function setHidden(name, hide) {
  if (hide) HIDDEN[name] = CASE.generated; else delete HIDDEN[name];
  applyHidden(); draw();
}
// Seconds as duration() shows them; under 10 s with a tenth (parsers take fractions of a second).
const secs = v => v == null ? dash() : v < 10 && v % 1 ? `${v.toFixed(1)} s` : duration(Math.round(v));
const secCol = (key, label) => col(key, label, {cls: "nw", render: r => secs(r[key]), sort: r => Number(r[key] ?? -1)});
function processing() {
  const out = [el("h2", {}, "Processing time")];
  const runs = withHost(h => h.processing.runs);
  const stages = withHost(h => ((h.processing.postprocess || {}).stages || []).map(s => ({...s, started: h.processing.postprocess.started})));
  const parsers = withHost(h => h.processing.parsers);
  if (!runs.length && !stages.length) {
    out.push(el("p", {class: "muted"}, "No processing times in the host folders: theramin records them in " +
      "Triage-Timestamp-<HOST>.txt, post-processing in Normalized/postprocess_summary.json."));
    return out;
  }
  out.push(el("h3", {}, "Extraction, parsing and triage"));
  out.push(runs.length ? table(runs, [...hostCol(), col("step", "Step"), tcol("started", "Started"), tcol("finished", "Finished"),
    secCol("seconds", "Took"), secCol("extraction_seconds", "Extraction"), secCol("parser_seconds", "Parsers (sum)"), col("detail", "Source", {cls: "brk mono"})],
    {sort: "started"}) : el("p", {class: "muted"}, "Not recorded (Triage-Timestamp-<HOST>.txt in the host folder)."));
  out.push(el("h3", {}, "Post-processing (the last run for each host)"));
  out.push(stages.length ? table(stages, [...hostCol(), col("stage", "Stage"), tcol("started", "Run started"), secCol("seconds", "Took"),
    col("reused", "", {render: r => r.reused ? badge("reused, already up to date", "ok") : null}),
    col("records", "Records", {cls: "nw", render: r => r.records == null ? dash() : Number(r.records).toLocaleString("en-US"), sort: r => Number(r.records ?? -1)})],
    {flags: false}) : el("p", {class: "muted"}, "Not recorded (Normalized/postprocess_summary.json)."));
  if (parsers.length) {
    out.push(el("h3", {}, "Parsers, slowest first"));
    out.push(table(parsers, [...hostCol(), col("run", "Run"), tcol("started", "Run started"), col("parser", "Parser"), secCol("seconds", "Took"),
      col("error", "Error", {cls: "brk"})], {sort: "seconds", asc: false}));
  }
  out.push(srcNote("From the host folders: Triage-Timestamp-<HOST>.txt (each run's extraction and parser steps) " +
    "and Normalized/postprocess_summary.json (overwritten by each post-processing run). " +
    "Post-processing's case-wide steps (the case DuckDB file, ClickHouse, this page) aren't included."));
  return out;
}

// The dfir-scripts reference (windows-forensic-reference.com): its local copy, served by th_case_query.py at /reference/
// (its home page links every other page).
// The menu's File system pages are the case server's: served, the menu opens them; as a file, a page links them
const SERVER_PAGES = {
  fsbrowse: {path: "fs", title: "Browse filesystem", host: true,
    text: "Each host's folders and files from its $MFT, deleted ones included: open folders in place as a tree, list everything below one, " +
      "filter by name, sort by size or a time. A file opens its $MFT entries and USN history."},
  evidence: {path: "evidence", title: "Evidence files",
    text: "The files copied from each host's disk into its Artifact zips (files_<HOST>.zip: event logs, Prefetch, $MFT ...; " +
      "registry_<HOST>.zip: the hives as on the disk with their logs, and replayed), with a SHA-256 manifest: find a file by name " +
      "in every zip at once, look at it or download it for another tool."},
  casefiles: {path: "jsonl", title: "Case files",
    text: "What theramin wrote for this case: the parsers' records (JSONL, searched as text, opened page by page), their CSV and " +
      "text files, the timeline and the summary."},
};
function serverPageUrl(k) {
  const p = SERVER_PAGES[k], base = PIVOT_SERVED ? location.origin + servedBase() : PIVOTS ? pivotBase() : null;
  if (!p || !base) return null;
  const host = p.host && state.host && state.host !== "*" ? "?" + new URLSearchParams({host: state.host}) : "";
  return `${base.replace(/\/+$/, "")}/${p.path}${host}`;
}
function serverPage(k) {
  const p = SERVER_PAGES[k], url = serverPageUrl(k);
  return [el("h2", {}, p.title), el("p", {}, p.text),
    url ? el("p", {}, el("a", {href: url, target: PIVOT_SERVED ? null : "_blank", rel: "noopener"}, `Open ${p.title.toLowerCase()} \u2192`)) : null,
    srcNote(PIVOT_SERVED ? "A page of the case server." : "This page is opened as a file: the link is to the case server set on the pivot buttons " +
      "(theramin menu 5). The page needs the server.")].filter(Boolean);
}
const fsbrowse = () => serverPage("fsbrowse"), evidence = () => serverPage("evidence"), casefiles = () => serverPage("casefiles");
function dfirref() {
  const out = [el("h2", {}, "DFIR reference (dfir-scripts)")];
  const ref = CASE.dfir_reference || {site: "https://windows-forensic-reference.com/", source: null, pages: []};
  const base = PIVOT_SERVED ? location.origin + servedBase() : PIVOTS ? pivotBase() : null;
  const local = base && ref.pages.length ? base.replace(/\/+$/, "") + "/reference/" : null;
  const link = href => el("a", {href, target: "_blank", rel: "noopener"}, href);
  if (local) out.push(el("p", {}, link(local)));
  else out.push(el("p", {class: "muted"}, "No local copy of the reference was installed with this theramin; it is online at ", link(ref.site), "."));
  out.push(srcNote((local && !PIVOT_SERVED ? "This page is opened as a file: the link is to the case server (theramin menu 5, or th_case_query.py) " +
      "set on the pivot buttons; the reference needs the server (its pages load their data from the files beside them). " : "") +
    "Event ID, Sysmon, registry and Linux references with their Sigma rules and ATT&CK techniques" +
    (ref.source ? `, copied from ${ref.source.repository} at ${ref.source.commit.slice(0, 7)} (${ref.source.date || "date unknown"}); ` +
      "scripts/update_dfir_reference.sh refreshes it. " : ". ") + "Online: " + ref.site));
  return out;
}

function caseHostsPage() {
  const out = [el("h2", {}, "Case hosts")];
  out.push(table(ALL_HOSTS.map(h => ({name: h.name, database: h.database, hidden: !!HIDDEN[h.name]})), [
    col("name", "Host"), col("database", "DuckDB file", {cls: "brk mono"}),
    col("hidden", "In this summary", {render: r => r.hidden ? badge("removed", "warn") : badge("shown", "ok")}),
    col("action", "", {cls: "nw", render: r => el("span", {class: "flagbar"}, r.hidden
      ? el("button", {type: "button", onclick: () => setHidden(r.name, false)}, "Add back")
      : el("button", {type: "button", onclick: () => setHidden(r.name, true)}, "Remove from summary"))})],
    {flags: false, sort: "name"}));
  out.push(srcNote("Removing a host takes it out of every page and the case search here, in this browser only. " +
    "The case database, ClickHouse and the host folder are not changed, and rebuilding the case summary " +
    "(theramin option 6, or processing another image into the case) brings every host back."));
  return out;
}

// ---- Ask AI: an LLM investigating the case through th_case_query.py --llm (case_ask.py) ----
// The conversation lives on the server; this page keeps its id for the tab (session storage) and polls each question.
const ASK = {status: null, conv: null, turns: [], error: null, draft: "", list: null, form: null};
const ASK_KEY = "case-summary-ask:" + CASE.title;
const DOC_REF = /\[?\b([0-9a-f]{40})\b\]?|\*\*([^*\n]+)\*\*|`([^`\n]+)`/g;
function askSave() {
  try { sessionStorage.setItem(ASK_KEY, JSON.stringify({conv: ASK.conv, n: ASK.turns.length})); } catch (e) { /* storage unavailable */ }
}
async function askJson(url, opts) {
  const r = await fetch(servedBase() + url, opts);
  let j = null; try { j = await r.json(); } catch (e) { /* not JSON */ }
  if (!r.ok) throw new Error((j && j.error) || `HTTP ${r.status}`);
  return j;
}
function askRedraw() {
  if (state.section === "ask" && ASK.list && ASK.list.isConnected) { ASK.list.replaceChildren(...askTurns()); askFormState(); }
}
async function askPoll(n) {
  const hold = window.thBusy || (() => {});   // the busy pointer and bar (theme.js) stay on between polls
  hold(true);
  try {
    for (;;) {
      try { ASK.turns[n] = await askJson(`/ask/${ASK.conv}/${n}`); }
      catch (e) { ASK.turns[n] = {...(ASK.turns[n] || {}), done: true, error: e.message}; }
      askRedraw();
      if (ASK.turns[n].done) return;
      await new Promise(res => setTimeout(res, 1200));
    }
  } finally { hold(false); }
}
async function askSubmit(question) {
  ASK.error = null;
  const n = ASK.turns.length;
  ASK.turns.push({question, events: [], done: false});
  askRedraw();
  try {
    const j = await askJson("/ask", {method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({question, conversation: ASK.conv, host: state.host !== "*" ? state.host : null})});
    ASK.conv = j.conversation; askSave();
    ASK.draft = ""; if (ASK.form) ASK.form.box.value = "";
    await askPoll(j.turn);
  } catch (e) { ASK.turns.splice(n, 1); ASK.error = e.message; askRedraw(); }
}
async function askLoad() {
  try { ASK.status = await askJson("/ask/status"); } catch (e) { ASK.status = {enabled: false, error: e.message}; }
  let saved = null;
  try { saved = JSON.parse(sessionStorage.getItem(ASK_KEY) || "null"); } catch (e) { /* storage unavailable */ }
  if (ASK.status.enabled && saved && saved.conv && !ASK.turns.length) {
    ASK.conv = saved.conv;
    for (let i = 0; i < saved.n; i++) {
      try { ASK.turns.push(await askJson(`/ask/${ASK.conv}/${i}`)); } catch (e) { ASK.conv = null; ASK.turns = []; break; }
    }
    ASK.turns.forEach((tn, i) => { if (!tn.done) askPoll(i); });
  }
  if (state.section === "ask") draw();
}
function citeButton(id, cits) {
  const c = cits ? cits[id] : undefined;
  const label = "rec " + id.slice(0, 8);
  if (c === null) return el("button", {type: "button", class: "cite missing", title: `${id}: not in the case's databases (the model may have made it up)`}, label + " ?");
  const title = c ? [c.computer_name, c.artifact_type, t(c.timestamp_utc), c.timestamp_desc].filter(Boolean).join(" · ") : id;
  return el("button", {type: "button", class: "cite", title, onclick: async e => {
    const b = e.currentTarget;
    try { const rec = await askJson(`/record?doc_id=${id}`); showRecord(`${rec.computer_name || ""} · ${rec.artifact_type || ""} · ${id}`, rec); }
    catch (err) { b.title = err.message; b.classList.add("missing"); }
  }}, label);
}
function inline(text, cits) {
  const out = []; let last = 0;
  for (const m of text.matchAll(DOC_REF)) {
    out.push(text.slice(last, m.index));
    out.push(m[1] ? citeButton(m[1], cits) : m[2] ? el("strong", {}, m[2]) : el("code", {}, m[3]));
    last = m.index + m[0].length;
  }
  out.push(text.slice(last));
  return out;
}
// The answer as text: paragraphs, "-"/"1." lists, "#" headings, **bold**, `code` and doc_id citations; never markup.
function answerNodes(text, cits) {
  const box = el("div", {class: "askans"});
  let para = [], list = null;
  const flush = () => { if (para.length) box.append(el("p", {}, inline(para.join("\n"), cits))); para = []; };
  for (const line of text.split("\n")) {
    const bullet = line.match(/^\s*(?:[-*•]|(\d+)[.)])\s+(.*)$/), head = line.match(/^\s*#{1,6}\s+(.*)$/);
    if (bullet) {
      flush();
      const tag = bullet[1] ? "ol" : "ul";
      if (!list || list.tagName.toLowerCase() !== tag) { list = el(tag, {}); box.append(list); }
      list.append(el("li", {}, inline(bullet[2], cits)));
      continue;
    }
    list = null;
    if (head) { flush(); box.append(el("h4", {}, inline(head[1], cits))); }
    else if (!line.trim()) flush();
    else para.push(line);
  }
  flush();
  return box;
}
function askStep(e) {
  if (e.type === "note") return el("li", {class: "asknote"}, e.text);
  const args = e.arguments && Object.keys(e.arguments).length ? JSON.stringify(e.arguments) : "";
  return el("li", {}, el("span", {class: "mono"}, e.name), args ? el("span", {class: "mono"}, " " + (args.length > 300 ? args.slice(0, 300) + "…" : args)) : null,
    e.running ? " — running…" : ` — ${e.error ? "error: " : ""}${e.summary || ""}${e.seconds != null ? ` (${secs(e.seconds)})` : ""}`);
}
function askTurns() {
  return ASK.turns.map(tn => {
    const tools = (tn.events || []).filter(e => e.type === "tool").length;
    const u = tn.usage || {};
    const card = el("div", {class: "askturn"}, el("div", {class: "askq"}, tn.question), tn.host ? el("span", {class: "chip"}, tn.host) : null);
    if ((tn.events || []).length || !tn.done) {
      const steps = el("details", {class: "asksteps", open: !tn.done},
        el("summary", {}, tn.done ? `${tools} tool call${tools === 1 ? "" : "s"}` : `Investigating… ${tools} tool call${tools === 1 ? "" : "s"} so far`),
        el("ol", {}, (tn.events || []).map(askStep)));
      card.append(steps);
    }
    if (tn.answer) card.append(answerNodes(tn.answer, tn.citations));
    if (tn.error) card.append(el("div", {class: "problem"}, tn.error));
    if (tn.done && (u.input_tokens || u.output_tokens)) {
      const missing = Object.values(tn.citations || {}).filter(v => v === null).length;
      card.append(el("div", {class: "src"}, [`${secs(tn.seconds)}`, `${(u.input_tokens || 0).toLocaleString("en-US")} input tokens` +
        (u.cache_read_tokens ? ` (+${u.cache_read_tokens.toLocaleString("en-US")} from cache)` : ""),
        `${(u.output_tokens || 0).toLocaleString("en-US")} output tokens`,
        missing ? `${missing} cited record${missing === 1 ? "" : "s"} not found` : null].filter(Boolean).join(" · ")));
    }
    return card;
  });
}
function askFormState() {
  if (!ASK.form) return;
  const busy = ASK.turns.some(tn => !tn.done);
  ASK.form.send.disabled = busy || !(ASK.status && ASK.status.enabled);
  ASK.form.fresh.disabled = busy || !ASK.turns.length;
  ASK.form.err.textContent = ASK.error || "";
}
// Who answers this analyst's questions: the case server's shared model (set in theramin's menu, option 5 then a), or
// Ollama on the computer they browse from (the case server's /llm/mine: kept per login, or per browser address without
// one; their own computer needs no case's permission). The model list is read from their Ollama when they choose it.
const MINE = {mode: null, model: "", port: "", models: null, listed: "", msg: "", err: "", listErr: "", busy: false};
async function minePost(path, body, done) {
  MINE.busy = true; MINE.err = ""; MINE.msg = "";
  if (state.section === "ask") draw();
  try {
    const j = await askJson(path, {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)});
    if (done) done(j);
  } catch (e) { MINE.err = e.message; }
  MINE.busy = false;
  if (state.section === "ask") draw();
}
async function mineModels() {
  const port = String(MINE.port || "11434").trim();
  MINE.listed = port; MINE.models = null; MINE.listErr = "";
  if (state.section === "ask") draw();
  try {
    const j = await askJson("/llm/mine/models", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({port})});
    MINE.models = j.models || [];
    if (!MINE.models.length) MINE.listErr = "Your Ollama has no models yet: on your computer, run  ollama pull qwen3:8b";
    else if (!MINE.models.includes(MINE.model)) MINE.model = MINE.models[0];
  } catch (e) { MINE.models = []; MINE.listErr = e.message; }
  if (state.section === "ask") draw();
}
function sharedLabel(sh) {
  if (!sh) return "The case server's model: none is set up (theramin's menu, option 5 then a)";
  return `The case server's model: ${sh.model}` + (sh.server ? ` (${sh.server}${sh.address ? " at " + sh.address : ""})` : "");
}
function mineBox(s) {
  const m = s.mine || {};
  if (!m.address) return null;
  const own = m.own;
  if (MINE.mode === null) {
    MINE.mode = own || !m.shared ? "own" : "shared";
    MINE.model = own ? own.model : ""; MINE.port = String(own ? own.port : m.port || 11434);
  }
  if (MINE.mode === "own" && !MINE.listed) setTimeout(mineModels);   // the list, the first time this box is shown
  const radio = (mode, label, disabled) => el("label", {class: "check"}, el("input", {type: "radio", name: "mine-mode",
    checked: MINE.mode === mode, disabled: disabled || null,
    onchange: () => { MINE.mode = mode; MINE.msg = MINE.err = ""; if (mode === "own" && !MINE.listed) mineModels(); else draw(); }}), " ", label);
  const port = el("input", {size: 6, inputmode: "numeric", "aria-label": "Port",
    oninput: e => { MINE.port = e.target.value; }, onchange: () => mineModels()});
  port.value = MINE.port || "";
  const loading = MINE.models === null;
  const names = loading ? [] : [...MINE.models];
  if (MINE.model && !names.includes(MINE.model)) names.unshift(MINE.model);   // the saved one, even if not listed now
  if (!loading && names.length && !MINE.model) MINE.model = names[0];
  const pick = el("select", {"aria-label": "Model", disabled: loading || !names.length || null,
    onchange: e => { MINE.model = e.target.value; }},
    loading ? el("option", {}, "Reading your Ollama's models…")
      : names.length ? names.map(x => el("option", {value: x, selected: x === MINE.model}, x))
      : el("option", {}, "No models found"));
  const ready = MINE.mode === "shared" ? !!m.shared : !!MINE.model;
  const save = el("button", {type: "button", class: "primary", disabled: MINE.busy || !ready || null, onclick: () => {
    const body = MINE.mode === "own" ? {model: MINE.model, port: MINE.port} : {shared: true};
    minePost("/llm/mine", body, j => {
      ASK.status = j; ASK.conv = null; ASK.turns = []; askSave();
      MINE.msg = MINE.mode === "own" ? `Saved: ${MINE.model} on your computer answers your questions` : "Saved: the case server's model answers your questions";
    });
  }}, "Save");
  const out = el("div", {class: "llmform"},
    el("div", {class: "llmrow"}, radio("shared", sharedLabel(m.shared), !m.shared)),
    el("div", {class: "llmrow"}, radio("own", `Ollama on my computer (${m.address})`)));
  if (MINE.mode === "own") {
    out.append(el("div", {class: "llmrow"},
      el("label", {class: "grow"}, "Model", pick),
      el("label", {}, "Port", port)));
    if (MINE.listErr) out.append(el("p", {class: "warn"}, MINE.listErr, " ",
      el("button", {type: "button", onclick: () => mineModels()}, "Try again")));
    out.append(el("p", {class: "src"}, "Your questions, and the case records the model reads to answer them, go to Ollama on your computer. " +
      "It must accept connections from the case server: set OLLAMA_HOST=0.0.0.0:11434 on your computer (on Windows: Settings, " +
      "System, About, Advanced system settings, Environment Variables), restart Ollama, and allow that port through the firewall. " +
      "The model must support tool calls (qwen3 and llama3.1 do). Only your own questions go there."));
  }
  out.append(el("div", {class: "askbar"}, save, MINE.busy ? "Saving…" : null, MINE.msg ? el("span", {class: "ok"}, MINE.msg) : null,
    MINE.err ? el("span", {class: "warn"}, MINE.err) : null));
  return el("div", {class: "llmset"}, el("h3", {}, "Who answers your questions"), out);
}
function ask() {
  const out = [el("h2", {}, "Ask AI")];
  if (!PIVOT_SERVED) {
    out.push(el("p", {class: "muted"}, "Questions about the case are answered by an LLM that queries the case's DuckDB files with read-only tools. " +
      "Open this summary from the case query server (theramin menu 5, or th_case_query.py <case folder>): its Ask page chooses the model " +
      "(the case server's, or Ollama on your computer)."));
    return out;
  }
  if (!ASK.status) { askLoad(); out.push(el("p", {class: "muted"}, "Checking the Ask panel…")); return out; }
  const s = ASK.status;
  if (!s.enabled) {
    const box = mineBox(s);
    out.push(el("p", {class: "muted"}, "Questions about the case are answered by an AI model that reads its records with read-only queries. " +
      (box ? "Choose which model answers yours below." : (s.error || "No model is set up: theramin's menu, option 5 then a."))));
    out.push(box);
    return out;
  }
  // A provider not marked private needs this case's permission before it is sent anything (llm_config.py)
  const consent = allow => async e => {
    e.currentTarget.disabled = true; ASK.error = null;
    try {
      await askJson("/ask/consent", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({allow})});
      ASK.status = null;
    } catch (err) { ASK.error = err.message; }
    draw();
  };
  if (s.needs_consent && !s.consent) {
    out.push(el("p", {class: "src"}, `Answered by ${s.model}. `, badge("not allowed for this case yet", "warn")));
    out.push(el("p", {}, "To answer, the model reads this case's records through read-only tools, and everything it reads is sent to ",
      el("code", {}, s.endpoint), ", a server that theramin's menu doesn't mark as your own. Allow that for this case?"));
    out.push(el("div", {class: "askbar"}, el("button", {type: "button", class: "primary", onclick: consent(true)}, "Allow for this case"),
      ASK.error ? el("span", {class: "warn"}, ASK.error) : null));
    out.push(mineBox(s));
    return out;
  }
  out.push(el("p", {class: "src"}, `Answered by ${s.mine && s.mine.own ? s.mine.own.model + " on your computer" : s.model}, using read-only queries on the case (at most ${s.max_steps} rounds of tool calls a question). `,
    s.mine && s.mine.own ? badge(`your computer: ${s.mine.own.url}`, "ok") : !s.sends_off_machine ? badge("runs on this machine", "ok") : s.private ? badge("your own server (private)", "ok")
      : badge("the case data the model reads leaves this machine", "warn"),
    s.consent && s.consent.allowed ? [" ", badge(`allowed for this case ${s.consent.at || ""}${s.consent.by && s.consent.by !== "th_case_query.py" ? " by " + s.consent.by : ""}`, "warn"), " ",
      el("button", {type: "button", title: "Withdraw this case's permission: no more questions until it is given again",
        onclick: consent(false)}, "Withdraw")] : null,
    " Check what it cites: each rec link opens the record."));
  ASK.list = el("div", {}, askTurns());
  const box = el("textarea", {placeholder: "e.g. What happened on TESTDC02 in the hour around the first high alert?  (Ctrl+Enter asks)",
    "aria-label": "Question", oninput: e => { ASK.draft = e.target.value; }});
  box.value = ASK.draft;
  const submit = () => { const q = box.value.trim(); if (q && !ASK.form.send.disabled) askSubmit(q); };
  box.addEventListener("keydown", e => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); submit(); } });
  const send = el("button", {type: "button", class: "primary", onclick: submit}, "Ask");
  const fresh = el("button", {type: "button", title: "Start again: the model forgets this conversation", onclick: () => {
    ASK.conv = null; ASK.turns = []; ASK.error = null; askSave(); askRedraw(); }}, "New conversation");
  const err = el("span", {class: "warn"});
  ASK.form = {box, send, fresh, err};
  out.push(el("div", {class: "ask"}, ASK.list, el("div", {class: "askform"}, box, el("div", {class: "askbar"}, send, fresh,
    state.host !== "*" ? `Asking about ${state.host} (the host selected above)` : null, err))));
  askFormState();
  out.push(playbookPanel());
  out.push(mineBox(s));
  return out;
}

// The leads (case_playbook.py, case_leads.py): each host's alerts close in time, scored from their records, the highest
// explained by the model above, in the case server; the accounts on the server's Playbook page. Run, stop and
// progress here (PB, polled while it runs).
const PB = {status: null, error: null, timer: null, box: null, min: 3};   // case_playbook.MIN_SCORE
async function pbLoad() {
  try { PB.status = await askJson("/playbook/status"); PB.error = null; } catch (e) { PB.error = e.message; }
  if (PB.box && PB.box.isConnected) PB.box.replaceChildren(...pbBody());
  clearTimeout(PB.timer);
  if (PB.status && (PB.status.running || PB.status.elsewhere) && state.section === "ask") PB.timer = setTimeout(pbLoad, 5000);
}
async function pbPost(what, body) {
  PB.error = null;
  try { PB.status = await askJson(`/playbook/${what}`, {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body || {})}); }
  catch (e) { PB.error = e.message; }
  pbLoad();
}
function pbBody() {
  const st = PB.status;
  if (!st) return [el("p", {class: "muted"}, "Checking…")];
  const page = el("a", {href: location.origin + servedBase() + "/playbook", target: "_blank", rel: "noopener"}, "Open the Playbook page \u2197");
  const last = st.last ? ` Last: ${st.last.host} ${t(st.last.start)} (score ${st.last.score}) \u2192 ${st.last.outcome}.` : "";
  const by = (st.by ? ` Started by ${st.by}.` : "") + (st.running && st.model ? ` Model: ${st.model}.` : "");
  const line = st.running ? (st.total ? `Running: ${st.done} of ${st.total} leads explained.${last}${by}` : `Running: finding and scoring the leads…${by}`)
      + (st.stopping ? " Stopping after this lead…" : "")
    : st.elsewhere ? `A run started on the command line is going: ${st.done} of ${st.total} leads explained.${last}`
    : st.done ? `${st.done} of ${st.total} leads explained${st.done < st.total ? " (stopped part way: Run goes on where it stopped)" : ""}, the last at ${t(st.updated)}.`
    : "Not run on this case yet.";
  const busy = st.running || st.elsewhere;
  const min = el("input", {type: "number", min: "0", step: "1", value: String(PB.min), style: "width:4.5em", "aria-label": "Lowest score to explain",
    title: "Explain the leads with this score or more (3: high alerts, or medium with more; 1: all but known patterns)", disabled: busy,
    onchange: e => { PB.min = parseInt(e.target.value, 10) || 0; }});
  return [
    el("p", {}, `${line}`, st.page ? [" ", page] : null),
    el("div", {class: "askbar"},
      el("label", {class: "muted"}, "Score at least ", min),
      el("button", {type: "button", class: "primary", disabled: busy, title: "Explain the leads not explained yet",
        onclick: e => { e.currentTarget.disabled = true; pbPost("run", {min_score: PB.min}); }}, st.done ? "Run (go on)" : "Run the leads"),
      st.done ? el("button", {type: "button", disabled: busy, title: "Score and explain every lead again, from the start",
        onclick: e => { if (confirm("Explain every lead again? The accounts so far are replaced as the new ones come.")) { e.currentTarget.disabled = true; pbPost("run", {again: true, min_score: PB.min}); } }}, "Run again from the start") : null,
      st.running ? el("button", {type: "button", disabled: st.stopping, onclick: () => pbPost("stop")}, "Stop") : null,
      PB.error || st.error ? el("span", {class: "warn"}, PB.error || st.error) : null)];
}
function playbookPanel() {
  PB.box = el("div", {}, ...pbBody());
  pbLoad();
  return el("details", {class: "llmset", open: true},
    el("summary", {}, "Leads: what each host's alerts add up to"),
    el("p", {class: "muted"}, "Each host's alerts close in time are a lead, scored from its records (alert level, public addresses, " +
      "programs written to user folders, services run from them or through a shell; less for known benign patterns). The model " +
      "that answers your questions (Who answers your questions, below) explains the highest first, each from its window: what " +
      "happened, in order, with its records; no verdict. On one GPU about 40 s a lead; questions asked meanwhile share the model. " +
      "With Ollama on your computer, keep it on until the run ends."), PB.box);
}


// ---- Linux hosts (a UAC collection) and network logs (the Network host, or a host's own logs) ----
// A host's kind (case_report/linux.py read_kinds) decides its menu: the Windows groups for a Windows host, Linux for a
// UAC collection's; Network logs for any host with records th_log_load.py loaded. A summary from before kinds: Windows.
const isWindows = h => !h.kind || h.kind === "windows";
const isLinux = h => h.kind === "linux";
const isNetwork = h => h.kind === "network";
const hasNetlogs = h => !!(h.netlogs && h.netlogs.total);
const NAV_FOR = {"System profile": isWindows, "Access & logons": isWindows, "Program execution": isWindows, "Persistence": isWindows,
  "Files & user activity": isWindows, "Deleted & recovered": isWindows, "Linux": isLinux, "Network logs": hasNetlogs};
// pages of a group every kind of host shows that read Windows event logs only
const NAV_ITEM_FOR = {lateral: isWindows, rdpmap: isWindows, ipaddresses: isWindows};
const lx = h => h.linux || {};
const lxa = h => lx(h).audit || {};
// a system account (uid 1-999: a service such as apache, not a person's login) acting on accounts, sudo or the
// network is what a compromised service looks like
const serviceUid = u => typeof u === "number" && u > 0 && u < 1000;
// a run of the same key (45 <backspace>s) as one "<backspace> ×45" on the page; search and export keep aureport's text
// what was typed at a password prompt, while secret values are hidden
const typedSecret = r => r.password_prompt && !state.reveal;
const squeezeKeys = k => (k || "").replace(/(<[^<>]+>)(?:,\1){2,}/g, m => `${m.split(",")[0]} ×${m.split(",").length}`);
const AUDIT_ACCOUNT_WHAT = {ADD_USER: "added the account", DEL_USER: "deleted the account", ADD_GROUP: "added the group",
  DEL_GROUP: "deleted the group", USER_MGMT: "changed the account", GRP_MGMT: "changed the group", USER_CHAUTHTOK: "changed the password of",
  GRP_CHAUTHTOK: "changed the group password of", ACCT_LOCK: "locked", ACCT_UNLOCK: "unlocked"};
const nl = h => h.netlogs || {};
const lxRows = (pick) => hosts().filter(isLinux).flatMap(h => (pick(lx(h)) || []).map(r => ({host: h.name, ...r})));
const nlRows = (pick) => hosts().filter(hasNetlogs).flatMap(h => (pick(nl(h)) || []).map(r => ({host: h.name, ...r})));
const timeLink = (key, label) => col(key, label, {cls: "nw", render: r => r[key] ? recordLink(r._doc, t(r[key])) : dash(), sort: r => r[key] || ""});
const chips = (key, label) => col(key, label, {render: r => val(r[key] || []), text: r => (r[key] || []).join(" ")});
const monoCol = (key, label) => col(key, label, {cls: "mono brk"});
const loginable = a => a.login_shell || /password set|^empty/.test(a.password || "");
// a package's unit: in /usr/lib or /lib, or snapd's own in /etc (snap-*.mount, snap.*.service: snapd writes them)
const packageUnit = u => /^package/.test(u.location || "") || /^snap[.-]/.test(u.unit || "");
function lxNoData(what) { return el("p", {class: "muted"}, `No ${what}: this page is for Linux hosts (UAC collections).`); }

function lxsystem() {
  const out = [el("h2", {}, "System & accounts (Linux)")];
  const hs = hosts().filter(isLinux);
  if (!hs.length) { out.push(lxNoData("Linux host selected")); return out; }
  for (const h of hs) {
    const s = lx(h).system || {}, c = lx(h).collection || {};
    out.push(el("div", {class: "card"}, multi() ? el("h3", {}, h.name) : null, kv([
      ["Host name", s.hostname], ["Operating system", s.os_name], ["Kernel", s.kernel], ["Time zone", s.time_zone], ["Machine ID", s.machine_id],
      ["Collected", c.started ? `${t(c.started)} to ${t(c.finished) || "?"}` : null], ["UAC version", c["UAC version"]],
      ["Run as", c["Running as"]], ["Mount point", c["Mount point"]], ["Command line", c["Command line"]]])));
  }
  const acc = lxRows(x => x.accounts);
  out.push(el("h3", {}, "Accounts (/etc/passwd, /etc/shadow, /etc/group)"), table(acc, [...hostCol(), col("user", "User"), col("uid", "uid"),
    col("gid", "gid"), chips("groups", "Groups"),
    col("admin_groups", "Admin groups", {render: r => (r.admin_groups || []).length ? badge(r.admin_groups.join(", "), "warn") : dash(), text: r => (r.admin_groups || []).join(" ")}),
    col("shell", "Shell", {cls: "mono"}),
    col("password", "Password", {render: r => !r.password ? dash() : /^empty/.test(r.password) ? badge(r.password, "bad") : r.password}),
    col("hash_type", "Hash type"), col("password_changed", "Changed", {cls: "nw"}), col("account_expires", "Expires", {cls: "nw"}),
    col("home", "Home", {cls: "mono brk"}),
    col("uid_0", "Note", {render: r => r.uid_0 && r.user !== "root" ? badge("uid 0", "bad") : dash(), text: r => r.uid_0 && r.user !== "root" ? "uid 0" : ""})],
    {sort: "uid", toggles: [{label: "Only accounts that can log in", keep: loginable}]}));
  out.push(srcNote("Can log in: a login shell, or a password in shadow. The password hash itself is never read into theramin's records: only its type, and whether the account is locked, has no password or needs none."));
  out.push(el("h3", {}, "sudo rules (/etc/sudoers, /etc/sudoers.d)"), table(lxRows(x => x.sudo_rules), [...hostCol(),
    monoCol("rule", "Rule"), col("file", "File", {cls: "mono"}), tcol("modified", "File modified")]));
  return out;
}

function lxlogins() {
  const out = [el("h2", {}, "Logins & SSH (Linux)")];
  if (!hosts().some(isLinux)) { out.push(lxNoData("Linux host selected")); return out; }
  out.push(el("h3", {}, "Failed logons, then a logon from the same address"), table(lxRows(x => x.logon_after_failures), [...hostCol(),
    col("address", "Address", {cls: "mono"}),
    col("failures", "Failures", {render: r => el("span", {}, fmtN(r.failures),
      el("div", {class: "muted"}, Object.entries(r.sources || {}).filter(([, n]) => n).map(([k, n]) => `${k} ${fmtN(n)}`).join(" · "))),
      text: r => `${r.failures} ${Object.keys(r.sources || {}).join(" ")}`}),
    col("users_tried", "Users tried", {cls: "brk", render: r => val(r.users_tried)}),
    col("first_failure", "Failing", {cls: "nw", render: r => el("span", {}, t(r.first_failure), el("div", {class: "muted"}, `to ${t(r.last_failure)}`))}),
    timeLink("logon", "Logon after"),
    col("logon_user", "As", {render: r => (r.guessed || []).includes(r.logon_user) ? badge(r.logon_user, "bad") : val(r.logon_user),
      text: r => `${r.logon_user || ""} ${(r.guessed || []).length ? "guessed" : ""}`}),
    col("methods", "Method", {render: r => val(r.methods.length ? r.methods : null)}),
    col("logons", "Logons", {render: r => el("span", {}, fmtN(r.logons), r.logon_users.length > 1 ? el("div", {class: "muted"}, r.logon_users.join(", ")) : null)}),
    col("earlier_logons", "Earlier logons", { sort: r => (r.earlier_logons || []).length,
      render: r => (r.earlier_logons || []).length ? el("div", {}, ...r.earlier_logons.slice(0, 5).map(x =>
        el("div", {}, badge(x.user || "?", "warn"), " ", recordLink(x._doc, t(x.time)), x.method ? el("span", {class: "muted"}, ` ${x.method}`) : null)),
        r.earlier_logons.length > 5 ? el("div", {class: "muted"}, `and ${r.earlier_logons.length - 5} more`) : null) : dash(),
      text: r => (r.earlier_logons || []).map(x => `${x.user} ${x.time}`).join(" ")}),
    col("minutes_after_first_failure", "Min. in", {render: r => el("span", {}, fmtN(r.minutes_after_first_failure),
      r.failures_went_on ? el("div", {class: "muted"}, "failures went on") : null)})],
    {sort: "failures", asc: false}));
  out.push(srcNote("An address that failed 5 times or more (sshd's auth log lines, btmp, auditd's failed password checks: the largest " +
    "count, as one attempt is written by several) and then logged on (sshd, wtmp, auditd). Red: it logged on as a user it had failed as. " +
    "A key logon after failed passwords counts too: whoever was guessing had, or put in place, a key."));
  out.push(el("h3", {}, "SSH logons (sshd in the system's auth logs)"), table(lxRows(x => x.ssh_accepted), [...hostCol(),
    timeLink("time", "Time"), col("user", "User"), col("method", "Method"), col("from", "From", {cls: "mono"}), col("port", "Port")],
    {sort: "time", asc: false}));
  out.push(el("h3", {}, "Failed SSH logons (by user and address)"), table(lxRows(x => x.ssh_failed), [...hostCol(),
    col("user", "User"), col("invalid_user", "No such user", {render: r => r.invalid_user ? badge("invalid user", "warn") : dash()}),
    col("from", "From", {cls: "mono"}), col("count", "Attempts"), tcol("first", "First"), tcol("last", "Last")], {sort: "count", asc: false}));
  out.push(el("h3", {}, "sudo commands (the system's auth logs)"), table(lxRows(x => x.sudo_commands), [...hostCol(),
    timeLink("time", "Time"), col("user", "User"), col("as", "As"), monoCol("pwd", "Folder"), monoCol("command", "Command")], {sort: "time", asc: false}));
  out.push(el("h3", {}, "Logins (wtmp, utmp, lastlog)"), table(lxRows(x => x.logins), [...hostCol(),
    timeLink("time", "Time"), col("user", "User"), col("line", "Terminal"), col("from", "From", {cls: "mono"}), col("kind", "Record"),
    col("file", "File", {cls: "mono"})], {sort: "time", asc: false}));
  out.push(el("h3", {}, "Failed logins (btmp)"), table(lxRows(x => x.failed_logins), [...hostCol(),
    col("user", "User"), col("from", "From", {cls: "mono"}), col("count", "Attempts"), tcol("first", "First"), tcol("last", "Last")],
    {sort: "count", asc: false}));
  out.push(el("h3", {}, "Boots and shutdowns (wtmp)"), table(lxRows(x => x.boots), [...hostCol(),
    timeLink("time", "Time"), col("event", "Event"), col("kernel", "Kernel", {cls: "mono"})], {sort: "time", asc: false}));
  out.push(srcNote("SSH logons and sudo commands come from the system's own logs (auth.log, secure), loaded with its /var/log; " +
    "logins from the binary wtmp, utmp, btmp and lastlog files. Lists are capped at the 3,000 newest."));
  return out;
}

// a live process's notes (th_linux_live_parser.py): which are a reason to look first
const LIVE_BAD = /temporary folder|memory \(memfd\)|kernel thread but runs/;
const LIVE_WARN = /LD_PRELOAD|not listed by ps/;
const liveNote = n => LIVE_BAD.test(n) ? badge(n, "bad") : LIVE_WARN.test(n) ? badge(n, "warn") : el("span", {class: "muted"}, n);
const sockAddr = (a, p) => `${a == null ? "*" : a.includes(":") ? "[" + a + "]" : a}:${p == null ? "*" : p}`;
function lxlive() {
  const out = [el("h2", {}, "Processes & network (Linux, live collection)")];
  if (!hosts().some(isLinux)) { out.push(lxNoData("Linux host selected")); return out; }
  const procs = lxRows(x => x.processes), socks = lxRows(x => x.connections);
  if (!procs.length && !socks.length) {
    out.push(el("p", {class: "muted"}, "No processes or sockets: only a collection of a running system has them (UAC's live_response); a disk image's offline collection doesn't."));
    return out;
  }
  out.push(el("h3", {}, "Processes (at collection)"), table(procs, [...hostCol(),
    col("pid", "PID"), col("ppid", "PPID"), col("user", "User"), timeLink("started", "Started"), col("name", "Name"),
    col("exe", "Program", {cls: "mono brk", render: r => !r.exe ? dash() : r.exe_deleted ? el("span", {}, r.exe, " ", el("span", {class: "muted"}, "(deleted)")) : r.exe,
      text: r => (r.exe || "") + (r.exe_deleted ? " (deleted)" : "")}),
    monoCol("command", "Command line"), col("cwd", "Folder", {cls: "mono brk"}),
    col("environment", "Environment", {cls: "mono brk", render: r => r.environment ? val(Object.entries(r.environment).map(([k, v]) => `${k}=${v}`)) : dash(),
      text: r => Object.entries(r.environment || {}).map(([k, v]) => `${k}=${v}`).join(" ")}),
    col("md5", "MD5", {cls: "mono"}),
    col("notes", "Notes", {render: r => (r.notes || []).length ? el("div", {}, ...r.notes.map(n => el("div", {}, liveNote(n)))) : dash(), text: r => (r.notes || []).join(" ")})],
    {sort: "pid", toggles: [{label: "Hide kernel threads", keep: r => !r.kernel_thread},
                            {label: "Only processes with notes", keep: r => (r.notes || []).length, default: false}]}));
  const sockCols = [...hostCol(), col("protocol", "Protocol"), col("state", "State"),
    col("local", "Local", {cls: "mono", render: r => sockAddr(r.local_address, r.local_port) + (r.interface ? ` (${r.interface})` : ""), text: r => sockAddr(r.local_address, r.local_port)}),
    col("remote", "Remote", {cls: "mono", render: r => sockAddr(r.remote_address, r.remote_port), text: r => sockAddr(r.remote_address, r.remote_port)}),
    col("process", "Process", {render: r => (r.processes || []).length ? val(r.processes.map(p => `${p.name} (${p.pid})`)) : dash(),
      text: r => (r.processes || []).map(p => `${p.name} ${p.pid}`).join(" ")})];
  out.push(el("h3", {}, "Listening (TCP LISTEN, UDP unconnected)"), table(socks.filter(r => r.listening), sockCols,
    {sort: "local", toggles: [{label: "Hide loopback (127.0.0.0/8, ::1)", keep: r => !/^(127\.|::1$)/.test(r.local_address || ""), default: false}]}));
  out.push(el("h3", {}, "Connections (established and closing)"), table(socks.filter(r => !r.listening), sockCols, {sort: "remote"}));
  out.push(srcNote("From UAC's live_response: ps (start times in the system's time zone, from uac.log), /proc/<pid>/exe and cwd, the program's MD5, " +
    "each process's comm, status, cmdline and a few environment variables, and ss (else netstat) for sockets. " +
    "A program \"(deleted)\" was deleted or replaced since the process started: after a package upgrade that is usual. " +
    "\"Not listed by ps\": in /proc but not in ps's list, which a process that started or ended between the two shows too."));
  out.push(el("h3", {}, "Network settings at collection"));
  out.push(table(lxRows(x => x.interfaces), [...hostCol(), col("name", "Interface", {cls: "mono"}), col("state", "State"),
    col("mac", "MAC", {cls: "mono"}), col("addresses", "Addresses", {cls: "mono brk", render: r => val((r.addresses || []).map(a => a.address + (a.dynamic ? " (dynamic)" : ""))),
      text: r => (r.addresses || []).map(a => a.address).join(" ")}), col("mtu", "MTU"), col("master", "Bridge")], {sort: "name"}));
  out.push(table(lxRows(x => x.dns), [...hostCol(), col("device", "Interface", {render: r => val(r.device || r.file)}),
    col("nameservers", "DNS servers", {cls: "mono", render: r => val(r.nameservers)}), col("search", "Search domains", {render: r => val(r.search)})]));
  out.push(table(lxRows(x => x.routes), [...hostCol(), col("destination", "Destination", {cls: "mono"}), col("via", "Gateway", {cls: "mono"}),
    col("dev", "Interface", {cls: "mono"}), col("src", "Source", {cls: "mono"}), col("proto", "From"), col("metric", "Metric"),
    col("flags", "Flags", {render: r => val(r.flags)})]));
  out.push(table(lxRows(x => x.neighbors), [...hostCol(), col("address", "Neighbour (ARP/NDP)", {cls: "mono"}), col("mac", "MAC", {cls: "mono"}),
    col("device", "Interface", {cls: "mono"}), col("state", "State")], {sort: "address"}));
  out.push(table(lxRows(x => x.firewall), [...hostCol(), col("table", "Table"), col("chain", "Chain", {cls: "mono"}),
    col("target", "Target or policy", {render: r => r.policy ? badge(`policy ${r.policy}`, "none") : val(r.target || "(none)"), text: r => r.policy || r.target || ""}),
    col("protocol", "Protocol", {render: r => r.policy ? dash() : val(r.protocol === "0" ? "all" : r.protocol)}),
    col("in", "In"), col("out", "Out"), col("source", "Source", {cls: "mono"}), col("destination", "Destination", {cls: "mono"}),
    monoCol("match", "Match"), col("packets", "Packets")]));
  for (const h of hosts().filter(isLinux)) for (const r of lx(h).firewall_rulesets || [])
    out.push(el("details", {}, el("summary", {}, `${multi() ? h.name + ": " : ""}nft list ruleset (${fmtN(r.lines)} lines)`), el("pre", {class: "mono brk"}, r.text)));
  out.push(srcNote("ip addr, ip route and ip neighbor show; the DNS servers each interface uses (nmcli device show) and /etc/resolv.conf when it is a file " +
    "the collection holds (often a link to systemd-resolved's runtime stub, which it doesn't); iptables -L -v -n and -t nat (iptables-nft writes " +
    "protocol 0 for all); nft list ruleset as it was."));
  return out;
}

function lxaudit() {
  const out = [el("h2", {}, "Audit log (auditd, Linux)")];
  if (!hosts().some(isLinux)) { out.push(lxNoData("Linux host selected")); return out; }
  const hs = hosts().filter(isLinux).filter(h => lxa(h).total);
  if (!hs.length) { out.push(el("p", {class: "muted"}, "No audit.log records: auditd wasn't running, or /var/log/audit wasn't in the collection.")); return out; }
  for (const h of hs) out.push(el("p", {class: "muted"}, `${multi() ? h.name + ": " : ""}${fmtN(lxa(h).total)} records, ${t(lxa(h).first)} to ${t(lxa(h).last)}.`));
  const rows = k => hs.flatMap(h => (lxa(h)[k] || []).map(r => ({host: h.name, ...r})));
  const result = col("result", "Result", {render: r => !r.result ? dash() : r.result === "success" ? r.result : badge(r.result, "warn")});
  const by = col("by", "By", {render: r => !r.by ? dash() : serviceUid(r.by_uid) ? badge(r.by, "bad") : r.by});
  out.push(el("h3", {}, "Keystrokes (TTY records: pam_tty_audit, and the shell's own command lines)"));
  out.push(el("div", {class: "tablebar"}, el("label", {}, el("input", {type: "checkbox", checked: state.reveal,
    onchange: e => { state.reveal = e.target.checked; draw(); }}), "Show secret values")));
  out.push(table(rows("keystrokes"), [...hostCol(),
    timeLink("time", "Time"), by, col("session", "Session"),
    col("program", "Program", {render: r => r.password_prompt ? badge(`${r.program}: typed at its password prompt`, "warn") : val(r.program),
      text: r => r.program || ""}),
    col("keys", "Keys", {cls: "mono brk wide", render: r => r.password_prompt ? secret(r.keys) : val(squeezeKeys(r.keys)),
      text: r => typedSecret(r) ? "(hidden: typed at a password prompt; Show secret values)" : r.keys || ""})], {sort: "time"}));
  out.push(srcNote("Keys read as aureport --tty shows them: quoted runs are what was typed, <ret>, <backspace>, <tab>, <up> and the like are the keys between them. " +
    "One line typed into sudo, su, passwd, ssh, login, mysql and other programs that ask for one is taken for a password (not \"yes\" or \"no\"): hidden until Show secret values (shared with the Credentials page), " +
    "and left out of the search and of flagged rows while hidden. The file itself holds it, as it holds the other secrets."));
  out.push(el("h3", {}, "Commands run through sudo (USER_CMD)"), table(rows("commands"), [...hostCol(),
    timeLink("time", "Time"), by, monoCol("folder", "Folder"), monoCol("command", "Command"), col("terminal", "Terminal"), result],
    {sort: "time", asc: false}));
  out.push(el("h3", {}, "Logins and logouts (USER_LOGIN, USER_LOGOUT)"), table(rows("logins"), [...hostCol(),
    timeLink("time", "Time"), col("event", "Event"), col("account", "Account"), result, col("program", "Program", {cls: "mono"}),
    col("terminal", "Terminal"), col("from", "From", {cls: "mono"}), col("session", "Session")],
    {sort: "time", asc: false, toggles: [{label: "Only failed", keep: r => r.result && r.result !== "success", default: false}]}));
  out.push(el("h3", {}, "Failed authentication (PAM: USER_AUTH, USER_ACCT, USER_ERR, USER_LOGIN; by account and address)"),
    table(rows("auth_failed"), [...hostCol(), col("type", "Record"), col("account", "Account"), col("from", "From", {cls: "mono"}),
      col("program", "Program", {cls: "mono"}), col("count", "Attempts"), tcol("first", "First"), tcol("last", "Last")], {sort: "count", asc: false}));
  out.push(el("h3", {}, "Account and group changes (useradd, usermod, passwd ...)"), table(rows("accounts"), [...hostCol(),
    timeLink("time", "Time"), col("type", "Record"), col("op", "Operation"), col("account", "Account"), by,
    col("program", "Program", {cls: "mono"}), col("domain", "SELinux domain", {cls: "mono"}), result],
    {sort: "time", asc: false, toggles: [{label: "Hide role changes at login (USER_ROLE_CHANGE)", keep: r => r.type !== "USER_ROLE_CHANGE"}]}));
  out.push(el("h3", {}, "Security changes (SELinux mode and policy, audit rules, promiscuous mode, crashes)"), table(rows("security"), [...hostCol(),
    timeLink("time", "Time"), col("type", "Record"),
    col("what", "What", {cls: "brk", render: r => /permissive|promiscuous mode on/.test(r.what || "") ? badge(r.what, "bad") : val(r.what), text: r => r.what || ""}),
    by, col("program", "Program", {cls: "mono"}), col("domain", "SELinux domain", {cls: "mono"})], {sort: "time", asc: false}));
  out.push(el("h3", {}, "SELinux denials (AVC, USER_AVC: by domain, program, permission and target)"), table(rows("denials"), [...hostCol(),
    col("domain", "Domain", {cls: "mono"}), col("program", "Program", {cls: "mono brk"}), col("uid", "uid"), col("permissions", "Denied", {cls: "mono"}),
    col("class", "Class"), col("target", "Target type", {cls: "mono"}), chips("examples", "Examples"), col("count", "Times"),
    tcol("first", "First"), tcol("last", "Last")], {sort: "count", asc: false}));
  out.push(srcNote("From the host's /var/log/audit/audit.log. A denial's program and uid come from the SYSCALL record of the same event (same time and serial). " +
    "By: the login's uid (auid) when there was a login, else the process's own; a red name is a system account (uid 1-999), as a service such as a web server runs. Lists are capped at the 3,000 newest."));
  return out;
}

const PERSIST_FILES = ["rc_local", "ld_preload", "environment", "profile", "user_profile", "motd_script", "udev_rule", "autostart", "kernel_module", "init_script"];
function lxpersist() {
  const out = [el("h2", {}, "Persistence (Linux)")];
  if (!hosts().some(isLinux)) { out.push(lxNoData("Linux host selected")); return out; }
  const p = k => lxRows(x => (x.persistence || {})[k]);
  const cron = [...p("cron_job").map(r => ({...r, kind: "cron"})), ...p("anacron_job").map(r => ({...r, kind: "anacron", schedule: `every ${r.period}`})),
    ...p("at_job").map(r => ({...r, kind: "at", command: (r.lines || []).join("; ")})),
    ...p("cron_script").map(r => ({...r, kind: `cron.${r.period}`, command: r.script}))];
  out.push(el("h3", {}, "Scheduled: cron, anacron, at"), table(cron, [...hostCol(), col("kind", "Kind"), col("schedule", "Schedule", {cls: "mono"}),
    col("run_as", "Runs as"), monoCol("command", "Command"), col("file", "File", {cls: "mono"}), tcol("modified", "File modified")], {sort: "modified", asc: false}));
  const units = p("systemd_unit");
  out.push(el("h3", {}, "systemd units"), table(units, [...hostCol(), col("unit", "Unit", {cls: "mono"}),
    col("state", "State", {render: r => r.state === "enabled" ? badge("enabled", "warn") : val(r.state)}), col("location", "Location"),
    col("exec", "Commands", {cls: "mono brk", render: r => val((r.exec || []).map(e => e.replace(/^ExecStart=/, ""))), text: r => (r.exec || []).join(" ")}),
    col("user", "User"), col("description", "Description"), chips("wantedby", "Wanted by"), tcol("modified", "File modified")],
    {sort: "modified", asc: false, toggles: [{label: "Hide packages' and snapd's units", keep: r => !packageUnit(r)},
                                              {label: "Only enabled", keep: r => r.state === "enabled", default: false}]}));
  out.push(el("h3", {}, "SSH keys allowed in (authorized_keys)"), table(p("ssh_authorized_key"), [...hostCol(), col("owner", "Account"),
    col("key_type", "Type"), col("fingerprint", "Fingerprint (SHA256)", {cls: "mono"}), col("comment", "Comment"),
    col("forced_command", "Forced command", {cls: "mono brk"}), monoCol("options", "Options"), tcol("modified", "File modified")]));
  const files = PERSIST_FILES.flatMap(k => p(k).map(r => ({...r, kind: k.replace(/_/g, " ")})));
  out.push(el("h3", {}, "Start-up files: rc.local, ld.so.preload, profiles, motd scripts, udev rules, autostart, modules, init.d"),
    table(files, [...hostCol(), col("kind", "Kind",
      {render: r => r.kind === "ld preload" && (r.lines || []).length ? badge("ld.so.preload", "bad") : r.kind}),
      col("file", "File", {cls: "mono brk"}), tcol("modified", "File modified"), col("line_count", "Lines"),
      col("lines", "Content (first lines)", {cls: "mono brk", render: r => el("span", {title: (r.lines || []).join("\n")},
        (r.exec || r.runs || r.lines || []).slice(0, 4).join(" ⏎ ") || "—"), text: r => (r.lines || []).join(" ")})],
      {sort: "modified", asc: false}));
  out.push(srcNote("A unit's state is systemctl's at collection (live_response), else enabled when a *.wants link points to it (the bodyfile). " +
    "Times are the files' modified times as UAC copied them: a job or unit has no time of its own."));
  return out;
}

function lxhistory() {
  const out = [el("h2", {}, "Shell history (Linux)")];
  if (!hosts().some(isLinux)) { out.push(lxNoData("Linux host selected")); return out; }
  for (const h of hosts().filter(isLinux)) if ((lx(h).history_total || 0) > (lx(h).history || []).length)
    out.push(el("p", {class: "muted"}, `${h.name}: the first ${fmtN(lx(h).history.length)} of ${fmtN(lx(h).history_total)} commands; the record search has them all.`));
  out.push(table(lxRows(x => x.history), [...hostCol(), col("user", "User"), col("shell", "Shell"), col("order", "#"),
    monoCol("command", "Command"), timeLink("time", "Time"), col("file", "File", {cls: "mono"}), tcol("file_modified", "File modified")],
    {sort: "order"}));
  out.push(srcNote("A command has a time only when the shell recorded one (bash's #epoch lines with HISTTIMEFORMAT, zsh's extended history, fish). " +
    "# is the command's place in its file; the file's modified time is when it was last written."));
  return out;
}

function lxfiles() {
  const out = [el("h2", {}, "Files worth a look (Linux bodyfile)")];
  if (!hosts().some(isLinux)) { out.push(lxNoData("Linux host selected")); return out; }
  const fcols = [...hostCol(), col("path", "Path", {cls: "mono brk wide"}), col("mode", "Mode", {cls: "mono"}), col("owner", "Owner"), bcol("size", "Size"),
    timeLink("modified", "Modified"), tcol("changed", "Changed"), tcol("born", "Born"), tcol("accessed", "Accessed")];
  const rk = CASE.rkhunter_catalogue || {};
  out.push(el("h3", {}, `Known rootkit files and folders (rkhunter${rk.rkhunter_version ? " " + rk.rkhunter_version : ""})`),
    table(lxRows(x => x.rootkits), [...hostCol(), col("path", "Path", {cls: "mono brk wide"}), col("kind", "Kind"),
      col("rootkits", "rkhunter says", {render: r => el("span", {}, ...r.rootkits.map(n => badge(n, "bad")), ...r.what.map(w => badge(w, "warn"))),
        text: r => r.rootkits.concat(r.what).join(" ")}),
      col("mode", "Mode", {cls: "mono nw"}), col("owner", "Owner"), bcol("size", "Size"), timeLink("modified", "Modified"),
      tcol("changed", "Changed"), tcol("born", "Born")]));
  out.push(srcNote("rkhunter's known rootkit test, as its default mode runs it: each rootkit's files (a regular file there) and folders " +
    "(a folder there) in red, its list of possible rootkit paths in amber with what it says each is. " +
    (rk.rkhunter_version ? `rkhunter ${rk.rkhunter_version} (${fmtN(rk.rootkits || 0)} rootkits, ${fmtN((rk.files || 0) + (rk.dirs || 0))} paths, ` +
      `${fmtN(rk.possible || 0)} possible; GPL-2.0, Michael Boelen and the rkhunter project); its kernel symbol checks need /proc/kallsyms, which a collection doesn't hold.` :
      "The lists were missing when this summary was built.")));
  out.push(el("h3", {}, "Executable files in temporary folders (/tmp, /var/tmp, /dev/shm, /run/user)"),
    table(lxRows(x => x.temp_executables), fcols, {sort: "modified", asc: false}));
  out.push(el("h3", {}, "SUID and SGID files"), table(lxRows(x => x.suid), fcols,
    {sort: "path", toggles: [{label: "Hide the usual places (/usr/bin, /usr/lib, snaps, container images)", keep: r => !r.usual}]}));
  const w = hosts().filter(isLinux).map(h => lx(h).recent_window).find(Boolean);
  out.push(el("h3", {}, `Changed in system folders and homes in the ${w ? w.days : 14} days before the collection${w ? ` (until ${t(w.until)})` : ""}`),
    table(lxRows(x => x.recent_changes), fcols, {sort: "modified", asc: false,
      toggles: [{label: "Hide home folders", keep: r => !/^\/(home|root)\//.test(r.path || ""), default: false}]}));
  out.push(srcNote("From UAC's bodyfile (every file's stat). Changed is the inode's change time, which a copy or touch can't set back; " +
    "Born is the birth time (0 on file systems with none). Each list is capped at 2,000; the record search has every file (linux:file)."));
  return out;
}

// ---- GTFOBins (case_report/gtfobins.py): SUID files, sudo rules and command lines the catalogue knows ----
const gtfo = h => lx(h).gtfobins || {};
const GTFO_LABEL = {"shell": "shell", "command": "command", "reverse-shell": "reverse shell", "bind-shell": "bind shell",
  "library-load": "library load", "privilege-escalation": "privilege escalation", "file-read": "file read", "file-write": "file write"};
const GTFO_ESCAPE = new Set(["shell", "command", "reverse-shell", "bind-shell", "library-load", "privilege-escalation"]);
const gtfoFns = (fs, level) => (fs || []).map(f => badge(GTFO_LABEL[f] || f, GTFO_ESCAPE.has(f) ? level : "none"));
// the catalogue's entry for a row's program, from the summary itself (no network: an air-gapped machine reads it too)
const onlineLink = url => url ? el("a", {href: url, target: "_blank", rel: "noopener", class: "muted", title: url}, " (online)") : null;
function gtfoEntry(r) {
  const h = hosts().find(x => x.name === r.host) || hosts().find(isLinux) || {};
  const e = ((lx(h).gtfobins || {}).entries || {})[r.entry];
  if (!e) return null;
  return el("details", {}, el("summary", {}, "GTFOBins' entry" + (e.context ? ` (${e.context})` : "")),
    e.comment ? el("p", {class: "muted"}, e.comment) : null,
    ...e.functions.map(f => el("div", {}, el("div", {}, el("b", {}, f.label), f.description ? el("span", {class: "muted"}, ` -- ${f.description}`) : null),
      ...f.examples.map(x => el("div", {},
        x.via ? el("div", {class: "muted"}, `through ${x.via}`) : null,
        el("pre", {class: "mono wrap"}, x.code),
        x.listener ? el("div", {class: "muted"}, "listener: ", el("span", {class: "mono"}, x.listener)) : null,
        x.capabilities ? el("div", {class: "muted"}, `needs ${x.capabilities.join(", ")}`) : null,
        x.comment ? el("div", {class: "muted"}, x.comment) : null)))));
}
const gtfoProg = r => el("span", {}, r.program || "?", onlineLink(r.page),
  (r.mitre || []).length ? el("div", {class: "muted", title: "MITRE ATT&CK techniques the catalogue gives"}, r.mitre.join(", ")) : null,
  gtfoEntry(r));
function lxgtfo() {
  const out = [el("h2", {}, "GTFOBins (Linux)")];
  if (!hosts().some(isLinux)) { out.push(lxNoData("Linux host selected")); return out; }
  for (const h of hosts().filter(isLinux)) {
    if (!lx(h).gtfobins) { out.push(el("p", {class: "muted"}, `${h.name}: this summary was written before this page (option 6 rebuilds it).`)); continue; }
    const s = gtfo(h).summary || {}, c = gtfo(h).checked || {};
    out.push(el("p", {}, `${h.name}: ${nOf(s.suid || 0, "SUID/SGID program")} (${s.suid_root || 0} with root's rights), ` +
      `${nOf(s.sudo || 0, "sudo command")} (${s.sudo_nopasswd || 0} with no password), ${nOf(s.commands || 0, "command line")} like an example; ` +
      "checked: " + (Object.entries(c).map(([k, v]) => `${k} ${fmtN(v)}`).join(", ") || "none") + "."));
  }
  out.push(el("h3", {}, "SUID and SGID programs the catalogue lists"), table(lxRows(x => (x.gtfobins || {}).suid), [...hostCol(),
    col("path", "Path", {cls: "mono brk", render: r => el("span", {}, r.path, r.usual ? null : el("div", {}, badge("outside the usual places", "warn")))}),
    col("program", "Program", {render: gtfoProg, text: r => `${r.program} ${(r.mitre || []).join(" ")}`}),
    col("mode", "Mode", {cls: "mono nw"}), col("owner", "Owner"),
    col("rights", "Runs with", {render: r => r.level === "bad" ? badge(r.rights, "bad") : r.rights}),
    col("functions", "Can, run SUID/SGID", {render: r => gtfoFns(r.functions, r.level === "bad" ? "bad" : "warn"), text: r => r.functions.join(" ")}),
    timeLink("changed", "Changed"), tcol("modified", "Modified")], {sort: "path"}));
  out.push(srcNote("A program the catalogue can use in its SUID context, found SUID or SGID in the bodyfile. Changed is the inode's change " +
    "time: a chmod u+s sets it. Programs SUID by design (passwd, su, sudo, mount, pkexec) have nothing in that context and aren't listed. " +
    "SGID alone runs with the file's group's rights (ssh-agent is SGID on Red Hat systems)."));
  out.push(el("h3", {}, "sudo rules allowing a program the catalogue lists"), table(lxRows(x => (x.gtfobins || {}).sudo), [...hostCol(),
    col("who", "Who", {cls: "mono"}), col("runas", "As", {cls: "mono", render: r => val(r.runas || "root")}),
    col("nopasswd", "Password", {render: r => r.nopasswd ? badge("NOPASSWD", "warn") : "asked"}),
    monoCol("command", "Command"), col("program", "Program", {render: gtfoProg, text: r => `${r.program} ${(r.mitre || []).join(" ")}`}),
    col("functions", "Can, through sudo", {render: r => gtfoFns(r.functions, r.level), text: r => r.functions.join(" ")}),
    monoCol("rule", "Rule"), col("file", "File", {cls: "mono"}), timeLink("modified", "File modified")]));
  out.push(srcNote("Whoever a rule lets run one of these as root can get what the catalogue lists as root, whatever the rule meant " +
    "(an editor, a pager, a package manager). Cmnd_Alias names are followed; an ALL rule is on System & accounts."));
  out.push(el("h3", {}, "Command lines like the catalogue's examples"), table(lxRows(x => (x.gtfobins || {}).commands), [...hostCol(),
    timeLink("time", "First"), tcol("last", "Last"), col("count", "Times"), col("source", "Where"), col("user", "User"),
    monoCol("command", "Command"),
    col("function", "Looks like", {render: r => badge(GTFO_LABEL[r.function] || r.function, "bad")}),
    col("by", "Matched", {cls: "brk", render: r => r.by === "gtfobins"
      ? el("span", {}, `GTFOBins: ${r.program}`, onlineLink(r.page), el("div", {class: "mono muted brk"}, r.example || ""), gtfoEntry(r))
      : el("span", {title: "theramin's own pattern, not the catalogue's"}, "theramin: ", r.pattern || ""),
      text: r => `${r.by} ${r.program || ""} ${r.example || r.pattern || ""}`})], {sort: "time", asc: false}));
  const cat = CASE.gtfobins_catalogue || {};
  out.push(srcNote("A command matches when it runs the program (also behind sudo, env, nohup and the like) and holds every word of one of the " +
    "catalogue's examples of a shell, reverse or bind shell, command, library load or privilege escalation, with its placeholders " +
    "(attacker.com, port numbers, /path/to/...) left out; a shell alone (sudo /bin/sh) doesn't count. theramin's own patterns catch the usual " +
    "forms the catalogue writes otherwise: /dev/tcp redirections, pty.spawn, nc -e, a named pipe to a shell, find -exec sh, an interpreter's " +
    "one-liner running a shell. Every distinct shell history command is checked; sudo's, auditd's and the live processes' as their pages keep them. " +
    "File capabilities aren't collected, so the catalogue's capabilities context isn't used. " +
    (cat.fetched ? `Catalogue: GTFOBins (gtfobins.github.io, GPL-3.0), ${fmtN(cat.entries || 0)} programs, fetched ${t(cat.fetched)}` +
      (cat.gtfobins_commit ? `, commit ${cat.gtfobins_commit.slice(0, 12)}` : "") + "." : "The catalogue was missing when this summary was built.")));
  return out;
}

// ---- SigmaHQ's Linux rules (case_report/linux_sigma.py, sigma_rules.py) ----
const sig = h => lx(h).sigma || {};
const SIGMA_LEVELS = ["critical", "high", "medium", "low", "informational"];
// a rule's YAML as SigmaHQ wrote it, from the summary (no network needed)
const sigmaText = r => r.text ? el("details", {}, el("summary", {}, "the rule"), el("pre", {class: "mono wrap"}, r.text)) : null;
const sigmaBadge = lv => badge(lv, lv === "critical" || lv === "high" ? "bad" : lv === "medium" ? "warn" : "none");
// one row per host, rule and source: its hits' count, times, users and a few of them
function sigmaRows() {
  const out = [];
  for (const h of hosts().filter(isLinux)) {
    const g = sig(h), by = new Map();
    for (const x of g.hits || []) {
      const k = `${x.rule}\u0000${x.source}`;
      if (!by.has(k)) by.set(k, {host: h.name, rule: x.rule, source: x.source, ...(g.rules[x.rule] || {}), hits: [], count: 0, users: new Set(), first: null, last: null});
      const r = by.get(k);
      r.hits.push(x); r.count += x.count || 1;
      if (x.user) r.users.add(x.user);
      if (x.time) { r.first = !r.first || x.time < r.first ? x.time : r.first; r.last = !r.last || x.time > r.last ? x.time : r.last; }
    }
    out.push(...[...by.values()].map(r => ({...r, users: [...r.users]})));
  }
  return out;
}
function lxsigma() {
  const out = [el("h2", {}, "Sigma rules (Linux)")];
  if (!hosts().some(isLinux)) { out.push(lxNoData("Linux host selected")); return out; }
  for (const h of hosts().filter(isLinux)) {
    if (!lx(h).sigma) { out.push(el("p", {class: "muted"}, `${h.name}: this summary was written before this page (option 6 rebuilds it).`)); continue; }
    const g = sig(h), sm = g.summary || {};
    out.push(el("p", {}, `${h.name}: ${fmtN(g.ran)} of ${fmtN(g.total)} rules ran; rules with hits: ` +
      SIGMA_LEVELS.map(lv => `${lv} ${sm[lv] || 0}`).join(", ") + ". Checked: " +
      Object.entries(g.events || {}).map(([k, v]) => `${k} ${fmtN(v)}`).join(", ") + "."));
  }
  const rows = sigmaRows();
  out.push(table(rows, [...hostCol(),
    col("level", "Level", {render: r => sigmaBadge(r.level), sort: r => SIGMA_LEVELS.indexOf(r.level), text: r => r.level}),
    col("title", "Rule", {cls: "brk", render: r => el("span", {},
      el("span", {title: r.description || ""}, r.title), onlineLink(r.url),
      el("div", {class: "muted"}, [r.author ? `by ${r.author}` : null, (r.tags || []).map(t => t.replace(/^attack\./, "")).join(" ")].filter(Boolean).join(" · ")),
      sigmaText(r)),
      text: r => `${r.title} ${r.author || ""} ${(r.tags || []).join(" ")} ${r.description || ""}`}),
    col("source", "Where"), col("count", "Hits", {render: r => fmtN(r.count)}),
    col("first", "When", {cls: "nw", render: r => r.first ? el("span", {}, t(r.first), r.last && r.last !== r.first ? el("div", {class: "muted"}, `to ${t(r.last)}`) : null) : dash(),
      sort: r => r.first || ""}),
    col("users", "Users", {cls: "brk", render: r => val(r.users.length ? r.users : null)}),
    col("hits", "What matched", {cls: "brk wide", render: r => el("details", {}, el("summary", {}, el("span", {class: "mono"}, (r.hits[0].text || "").slice(0, 90) + ((r.hits[0].text || "").length > 90 ? " …" : ""))),
      el("ul", {class: "kwsamples"}, ...r.hits.slice(0, 50).map(x => el("li", {},
        el("div", {class: "mono brk"}, x.text), el("div", {class: "muted"}, [x.time ? recordLink(x._doc, t(x.time)) : (x._doc ? recordLink(x._doc, "record") : null),
          x.user, (x.count || 1) > 1 ? `${fmtN(x.count)}×` : null,
          x.times ? `born ${t(x.times.born) || "-"} · changed ${t(x.times.changed) || "-"}` : null].filter(Boolean).flatMap((v, i) => i ? [" · ", v] : [v]))))),
        r.hits.length > 50 ? el("li", {class: "muted"}, `and ${r.hits.length - 50} more`) : null),
      text: r => r.hits.map(x => x.text).join(" ")}),
    col("falsepositives", "False positives (the rule's)", {cls: "brk", render: r => val((r.falsepositives || []).length ? r.falsepositives : null)})],
    {sort: "level", toggles: [{label: "Hide low and informational", keep: r => !["low", "informational"].includes(r.level), default: true},
                              {label: "Only high and critical", keep: r => ["high", "critical"].includes(r.level), default: false}]}));
  const notRun = hosts().filter(isLinux).flatMap(h => (sig(h).not_run || []).concat((sig(h).unsupported || []).map(u => ({...u, why: `not supported: ${u.why}`}))));
  const seen = new Set(), uniq = notRun.filter(r => !seen.has(r.id) && seen.add(r.id));
  if (uniq.length) out.push(el("details", {}, el("summary", {}, `${nOf(uniq.length, "rule")} not run: they need data this collection has none of`),
    el("ul", {class: "plain"}, ...uniq.map(r => el("li", {}, sigmaBadge(r.level || "informational"), " ", r.title, el("span", {class: "muted"}, ` -- ${r.why}`))))));
  const src = CASE.sigma_rules || {};
  if (src.licence_text) out.push(el("details", {}, el("summary", {}, "The Detection Rule License 1.1"), el("pre", {class: "wrap"}, src.licence_text)));
  out.push(srcNote("SigmaHQ's Linux detection rules, run on what this collection holds: each rule only where every field it reads is there " +
    "(a rule on the parent process isn't run on shell history, which has none). Processes: a live collection's, sudo's and auditd's commands, " +
    "and each command of every distinct shell history line, its program as typed. auditd rules: audit.log's records, hex values decoded, the " +
    "syscall's name from its number. Keyword rules: the system's log lines and the journal's (web requests left out: their text is the client's), " +
    "and shell history. File rules: every file the bodyfile lists, whenever it was made (its times shown). A hit is the rule's, as SigmaHQ wrote it: " +
    "read its false positives. " +
    (src.release ? `Rules: SigmaHQ ${src.release} (github.com/SigmaHQ/sigma, ${fmtN(src.rules || 0)} Linux rules, fetched ${t(src.fetched)}), ` +
      "under the Detection Rule License 1.1 (github.com/SigmaHQ/Detection-Rule-License, and below); each rule's author is named on its row, " +
      "with its text and a link to it." :
      "The rules were missing when this summary was built.")));
  return out;
}

// ---- Signs of covering tracks (case_report/linux_tracks.py) ----
const trk = h => lx(h).tracks || {};
const lvBadge = (lv, text) => lv ? badge(text, lv) : dash();
function lxtracks() {
  const out = [el("h2", {}, "Covering tracks (Linux)")];
  if (!hosts().some(isLinux)) { out.push(lxNoData("Linux host selected")); return out; }
  for (const h of hosts().filter(isLinux)) {
    if (!lx(h).tracks) { out.push(el("p", {class: "muted"}, `${h.name}: this summary was written before this page (option 6 rebuilds it).`)); continue; }
    const sm = trk(h).summary || {};
    out.push(el("p", {}, `${h.name}: ${nOf(sm.bad || 0, "sign")} to look at first, ${nOf(sm.warn || 0, "sign")} worth a look; ` +
      `${nOf(sm.history_files || 0, "history file")} read; ${nOf(sm.sigma || 0, "Sigma indicator-removal hit")}.`));
  }
  const rows = pick => lxRows(x => pick(x.tracks || {}));
  out.push(el("h3", {}, "Shell and program history files"), table(rows(k => k.history), [...hostCol(),
    col("path", "File", {cls: "mono brk"}), col("user", "User"),
    col("notes", "Note", {render: r => r.notes.length ? r.notes.map(n => badge(n, r.level || "none")) : dash(), text: r => r.notes.join(" ")}),
    col("size", "Size", {render: r => r.size == null ? dash() : fmtN(r.size)}), col("link", "Link to", {cls: "mono", render: r => val(r.link)}),
    timeLink("modified", "Last written"), col("logons_after", "Logons since", {render: r => r.logons_after ? el("span", {}, fmtN(r.logons_after),
      el("div", {class: "muted"}, `last ${t(r.last_logon)}`)) : dash()})],
    {sort: "path", toggles: [{label: "Only with a note", keep: r => r.notes.length > 0, default: false}]}));
  out.push(el("h3", {}, "Live processes sending history nowhere (HISTFILE)"), table(rows(k => k.history_env), [...hostCol(),
    col("pid", "pid"), col("user", "User"), col("histfile", "HISTFILE", {cls: "mono", render: r => badge(r.histfile === "" ? "(empty)" : r.histfile, "bad")}),
    monoCol("command", "Command"), tcol("started", "Started")]));
  out.push(el("h3", {}, "Logons missing from wtmp"), table(rows(k => (k.logons || {}).auditd || []), [...hostCol(),
    timeLink("time", "Logon (auditd)"), col("user", "User", {render: r => val(r.user || "(an account since deleted)")}), col("terminal", "Terminal", {cls: "mono"})],
    {sort: "time", asc: false}));
  out.push(table(rows(k => (k.logons || {}).lastlog || []), [...hostCol(), col("user", "User"),
    timeLink("lastlog", "Last login (lastlog)"), tcol("wtmp_latest", "Latest in wtmp")]));
  for (const h of hosts().filter(isLinux)) { const w = (trk(h).logons || {}).wtmp_file; if (w) out.push(el("p", {}, badge(`${h.name}: ${w.path} is ${w.problem}`, "bad"))); }
  out.push(srcNote("A logon with a terminal (tty, pts) that auditd recorded with no wtmp login within 2 minutes (the same user, or any when its " +
    "account is gone), or a lastlog login later than the user's latest in wtmp, while wtmp reaches back that far: what a tool that edits wtmp leaves. " +
    "A logon with no terminal (scp, a command over ssh) never writes wtmp and isn't counted."));
  out.push(el("h3", {}, "System logs empty, missing or set back"), table(rows(k => (k.logs || {}).empty || []), [...hostCol(),
    col("path", "Log", {cls: "mono"}), col("problem", "Problem", {render: r => badge(r.problem, "bad")}), tcol("modified", "Modified"), tcol("changed", "Changed")]));
  out.push(table(rows(k => (k.logs || {}).backdated || []), [...hostCol(), col("path", "Log", {cls: "mono"}),
    tcol("last_line", "Its last line"), timeLink("modified", "File modified"), col("ahead_minutes", "Line after the file",
      {render: r => el("span", {}, badge(`${fmtN(r.ahead_minutes)} min`, r.level), r.maybe_time_zone ? el("div", {class: "muted"}, "a whole number of hours: perhaps the log's time zone") : null)})]));
  out.push(el("h3", {}, "Logs ending early, and silences with no boot"), table(rows(k => (k.logs || {}).ended_early || []), [...hostCol(),
    col("kind", "Log"), tcol("first", "First line"), tcol("last", "Last line"), col("hours_before_latest", "Hours before the latest line", {render: r => badge(fmtN(r.hours_before_latest), "warn")})]));
  out.push(table(rows(k => (k.logs || {}).silent || []), [...hostCol(), col("kind", "Log"), tcol("from", "Silent from"), tcol("to", "to"),
    col("hours", "Hours", {render: r => badge(fmtN(r.hours), "warn")})], {sort: "hours", asc: false}));
  out.push(el("details", {}, el("summary", {}, "Each kind of system log's span"), table(rows(k => (k.logs || {}).spans || []), [...hostCol(),
    col("kind", "Log"), col("lines", "Lines", {render: r => fmtN(r.lines)}), tcol("first", "First line"), tcol("last", "Last line"),
    col("hours_before_latest", "Hours before the latest", {render: r => fmtN(r.hours_before_latest)})])));
  out.push(srcNote("A system log (syslog or messages, auth.log or secure, audit.log, kern.log, wtmp) empty, or missing while its rotated copies are there; " +
    "a log whose last line is later than its file's modified time (the time set back: a whole number of hours may be the log's time zone); " +
    "a kind of log ending 24 hours or more before the latest line of any (or a live collection's start); a silence of 6 hours or more that doesn't " +
    "end with a boot (wtmp's boots, auditd's SYSTEM_BOOT, the kernel's start, with the log writing again within 30 minutes). The journal is left out: " +
    "it holds only what the text logs don't."));
  out.push(el("h3", {}, "Commands that remove indicators (Sigma, ATT&CK T1070)"), table(rows(k => k.sigma), [...hostCol(),
    col("level", "Level", {render: r => sigmaBadge(r.level), sort: r => SIGMA_LEVELS.indexOf(r.level), text: r => r.level}),
    col("title", "Rule", {cls: "brk", render: r => el("span", {}, r.title, onlineLink(r.url),
      sigmaText({text: ((sig(hosts().find(x => x.name === r.host) || hosts().find(isLinux) || {}).rules || {})[r.rule] || {}).text}))}),
    col("source", "Where"), monoCol("text", "What matched"), timeLink("time", "When"), col("user", "User")],
    {sort: "level", toggles: [{label: "Hide low and informational", keep: r => !["low", "informational"].includes(r.level), default: false}]}));
  return out;
}

// ---- Packages, storage and containers (live_config.py) ----
const pkgTime = r => r.installed || r.files_listed || null;
const changedPkgFile = r => !r.config_file && (r.missing || (r.changed || []).some(c => ["digest", "size", "mode", "user", "group", "link"].includes(c)));
const hostRootMount = m => m.source === "/" || /docker\.sock$|containerd\.sock$|podman\.sock$/.test(m.source || "") || /^\/(etc|root|proc|sys|var\/run)?$/.test(m.source || "");
function lxpkgs() {
  const out = [el("h2", {}, "Packages, storage & containers (Linux)")];
  if (!hosts().some(isLinux)) { out.push(lxNoData("Linux host selected")); return out; }
  const w = hosts().filter(isLinux).map(h => lx(h).recent_window).find(Boolean);
  const since = w ? new Date(Date.parse(w.until) - w.days * 864e5).toISOString().slice(0, 19) + "Z" : null;
  out.push(el("h3", {}, "Installed files that differ from their package (dpkg -V, rpm -V)"), table(lxRows(x => x.package_checks), [...hostCol(),
    col("path", "File", {cls: "mono brk"}),
    col("changed", "What differs", {render: r => badge(r.missing ? "missing" : (r.changed || []).join(", ") || r.flags, changedPkgFile(r) ? (r.missing ? "warn" : "bad") : "none"),
      text: r => r.missing ? "missing" : (r.changed || []).join(" ")}),
    col("config_file", "Kind", {render: r => r.config_file ? el("span", {class: "muted"}, "configuration file") : badge("a package's file", "warn"),
      text: r => r.config_file ? "configuration" : "package file"}), col("flags", "Flags", {cls: "mono"}), col("manager", "By")],
    {sort: "path", toggles: [{label: "Hide configuration files (often edited on purpose)", keep: r => !r.config_file, default: false}]}));
  out.push(srcNote("The package manager's own check of every installed file against its package's metadata (rpm(8)'s flags: S size, M mode, 5 digest, " +
    "L link, U user, G group, T time; ? not checked). A program or library whose digest differs from its package, and isn't a configuration file, was " +
    "replaced since it was installed: what a trojaned /usr/bin/sshd looks like. A live collection only."));
  out.push(el("h3", {}, "Containers"), table(lxRows(x => x.containers), [...hostCol(), col("name", "Name"), col("tool", "Tool"), col("image", "Image", {cls: "mono brk"}),
    col("state", "State"), timeLink("created", "Created"), monoCol("command", "Command"),
    col("privileged", "Notes", {render: r => el("span", {}, r.privileged ? badge("privileged", "warn") : null, r.pid_mode === "host" ? badge("host pid", "warn") : null,
      r.network_mode === "host" ? badge("host network", "none") : null, ...(r.mounts || []).filter(hostRootMount).map(m => badge(`mounts ${m.source}`, "warn")),
      ...(r.cap_add || []).map(c => badge(`+${c}`, "none"))),
      text: r => [r.privileged ? "privileged" : "", r.pid_mode || "", r.network_mode || "", (r.cap_add || []).join(" ")].join(" ")}),
    col("mounts", "Mounts", {cls: "mono brk", render: r => val((r.mounts || []).map(m => `${m.source} -> ${m.destination}${m.rw ? "" : " (ro)"}`))}),
    col("ports", "Published", {cls: "mono", render: r => val(r.ports)}), col("user", "User")], {sort: "created", asc: false}));
  out.push(table(lxRows(x => x.container_changes), [...hostCol(), col("container", "Container"), col("change", "Change"), col("path", "Path in it", {cls: "mono brk"})],
    {sort: "container"}));
  out.push(table(lxRows(x => x.container_images), [...hostCol(), col("image", "Image", {cls: "mono brk"}), col("id", "ID", {cls: "mono"}),
    col("created", "Created"), col("size", "Size"), col("tool", "Tool")]));
  out.push(srcNote("docker and podman inspect for each container (privileged, the host's process space, a mount of the host's root or of the container " +
    "engine's socket are what an escape needs: marked), docker diff for the files added, changed or deleted in each, and image ls."));
  out.push(el("h3", {}, "Installed packages"), table(lxRows(x => x.packages), [...hostCol(), col("name", "Package"), col("version", "Version", {cls: "mono"}),
    col("manager", "By"), col("status", "Status", {cls: "mono"}), col("architecture", "Arch"),
    col("time", "Installed or upgraded", {cls: "nw", sort: r => pkgTime(r) || "", render: r => pkgTime(r) ? recordLink(r._doc, t(pkgTime(r))) : dash()}),
    col("description", "Description", {cls: "brk"})],
    {sort: "time", asc: false, toggles: since ? [{label: `Only in the ${w.days} days before the collection`, keep: r => (pkgTime(r) || "") >= since, default: false}] : []}));
  out.push(srcNote("dpkg -l (else /var/lib/dpkg/status: an image's), rpm -qa with each package's install time, and snap list. A dpkg package's time is when dpkg " +
    "last wrote its file list (/var/lib/dpkg/info, from the bodyfile): its install, or an upgrade that changed its files (on a real Ubuntu, 94% within " +
    "2 minutes of dpkg.log's line); a snap's, its .snap file's."));
  out.push(el("details", {}, el("summary", {}, "Mounts and block devices"),
    table(lxRows(x => x.mounts), [...hostCol(), col("target", "Mounted on", {cls: "mono brk"}), col("source", "Source", {cls: "mono brk"}),
      col("fstype", "Type"), col("options", "Options", {cls: "mono brk"})], {sort: "target",
        toggles: [{label: "Hide the kernel's own (proc, sys, cgroup, tmpfs ...)", keep: r => !/^(proc|sysfs|cgroup2?|devtmpfs|devpts|tmpfs|securityfs|pstore|bpf|debugfs|tracefs|configfs|fusectl|mqueue|hugetlbfs|autofs|binfmt_misc|efivarfs|ramfs|nsfs|squashfs|fuse\.\S+)$/.test(r.fstype || ""), default: true}]}),
    table(lxRows(x => x.block_devices), [...hostCol(), col("name", "Device", {cls: "mono"}), col("type", "Type"), col("size", "Size"),
      col("fstype", "File system"), col("label", "Label"), col("uuid", "UUID", {cls: "mono"}), col("mountpoints", "Mounted on", {cls: "mono brk", render: r => val(r.mountpoints)}),
      col("removable", "Removable", {render: r => r.removable ? badge("removable", "none") : dash()})], {sort: "name"})));
  return out;
}

function netsources() {
  const out = [el("h2", {}, "Log sources (network and device logs)")];
  if (!hosts().some(hasNetlogs)) { out.push(el("p", {class: "muted"}, "No network or device logs (option 4 → 5) for this host.")); return out; }
  for (const h of hosts().filter(hasNetlogs)) {
    const n = nl(h);
    out.push(el("p", {class: "src"}, `${h.name}: ${nOf(n.total, "record")} from ${nOf(n.sources.length, "source")}, ${t(n.first) || "?"} to ${t(n.last) || "?"}; ` +
      Object.entries(n.kinds || {}).map(([k, v]) => `${k} ${fmtN(v)}`).join(", ")));
  }
  out.push(table(nlRows(x => x.sources), [...hostCol(), col("source", "Source (profile)", {cls: "mono"}), col("records", "Records"),
    chips("kinds", "Kinds"), chips("devices", "Devices"), tcol("first", "First"), tcol("last", "Last"),
    col("no_time", "No time", {render: r => r.no_time ? badge(fmtN(r.no_time), "warn") : dash()}), col("file", "A file", {cls: "mono brk"})],
    {sort: "records", asc: false}));
  out.push(srcNote("Each source is one kind of log (a profile in the host's Logs/profiles); its records are in the record search (parser netlog)."));
  return out;
}
const connCols = () => [...hostCol(), col("src", "Source", {cls: "mono"}), col("dst", "Destination", {cls: "mono"}), col("port", "Port"),
  col("transport", "Protocol")];
function netconn() {
  const out = [el("h2", {}, "Connections (network logs)")];
  for (const h of hosts().filter(hasNetlogs)) out.push(el("p", {class: "src"},
    `${h.name}: ${nOf(nl(h).connections_total || 0, "connection")}` +
    (nl(h).summaries ? ` (plain ones kept as ${nOf(nl(h).summaries, "hourly summary", "hourly summaries")}: th_log_load.py --connections)` : "") +
    `, grouped by source, destination and port (the ${fmtN((nl(h).connections || []).length)} most frequent).`));
  out.push(table(nlRows(x => x.connections), [...connCols(), col("count", "Records"), bcol("bytes", "Bytes"),
    col("denied", "Denied", {render: r => r.denied ? badge(fmtN(r.denied), "warn") : dash()}), tcol("first", "First"), tcol("last", "Last")],
    {sort: "count", asc: false}));
  out.push(el("h3", {}, "Possible scanning (one source, 10 or more ports or 25 or more hosts)"), table(nlRows(x => x.scanning), [...hostCol(),
    col("src", "Source", {cls: "mono"}), col("ports", "Ports"), col("hosts", "Hosts"), col("count", "Records"), col("denied", "Denied"),
    tcol("first", "First"), tcol("last", "Last")], {sort: "ports", asc: false}));
  return out;
}
// Beaconing (case_report/beacons.py): RITA v5's score of each source -> destination pair per UTC day
const beaconEvery = r => duration(Math.round(Number(r.interval) || 0));
function netbeacons() {
  const out = [el("h2", {}, "Beaconing (network logs)")];
  out.push(el("p", {}, "Connections from one source to one destination at regular intervals, as malware checking in " +
    "with its server does (and as many harmless programs do: updates, time sync, NetBIOS, analytics). Each pair is scored " +
    "per UTC day from 0 to 1 with RITA's beacon score (Active Countermeasures): how even its intervals are, how alike its " +
    "sizes, how evenly it spreads over the day, and for how much of the day it lasts. Pairs at 0.7 or more are listed; " +
    "0.9 or more is RITA's medium."));
  out.push(table(nlRows(x => x.beacons), [...hostCol(), col("day", "Day (UTC)", {cls: "nw"}),
    col("score", "Score", {render: r => badge(Number(r.score).toFixed(3), r.score >= 0.9 ? "bad" : "warn"), sort: r => Number(r.score)}),
    col("src", "Source", {cls: "mono"}), col("dst", "Destination", {cls: "mono brk"}), col("port", "Port"),
    col("interval", "Every", {cls: "nw", render: r => beaconEvery(r), sort: r => Number(r.interval)}), col("count", "Records"),
    col("hours", "Hours seen", {render: r => `${r.hours} of 24`}),
    col("parts", "Intervals · sizes · spread · duration", {cls: "nw", render: r => [r.timestamp, r.data_size, r.histogram, r.duration]
      .map(x => Number(x).toFixed(2)).join(" · "), sort: r => Number(r.timestamp)}),
    tcol("first", "First"), tcol("last", "Last")], {sort: "score", asc: false}));
  out.push(srcNote("A day is scored from its first to its last connection in these logs, cut into 24 parts. Every: the " +
    "median interval. Web requests are paired by the URL's host. A high score says regular, not malicious: check the " +
    "destination (its domain, who owns the address) and the source host's processes and network connections at those times."));
  return out;
}
function netdenied() {
  const out = [el("h2", {}, "Denied traffic (network logs)")];
  out.push(table(nlRows(x => x.denied), [...connCols(), col("action", "Action or rule"), col("count", "Records"), tcol("first", "First"), tcol("last", "Last")],
    {sort: "count", asc: false}));
  out.push(srcNote("Denied: the action or rule says deny, drop, block or reject (iptables' log prefix, a firewall's action, Squid's TCP_DENIED)."));
  return out;
}
function nettransfers() {
  const out = [el("h2", {}, "Largest transfers (network logs)")];
  out.push(table(nlRows(x => x.transfers), [...hostCol(), timeLink("time", "Time"), bcol("bytes", "Bytes"), col("src", "Source", {cls: "mono"}),
    col("dst", "Destination or URL", {cls: "mono brk"}), col("kind", "Kind"), col("message", "Record", {cls: "brk"})], {sort: "bytes", asc: false}));
  out.push(srcNote("The 200 largest records by bytes (sent, received, or a total, as each log names them)."));
  return out;
}
function netweb() {
  const out = [el("h2", {}, "Web requests (proxy and web server logs)")];
  for (const h of hosts().filter(hasNetlogs)) if (nl(h).web_total) out.push(el("p", {class: "src"},
    `${h.name}: ${nOf(nl(h).web_total, "request")}; status codes ` + Object.entries(nl(h).web_status || {}).map(([k, v]) => `${k} ${fmtN(v)}`).join(", ")));
  out.push(el("h3", {}, "Tools' and scripts' user agents"), table(nlRows(x => x.web_tools), [...hostCol(),
    monoCol("user_agent", "User agent"), col("count", "Requests"), chips("clients", "Clients"), tcol("first", "First"), tcol("last", "Last")],
    {sort: "count", asc: false}));
  out.push(el("h3", {}, "Domains"), table(nlRows(x => x.web_domains), [...hostCol(), col("domain", "Domain", {cls: "mono brk"}),
    col("count", "Requests"), col("clients", "Clients"), bcol("bytes", "Bytes"), tcol("first", "First"), tcol("last", "Last")],
    {sort: "count", asc: false}));
  return out;
}
function netusers() {
  const out = [el("h2", {}, "Users and VPN (network logs)")];
  out.push(el("h3", {}, "VPN sessions"), table(nlRows(x => x.vpn), [...hostCol(), timeLink("time", "Time"), col("user", "User"),
    col("remote", "From (public)", {cls: "mono"}), col("assigned", "Address given", {cls: "mono"}), col("action", "Action"), col("message", "Record", {cls: "brk"})],
    {sort: "time"}));
  out.push(el("h3", {}, "Users seen in the logs"), table(nlRows(x => x.users), [...hostCol(), col("user", "User"), col("src", "From", {cls: "mono"}),
    col("count", "Records"), chips("kinds", "Kinds"), tcol("first", "First"), tcol("last", "Last")], {sort: "count", asc: false}));
  return out;
}

const LINUX_OVERVIEW_FIELDS = [
  ["Alerts", h => detectSummary(h)], ["Host name", h => (lx(h).system || {}).hostname], ["Operating system", h => (lx(h).system || {}).os_name],
  ["Kernel", h => ((lx(h).system || {}).kernel || "").split(" ")[2] || null], ["Time zone", h => (lx(h).system || {}).time_zone],
  ["Collected (UAC)", h => { const c = lx(h).collection || {}; return c.started ? `${t(c.started)} · UAC ${c["UAC version"] || "?"} as ${c["Running as"] || "?"}` : null; }],
  ["Accounts that can log in", h => (lx(h).accounts || []).filter(loginable).map(a => a.user)],
  ["In admin groups", h => (lx(h).accounts || []).filter(a => (a.admin_groups || []).length && a.user !== "root").map(a => `${a.user} (${a.admin_groups.join(", ")})`)],
  ["uid 0 besides root", h => { const x = (lx(h).accounts || []).filter(a => a.uid_0 && a.user !== "root").map(a => a.user); return x.length ? badge(x.join(", "), "bad") : "none"; }],
  ["SSH logons (auth logs)", h => `${fmtN((lx(h).ssh_accepted || []).length)} accepted, ${fmtN(lx(h).ssh_failed_total || 0)} failed`],
  ["Last login", h => { const l = (lx(h).logins || []).find(x => x.kind === "login (wtmp)"); return l ? `${l.user} ${t(l.time)}${l.from ? " from " + l.from : ""}` : null; }],
  ["Failed logins (btmp)", h => lx(h).failed_total || null], ["sudo commands", h => (lx(h).sudo_commands || []).length || null],
  ["Enabled units outside packages", h => [...new Set(((lx(h).persistence || {}).systemd_unit || []).filter(u => u.state === "enabled" && !packageUnit(u)).map(u => u.unit))]],
  ["Cron jobs", h => ((lx(h).persistence || {}).cron_job || []).length || null],
  ["SSH keys allowed in", h => ((lx(h).persistence || {}).ssh_authorized_key || []).length || null],
  ["ld.so.preload", h => { const f = ((lx(h).persistence || {}).ld_preload || []).flatMap(r => r.lines || []); return f.length ? badge(f.join(", "), "bad") : "none"; }],
  ["Processes (live)", h => { const p = lx(h).processes || [], c = lx(h).connections || []; if (!p.length && !c.length) return null;
    return `${nOf(p.filter(x => !x.kernel_thread).length, "process", "processes")} (and ${fmtN(p.filter(x => x.kernel_thread).length)} kernel threads), ` +
      `${fmtN(c.filter(x => x.listening).length)} listening, ${nOf(c.filter(x => !x.listening).length, "connection")}`; }],
  ["Audit log (auditd)", h => { const a = lxa(h); if (!a.total) return null;
    return `${fmtN(a.total)} records: ${nOf((a.commands || []).length, "sudo command")}, ${nOf((a.keystrokes || []).length, "keystroke record")}, ` +
      `${nOf(a.auth_failed_total || 0, "failed authentication")}, ${nOf(a.denials_total || 0, "SELinux denial")}`; }],
  ["Shell history", h => lx(h).history_total ? `${fmtN(lx(h).history_total)} commands (${[...new Set((lx(h).history || []).map(r => r.user))].join(", ")})` : null],
  ["Executables in temporary folders", h => (lx(h).temp_executables || []).length || null],
  ["SUID/SGID outside the usual places", h => (lx(h).suid || []).filter(s => !s.usual).length || null],
  ["Its logs (/var/log)", h => hasNetlogs(h) ? `${fmtN(nl(h).total)} records, ${nOf(nl(h).sources.length, "source")}` : null],
  ["Keyword hits", h => kwSummary(h)],
];
const NETWORK_OVERVIEW_FIELDS = [
  ["Alerts", h => detectSummary(h)], ["Log sources", h => (nl(h).sources || []).length || null], ["Records", h => nl(h).total ? fmtN(nl(h).total) : null],
  ["Devices", h => [...new Set((nl(h).sources || []).flatMap(s => s.devices || []))]],
  ["Time span", h => nl(h).first ? `${t(nl(h).first)} to ${t(nl(h).last)}` : null],
  ["Connections", h => nl(h).connections_total ? fmtN(nl(h).connections_total) + (nl(h).summaries ? ` (${fmtN(nl(h).summaries)} hourly summaries)` : "") : null],
  ["Denied", h => nl(h).denied_total ? fmtN(nl(h).denied_total) : null],
  ["Largest transfer", h => { const x = (nl(h).transfers || [])[0]; return x ? `${bytes(x.bytes)}: ${x.src || "?"} → ${x.dst || "?"}` : null; }],
  ["Web requests", h => nl(h).web_total ? fmtN(nl(h).web_total) : null],
  ["Tools' user agents", h => (nl(h).web_tools || []).map(x => `${x.user_agent.split(" ")[0]} (${fmtN(x.count)})`)],
  ["Possible scanning", h => (nl(h).scanning || []).map(x => `${x.src}: ${x.ports} ports, ${x.hosts} hosts`)],
  ["Beaconing", h => (nl(h).beacons || []).slice(0, 5).map(x => `${x.src} → ${x.dst}${x.port ? ":" + x.port : ""} every ${beaconEvery(x)} (${Number(x.score).toFixed(2)})`)],
  ["VPN sessions", h => (nl(h).vpn || []).length || null], ["Users", h => [...new Set((nl(h).users || []).map(u => u.user))]],
  ["Keyword hits", h => kwSummary(h)],
];
START_FINDERS.push(
  ["lxsystem", h => isLinux(h) ? (lx(h).accounts || []).filter(a => a.uid_0 && a.user !== "root").map(a => ({level: "bad", text: `${a.user} has uid 0 (root's) besides root`})) : []],
  ["lxsystem", h => isLinux(h) ? (lx(h).accounts || []).filter(a => /^empty/.test(a.password || "")).map(a => ({level: "bad", text: `${a.user} needs no password (empty in shadow)`})) : []],
  ["lxpersist", h => { const f = isLinux(h) ? ((lx(h).persistence || {}).ld_preload || []).flatMap(r => r.lines || []) : [];
    return f.length ? [{level: "bad", text: `/etc/ld.so.preload loads ${firstFew(f)} into every program`}] : []; }],
  ["lxtracks", h => { if (!isLinux(h)) return []; const k = trk(h), L = k.logs || {}, g = k.logons || {}, out = [];
    for (const r of (k.history || []).filter(r => r.level === "bad")) out.push({level: "bad", text: `${r.path} is ${r.notes.join(", ")}: no history is kept`});
    for (const r of (k.history_env || []).slice(0, 3)) out.push({level: "bad", text: `pid ${r.pid} (${r.user || "?"}) runs with HISTFILE=${r.histfile || "(empty)"}`});
    if ((g.auditd || []).length) out.push({level: "bad", text: `${nOf(g.auditd.length, "logon")} auditd recorded ${g.auditd.length === 1 ? "isn't" : "aren't"} in wtmp (the first ${t(g.auditd[g.auditd.length - 1].time)})`});
    for (const r of g.lastlog || []) out.push({level: "bad", text: `${r.user}'s last login in lastlog (${t(r.lastlog)}) isn't in wtmp`});
    if (g.wtmp_file) out.push({level: "bad", text: `${g.wtmp_file.path} is ${g.wtmp_file.problem}`});
    for (const r of L.empty || []) out.push({level: "bad", text: `${r.path} is ${r.problem}`});
    for (const r of (L.backdated || []).slice(0, 3)) out.push({level: r.level, text: `${r.path}'s last line is ${fmtN(r.ahead_minutes)} min after the file's modified time`});
    for (const r of L.ended_early || []) out.push({level: "warn", text: `the ${r.kind} log ends ${fmtN(r.hours_before_latest)} h before the latest line (${t(r.last)})`});
    if ((L.silent || []).length) out.push({level: "warn", text: `${nOf(L.silent.length, "silence")} in the logs with no boot: ${firstFew(L.silent.map(r => `${r.kind} ${fmtN(r.hours)} h from ${t(r.from)}`), 2)}`});
    for (const r of (k.history || []).filter(r => r.level === "warn").slice(0, 3)) out.push({level: "warn", text: `${r.path}: ${r.notes.join(", ")}`});
    return out; }],
  ["lxsigma", h => { if (!isLinux(h)) return []; const g = sig(h), seen = new Set();
    return (g.hits || []).filter(x => ["critical", "high"].includes((g.rules[x.rule] || {}).level) && !seen.has(x.rule) && seen.add(x.rule)).slice(0, 5)
      .map(x => ({level: "bad", text: `Sigma ${g.rules[x.rule].level}: ${g.rules[x.rule].title} (${x.source}${(g.hits || []).filter(y => y.rule === x.rule).length > 1 ? `, ${fmtN((g.hits || []).filter(y => y.rule === x.rule).length)} hits` : ""})`})); }],
  ["lxsigma", h => { if (!isLinux(h)) return []; const g = sig(h), med = Object.values(g.rules || {}).filter(r => r.level === "medium");
    return med.length ? [{level: "warn", text: `${nOf(med.length, "medium Sigma rule")} matched: ${firstFew(med.map(r => r.title))}`}] : []; }],
  ["lxpkgs", h => { const x = (isLinux(h) ? lx(h).package_checks || [] : []).filter(changedPkgFile);
    const bad = x.filter(r => !r.missing), gone = x.filter(r => r.missing), out = [];
    if (bad.length) out.push({level: "bad", text: `${nOf(bad.length, "installed file")} differ${bad.length === 1 ? "s" : ""} from ${bad.length === 1 ? "its package" : "their packages"}: ${firstFew(bad.map(r => r.path))}`});
    if (gone.length) out.push({level: "warn", text: `${nOf(gone.length, "package file")} missing: ${firstFew(gone.map(r => r.path))}`});
    return out; }],
  ["lxpkgs", h => (isLinux(h) ? lx(h).containers || [] : []).filter(c => c.privileged || c.pid_mode === "host" || (c.mounts || []).some(hostRootMount)).slice(0, 3)
    .map(c => ({level: "warn", text: `container ${c.name} (${c.image}) ${[c.privileged ? "is privileged" : "", c.pid_mode === "host" ? "shares the host's processes" : "",
      ...(c.mounts || []).filter(hostRootMount).map(m => `mounts ${m.source}`)].filter(Boolean).join(", ")}`}))],
  ["lxpkgs", h => { if (!isLinux(h)) return []; const w = lx(h).recent_window; if (!w) return [];
    const since = new Date(Date.parse(w.until) - w.days * 864e5).toISOString().slice(0, 19) + "Z";
    const x = (lx(h).packages || []).filter(r => (pkgTime(r) || "") >= since);
    return x.length ? [{level: "note", text: `${nOf(x.length, "package")} installed or upgraded in the ${w.days} days before the collection: ${firstFew(x.map(r => r.name))}`}] : []; }],
  ["lxgtfo", h => (isLinux(h) ? gtfo(h).suid || [] : []).filter(x => x.level === "bad").slice(0, 5)
    .map(x => ({level: "bad", text: `${x.path} is SUID root and GTFOBins lists it (${x.program}: ${x.functions.filter(f => GTFO_ESCAPE.has(f)).map(f => GTFO_LABEL[f]).join(", ") || x.functions.join(", ")})`}))],
  ["lxgtfo", h => { const x = (isLinux(h) ? gtfo(h).sudo || [] : []).filter(r => r.level === "bad");
    return x.length ? [{level: "warn", text: `sudo lets ${firstFew([...new Set(x.map(r => r.who))])} run ${firstFew([...new Set(x.map(r => r.program))])}, which GTFOBins can turn into a root shell`}] : []; }],
  ["lxgtfo", h => { const x = isLinux(h) ? gtfo(h).commands || [] : [];
    return x.length ? [{level: "bad", text: `${nOf(x.length, "command line")} like GTFOBins' or theramin's shell patterns: ${firstFew(x.map(r => r.command.slice(0, 80)))}`}] : []; }],
  ["lxfiles", h => { const r = isLinux(h) ? (lx(h).rootkits || []).filter(x => x.level === "bad") : [];
    const names = [...new Set(r.flatMap(x => x.rootkits))];
    return names.length ? [{level: "bad", text: `rkhunter's known rootkit files: ${firstFew(names)} (${firstFew(r.map(x => x.path))})`}] : []; }],
  ["lxfiles", h => { const r = isLinux(h) ? (lx(h).rootkits || []).filter(x => x.level === "warn") : [];
    return r.length ? [{level: "warn", text: `${nOf(r.length, "path")} rkhunter lists as a possible rootkit: ${firstFew(r.map(x => `${x.path} (${x.what.join(", ")})`))}`}] : []; }],
  ["lxfiles", h => { const n = isLinux(h) ? (lx(h).temp_executables || []).length : 0; return n ? [{level: "warn", text: `${nOf(n, "executable file")} in temporary folders`}] : []; }],
  ["lxfiles", h => { const s = isLinux(h) ? (lx(h).suid || []).filter(x => !x.usual) : []; return s.length ? [{level: "warn", text: `${nOf(s.length, "SUID/SGID file")} outside the usual places: ${firstFew(s.map(x => x.path))}`}] : []; }],
  ["lxlogins", h => (isLinux(h) ? lx(h).logon_after_failures || [] : []).slice(0, 5).map(r => ({level: r.level,
    text: `${r.address} failed ${fmtN(r.failures)} times${r.users_tried.length ? ` (${firstFew(r.users_tried)})` : ""}, then logged on as ${r.logon_user || "?"}` +
      `${r.method ? ` (${r.method})` : ""} at ${t(r.logon)}`}))],
  ["lxlogins", h => { const n = isLinux(h) ? lx(h).ssh_failed_total || 0 : 0; if (n < 20) return [];
    const top = [...lx(h).ssh_failed].sort((a, b) => b.count - a.count).slice(0, 3).map(r => `${r.from} (${fmtN(r.count)})`);
    return [{level: "warn", text: `${nOf(n, "failed SSH logon")}, most from ${top.join(", ")}`}]; }],
  ["lxlive", h => (isLinux(h) ? lx(h).processes || [] : []).filter(p => (p.notes || []).some(n => LIVE_BAD.test(n))).slice(0, 5)
    .map(p => ({level: "bad", text: `pid ${p.pid} (${p.user || "?"}) ${p.notes.filter(n => LIVE_BAD.test(n)).join(", ")}: ${p.exe || p.command || p.name}`}))],
  ["lxlive", h => { const x = (isLinux(h) ? lx(h).processes || [] : []).filter(p => (p.notes || []).some(n => /LD_PRELOAD/.test(n)));
    return x.length ? [{level: "warn", text: `LD_PRELOAD set for ${nOf(x.length, "process", "processes")}: ${firstFew(x.map(p => `${p.name} (${p.environment.LD_PRELOAD})`))}`}] : []; }],
  ["lxaudit", h => (isLinux(h) ? lxa(h).security || [] : []).filter(r => /permissive/.test(r.what || "")).slice(0, 3)
    .map(r => ({level: "bad", text: `SELinux set to permissive${r.by ? " by " + r.by : ""} at ${t(r.time)}`}))],
  ["lxaudit", h => { const a = isLinux(h) ? lxa(h) : {};
    const x = [...(a.commands || []).map(r => ({...r, what: `ran sudo ${r.command}`})), ...(a.accounts || []).filter(r => r.type !== "USER_ROLE_CHANGE")
      .map(r => ({...r, what: `${r.result && r.result !== "success" ? "tried: " : ""}${AUDIT_ACCOUNT_WHAT[r.type] || r.type}` +
        `${r.account ? " " + String(r.account).replace(/ \(\d+\)$/, "") : ""}${r.program ? " (" + r.program.split("/").pop() + ")" : ""}`}))]
      .filter(r => serviceUid(r.by_uid));
    const who = [...new Set(x.map(r => r.by))];
    return who.map(w => ({level: "bad", text: `${w}, a system account, ${firstFew(x.filter(r => r.by === w).map(r => r.what))}`})); }],
  ["lxaudit", h => (isLinux(h) ? lxa(h).security || [] : []).filter(r => /promiscuous mode on/.test(r.what || "")).slice(0, 1)
    .map(r => ({level: "warn", text: `${r.what}${r.by ? " by " + r.by : ""} at ${t(r.time)} (a sniffer)`}))],
  ["netconn", h => (hasNetlogs(h) ? nl(h).scanning || [] : []).slice(0, 3).map(x => ({level: "warn", text: `${x.src} reached ${fmtN(x.ports)} ports on ${nOf(x.hosts, "host")} (possible scanning)`}))],
  ["netbeacons", h => (hasNetlogs(h) ? nl(h).beacons || [] : []).filter(x => x.score >= 0.9).slice(0, 3).map(x => ({level: "warn",
    text: `${x.src} reached ${x.dst}${x.port ? ":" + x.port : ""} every ${beaconEvery(x)} on ${x.day}, ${x.hours} hours of the day (beaconing score ${Number(x.score).toFixed(2)})`}))],
  ["netweb", h => (hasNetlogs(h) ? nl(h).web_tools || [] : []).filter(x => !/^(google update|microsoft)/i.test(x.user_agent || "")).slice(0, 3)
    .map(x => ({level: "warn", text: `${fmtN(x.count)} web request(s) with a tool's user agent: ${x.user_agent.slice(0, 60)}${(x.clients || []).length ? " from " + firstFew(x.clients) : ""}`}))],
);

const RENDER = {lolbas, leads, incidents, casetimeline, fsbrowse, evidence, casefiles, ask, processing, symbols, dfirref, memoverview, memtimeline, memhandles, memmods, memexec, memproc, memevil, memnet, mempersist, search, flags: flagsPage, report: reportPage, webfiles, weblogs, grouppolicy, certificates, casehosts: caseHostsPage, overview, detections, highlights, eventlog, regref, hostsfile, otherexec, powershell, ssh, logons, sessions, usb, credentials, prefetch, amcache, bam, pca, userassist, featureusage, timeline, recent, lnk, jumplists, recyclebin, shadowcopies, writable, browser, srum, autostart, services, wmi, bits, system, network, security, software, users, tasks, rdp, shimcache, shellbags, audit, regdeleted, regreplay, dcauth, keywordhits, ipaddresses, rdpmap, lateral, lxsystem, lxlogins, lxlive, lxpkgs, lxpersist, lxhistory, lxaudit, lxfiles, lxgtfo, lxsigma, lxtracks, netsources, netconn, netbeacons, netdenied, nettransfers, netweb, netusers};

function draw() {
  document.body.classList.toggle("reportmode", state.section === "report");   // print: only the report (style.css)
  document.getElementById("hosts").replaceChildren(
    ...(CASE.hosts.length > 1 ? [el("button", {class: state.host === "*" ? "on" : null, onclick: () => go({host: "*"})}, "All hosts")] : []),
    ...CASE.hosts.map(h => el("button", {class: state.host === h.name || CASE.hosts.length === 1 ? "on" : null, onclick: () => go({host: h.name})}, h.name)));
  // Each page shows its row count for the hosts shown; empty pages go to the end of their group, dimmed, or out with "Hide empty pages".
  document.getElementById("nav").replaceChildren(...navGroups().flatMap(([heading, items]) => {
    const current = items.some(([k]) => k === state.section);
    const counted = items.map(([k, label]) => ({k, label, n: navCount(k)}));
    const empty = x => x.n === 0 && x.k !== state.section;
    const shown = [...counted.filter(x => !empty(x)), ...(HIDE_EMPTY ? [] : counted.filter(empty))];
    if (!shown.length) return [];
    const withRecords = counted.filter(x => x.n !== 0).length;
    const closed = heading && !state.opened.has(heading) && !(current && !state.shut.has(heading));
    const head = heading ? el("button", {class: "navhead", "aria-expanded": closed ? "false" : "true", title: closed ? "Expand" : "Collapse",
      onclick: () => {
        if (closed) { state.opened.add(heading); state.shut.delete(heading); }
        else { state.opened.delete(heading); if (current) state.shut.add(heading); }
        try { localStorage.setItem("case-summary-opened", JSON.stringify([...state.opened])); } catch (e) { /* storage unavailable */ }
        draw(); }}, el("span", {class: "caret"}, closed ? "\u25B8" : "\u25BE"), heading,
      closed ? el("span", {class: "navcount", title: `${withRecords} of ${items.length} pages have records`}, String(withRecords)) : null) : null;
    const buttons = shown.map(({k, label, n}) => el("button", {class: [heading ? null : "top", state.section === k ? "on" : null, n === 0 ? "empty" : null].filter(Boolean).join(" ") || null,
      "aria-current": state.section === k ? "page" : null, id: k === "flags" ? "navflags" : null, title: n === 0 ? "No records" : SERVER_PAGES[k] ? SERVER_PAGES[k].text : null,
      onclick: () => SERVER_PAGES[k] && PIVOT_SERVED && serverPageUrl(k) ? location.assign(serverPageUrl(k)) : go({section: k})},
      k === "flags" ? flagsLabel() : label, n ? el("span", {class: "navn"}, n.toLocaleString("en-US")) : null));
    return heading ? [head, closed ? null : el("div", {class: "navgroup"}, buttons)] : buttons;
  }).filter(Boolean), el("label", {class: "navopt"}, el("input", {type: "checkbox", checked: HIDE_EMPTY, onchange: e => {
    HIDE_EMPTY = e.target.checked;
    try { localStorage.setItem("case-summary-hide-empty", HIDE_EMPTY ? "1" : "0"); } catch (e) { /* storage unavailable */ }
    draw(); }}), "Hide empty pages"));
  if (ASK_BUTTON) ASK_BUTTON.classList.toggle("on", state.section === "ask");
  if (REPORT_BUTTON) REPORT_BUTTON.classList.toggle("on", state.section === "report");
  const main = document.getElementById("main");
  const parts = CASE.problems.map(p => el("div", {class: "problem"}, `${p.database}: ${p.error}`));
  if (!CASE.hosts.length && state.section !== "casehosts") parts.push(el("p", {class: "muted"}, ALL_HOSTS.length ? "Every host is removed from this summary (Case hosts)." : "No hosts found."));
  else {
    // The case server sends a summary's data in its current page: a page newer than the data may not find what it
    // needs. Said here, with the summary as it was written, instead of a blank page.
    let page;
    try { page = [...RENDER[state.section](), ...sourceFiles(state.section)]; } catch (e) {
      console.warn(e);
      page = [el("div", {class: "problem"}, "This page can't be drawn from this summary's data, written by an older version of theramin: " +
        "post-processing the case again (theramin option 6) rebuilds it. ", PIVOT_SERVED ? el("a", {href: "?original=1" + location.hash},
        "Open the summary as it was written") : null, el("span", {class: "muted"}, ` (${e && e.message || e})`))];
    }
    parts.push(...[windowNote(), lockNote()].filter(Boolean), ...page);
  }
  closePivotMenu();
  main.replaceChildren(...parts);
}
// case_summary.html: every group but Memory, for the kinds of host shown; CaseMemory.html: below.
function navGroups() {
  // a group for one kind of host shows when a host shown is of that kind (NAV_FOR): no empty Windows pages for a
  // Linux or Network host, no Linux pages for a Windows one
  if (MODE !== "memory") return NAV.filter(([heading]) => heading !== "Memory" && (!NAV_FOR[heading] || hosts().some(NAV_FOR[heading])))
    .map(([heading, items]) => [heading, items.filter(([k]) => !NAV_ITEM_FOR[k] || hosts().some(NAV_ITEM_FOR[k]))])
    .filter(([, items]) => items.length);
  // CaseMemory.html: the Memory pages, then the flags, the case's hosts and the references that aren't Windows logs' or registry's
  const item = k => NAV.flatMap(([, items]) => items).find(([x]) => x === k);
  return [NAV.find(([heading]) => heading === "Memory"),
    ["Reference & tools", ["flags", "symbols", "dfirref", "casehosts", "processing"].map(item)]];
}
const inNav = section => navGroups().some(([, items]) => items.some(([k]) => k === section));
function go(change) {
  if (!("prefill" in change)) state.prefill = LOCK;
  if (!("session" in change)) state.session = null;
  if ("section" in change && change.section !== state.section) state.shut.clear();
  Object.assign(state, change);
  history.replaceState(null, "", "#" + encodeURIComponent(state.section) + "/" + encodeURIComponent(state.host));
  draw(); window.scrollTo(0, 0);
}
(function init() {
  headerLinks();
  reportButton();
  if (HOME_LINK) {
    const toggle = document.querySelector(".topbar .theme-toggle");
    if (toggle) toggle.before(HOME_LINK); else document.querySelector(".topbar").append(HOME_LINK);
  }
  document.getElementById("title").textContent = (MODE === "memory" ? "Case memory: " : "Case summary: ") + CASE.title;
  document.getElementById("meta").textContent = `${CASE.hosts.length} host${CASE.hosts.length === 1 ? "" : "s"} · generated ${t(CASE.generated)} · ${CASE.databases.length} DuckDB file${CASE.databases.length === 1 ? "" : "s"}`;
  document.getElementById("meta").title = CASE.databases.join("\n");
  document.getElementById("flagsbtn").addEventListener("click", () => go({section: "flags"}));
  const winBtn = el("button", {type: "button", id: "windowbtn", title: "Filter every table to a time window (UTC)", onclick: () => windowPanel()});
  document.getElementById("flagsbtn").after(winBtn);
  windowButton();
  winBtn.after(el("button", {type: "button", id: "lockbtn", onclick: () => toggleLock()}));
  lockButton();
  updateFlagCount();
  const box = document.getElementById("caseq");
  document.getElementById("casesearch").addEventListener("submit", e => {
    e.preventDefault();
    if (LOCK && box.value.trim()) { LOCK = box.value.trim(); try { sessionStorage.setItem(LOCK_KEY, JSON.stringify(LOCK)); } catch (x) { /* storage unavailable */ } lockButton(); }
    go({section: "search", q: box.value.trim()});
  });
  if (LOCK) { box.value = LOCK; state.q = LOCK; state.prefill = LOCK; }
  document.addEventListener("keydown", e => {
    if (e.key === "/" && !/^(INPUT|TEXTAREA)$/.test(document.activeElement.tagName)) { e.preventDefault(); box.focus(); box.select(); }
  });
  const [sec, host] = location.hash.slice(1).split("/").map(decodeURIComponent);
  if (RENDER[sec]) state.section = sec;
  applyHidden();
  if (CASE.hosts.length === 1) state.host = CASE.hosts[0].name;
  else if (host && (host === "*" || CASE.hosts.some(h => h.name === host))) state.host = host;
  if (!inNav(state.section) && !["search", "flags", ...(MODE === "memory" ? [] : ["ask", "report"])].includes(state.section)) state.section = MODE === "memory" ? "memoverview" : "overview";
  draw();
  caseInfoRefresh();
})();
