/* Case Manager phone app – READ ONLY.
 * Data path: office PC writes case_register.cmdata (AES-256-GCM, key never sent with it) into Google Drive;
 * this app opens it with the key scanned once from the PC's QR code. The key is kept on this phone
 * wrapped (encrypted) with a key made from your PIN. Nothing is ever sent anywhere: this page makes no
 * network requests for data, and its security policy forbids sending data to any other site.
 * File format (must match Case_Manager.pyw phone_pack):
 *   "CMD1" | 4-byte big-endian header length | header JSON | 12-byte nonce | AES-GCM(gzip(JSON)), AAD = "CMD1"+header
 */
"use strict";
const APP_VERSION = "1.1 (11 Dec 2026)";
const FORMAT = 1;
const LOCK_AFTER_MS = 5 * 60 * 1000;
const PBKDF2_ITER = 310000;
const TYPES = ["PHOTO", "PHYSICS"];
const SEARCH_KEYS = ["case", "cf", "connected", "crno", "ps", "sections", "remarks", "notes"];
const $ = (id) => document.getElementById(id);
const enc = new TextEncoder(), dec = new TextDecoder();

/* ---------------------------------------------------------------- storage (IndexedDB) */
function idb() {
  return new Promise((ok, bad) => {
    const r = indexedDB.open("case-manager-phone", 1);
    r.onupgradeneeded = () => r.result.createObjectStore("kv");
    r.onsuccess = () => ok(r.result);
    r.onerror = () => bad(r.error);
  });
}
async function kvGet(k) {
  const db = await idb();
  return new Promise((ok, bad) => { const t = db.transaction("kv").objectStore("kv").get(k); t.onsuccess = () => ok(t.result); t.onerror = () => bad(t.error); });
}
async function kvSet(k, v) {
  const db = await idb();
  return new Promise((ok, bad) => { const t = db.transaction("kv", "readwrite"); t.objectStore("kv").put(v, k); t.oncomplete = () => ok(); t.onerror = () => bad(t.error); });
}
async function kvClear() {
  const db = await idb();
  return new Promise((ok, bad) => { const t = db.transaction("kv", "readwrite"); t.objectStore("kv").clear(); t.oncomplete = () => ok(); t.onerror = () => bad(t.error); });
}

/* ---------------------------------------------------------------- crypto */
const b64uDecode = (s) => {
  s = s.replace(/-/g, "+").replace(/_/g, "/"); s += "=".repeat((4 - (s.length % 4)) % 4);
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
};
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const concat = (...parts) => { const n = parts.reduce((a, p) => a + p.length, 0); const o = new Uint8Array(n); let i = 0; for (const p of parts) { o.set(p, i); i += p.length; } return o; };

function parseKeyText(text) {
  const m = String(text || "").trim().match(/^CMKEY1:([A-Za-z0-9_-]{43})$/);
  if (!m) throw new Error("That is not a Case Manager key. It starts with CMKEY1: and is 50 characters long.");
  const raw = b64uDecode(m[1]);
  if (raw.length !== 32) throw new Error("The key is damaged (wrong length).");
  return raw;
}
async function keyId(raw) {
  return hex(await crypto.subtle.digest("SHA-256", concat(enc.encode("CMKEY-ID"), raw))).slice(0, 12);
}
async function pinKey(pin, salt) {
  const base = await crypto.subtle.importKey("raw", enc.encode(pin), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "PBKDF2", salt, iterations: PBKDF2_ITER, hash: "SHA-256" },
    base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}
async function wrapKey(raw, pin) {
  const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
  const wrapped = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await pinKey(pin, salt), raw));
  return { salt, iv, wrapped, iter: PBKDF2_ITER };
}
async function unwrapKey(vault, pin) {
  const k = await pinKey(pin, vault.salt);
  return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: vault.iv }, k, vault.wrapped)); // throws if PIN wrong
}
function readHeader(bytes) {
  if (bytes.length < 40 || dec.decode(bytes.slice(0, 4)) !== "CMD1") throw new Error("This is not a Case Manager phone file (case_register.cmdata).");
  const n = new DataView(bytes.buffer, bytes.byteOffset + 4, 4).getUint32(0, false);
  if (8 + n + 12 + 16 > bytes.length) throw new Error("The file is incomplete. Wait for Google Drive to finish, then try again.");
  const headerBytes = bytes.slice(8, 8 + n);
  let header;
  try { header = JSON.parse(dec.decode(headerBytes)); } catch (e) { throw new Error("The file is damaged."); }
  if (header.format > FORMAT) throw new Error("This file is from a newer Case Manager. Update this app (open it once with internet).");
  return { header, headerBytes, nonce: bytes.slice(8 + n, 20 + n), sealed: bytes.slice(20 + n) };
}
async function openFile(bytes, raw) {
  const f = readHeader(bytes);
  if (f.header.key_id !== await keyId(raw)) throw new Error("KEY: This file was made with a different key. On the PC: Settings → Phone app → Show QR key, then here: More → Remove everything → set up again.");
  const key = await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["decrypt"]);
  let plain;
  try {
    plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: f.nonce, additionalData: concat(enc.encode("CMD1"), f.headerBytes) }, key, f.sealed);
  } catch (e) { throw new Error("The file could not be opened: it was changed or damaged."); }
  const text = await new Response(new Blob([plain]).stream().pipeThrough(new DecompressionStream("gzip"))).text();
  const data = JSON.parse(text);
  if (!Array.isArray(data.cases)) throw new Error("The file has no case list.");
  return { header: f.header, data };
}

/* ---------------------------------------------------------------- state */
let RAW = null;         // the data key, only while unlocked
let DATA = null;        // decrypted data, only while unlocked
let HEADER = null;
let lastActive = Date.now();
let listStatus = "Pending";
let back = null;
let CURRENT = [];      // rows now on screen, in screen order (used by Export PDF)

function msg(id, text, kind = "err") { $(id).innerHTML = text ? `<div class="msg ${kind}">${esc(text)}</div>` : ""; }
function esc(s) { return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])); }
function show(id) {
  document.querySelectorAll(".screen").forEach((s) => s.classList.toggle("on", s.id === id));
  const unlocked = !!DATA;
  $("nav").classList.toggle("hidden", !unlocked);
  window.scrollTo(0, 0);
}
function setNav(which) { document.querySelectorAll("nav button").forEach((b) => b.classList.toggle("on", b.dataset.go === which)); }
const fmtD = (iso) => iso ? iso.slice(8, 10) + "-" + iso.slice(5, 7) + "-" + iso.slice(0, 4) : "";
const today0 = () => { const d = new Date(); return Date.UTC(d.getFullYear(), d.getMonth(), d.getDate()); };
const isoDays = (iso) => Date.UTC(+iso.slice(0, 4), +iso.slice(5, 7) - 1, +iso.slice(8, 10));
const daysSince = (iso) => iso ? Math.round((today0() - isoDays(iso)) / 86400000) : null;
const readBytes = (file) => file.arrayBuffer().then((b) => new Uint8Array(b));
const validPin = (p) => /^\d{6}$/.test(p);

/* ---------------------------------------------------------------- start */
async function start() {
  if (!window.crypto || !crypto.subtle || !window.DecompressionStream || !window.indexedDB) {
    document.querySelector("main").innerHTML = '<div class="card msg err">This browser is too old for the app. Open it in Google Chrome.</div>';
    return;
  }
  if ("serviceWorker" in navigator) navigator.serviceWorker.register("sw.js").catch(() => {});
  if (navigator.storage && navigator.storage.persist) navigator.storage.persist().catch(() => {});
  const vault = await kvGet("vault");
  if (vault && (await kvGet("file"))) { lockScreen(); } else { $("hSub").textContent = "First-time setup"; show("sSetup"); }
}

/* ---------------------------------------------------------------- setup */
let setupRaw = null;
$("keyText").addEventListener("input", () => tryKey($("keyText").value));
async function tryKey(text) {
  try { setupRaw = parseKeyText(text); msg("keyMsg", "Key accepted.", "ok"); }
  catch (e) { setupRaw = null; msg("keyMsg", text.trim() ? e.message : ""); }
}
let scanStream = null;
$("btnScan").onclick = async () => {
  if (!("BarcodeDetector" in window)) { msg("keyMsg", "This phone's browser cannot scan QR codes here – type the key shown under the QR instead.", "warn"); return; }
  try {
    const det = new BarcodeDetector({ formats: ["qr_code"] });
    scanStream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" } });
    const v = $("video"); v.srcObject = scanStream; await v.play();
    $("scanBox").classList.remove("hidden");
    const loop = async () => {
      if (!scanStream) return;
      try {
        const codes = await det.detect(v);
        const hit = codes.find((c) => /^CMKEY1:/.test(c.rawValue || ""));
        if (hit) { $("keyText").value = hit.rawValue; await tryKey(hit.rawValue); stopScan(); return; }
      } catch (e) { /* keep trying */ }
      setTimeout(loop, 250);
    };
    loop();
  } catch (e) { msg("keyMsg", "Camera not available (" + e.name + "). Allow camera access, or type the key.", "warn"); stopScan(); }
};
function stopScan() {
  if (scanStream) scanStream.getTracks().forEach((t) => t.stop());
  scanStream = null; $("scanBox").classList.add("hidden");
}
$("btnStopScan").onclick = stopScan;

$("btnFinish").onclick = async () => {
  msg("setupMsg", "");
  if (!setupRaw) return msg("setupMsg", "First scan or type the key from the PC.");
  const p1 = $("pin1").value, p2 = $("pin2").value;
  if (!validPin(p1)) return msg("setupMsg", "The PIN must be exactly 6 digits.");
  if (p1 !== p2) return msg("setupMsg", "The two PINs are not the same.");
  if (/^(\d)\1{5}$/.test(p1) || p1 === "123456" || p1 === "654321") return msg("setupMsg", "Choose a less obvious PIN (not 111111 or 123456).");
  const f = $("fileSetup").files[0];
  if (!f) return msg("setupMsg", "Choose the file case_register.cmdata from Google Drive.");
  $("btnFinish").disabled = true; msg("setupMsg", "Checking…", "warn");
  try {
    const bytes = await readBytes(f);
    const opened = await openFile(bytes, setupRaw);           // proves key and file belong together
    await kvSet("vault", await wrapKey(setupRaw, p1));
    await kvSet("keyId", await keyId(setupRaw));
    await kvSet("file", bytes);
    await kvSet("fails", 0);
    RAW = setupRaw; setupRaw = null;
    ["pin1", "pin2", "keyText"].forEach((i) => ($(i).value = ""));
    loaded(opened);
  } catch (e) {
    msg("setupMsg", e.message.replace(/^KEY: /, ""));
  } finally { $("btnFinish").disabled = false; }
};

/* ---------------------------------------------------------------- PIN / lock */
function lockScreen() {
  RAW = null; DATA = null; HEADER = null;
  $("pinIn").value = ""; msg("pinMsg", "");
  $("hTitle").textContent = "Case Manager"; $("hSub").textContent = "Locked";
  show("sPin"); setTimeout(() => $("pinIn").focus(), 50);
}
function waitFor(fails) { return fails >= 10 ? 300 : fails >= 8 ? 60 : fails >= 5 ? 30 : 0; }
async function unlock() {
  const pin = $("pinIn").value;
  const until = (await kvGet("waitUntil")) || 0;
  if (Date.now() < until) return msg("pinMsg", `Too many wrong PINs. Try again in ${Math.ceil((until - Date.now()) / 1000)} s.`);
  if (!validPin(pin)) return msg("pinMsg", "Enter your 6-digit PIN.");
  $("btnUnlock").disabled = true; msg("pinMsg", "Checking…", "warn");
  try {
    const raw = await unwrapKey(await kvGet("vault"), pin);
    await kvSet("fails", 0); await kvSet("waitUntil", 0);
    const opened = await openFile(await kvGet("file"), raw);
    RAW = raw; loaded(opened);
  } catch (e) {
    if (e instanceof DOMException || e.name === "OperationError") {
      const fails = ((await kvGet("fails")) || 0) + 1;
      await kvSet("fails", fails);
      const w = waitFor(fails);
      if (w) await kvSet("waitUntil", Date.now() + w * 1000);
      msg("pinMsg", "Wrong PIN." + (w ? ` Wait ${w} s before the next try.` : ""));
    } else msg("pinMsg", e.message.replace(/^KEY: /, ""));
  } finally { $("btnUnlock").disabled = false; $("pinIn").value = ""; }
}
$("btnUnlock").onclick = unlock;
$("pinIn").addEventListener("keydown", (e) => { if (e.key === "Enter") unlock(); });
$("btnForgot").onclick = async () => {
  if (!confirm("Set up again? You will need the QR key from the office PC. The data on this phone stays locked until then.")) return;
  await kvSet("vault", null); await kvSet("fails", 0); await kvSet("waitUntil", 0);
  $("hSub").textContent = "First-time setup"; show("sSetup");
};
["click", "touchstart", "keydown", "scroll"].forEach((ev) => document.addEventListener(ev, () => { lastActive = Date.now(); }, { passive: true }));
setInterval(() => { if (DATA && Date.now() - lastActive > LOCK_AFTER_MS) lockScreen(); }, 15000);
document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "visible" && DATA && Date.now() - lastActive > LOCK_AFTER_MS) lockScreen();
});
$("btnLockNow").onclick = lockScreen;

/* ---------------------------------------------------------------- loaded data */
function loaded(opened) {
  DATA = opened.data; HEADER = opened.header;
  for (const c of DATA.cases) c._year = c.year || null;
  lastActive = Date.now();
  const made = new Date(DATA.made);
  $("hTitle").textContent = "Case Manager" + (DATA.examiner ? " – " + DATA.examiner : "");
  const age = (Date.now() - made.getTime()) / 86400000;
  $("hSub").innerHTML = `Read only · Data as of ${esc(fmtD(DATA.made.slice(0, 10)))} ${esc(DATA.made.slice(11, 16))}` + (age > 3 ? ' <span class="stale">(older than 3 days)</span>' : "");
  $("about").innerHTML = `App ${APP_VERSION}. Data file format ${HEADER.format}, made ${esc(fmtD(DATA.made.slice(0, 10)))} ${esc(DATA.made.slice(11, 16))}, ${DATA.cases.length} cases. This app cannot change anything – the register on the office PC is the only master copy.`;
  fillFilters(); goHome();
}

/* ---------------------------------------------------------------- home */
function goHome() {
  setNav("home"); show("sHome");
  const cs = DATA.cases, now = new Date();
  const ym = now.getFullYear() + "-" + String(now.getMonth() + 1).padStart(2, "0");
  const pend = cs.filter((c) => c.status === "Pending");
  const compMonth = cs.filter((c) => c.status === "Completed" && (c.submitted || "").startsWith(ym));
  const exh = compMonth.reduce((a, c) => a + (typeof c.exhibits === "number" ? c.exhibits : 0), 0);
  const stat = (n, l, go) => `<button class="stat${go ? " click" : ""}" ${go ? `data-act="${go}"` : ""}><div class="n">${n}</div><div class="l">${esc(l)}</div></button>`;
  const monthName = now.toLocaleString("en-GB", { month: "long" });
  $("homeStats").innerHTML = stat(pend.length, "Pending", "list:Pending") +
    stat(cs.filter((c) => c.status === "Completed").length, "Completed", "list:Completed") +
    stat(compMonth.length, "Reported in " + monthName, "month") + stat(exh, "Exhibits in " + monthName, "month") +
    stat(pend.filter((c) => c.internal).length, "Internal pending", "internal") +
    stat(pend.filter((c) => (c.missing || []).length).length, "Details missing", "");
  $("homePrio").innerHTML = (DATA.priority_order || []).map((p) => stat(pend.filter((c) => (c.cats || []).includes(p)).length, p, "prio:" + p)).join("");
  const b = [["0 – 30", 0, 30], ["31 – 60", 31, 60], ["61 – 90", 61, 90], ["Over 90", 91, 1e9]];
  const counts = b.map(([l, lo, hi]) => [l, pend.filter((c) => { const d = daysSince(c.allotted); return d !== null && d >= lo && d <= hi; }).length]);
  counts.push(["No date", pend.filter((c) => !c.allotted).length]);
  const mx = Math.max(1, ...counts.map((x) => x[1]));
  $("homeAge").innerHTML = counts.map(([l, n]) => `<div class="bar"><span>${l}</span><i style="width:${Math.round((n / mx) * 60)}%"></i><b>${n}</b></div>`).join("");
  $("homeWarn").innerHTML = "";
  document.querySelectorAll("#sHome [data-act]").forEach((el) => (el.onclick = () => homeAct(el.dataset.act)));
}
function homeAct(a) {
  resetFilters(false);
  if (a.startsWith("list:")) return openList(a.slice(5));
  if (a === "month") { const now = new Date(); openList("Completed", { month: now.getFullYear() + "-" + String(now.getMonth() + 1).padStart(2, "0") }); return; }
  if (a === "internal") { openList("Pending", { type: "Internal (any type)" }); return; }
  if (a.startsWith("prio:")) openList("Pending", { prio: a.slice(5) });
}

/* ---------------------------------------------------------------- lists, search (same rules as the PC lists) */
function searchForms(q) {
  q = q.trim().toUpperCase();
  const out = [q];
  const m = q.match(/^(\d{2})\s*\/\s*(.+)$/);
  if (m) out.push("20" + m[1] + "/" + m[2].replace(/ /g, ""));
  return out;
}
function typeOk(c, want, inc) {
  if (want === "All") return true;
  if (want === "Internal (any type)") return !!c.internal;
  if (want === "Type not set") return !c.type || !TYPES.includes(c.type);
  return c.type === want && (inc || !c.internal);
}
function matches(c, inc) {
  const q = $("q").value.trim().toUpperCase();
  if (TYPES.includes(q)) { if (!typeOk(c, q, inc)) return false; }
  else if (q) {
    const forms = searchForms(q);
    if (!SEARCH_KEYS.some((k) => forms.some((f) => String(c[k] ?? "").toUpperCase().includes(f)))) return false;
  }
  if (!typeOk(c, $("fType").value, inc)) return false;
  const p = $("fPrio").value, cats = c.cats || [];
  if (p === "Any priority" && !cats.length) return false;
  if (p === "Not priority" && cats.length) return false;
  if (p !== "All" && p !== "Any priority" && p !== "Not priority" && !cats.includes(p)) return false;
  if (!parcelOk(c)) return false;
  if ($("fYear").value !== "All" && String(c._year) !== $("fYear").value) return false;
  if (listStatus === "Completed" && $("fMonth").value !== "All" && !(c.month || "").startsWith($("fMonth").value)) return false;
  return true;
}
function opt(sel, values, labels) { $(sel).innerHTML = values.map((v, i) => `<option value="${esc(v)}">${esc(labels ? labels[i] : v)}</option>`).join(""); }
function fillFilters() {
  opt("fType", ["All", ...TYPES, "Internal (any type)", "Type not set"], ["Type: all", "PHOTO", "PHYSICS", "Internal (any type)", "Type not set"]);
  const pr = DATA.priority_order || [];
  opt("fPrio", ["All", "Any priority", "Not priority", ...pr], ["Priority: all", "Any priority", "Not priority", ...pr]);
}
function fillYearMonth() {
  const cs = DATA.cases.filter((c) => c.status === listStatus);
  const ys = [...new Set(cs.map((c) => c._year).filter(Boolean))].sort((a, b) => b - a);
  const keepY = $("fYear").value, keepM = $("fMonth").value;
  opt("fYear", ["All", ...ys.map(String)], ["Year: all", ...ys.map(String)]);
  const ms = [...new Set(cs.map((c) => (c.month || "").slice(0, 7)).filter(Boolean))].sort().reverse();
  const mName = (m) => new Date(+m.slice(0, 4), +m.slice(5, 7) - 1, 1).toLocaleString("en-GB", { month: "short", year: "numeric" });
  opt("fMonth", ["All", ...ms], ["Month reported: all", ...ms.map(mName)]);
  $("fMonth").classList.toggle("hidden", listStatus !== "Completed");
  if ([...$("fYear").options].some((o) => o.value === keepY)) $("fYear").value = keepY;
  if ([...$("fMonth").options].some((o) => o.value === keepM)) $("fMonth").value = keepM;
}
/* ---- parcels filter: Less than / Exactly / More than N, or Not recorded */
function parcelsOf(c) {
  const v = c.parcels;
  if (typeof v === "number" && Number.isFinite(v)) return v;
  const m = String(v ?? "").trim().match(/^(\d+)(\s*parcels?)?$/i);   // "2" or "2 parcels"
  return m ? +m[1] : null;
}
function parcelRule() {          // null = no parcel filter in force
  const mode = $("fParc").value;
  if (mode === "All") return null;
  if (mode === "none") return { mode, n: null, text: "Parcels not recorded" };
  const t = $("nParc").value.trim();
  if (!/^\d{1,3}$/.test(t)) return { mode, n: null, text: "", waiting: true };
  const n = +t;
  return { mode, n, text: "Parcels " + { lt: "less than", eq: "exactly", gt: "more than" }[mode] + " " + n };
}
function parcelOk(c) {
  const r = parcelRule();
  if (!r || r.waiting) return true;
  const p = parcelsOf(c);
  if (r.mode === "none") return p === null;
  if (p === null) return false;
  return r.mode === "lt" ? p < r.n : r.mode === "eq" ? p === r.n : p > r.n;
}
$("fParc").addEventListener("change", () => {
  const needN = ["lt", "eq", "gt"].includes($("fParc").value);
  $("nParc").classList.toggle("hidden", !needN);
  if (needN) setTimeout(() => $("nParc").focus(), 50);
  drawList();
});
$("nParc").addEventListener("input", () => { $("nParc").value = $("nParc").value.replace(/\D/g, ""); drawList(); });

function resetFilters(redraw = true) {
  $("q").value = ""; $("incInt").checked = false;
  $("fParc").value = "All"; $("nParc").value = ""; $("nParc").classList.add("hidden");
  ["fType", "fPrio", "fYear", "fMonth"].forEach((i) => { if ($(i).options.length) $(i).value = "All"; });
  if (redraw) drawList();
}
function openList(status, f = {}) {
  listStatus = status; setNav(status === "Dropped" ? "more" : status);
  fillYearMonth();
  if (f.type) $("fType").value = f.type;
  if (f.prio) $("fPrio").value = f.prio;
  if (f.month) $("fMonth").value = f.month;
  show("sList"); drawList();
}
function drawList() {
  const inc = $("incInt").checked;
  const all = DATA.cases.filter((c) => c.status === listStatus);
  let shown = all.filter((c) => matches(c, inc));
  const far = "9999-99-99";
  if (listStatus === "Pending") shown.sort((a, b) => (a.allotted || far).localeCompare(b.allotted || far) || String(a.case).localeCompare(String(b.case)));
  else shown.sort((a, b) => (b.submitted || "").localeCompare(a.submitted || "") || String(a.case).localeCompare(String(b.case)));
  CURRENT = shown;
  let text = `${listStatus}: showing ${shown.length} of ${all.length}`;
  const pr = parcelRule();
  if (pr && pr.waiting) text += " · type the parcel number";
  else if (pr) text += " · " + pr.text;
  const q = $("q").value.trim().toUpperCase();
  if (!inc && (TYPES.includes(q) || TYPES.includes($("fType").value))) {
    const hidden = all.filter((c) => matches(c, true)).length - shown.length;
    if (hidden) text += ` · ${hidden} internal hidden – tick "Include internal cases"`;
  }
  if (listStatus === "Completed") {
    const ex = shown.filter((c) => typeof c.exhibits === "number");
    text += ` · Exhibits: ${ex.reduce((a, c) => a + c.exhibits, 0)}`;
  }
  $("count").textContent = text;
  $("list").innerHTML = shown.slice(0, 400).map((c, i) => {
    const d = listStatus === "Pending" ? daysSince(c.allotted) : null;
    const age = d === null ? "" : `<span class="tag ${d > 90 ? "old" : "age"}">${d} d</span>`;
    const pr = (c.cats || []).map((p) => `<span class="tag pr">${esc(p)}</span>`).join("");
    const line2 = listStatus === "Completed" ? `Reported ${fmtD(c.submitted) || "–"} · allotted ${fmtD(c.allotted) || "–"}` : `Allotted ${fmtD(c.allotted) || "–"}`;
    return `<div class="item" data-i="${DATA.cases.indexOf(c)}"><div class="c">${esc(c.case)}${c.internal ? '<span class="tag int">Internal</span>' : ""}${age}</div>
      <div class="m">${esc(c.type || "Type not set")} · ${line2}</div>
      <div class="m">${esc(c.actwise || c.sections || (c.remarks ? "Remarks: " + c.remarks : "Sections not recorded"))}${c.ps ? " · " + esc(c.ps) : ""}</div>
      ${pr ? `<div class="m">${pr}</div>` : ""}</div>`;
  }).join("") + (shown.length > 400 ? `<p class="muted">Showing the first 400 – search or filter to narrow down.</p>` : "");
  document.querySelectorAll("#list .item").forEach((el) => (el.onclick = () => openCase(DATA.cases[+el.dataset.i], "list")));
}
["q", "incInt", "fType", "fPrio", "fYear", "fMonth"].forEach((i) => $(i).addEventListener(i === "q" ? "input" : "change", drawList));
$("btnReset").onclick = () => resetFilters(true);

/* ---------------------------------------------------------------- one case */
function findCase(num) {
  const norm = (s) => String(s || "").toUpperCase().replace(/\s+/g, "").replace(/\/0+(?=\d)/g, "/");
  const n = norm(num);
  return DATA.cases.find((c) => norm(c.case) === n) || DATA.cases.find((c) => norm(c.case).endsWith(n));
}
function openCase(c, from) {
  back = from;
  const row = (l, v) => v === null || v === undefined || v === "" || (Array.isArray(v) && !v.length) ? "" : `<dt>${esc(l)}</dt><dd>${v}</dd>`;
  const con = (c.connected || "").split(/[,;\n]+/).map((s) => s.trim()).filter(Boolean)
    .map((s) => findCase(s) ? `<span class="link" data-case="${esc(s)}">${esc(s)}</span>` : esc(s)).join(", ");
  const d = c.status === "Pending" ? daysSince(c.allotted) : null;
  $("caseBox").innerHTML = `<div class="c" style="font-weight:700;font-size:17px;word-break:break-all">${esc(c.case)}</div>
    <div class="muted">${esc(c.status)}${c.internal ? " · Internal" : ""}${d !== null ? ` · pending ${d} days` : ""}</div><dl>
    ${row("Case type", esc(c.type || "Not set"))}
    ${row("Priority", esc((c.cats || []).join(", ")))}
    ${row("Date allotted", fmtD(c.allotted))}${row("Date reported", fmtD(c.submitted))}${row("Date received", fmtD(c.received))}
    ${row("U/S sections (as written)", esc(c.sections))}${row("Sections (act-wise)", esc(c.actwise))}
    ${row("Police station", esc(c.ps))}${row("CR No", esc(c.crno))}${row("Other dept. case no.", esc(c.cf))}
    ${row("Connected cases", con)}${row("Remarks", esc(c.remarks))}
    ${row("Parcels", esc(c.parcels))}${row("Exhibits", esc(c.exhibits))}${row("Notes", esc(c.notes))}
    ${row("To check", esc(c.check))}${row("Details missing", esc((c.missing || []).join(", ")))}</dl>`;
  document.querySelectorAll("#caseBox [data-case]").forEach((el) => (el.onclick = () => openCase(findCase(el.dataset.case), back)));
  show("sCase");
}
$("btnBack").onclick = () => { if (back === "list") { show("sList"); } else goHome(); };

/* ---------------------------------------------------------------- update data */
$("btnUpdate").onclick = () => $("fileUpdate").click();
$("fileUpdate").onchange = async () => {
  const f = $("fileUpdate").files[0]; $("fileUpdate").value = "";
  if (!f || !RAW) return;
  msg("updMsg", "Checking…", "warn");
  try {
    const bytes = await readBytes(f);
    const opened = await openFile(bytes, RAW);
    if (opened.data.made < DATA.made && !confirm(`This file (${opened.data.made.replace("T", " ")}) is OLDER than the data you have (${DATA.made.replace("T", " ")}). Use it anyway?`)) { msg("updMsg", ""); return; }
    await kvSet("file", bytes);
    loaded(opened);
    msg("updMsg", `Updated: ${opened.data.cases.length} cases, data as of ${fmtD(opened.data.made.slice(0, 10))} ${opened.data.made.slice(11, 16)}.`, "ok");
  } catch (e) { msg("updMsg", e.message.replace(/^KEY: /, "")); }
};

/* ---------------------------------------------------------------- more */
$("btnDropped").onclick = () => { resetFilters(false); openList("Dropped"); };
$("btnChangePin").onclick = async () => {
  const o = $("pinOld").value, n1 = $("pinNew1").value, n2 = $("pinNew2").value;
  if (!validPin(n1)) return msg("chMsg", "The new PIN must be exactly 6 digits.");
  if (n1 !== n2) return msg("chMsg", "The two new PINs are not the same.");
  if (/^(\d)\1{5}$/.test(n1) || n1 === "123456" || n1 === "654321") return msg("chMsg", "Choose a less obvious PIN.");
  try { await unwrapKey(await kvGet("vault"), o); } catch (e) { return msg("chMsg", "The current PIN is wrong."); }
  await kvSet("vault", await wrapKey(RAW, n1));
  ["pinOld", "pinNew1", "pinNew2"].forEach((i) => ($(i).value = ""));
  msg("chMsg", "PIN changed.", "ok");
};
$("btnWipe").onclick = async () => {
  if (!confirm("Remove the key, PIN and all case data from this phone? You can set it up again with the QR key from the PC.")) return;
  await kvClear(); RAW = null; DATA = null; location.reload();
};
document.querySelectorAll("nav button").forEach((b) => (b.onclick = () => {
  const g = b.dataset.go;
  if (g === "home") goHome();
  else if (g === "more") { setNav("more"); show("sMore"); }
  else { resetFilters(false); openList(g); }
}));

/* ---------------------------------------------------------------- Export PDF (made on the phone, no internet)
 * Plain formal A4 list: Sr | Case number | Date allotted | Parcels.
 * Every page: title, examiner name, generated date, filters used, total; footer with page X of Y. */
function describeFilters() {
  const f = [];
  const q = $("q").value.trim(); if (q) f.push(`Search "${q}"`);
  if ($("fType").value !== "All") f.push("Type: " + $("fType").value);
  if ($("incInt").checked) f.push("Internal cases included");
  if ($("fPrio").value !== "All") f.push("Priority: " + $("fPrio").value);
  if ($("fYear").value !== "All") f.push("Year: " + $("fYear").value);
  if (listStatus === "Completed" && $("fMonth").value !== "All") f.push("Month reported: " + $("fMonth").selectedOptions[0].textContent);
  const pr = parcelRule(); if (pr && !pr.waiting) f.push(pr.text);
  return f.length ? f.join("; ") : "None";
}
const pdfTxt = (s) => String(s ?? "").replace(/[–—]/g, "-").replace(/·/g, "|").replace(/[^\x20-\x7e]/g, "?")
  .replace(/\\/g, "\\\\").replace(/\(/g, "\\(").replace(/\)/g, "\\)");
function wrapText(s, max) {           // split a long line at spaces so it fits the page (Helvetica 9 pt ~ 100 chars)
  const out = []; let line = "";
  for (const w of String(s).split(" ")) {
    if ((line + " " + w).trim().length > max && line) { out.push(line); line = w; } else line = (line + " " + w).trim();
  }
  if (line) out.push(line);
  return out;
}
function makePdf(rows, meta) {
  const W = 595, H = 842, L = 50, R = 545, ROW = 17;
  const X = { sr: L + 4, cs: L + 44, al: L + 330, pa: L + 430 };
  const headLines = 4 + meta.filterLines.length;
  const firstY = H - 50 - headLines * 14 - 22;                 // y of the first table row
  const perPage = Math.max(1, Math.floor((firstY - 70) / ROW) + 1);
  const pages = Math.max(1, Math.ceil(rows.length / perPage));
  const streams = [];
  for (let p = 0; p < pages; p++) {
    const c = [];
    const t = (x, y, size, bold, s) => c.push(`BT /${bold ? "F2" : "F1"} ${size} Tf ${x} ${y} Td (${pdfTxt(s)}) Tj ET`);
    const line = (x1, y1, x2, y2, w = 0.6) => c.push(`${w} w ${x1} ${y1} m ${x2} ${y2} l S`);
    let y = H - 50;
    t(L, y, 14, true, meta.title); y -= 18;
    t(L, y, 10, false, meta.examiner ? "Examiner: " + meta.examiner : "Examiner: -"); y -= 14;
    t(L, y, 10, false, "Generated: " + meta.generated + "     Data as of: " + meta.dataAsOf); y -= 14;
    meta.filterLines.forEach((fl, i) => { t(L, y, 10, false, (i ? "            " : "Filters: ") + fl); y -= 14; });
    t(L, y, 10, true, "Total: " + rows.length + (rows.length === 1 ? " case" : " cases")); y -= 10;
    line(L, y, R, y, 1); y -= 14;
    t(X.sr, y, 10, true, "Sr"); t(X.cs, y, 10, true, "Case number"); t(X.al, y, 10, true, "Date allotted"); t(X.pa, y, 10, true, "Parcels");
    y -= 6; line(L, y, R, y); y -= ROW - 6;
    const chunk = rows.slice(p * perPage, (p + 1) * perPage);
    chunk.forEach((r, i) => {
      t(X.sr, y, 10, false, String(p * perPage + i + 1));
      t(X.cs, y, 10, false, r.case);
      t(X.al, y, 10, false, fmtD(r.allotted) || "-");
      const pc = parcelsOf(r); t(X.pa, y, 10, false, pc === null ? "-" : String(pc));
      line(L, y - 5, R, y - 5, 0.2); y -= ROW;
    });
    if (!rows.length) t(L, y, 10, false, "No cases match these filters.");
    line(L, 50, R, 50, 0.6);
    t(L, 38, 8, false, (meta.examiner ? meta.examiner + "  |  " : "") + "Generated " + meta.generated);
    t(R - 60, 38, 8, false, `Page ${p + 1} of ${pages}`);
    streams.push(c.join("\n"));
  }
  // assemble the PDF objects (ASCII only, so string length = byte length)
  const objs = [];
  objs[1] = "<< /Type /Catalog /Pages 2 0 R >>";
  objs[3] = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>";
  objs[4] = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>";
  const kids = [];
  streams.forEach((st, i) => {
    const pg = 5 + i * 2, ct = pg + 1;
    kids.push(`${pg} 0 R`);
    objs[pg] = `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${W} ${H}] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents ${ct} 0 R >>`;
    objs[ct] = `<< /Length ${st.length} >>\nstream\n${st}\nendstream`;
  });
  objs[2] = `<< /Type /Pages /Kids [${kids.join(" ")}] /Count ${kids.length} >>`;
  const info = objs.length;
  objs[info] = `<< /Title (${pdfTxt(meta.title)}) /Producer (Case Manager phone app ${pdfTxt(APP_VERSION)}) >>`;
  let out = "%PDF-1.4\n";
  const offs = [];
  for (let i = 1; i < objs.length; i++) { offs[i] = out.length; out += `${i} 0 obj\n${objs[i]}\nendobj\n`; }
  const xref = out.length;
  out += `xref\n0 ${objs.length}\n0000000000 65535 f \n` + offs.slice(1).map((o) => String(o).padStart(10, "0") + " 00000 n \n").join("");
  out += `trailer\n<< /Size ${objs.length} /Root 1 0 R /Info ${info} 0 R >>\nstartxref\n${xref}\n%%EOF\n`;
  return new Uint8Array([...out].map((ch) => ch.charCodeAt(0)));
}
$("btnPdf").onclick = () => {
  if (!DATA) return;
  const pr = parcelRule();
  if (pr && pr.waiting) { alert("Type the parcel number first."); $("nParc").focus(); return; }
  const now = new Date(), two = (n) => String(n).padStart(2, "0");
  const gen = `${two(now.getDate())}-${two(now.getMonth() + 1)}-${now.getFullYear()} ${two(now.getHours())}:${two(now.getMinutes())}`;
  const filt = describeFilters();
  const meta = {
    title: `Case list - ${listStatus} cases`, examiner: DATA.examiner || "", generated: gen,
    dataAsOf: fmtD(DATA.made.slice(0, 10)) + " " + DATA.made.slice(11, 16), filterLines: wrapText(filt, 95),
  };
  const bytes = makePdf(CURRENT, meta);
  const tag = pr && !pr.waiting ? "_Parcels-" + (pr.mode === "none" ? "not-recorded" : pr.mode + "-" + pr.n) : "";
  const name = `Cases_${listStatus}${tag}_${now.getFullYear()}-${two(now.getMonth() + 1)}-${two(now.getDate())}.pdf`;
  const url = URL.createObjectURL(new Blob([bytes], { type: "application/pdf" }));
  const a = document.createElement("a"); a.href = url; a.download = name; document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 60000);
};

start();
