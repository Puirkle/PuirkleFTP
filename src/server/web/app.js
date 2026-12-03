"use strict";
// PuirkleFTP Server web page. Everything is built with DOM calls and textContent,
// so file and user names can never be read as HTML.

const TH = {
  "Sign in": "เข้าสู่ระบบ", "Sign out": "ออกจากระบบ", "User": "ผู้ใช้", "Administrator": "ผู้ดูแล",
  "User name": "ชื่อผู้ใช้", "Password": "รหัสผ่าน", "Code from your authenticator app": "รหัสจากแอปยืนยันตัวตน",
  "Files": "ไฟล์", "My share links": "ลิงก์แชร์ของฉัน", "Dashboard": "ภาพรวม", "Users": "ผู้ใช้",
  "History": "ประวัติ", "Share links": "ลิงก์แชร์", "Name": "ชื่อ", "Size": "ขนาด", "Modified": "แก้ไขล่าสุด",
  "Download": "ดาวน์โหลด", "Share": "แชร์", "Delete": "ลบ", "Copy": "คัดลอก", "Copied": "คัดลอกแล้ว",
  "This folder is empty.": "โฟลเดอร์นี้ว่าง", "Share a file": "แชร์ไฟล์", "Ends after (days, 0 = never)": "หมดอายุหลัง (วัน, 0 = ไม่หมดอายุ)",
  "Most downloads (0 = no limit)": "ดาวน์โหลดได้สูงสุด (0 = ไม่จำกัด)", "Password (optional)": "รหัสผ่าน (ไม่บังคับ)",
  "Make link": "สร้างลิงก์", "Cancel": "ยกเลิก", "Close": "ปิด", "Anyone with this link can download the file:": "ทุกคนที่มีลิงก์นี้ดาวน์โหลดไฟล์ได้:",
  "No share links yet.": "ยังไม่มีลิงก์แชร์", "File": "ไฟล์", "Ends": "หมดอายุ", "Downloads": "ดาวน์โหลด", "Link": "ลิงก์",
  "never": "ไม่หมดอายุ", "Owner": "เจ้าของ", "server owner": "เจ้าของเซิร์ฟเวอร์",
  "Connected now": "เชื่อมต่ออยู่", "Downloaded": "ดาวน์โหลดแล้ว", "Uploaded": "อัปโหลดแล้ว", "Connections since start": "การเชื่อมต่อตั้งแต่เริ่ม",
  "Address": "ที่อยู่", "Doing": "กำลังทำ", "Connected for": "เชื่อมต่อมา", "Kick": "เตะออก", "Banned addresses": "ที่อยู่ที่ถูกแบน",
  "Unban": "ยกเลิกแบน", "Nobody is connected.": "ไม่มีใครเชื่อมต่อ", "No banned addresses.": "ไม่มีที่อยู่ที่ถูกแบน",
  "Group": "กลุ่ม", "Folders": "โฟลเดอร์", "Two-factor": "ยืนยันสองขั้น", "Enabled": "เปิดใช้", "Turn off": "ปิด", "Turn on": "เปิด",
  "Reset 2FA": "รีเซ็ต 2FA", "New password": "รหัสผ่านใหม่", "on": "เปิด", "off": "ปิด", "Time": "เวลา", "Action": "การกระทำ",
  "Upload": "อัปโหลด", "Delete ": "ลบ", "Refused": "ถูกปฏิเสธ", "idle": "ว่าง", "Wrong user name, password or code.": "ชื่อผู้ใช้ รหัสผ่าน หรือรหัสยืนยันไม่ถูกต้อง",
  "Enter a new password for": "ใส่รหัสผ่านใหม่สำหรับ", "Save": "บันทึก", "Remove this link?": "ลบลิงก์นี้?",
  "Users cannot sign in to this web page.": "ผู้ใช้เข้าสู่ระบบหน้าเว็บนี้ไม่ได้", "used up": "ใช้ครบแล้ว", "Password set": "มีรหัสผ่าน",
};
let lang = "English";
const t = (s) => (lang === "Thai" && TH[s]) || s;

function el(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "on") for (const [ev, f] of Object.entries(v)) e.addEventListener(ev, f);
    else if (k === "class") e.className = v;
    else if (v !== undefined && v !== null && v !== false) e.setAttribute(k, v === true ? "" : v);
  }
  for (const k of kids.flat()) if (k !== null && k !== undefined && k !== false) e.append(k.nodeType ? k : document.createTextNode(String(k)));
  return e;
}
const $ = (id) => document.getElementById(id);

async function api(path, body) {
  const opts = body === undefined ? {} : { method: "POST", headers: { "Content-Type": "application/json", "X-Puirkle": "1" }, body: JSON.stringify(body) };
  const r = await fetch("/api/" + path, opts);
  let data = {};
  try { data = await r.json(); } catch (_) {}
  if (r.status === 401 && path !== "login") { showLogin(); throw new Error(data.error || "Please sign in"); }
  if (!r.ok) { const e = new Error(data.error || r.statusText); e.data = data; throw e; }
  return data;
}

function size(n) {
  if (!n) return "0 B";
  const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return (i ? n.toFixed(1) : n) + " " + u[i];
}
const when = (s) => s ? new Date(s * 1000).toLocaleString() : "";
function dur(s) { return s >= 3600 ? Math.floor(s / 3600) + "h " + Math.floor(s % 3600 / 60) + "m" : s >= 60 ? Math.floor(s / 60) + "m " + (s % 60) + "s" : s + "s"; }

function translatePage() {
  document.querySelectorAll("[data-t]").forEach((e) => { e.textContent = t(e.dataset.t); });
  document.documentElement.lang = lang === "Thai" ? "th" : "en";
}

function dialog(...content) {
  const body = $("dialog-body"); body.replaceChildren(...content); $("dialog").hidden = false;
}
function closeDialog() { $("dialog").hidden = true; }

function copyButton(text) {
  const b = el("button", { class: "small", type: "button" }, t("Copy"));
  b.addEventListener("click", async () => { try { await navigator.clipboard.writeText(text); b.textContent = t("Copied"); } catch (_) { prompt("", text); } });
  return b;
}

// ----- sign in ----------------------------------------------------------------

let loginKind = "user";
let refresh = null;

function showLogin() {
  if (refresh) clearInterval(refresh);
  $("app").hidden = true; $("login").hidden = false; $("logout").hidden = true;
  $("nav").replaceChildren(); $("who").textContent = "";
}

function setKind(kind) {
  loginKind = kind;
  document.querySelectorAll("#login-kind button").forEach((b) => b.classList.toggle("on", b.dataset.kind === kind));
  $("name-row").hidden = kind === "admin";
  $("code-row").hidden = !(kind === "admin" && window.info && info.admin_2fa);
  $("login-error").textContent = "";
}

$("login-kind").addEventListener("click", (e) => { if (e.target.dataset.kind) setKind(e.target.dataset.kind); });
$("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("login-error").textContent = "";
  try {
    await api("login", { admin: loginKind === "admin", name: $("name").value, password: $("password").value, code: $("code").value });
    $("password").value = ""; $("code").value = "";
    start();
  } catch (err) {
    if (err.data && err.data.need_code) { $("code-row").hidden = false; $("code").focus(); }
    $("login-error").textContent = t(err.message);
  }
});
$("logout").addEventListener("click", async () => { try { await api("logout", {}); } catch (_) {} showLogin(); });
$("dialog").addEventListener("click", (e) => { if (e.target.id === "dialog") closeDialog(); });

// ----- after sign-in ----------------------------------------------------------

function tabs(list) {
  const nav = $("nav"); nav.replaceChildren();
  const buttons = list.map(([name, fn]) => {
    const b = el("button", { type: "button" }, t(name));
    b.addEventListener("click", () => { buttons.forEach((x) => x.classList.remove("on")); b.classList.add("on"); if (refresh) clearInterval(refresh); refresh = null; fn(); });
    nav.append(b); return b;
  });
  buttons[0].click();
}

async function start() {
  let me;
  try { me = await api("me"); } catch (_) { return; }
  $("login").hidden = true; $("app").hidden = false; $("logout").hidden = false;
  $("who").textContent = me.role === "admin" ? t("Administrator") : me.name;
  if (me.role === "admin") tabs([["Dashboard", dashboard], ["Users", users], ["History", history], ["Share links", () => shareList(true)]]);
  else tabs([["Files", () => files("/")], ["My share links", () => shareList(false)]]);
}

// ----- user: files ------------------------------------------------------------

async function files(path) {
  const app = $("app");
  let d;
  try { d = await api("files?path=" + encodeURIComponent(path)); } catch (e) { app.replaceChildren(el("p", { class: "err" }, e.message)); return; }
  const parts = d.path.split("/").filter(Boolean);
  const crumbs = el("div", { class: "crumbs" }, el("button", { type: "button", on: { click: () => files("/") } }, "🏠 /"));
  parts.forEach((p, i) => crumbs.append(el("button", { type: "button", on: { click: () => files("/" + parts.slice(0, i + 1).join("/")) } }, p + " /")));
  const items = d.items.sort((a, b) => (b.dir - a.dir) || a.name.localeCompare(b.name));
  const join = (n) => (d.path === "/" ? "" : d.path) + "/" + n;
  const rows = items.map((it) => {
    const full = join(it.name);
    if (it.dir) return el("tr", { class: "clickable", on: { click: () => files(full) } }, el("td", {}, "📁 " + it.name), el("td"), el("td", { class: "hide-small" }, when(it.modified)), el("td"));
    return el("tr", {},
      el("td", {}, "📄 " + it.name),
      el("td", { class: "num" }, size(it.size)),
      el("td", { class: "hide-small" }, when(it.modified)),
      el("td", { class: "num" },
        el("a", { class: "button small", href: "/api/download?path=" + encodeURIComponent(full) }, t("Download")), " ",
        el("button", { class: "small ghost", type: "button", on: { click: () => shareDialog(full, it.name) } }, t("Share"))));
  });
  app.replaceChildren(el("div", { class: "card" }, crumbs,
    rows.length ? el("table", {}, el("tr", {}, el("th", {}, t("Name")), el("th", { class: "num" }, t("Size")), el("th", { class: "hide-small" }, t("Modified")), el("th")), rows)
      : el("p", { class: "muted" }, t("This folder is empty."))));
}

function shareDialog(path, name) {
  const days = el("input", { type: "number", min: 0, value: 7 });
  const max = el("input", { type: "number", min: 0, value: 0 });
  const pw = el("input", { type: "password", autocomplete: "new-password" });
  const err = el("p", { class: "err" });
  const go = el("button", { type: "button" }, t("Make link"));
  go.addEventListener("click", async () => {
    try {
      const r = await api("share", { path, days: +days.value || 0, max_downloads: +max.value || 0, password: pw.value });
      const link = el("input", { value: r.link, readonly: true });
      dialog(el("h1", {}, "🔗 " + name), el("p", {}, t("Anyone with this link can download the file:")),
        el("div", { class: "row" }, link, copyButton(r.link)), el("p"), el("button", { type: "button", class: "ghost", on: { click: closeDialog } }, t("Close")));
      link.select();
    } catch (e) { err.textContent = e.message; }
  });
  dialog(el("h1", {}, t("Share a file")), el("p", { class: "file" }, "📄 " + name),
    el("label", {}, el("span", {}, t("Ends after (days, 0 = never)")), days),
    el("label", {}, el("span", {}, t("Most downloads (0 = no limit)")), max),
    el("label", {}, el("span", {}, t("Password (optional)")), pw), err,
    el("div", { class: "row" }, go, el("button", { type: "button", class: "ghost", on: { click: closeDialog } }, t("Cancel"))));
}

async function shareList(admin) {
  const app = $("app");
  let d;
  try { d = await api("shares"); } catch (e) { app.replaceChildren(el("p", { class: "err" }, e.message)); return; }
  if (!d.shares.length) { app.replaceChildren(el("div", { class: "card" }, el("p", { class: "muted" }, t("No share links yet.")))); return; }
  const rows = d.shares.sort((a, b) => b.created - a.created).map((s) => el("tr", {},
    el("td", {}, "📄 " + (s.shown_as || s.file), s.password ? el("span", { class: "pill", title: t("Password set") }, " 🔒") : null,
      s.problem ? el("div", { class: "muted" }, s.problem) : null),
    admin ? el("td", {}, s.owner || t("server owner")) : null,
    el("td", { class: "hide-small" }, s.expires ? when(s.expires) : t("never")),
    el("td", { class: "num" }, s.downloads + (s.max_downloads ? " / " + s.max_downloads : "")),
    el("td", { class: "num" }, copyButton(s.link), " ",
      el("button", { class: "small danger", type: "button", on: { click: async () => { if (confirm(t("Remove this link?"))) { await api("share/delete", { token: s.token }); shareList(admin); } } } }, t("Delete")))));
  app.replaceChildren(el("div", { class: "card" }, el("table", {},
    el("tr", {}, el("th", {}, t("File")), admin ? el("th", {}, t("Owner")) : null, el("th", { class: "hide-small" }, t("Ends")), el("th", { class: "num" }, t("Downloads")), el("th", { class: "num" }, t("Link"))), rows)));
}

// ----- administrator ----------------------------------------------------------

async function dashboard() {
  const draw = async () => {
    let d;
    try { d = await api("status"); } catch (e) { return; }
    const stat = (label, value) => el("div", { class: "stat" }, el("span", { class: "muted" }, t(label)), el("b", {}, value));
    const sessions = d.sessions.map((s) => el("tr", {},
      el("td", {}, s.user || "—", s.secure ? " 🔒" : ""), el("td", {}, s.ip),
      el("td", {}, s.transfer ? (s.transfer.upload ? "⬆ " : "⬇ ") + s.transfer.name + " (" + size(s.transfer.bytes) + ")" : t("idle")),
      el("td", { class: "hide-small" }, dur(s.seconds)),
      el("td", { class: "num" }, el("button", { class: "small danger", type: "button", on: { click: async () => { await api("kick", { id: s.id }); draw(); } } }, t("Kick")))));
    const bans = d.bans.map((b) => el("tr", {}, el("td", {}, b.ip), el("td", {}, dur(b.seconds)),
      el("td", { class: "num" }, el("button", { class: "small", type: "button", on: { click: async () => { await api("unban", { ip: b.ip }); draw(); } } }, t("Unban")))));
    $("app").replaceChildren(
      el("div", { class: "stats" }, stat("Connected now", d.sessions.length), stat("Downloaded", size(d.bytes_down)), stat("Uploaded", size(d.bytes_up)), stat("Connections since start", d.total_sessions)),
      el("h2", {}, t("Connected now")),
      el("div", { class: "card" }, sessions.length ? el("table", {}, el("tr", {}, el("th", {}, t("User")), el("th", {}, t("Address")), el("th", {}, t("Doing")), el("th", { class: "hide-small" }, t("Connected for")), el("th")), sessions) : el("p", { class: "muted" }, t("Nobody is connected."))),
      el("h2", {}, t("Banned addresses")),
      el("div", { class: "card" }, bans.length ? el("table", {}, bans) : el("p", { class: "muted" }, t("No banned addresses."))));
  };
  await draw();
  refresh = setInterval(draw, 3000);
}

async function users() {
  let d;
  try { d = await api("users"); } catch (e) { return; }
  const change = async (body) => { await api("user", body); users(); };
  const rows = d.users.map((u) => el("tr", {},
    el("td", {}, u.name), el("td", { class: "hide-small" }, u.group || "—"),
    el("td", { class: "hide-small" }, u.folders.join(", ")),
    el("td", {}, el("span", { class: "pill " + (u.enabled ? "on" : "off") }, t(u.enabled ? "on" : "off"))),
    el("td", {}, el("span", { class: "pill " + (u.two_factor ? "on" : "") }, t(u.two_factor ? "on" : "off"))),
    el("td", { class: "num" },
      el("button", { class: "small ghost", type: "button", on: { click: () => change({ name: u.name, enabled: !u.enabled }) } }, t(u.enabled ? "Turn off" : "Turn on")), " ",
      u.two_factor ? el("button", { class: "small ghost", type: "button", on: { click: () => change({ name: u.name, reset_2fa: true }) } }, t("Reset 2FA")) : null, " ",
      el("button", { class: "small ghost", type: "button", on: { click: () => passwordDialog(u.name, change) } }, t("New password")))));
  $("app").replaceChildren(el("div", { class: "card" }, el("table", {},
    el("tr", {}, el("th", {}, t("User name")), el("th", { class: "hide-small" }, t("Group")), el("th", { class: "hide-small" }, t("Folders")), el("th", {}, t("Enabled")), el("th", {}, t("Two-factor")), el("th")), rows)));
}

function passwordDialog(name, change) {
  const pw = el("input", { type: "password", autocomplete: "new-password" });
  dialog(el("h1", {}, t("Enter a new password for") + " " + name), pw, el("p"),
    el("div", { class: "row" },
      el("button", { type: "button", on: { click: async () => { if (pw.value) { await change({ name, password: pw.value }); closeDialog(); } } } }, t("Save")),
      el("button", { type: "button", class: "ghost", on: { click: closeDialog } }, t("Cancel"))));
  pw.focus();
}

async function history() {
  let d;
  try { d = await api("history?limit=500"); } catch (e) { return; }
  const icon = { Upload: "⬆", Download: "⬇", Delete: "🗑", Refused: "⛔" };
  const rows = d.entries.map((e) => el("tr", {},
    el("td", {}, when(e.time)), el("td", {}, e.user), el("td", { class: "hide-small" }, e.ip),
    el("td", { class: e.ok ? "" : "err" }, (e.ok ? icon[e.action] : "✖") + " " + t(e.action === "Delete" ? "Delete " : e.action)),
    el("td", { title: e.note || "" }, e.path), el("td", { class: "num" }, e.bytes ? size(e.bytes) : "")));
  $("app").replaceChildren(el("div", { class: "card" }, el("table", {},
    el("tr", {}, el("th", {}, t("Time")), el("th", {}, t("User")), el("th", { class: "hide-small" }, t("Address")), el("th", {}, t("Action")), el("th", {}, t("File")), el("th", { class: "num" }, t("Size"))), rows)));
}

// ----- start --------------------------------------------------------------------

(async () => {
  try { window.info = await api("info"); lang = info.language; } catch (_) { window.info = {}; }
  translatePage();
  if (!info.admin_possible) document.querySelector('[data-kind="admin"]').hidden = true;
  if (!info.users_possible) { document.querySelector('[data-kind="user"]').hidden = true; setKind("admin"); } else setKind("user");
  try { await api("me"); start(); } catch (_) { showLogin(); }
})();
