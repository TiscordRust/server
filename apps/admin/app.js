const $ = selector => document.querySelector(selector);
const nav = [...document.querySelectorAll("nav a")];
const content = $("#content");
const LANG_KEY = "tiscord.admin.lang";
const LIVE_KEY = "tiscord.admin.live";
// Do not rebuild editable forms or clear audit filters in the background.
const LIVE_VIEWS = new Set(["overview"]);
const UI_TEXT = {
  en: {
    langBtn: "فارسی",
    liveOn: "Live: 10s",
    liveOff: "Live: Off",
    refresh: "Refresh",
    logout: "Sign out",
    confirmTitle: "Confirm action",
    confirmBtn: "Confirm",
    cancelBtn: "Cancel",
    loginHeading: "Server Administration",
    loginSub: "Manage runtime configuration, music & bots, hubs, nodes, and security policies for this Linux host.",
    loginBtn: "Sign in to Console",
    groups: ["Server", "Music & Bots", "Governance", "Infrastructure", "Security"],
    nav: {
      "#overview": "Overview",
      "#config": "Environment & .env",
      "#music": "Music & Bot Studio",
      "#hub": "Primary Hub",
      "#policy": "Instance Policy",
      "#roles": "Role Quotas",
      "#nodes": "Nodes & Voice",
      "#updates": "Host Updates",
      "#recovery": "Recovery & Budgets",
      "#access": "Access & 2FA",
      "#history": "Activity & Audit",
    },
  },
  fa: {
    langBtn: "English",
    liveOn: "زنده: ۱۰ ثانیه",
    liveOff: "زنده: خاموش",
    refresh: "بروزرسانی",
    logout: "خروج",
    confirmTitle: "تأیید عملیات",
    confirmBtn: "تأیید",
    cancelBtn: "انصراف",
    loginHeading: "مدیریت سرور",
    loginSub: "پیکربندی زنده، موزیک و ربات‌ها، هاب اصلی، نودها و سیاست‌های امنیتی این سرور.",
    loginBtn: "ورود به کنسول",
    groups: ["سرور", "موزیک و ربات‌ها", "سیاست‌گذاری", "زیرساخت", "امنیت"],
    nav: {
      "#overview": "نمای کلی",
      "#config": "تنظیمات و .env",
      "#music": "استودیو موزیک و ربات",
      "#hub": "هاب اصلی",
      "#policy": "سیاست‌های نمونه",
      "#roles": "سهمیه نقش‌ها",
      "#nodes": "نودها و صوت",
      "#updates": "بروزرسانی میزبان",
      "#recovery": "بازیابی و بودجه",
      "#access": "دسترسی و 2FA",
      "#history": "فعالیت و ممیزی",
    },
  },
};

let session, data, expiry, noticeTimer, liveTimer, busy = false, renderSeq = 0;
let lang = preference(LANG_KEY) === "fa" ? "fa" : "en";
let liveRefresh = preference(LIVE_KEY) === "1";
let cancelConfirmation = null;
function preference(key, value) {
  try {
    if (value !== undefined) localStorage.setItem(key, value);
    return localStorage.getItem(key);
  } catch { return null; }
}
let configTab = "all";
let configQuery = "";
let selectedMusicGuildId = null;
let hubSection = "General";

function tr(key) {
  return (UI_TEXT[lang] && UI_TEXT[lang][key]) || UI_TEXT.en[key] || key;
}

function applyLocale() {
  document.documentElement.lang = lang;
  document.documentElement.dir = lang === "fa" ? "rtl" : "ltr";
  const langBtn = $("#lang-toggle");
  const langLogin = $("#lang-login");
  if (langBtn) langBtn.textContent = tr("langBtn");
  if (langLogin) langLogin.textContent = tr("langBtn");
  const refBtn = $("#refresh");
  if (refBtn) refBtn.textContent = tr("refresh");
  const outBtn = $("#logout");
  if (outBtn) outBtn.textContent = tr("logout");
  const lh = $("#login h1");
  if (lh) lh.textContent = tr("loginHeading");
  const ls = $("#login .subtitle");
  if (ls) ls.textContent = tr("loginSub");
  const lb = $("#password button[type=submit]");
  if (lb) lb.textContent = tr("loginBtn");
  const groups = [...document.querySelectorAll("nav .nav-group")];
  const groupLabels = tr("groups");
  groups.forEach((g, i) => { if (groupLabels[i]) g.textContent = groupLabels[i]; });
  const navMap = tr("nav");
  for (const a of nav) {
    const span = a.querySelector("span");
    if (span && navMap[a.hash]) span.textContent = navMap[a.hash];
  }
  updateLiveButton();
  const current = nav.find(a => a.hash === location.hash) || nav[0];
  if (current && $("#title") && !$("#panel").hidden) $("#title").textContent = current.textContent.trim();
}

function updateLiveButton() {
  const btn = $("#auto-refresh");
  if (!btn) return;
  btn.title = lang === "fa" ? "فقط نمای کلی" : "Auto-refresh the overview only";
  btn.textContent = liveRefresh ? tr("liveOn") : tr("liveOff");
  btn.className = liveRefresh ? "ok-btn btn-sm" : "secondary btn-sm";
}

function stopLiveRefresh() {
  if (liveTimer) {
    clearInterval(liveTimer);
    liveTimer = null;
  }
}

function startLiveRefresh() {
  stopLiveRefresh();
  if (!liveRefresh || !session) return;
  liveTimer = setInterval(() => {
    if (!session || busy || cancelConfirmation || document.hidden || content.querySelector("details[open]")) return;
    const active = document.activeElement;
    if (active && ["INPUT", "TEXTAREA", "SELECT"].includes(active.tagName)) return;
    const view = (nav.find(a => a.hash === location.hash) || nav[0])?.hash.slice(1) || "overview";
    if (!LIVE_VIEWS.has(view)) return;
    void run(() => refresh(renderSeq));
  }, 10000);
}

function confirmDialog(message, opts = {}) {
  const { title = tr("confirmTitle"), confirmLabel = tr("confirmBtn"), danger = true } = opts;
  return new Promise(resolve => {
    if (cancelConfirmation) return resolve(false);
    const previous = document.activeElement;
    const owner = session;
    const panel = $("#panel");
    panel.inert = true;
    const backdrop = el("div", null, "modal-backdrop");
    const box = el("div", null, "modal-card");
    box.setAttribute("role", "dialog");
    box.setAttribute("aria-label", title);
    box.setAttribute("aria-modal", "true");
    box.append(el("h3", title), el("p", message));
    const acts = el("div", null, "modal-actions");
    const cancelBtn = el("button", tr("cancelBtn"), "secondary");
    cancelBtn.type = "button";
    const okBtn = el("button", confirmLabel, danger ? "danger" : "");
    okBtn.type = "button";
    const done = val => {
      cancelConfirmation = null;
      panel.inert = false;
      window.removeEventListener("keydown", onKey);
      backdrop.remove();
      if (previous?.isConnected) previous.focus();
      resolve(val && owner === session);
    };
    cancelConfirmation = () => done(false);
    const onKey = e => {
      if (e.key === "Escape") done(false);
      if (e.key === "Tab") {
        e.preventDefault();
        (document.activeElement === cancelBtn ? okBtn : cancelBtn).focus();
      }
    };
    window.addEventListener("keydown", onKey);
    backdrop.onclick = e => { if (e.target === backdrop) done(false); };
    cancelBtn.onclick = () => done(false);
    okBtn.onclick = () => done(true);
    acts.append(cancelBtn, okBtn);
    box.append(acts);
    backdrop.append(box);
    document.body.append(backdrop);
    cancelBtn.focus();
  });
}

function downloadBlob(filename, text, mime) {
  const blob = new Blob([text], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function csvCell(v) {
  const raw = String(v ?? "");
  const s = /^[\s\u0000-\u001f]*[=+@-]/.test(raw) ? "'" + raw : raw;
  return /[",\r\n]/.test(s) ? '"' + s.replaceAll('"', '""') + '"' : s;
}

function formatDetails(raw) {
  try { return JSON.stringify(JSON.parse(raw), null, 2); }
  catch { return String(raw ?? ""); }
}

function notice(text, error = false) {
  const box = $("#notice");
  box.classList.toggle("error", error);
  box.hidden = !text;
  box.textContent = text;
  clearTimeout(noticeTimer);
  if (text && !error) noticeTimer = setTimeout(() => { box.hidden = true; }, 4200);
}

function reset() {
  cancelConfirmation?.();
  clearTimeout(expiry);
  stopLiveRefresh();
  renderSeq++;
  session = data = undefined;
  selectedMusicGuildId = null;
  content.replaceChildren();
  $("#instance").textContent = "";
  $("#me-card").replaceChildren();
  $("#panel").hidden = true;
  $("#login").hidden = false;
  $("#password").reset();
  $("#code").reset();
}

async function api(path, method = "GET", payload) {
  const current = session;
  const multipart = payload instanceof FormData;
  const headers = multipart ? {} : { "Content-Type": "application/json" };
  if (path.startsWith("hub/") && data?.hub?.id) headers["x-tiscord-hub"] = data.hub.id;
  if (current) headers.Authorization = "Bearer " + current.token;
  const init = {
    method,
    headers,
    cache: "no-store",
    credentials: "omit",
    redirect: "error",
  };
  if (multipart) init.body = payload;
  else if (payload !== undefined && method !== "GET" && method !== "HEAD") init.body = JSON.stringify(payload);
  const response = await fetch("/api/admin/" + path, init);
  if (current !== session) throw new Error("Session ended");
  if (response.status === 401) {
    reset();
    throw new Error(current ? "Session expired. Sign in again." : "Invalid credentials or console code.");
  }
  const result = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(result.error || "Request failed (" + response.status + ")");
  return result;
}

async function run(action) {
  if (busy) return;
  busy = true;
  notice("");
  const locked = [...document.querySelectorAll("button:enabled")].filter(b => !b.closest(".modal-card"));
  locked.forEach(button => { button.disabled = true; });
  try { await action(); }
  catch (error) { notice(error.message, true); }
  finally {
    busy = false;
    locked.forEach(button => { if (button.isConnected) button.disabled = false; });
  }
}

async function refresh(backgroundSeq) {
  const overviewData = await api("overview");
  if (backgroundSeq !== undefined && (backgroundSeq !== renderSeq || !liveRefresh || cancelConfirmation)) return;
  data = overviewData;
  $("#panel").hidden = false;
  $("#login").hidden = true;
  $("#instance").textContent = data.node.name + "  ·  " + data.role + "  ·  v" + data.node.version;
  const meCard = $("#me-card");
  meCard.replaceChildren();
  if (data.me) {
    meCard.append(
      el("strong", data.me.username),
      el("small", titleCase(data.me.role) + (data.me.totp_enabled ? " · 2FA On" : " · 2FA Off")),
    );
  }
  await render();
  startLiveRefresh();
}

for (const form of document.querySelectorAll("#login form")) {
  form.onsubmit = event => {
    event.preventDefault();
    run(async () => {
      const input = Object.fromEntries(new FormData(form));
      if (!input.totp) delete input.totp;
      try {
        session = await api("session", "POST", input);
      } catch (error) {
        if (error.message === "totp_required") {
          form.elements.totp?.focus();
          throw new Error("Two-factor authentication is enabled. Enter your 6-digit authenticator code.");
        }
        throw error;
      }
      form.reset();
      expiry = setTimeout(() => { reset(); notice("Session expired. Sign in again.", true); }, 1800000);
      try { await refresh(); } catch (error) { reset(); throw error; }
    });
  };
}
$("#refresh").onclick = () => run(refresh);
$("#auto-refresh").onclick = () => {
  liveRefresh = !liveRefresh;
  preference(LIVE_KEY, liveRefresh ? "1" : "0");
  updateLiveButton();
  if (liveRefresh) startLiveRefresh();
  else stopLiveRefresh();
};
for (const btn of [$("#lang-toggle"), $("#lang-login")]) {
  if (!btn) continue;
  btn.onclick = () => {
    lang = lang === "en" ? "fa" : "en";
    preference(LANG_KEY, lang);
    applyLocale();
  };
}
applyLocale();
$("#logout").onclick = () => run(async () => {
  try { await api("session", "DELETE"); } finally { reset(); }
});

// Safe DOM helpers (never use innerHTML for server/user data).
const enc = encodeURIComponent;
const lines = text => String(text || "").split(/[,\n]/).map(s => s.trim()).filter(Boolean);
const titleCase = key => {
  if (!key) return "";
  return key[0].toUpperCase() + key.slice(1).replaceAll("_", " ");
};

function el(tag, text, cls) {
  const item = document.createElement(tag);
  if (text != null) item.textContent = text;
  if (cls) item.className = cls;
  return item;
}

function pill(text, tone = "") {
  return el("span", text, tone ? "pill " + tone : "pill");
}

function card(title, hint, actions = null) {
  const item = el("article");
  const head = el("div", null, "card-head");
  const left = el("div", null, "card-head-left");
  left.append(el("h2", title));
  if (hint) left.append(el("p", hint));
  head.append(left);
  if (actions) {
    const right = el("div", null, "card-head-actions");
    for (const node of (Array.isArray(actions) ? actions : [actions])) {
      if (node) right.append(node);
    }
    head.append(right);
  }
  item.append(head);
  content.append(item);
  return item;
}

function statBox(label, value, sub = "") {
  const stat = el("div", null, "stat");
  stat.append(el("small", label), el("strong", String(value)));
  if (sub) stat.append(el("span", sub, "stat-sub"));
  return stat;
}

function row(parent, title, hint, value) {
  const item = el("div", null, "row");
  const name = el("div");
  name.append(el("strong", title));
  if (hint) name.append(el("p", hint));
  const end = el("div", null, "row-end");
  if (value != null) end.append(value);
  item.append(name, end);
  parent.append(item);
  return item;
}

function meter(parent, label, valueText, pct, tone = "") {
  const wrap = el("div", null, "meter");
  const top = el("div", null, "meter-top");
  top.append(el("strong", label), el("span", valueText, "mono"));
  const track = el("div", null, "meter-track");
  const fill = el("div", null, "meter-fill" + (tone ? " " + tone : ""));
  fill.style.width = Math.max(0, Math.min(100, pct || 0)).toFixed(1) + "%";
  track.append(fill);
  wrap.append(top, track);
  parent.append(wrap);
}

function fmtBytes(bytes) {
  if (!bytes || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let n = bytes, i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return n.toFixed(i === 0 ? 0 : n < 10 ? 2 : 1) + " " + units[i];
}

function fmtGiB(bytes) {
  if (!bytes) return "0 GiB";
  return (bytes / (1024 ** 3)).toFixed(bytes < 1024 ** 3 ? 2 : 1) + " GiB";
}

function fmtDuration(ms) {
  if (!ms || ms <= 0) return "—";
  const s = Math.floor(ms / 1000);
  const m = Math.floor(s / 60);
  const r = s % 60;
  return m + ":" + String(r).padStart(2, "0");
}

function fmtUptime(secs) {
  if (secs == null) return "—";
  const d = Math.floor(secs / 86400);
  const h = Math.floor((secs % 86400) / 3600);
  const m = Math.floor((secs % 3600) / 60);
  if (d > 0) return d + "d " + h + "h " + m + "m";
  if (h > 0) return h + "h " + m + "m";
  return m + "m";
}

function field(parent, title, key, value, options = {}) {
  const label = el("label", title || "");
  const input = el("input");
  Object.assign(input, { name: key, value: value ?? "", required: true }, options);
  label.append(input);
  if (options.hint) label.append(el("small", options.hint));
  else if (input.disabled && options.envNote !== false) label.append(el("small", "Managed by environment or role"));
  parent.append(label);
  return input;
}

function check(form, title, name, checked, value = "on") {
  const label = el("label", null, "check");
  const input = el("input");
  Object.assign(input, { type: "checkbox", name, checked: Boolean(checked), value });
  label.append(input, el("span", title));
  form.append(label);
  return input;
}

function editor(container, path, read, button = "Save changes", method = "PUT") {
  const form = el("form");
  const submit = el("button", button);
  form.onsubmit = async event => {
    event.preventDefault();
    run(async () => {
      const payload = await read(new FormData(form));
      if (!payload || !form.isConnected) return;
      await api(path, method, payload);
      await refresh();
      notice("Changes saved");
    });
  };
  container.append(form);
  return { form, submit };
}

function choices(parent, title, key, values, value) {
  const label = el("label", title);
  const select = el("select");
  select.name = key;
  select.multiple = Array.isArray(value);
  for (const [id, name] of values) {
    const option = new Option(name, id);
    option.selected = select.multiple ? value.includes(id) : String(value) === String(id);
    select.add(option);
  }
  label.append(select);
  parent.append(label);
  return select;
}

function fold(parent, title) {
  const block = el("details");
  block.append(el("summary", title));
  parent.append(block);
  return block;
}

function action(parent, title, handler, danger = false, cls = "") {
  const button = el("button", title, cls || (danger ? "danger btn-sm" : "secondary btn-sm"));
  button.type = "button";
  button.onclick = async () => {
    if (!danger || await confirmDialog(title + "?", { title, confirmLabel: title, danger: true })) run(handler);
  };
  parent.append(button);
  return button;
}

function tabBar(parent, items, activeId, onSelect) {
  const bar = el("div", null, "tabs");
  for (const [id, label] of items) {
    const btn = el("button", label, "tab" + (id === activeId ? " active" : ""));
    btn.type = "button";
    btn.onclick = () => onSelect(id);
    bar.append(btn);
  }
  parent.append(bar);
  return bar;
}

function makeTable(parent, headers, rowsData) {
  const wrap = el("div", null, "table-wrap");
  const table = el("table");
  const thead = el("thead");
  const hr = el("tr");
  for (const h of headers) hr.append(el("th", h));
  thead.append(hr);
  const tbody = el("tbody");
  for (const cells of rowsData) {
    const tr = el("tr");
    for (const c of cells) {
      const td = el("td");
      if (c instanceof Node) td.append(c);
      else td.textContent = c ?? "";
      tr.append(td);
    }
    tbody.append(tr);
  }
  table.append(thead, tbody);
  wrap.append(table);
  parent.append(wrap);
  return wrap;
}

// ---------- Fields Form Builder ----------
function fields(parent, defaults, submit, handler) {
  const form = el("form");
  const grid = el("div", null, "fields");
  const readers = {};
  for (const [key, spec] of Object.entries(defaults)) {
    const label = key === "password" ? "Password or fresh console code"
      : key === "channel_password" ? "Voice channel join password (leave blank to keep)"
      : titleCase(key);
    if (Array.isArray(spec)) {
      const [current, options, caption] = spec;
      const select = choices(grid, caption || label, key, options, current);
      readers[key] = () => select.multiple ? [...select.selectedOptions].map(o => o.value) : select.value;
    } else if (typeof spec === "boolean") {
      check(grid, label, key, spec);
      readers[key] = () => form.elements[key].checked;
    } else if (key === "blocked_words" || key === "description") {
      const wrapper = el("label", label);
      const area = el("textarea");
      area.value = spec ?? "";
      wrapper.append(area);
      grid.append(wrapper);
      readers[key] = () => key === "description" ? area.value : lines(area.value);
    } else {
      const type = key === "file" ? "file" : (key === "password" || key === "channel_password") ? "password" : typeof spec === "number" ? "number" : "text";
      const opts = { type, required: ["name", "file", "bot_id"].includes(key) || type === "number", autocomplete: "off", envNote: false };
      if (type === "number" && key === "monthly_limit_gb") opts.step = "any";
      field(grid, label, key, spec ?? "", opts);
      const input = grid.lastChild.querySelector("input");
      readers[key] = () => type === "file" ? input.files[0] : type === "number" ? input.valueAsNumber : input.value;
    }
  }
  const actionsBar = el("div", null, "actions");
  actionsBar.append(el("button", submit));
  form.append(grid, actionsBar);
  form.onsubmit = event => {
    event.preventDefault();
    run(() => handler(Object.fromEntries(Object.entries(readers).map(([k, read]) => [k, read()]))));
  };
  parent.append(form);
  return form;
}

function inventory() {
  const list = card("Media backends", "Configured state and reserved LiveKit rooms.");
  const rooms = new Map(data.rooms);
  makeTable(list, ["Backend", "Region", "Rooms", "Status"], data.backends.map(b => {
    const count = rooms.get(b.id) || 0;
    const cap = b.capacity ? count + " / " + b.capacity : String(count);
    return [
      el("code", b.id),
      [b.country, b.region || "Local"].filter(Boolean).join(" · "),
      cap,
      pill(b.status === "Active" && !b.healthy ? "Offline / checking" : b.status, b.healthy && b.status === "Active" ? "ok" : "warn"),
    ];
  }));
}

// ---------- 1. OVERVIEW ----------
async function overview(seq) {
  let sys = null;
  try { sys = await api("system"); } catch {}
  if (seq !== renderSeq || !session) return;

  const stats = el("div", null, "stats");
  stats.append(
    statBox("Servers", data.guilds.length, data.settings.registration_mode === "open" ? "Open signup" : "Closed signup"),
    statBox("Users", sys ? sys.counts.users : "—", sys ? sys.counts.bots + " bot accounts" : ""),
    statBox("Messages", sys ? sys.counts.messages.toLocaleString() : "—", sys ? sys.counts.channels + " channels" : ""),
    statBox("Media Backends", data.backends.length, data.rooms.reduce((s, [, c]) => s + c, 0) + " reserved rooms"),
    statBox("Config Overrides", sys ? sys.counts.runtime_overrides : "—", "Encrypted in DB"),
    statBox("Alerts", data.alerts?.length ?? 0, (data.active_sessions ?? 1) + " panel session(s)"),
  );
  content.append(stats);

  if (sys?.warnings?.length) {
    const warnCard = card("Server advisories", "Configuration checks for this Linux host.", [
      action(el("span"), "Open Environment", () => { location.hash = "#config"; }),
    ]);
    for (const w of sys.warnings) {
      const b = el("div", null, "banner warn");
      b.style.marginBottom = "8px";
      b.append(el("span", w));
      warnCard.append(b);
    }
  }

  if (data.alerts?.length) {
    const alertCard = card("Active alerts", "Live warnings from host heartbeats, regional traffic budgets, and open maintenance jobs.");
    for (const a of data.alerts) {
      row(alertCard, a.target, a.detail, pill(a.severity.toUpperCase(), "warn"));
    }
  }

  const grid = el("div", null, "grid-2");

  // Linux host & storage panel
  const hostPanel = el("article");
  hostPanel.append(el("h2", "Linux host & storage"), el("p", sys ? sys.platform + "/" + sys.arch + " · bind " + sys.bind + " · role " + sys.role : "Runtime telemetry unavailable."));
  if (sys) {
    const meters = el("div", null, "meter-list");
    if (sys.host.mem_total_bytes) {
      const used = sys.host.mem_total_bytes - (sys.host.mem_avail_bytes || 0);
      const pct = (used / sys.host.mem_total_bytes) * 100;
      meter(meters, "Host Memory", fmtGiB(used) + " / " + fmtGiB(sys.host.mem_total_bytes), pct, pct > 88 ? "bad" : pct > 72 ? "warn" : "ok");
    }
    hostPanel.append(meters);
    hostPanel.append(el("hr", null, "sep"));
    row(hostPanel, "SQLite Database", "WAL: " + fmtBytes(sys.storage.wal_bytes), el("span", fmtBytes(sys.storage.db_bytes), "mono"));
    row(hostPanel, "Uploads Directory", sys.storage.upload_files + " files in " + sys.upload_dir, el("span", fmtBytes(sys.storage.upload_bytes), "mono"));
    if (sys.host.load_avg) row(hostPanel, "Load Average (1m / 5m / 15m)", "Host uptime: " + fmtUptime(sys.host.uptime_secs), el("span", sys.host.load_avg, "mono"));
  }
  grid.append(hostPanel);

  // Primary hub & session panel
  const hubPanel = el("article");
  hubPanel.append(el("h2", "Installation & Primary Hub"), el("p", "Core identity and active administrator context."));
  row(hubPanel, data.settings.primary_guild_name || "No hub selected", data.settings.auto_join_primary ? "Auto-join enabled" : "Auto-join disabled", pill(data.roles.length + " roles", "info"));
  row(hubPanel, "Installation owner", data.owner_username || data.settings.instance_owner_id || "Unassigned", pill(data.role, "indigo"));
  if (data.me) {
    row(hubPanel, "Signed in as " + data.me.username, "Panel role: " + titleCase(data.me.role), pill(data.me.totp_enabled ? "2FA Enabled" : "2FA Off", data.me.totp_enabled ? "ok" : "warn"));
  }
  row(hubPanel, "Quick actions", "Jump directly to runtime configuration, music controls, or copy a redacted diagnostic snapshot.", (() => {
    const g = el("div", null, "controls-strip");
    action(g, ".env Console", () => { location.hash = "#config"; });
    action(g, "Music Studio", () => { location.hash = "#music"; });
    action(g, "Copy Diagnostics JSON", async () => {
      const snap = {
        captured_at: new Date().toISOString(),
        version: data.node.version,
        counts: sys?.counts,
        backends: (data.backends || []).map(b => ({ status: b.status, healthy: b.healthy })),
        alertCount: data.alerts?.length ?? 0,
        system: sys && { platform: sys.platform, arch: sys.arch, storage: sys.storage },
      };
      await navigator.clipboard.writeText(JSON.stringify(snap, null, 2));
      notice("Diagnostics snapshot copied to clipboard");
    });
    return g;
  })());
  grid.append(hubPanel);

  content.append(grid);
  inventory();
  historyList(5);
}

// ---------- 2. ENVIRONMENT & .ENV CONSOLE ----------
async function configView(seq) {
  const isOwner = data.me?.role === "owner";
  const res = await api("config");
  if (seq !== renderSeq || !session) return;

  const headActions = [];
  if (isOwner) {
    const expBtn = el("button", "Export .env Overrides", "secondary btn-sm");
    expBtn.type = "button";
    expBtn.onclick = () => {
      const box = content.querySelector("#env-export-box");
      if (box) { box.hidden = !box.hidden; box.scrollIntoView({ behavior: "smooth", block: "nearest" }); }
    };
    headActions.push(expBtn);
  }

  const top = card(
    "Environment & Runtime Configuration",
    "Override .env variables directly from the browser. Secrets are encrypted at rest with " + res.encryption + " and never returned in plain text.",
    headActions,
  );

  const voiceKeys = res.external_voice_keys || [];
  const voiceFields = new Map();
  if (voiceKeys.length) {
    const status = el("div", null, "env-desc");
    const box = el("div", null, "banner");
    box.append(el("strong", "External LiveKit"), el("p",
      "Enter all four values in Voice & LiveKit, including the secret. Save together, drain calls and restart the API. No .env export is needed for these four settings. Tests use the running configuration."));
    if (isOwner) {
      action(box, "Check active voice server", async () => {
        status.textContent = "Checking RoomService…";
        const check = await api("voice/check", "POST", {});
        const result = {
          connected: "RoomService connected. The control URL and credentials work.",
          unconfigured: "Voice is disabled. Save the four settings and restart.",
          failed: "RoomService failed. Check DNS, TLS, the control URL and the key pair."
        };
        status.textContent = result[check.control] + (check.last_webhook
          ? " Last signed webhook: " + new Date(check.last_webhook * 1000).toLocaleString()
          : " No signed webhook since startup. Join a test call and check the edge webhook destination.");
      });
      box.append(status);
    }
    top.append(box);
  }
  const pending = res.restart_pending_keys?.filter(key => !voiceKeys.includes(key)) || [];
  if (pending.length) {
    const banner = el("div", null, "banner warn");
    banner.append(el("span", pending.length + " startup-bound override(s) saved (" + pending.join(", ") + "). Export to deploy/.env and restart tiscord-server to apply them."));
    top.append(banner);
  }

  const cats = [
    ["all", "All (" + res.settings.length + ")"],
    ["identity", "Identity & Network"],
    ["voice", "Voice & LiveKit"],
    ["observability", "Auth & Observability"],
    ["system", "System (Read-only)"],
  ];
  tabBar(top, cats, configTab, id => { configTab = id; void render(); });

  const bar = el("div", null, "toolbar");
  const search = el("input");
  search.placeholder = "Filter by ENV key, label, or description (e.g. DOMAIN, LIVEKIT)...";
  search.value = configQuery;
  search.oninput = () => {
    configQuery = search.value;
    drawRows();
  };
  bar.append(search);
  top.append(bar);

  const listHost = el("div", null, "env-list");
  top.append(listHost);

  const drawRows = () => {
    voiceFields.clear();
    listHost.replaceChildren();
    const q = configQuery.trim().toLowerCase();
    const filtered = res.settings.filter(s => {
      if (configTab !== "all" && s.category !== configTab) return false;
      if (!q) return true;
      return s.key.toLowerCase().includes(q)
        || s.label.toLowerCase().includes(q)
        || s.description.toLowerCase().includes(q);
    });
    if (!filtered.length) {
      listHost.append(el("p", "No environment variables match this filter."));
      return;
    }

    for (const s of filtered) {
      const r = el("div", null, "env-row");
      const meta = el("div", null, "env-meta");
      const keyLine = el("div", null, "env-key-line");
      keyLine.append(el("span", s.key, "env-key"));
      keyLine.append(pill(s.source === "panel" ? "Panel Override" : s.source === "env" ? "Env" : "Default", s.source === "panel" ? "indigo" : s.source === "env" ? "info" : ""));
      if (s.kind !== "readonly") {
        keyLine.append(pill(s.live ? "Live" : "Restart", s.live ? "ok" : "warn"));
      } else {
        keyLine.append(pill("Read-only", ""));
      }
      if (s.is_secret) {
        keyLine.append(pill(s.is_set ? "Secret Set" : "Not Set", s.is_set ? "ok" : ""));
      }
      meta.append(keyLine, el("div", s.label, "env-label"), el("div", s.description, "env-desc"));

      const ctrl = el("div", null, "env-ctrl");
      if (s.kind === "readonly") {
        let display = s.is_secret
          ? (s.is_set ? "Configured (hidden)" : "Unset")
          : (s.value || "(empty)");
        if (s.key === "TISCORD_JWT_SECRET" && s.meta && !s.meta.secure) display = "⚠ Insecure development default";
        if (s.key === "TISCORD_TOTP_KEY" && s.meta) display = s.meta.dedicated ? "Dedicated key configured (hidden)" : "Falling back to TISCORD_JWT_SECRET";
        ctrl.append(el("div", display, "env-readonly"));
      } else if (!isOwner) {
        ctrl.append(el("div", s.is_secret ? (s.is_set ? "Configured (hidden)" : "Unset") : (s.value || "(empty)"), "env-readonly"));
      } else {
        let readVal;
        if (s.kind === "bool") {
          const inp = check(ctrl, s.value === "true" || s.value === "1" ? "Enabled (true)" : "Disabled (false)", s.key, s.value === "true" || s.value === "1");
          inp.onchange = () => { inp.nextSibling.textContent = inp.checked ? "Enabled (true)" : "Disabled (false)"; };
          readVal = () => inp.checked ? "true" : "false";
        } else if (s.kind === "multiline" || s.kind === "urls") {
          const area = el("textarea", null, "mono-area");
          area.placeholder = s.is_secret
            ? (s.is_set ? "Leave blank to keep current value" : "Paste secret value...")
            : (s.kind === "urls" ? "https://example.com\nhttps://fallback.example.com" : "Enter value...");
          area.value = s.is_secret ? "" : (s.kind === "urls" ? s.value.split(",").filter(Boolean).join("\n") : s.value);
          ctrl.append(area);
          readVal = () => area.value;
        } else {
          const inp = el("input");
          inp.type = s.is_secret ? "password" : s.kind === "number" ? "number" : "text";
          inp.autocomplete = "off";
          inp.value = s.is_secret ? "" : s.value;
          inp.placeholder = s.is_secret
            ? (s.is_set ? "Configured — enter new value to replace" : "Not configured")
            : (s.default ? "Default: " + s.default : "(empty)");
          ctrl.append(inp);
          readVal = () => inp.value;
        }

        const acts = el("div", null, "env-actions");
        const saveBtn = el("button", "Save", "btn-sm");
        saveBtn.type = "button";
        if (voiceKeys.includes(s.key)) {
          voiceFields.set(s.key, readVal);
          saveBtn.textContent = "Save LiveKit settings";
        }
        saveBtn.onclick = () => run(async () => {
          if (voiceKeys.includes(s.key)) {
            if (voiceFields.size !== voiceKeys.length) throw new Error("Clear the filter and enter all four LiveKit settings.");
            const values = Object.fromEntries(voiceKeys.map(key => [key, voiceFields.get(key)().trim()]));
            await api("config", "PUT", { values });
            notice("LiveKit saved. Restart the API after calls end.");
            await render();
            return;
          }
          const val = readVal();
          if (s.is_secret && !val.trim()) {
            throw new Error("Enter a new secret value to save, or click Clear/Reset to remove it.");
          }
          await api("config", "PUT", { values: { [s.key]: val } });
          notice(s.key + (s.live ? " updated and applied live" : " saved (export to .env & restart to apply)"));
          await render();
        });
        acts.append(saveBtn);
        if (s.has_panel_override) {
          const rstBtn = el("button", s.has_env ? "Revert to Env" : "Clear Override", "secondary btn-sm");
          rstBtn.type = "button";
          rstBtn.onclick = async () => {
            if (!await confirmDialog("Remove panel override for " + s.key + "?", { title: "Reset override", confirmLabel: "Reset", danger: true })) return;
            run(async () => {
              await api("config/" + enc(s.key), "DELETE");
              notice(s.key + " reset to " + (s.has_env ? "env" : "default"));
              await render();
            });
          };
          acts.append(rstBtn);
        }
        ctrl.append(acts);
      }

      r.append(meta, ctrl);
      listHost.append(r);
    }
  };
  drawRows();

  if (isOwner) {
    const syncCard = card(
      "Push overrides to Linux host deploy/.env",
      "Sends your saved panel overrides encrypted over HTTPS to an enrolled node_agent.py host. The agent backs up deploy/.env, updates only allowlisted keys, and never accepts shell commands.",
    );
    let hostsList = [];
    try { hostsList = (await api("hosts")).hosts || []; } catch {}
    if (seq !== renderSeq || !session) return;
    if (!hostsList.length) {
      syncCard.append(el("p", "No managed hosts enrolled yet. Enroll a host under Host Updates to push deploy/.env automatically."));
    } else {
      const hostOpts = hostsList.map(h => [h.id, h.name + " (" + h.role + ")"]);
      fields(syncCard, {
        host_id: [hostOpts[0][0], hostOpts, "Target Linux Host"],
        recreate_tiscord: true,
        password: "",
      }, "Sync .env to Host", async v => {
        if (!await confirmDialog("Write saved panel overrides to deploy/.env on this host" + (v.recreate_tiscord ? " and recreate tiscord" : "") + "?", { title: "Sync .env to Host", confirmLabel: "Sync", danger: true })) return;
        const out = await api("hosts/" + enc(v.host_id) + "/actions/sync-env", "POST", {
          recreate_tiscord: Boolean(v.recreate_tiscord),
          password: v.password,
        });
        notice("Queued: " + out.summary + " (runs on next agent heartbeat)");
      });
    }

    const expCard = card("Export overrides to deploy/.env", "Confirm with your owner password or a fresh console code to generate a copy-pasteable .env block containing your panel overrides.");
    expCard.id = "env-export-box";
    expCard.hidden = true;
    const expOut = el("div");
    fields(expCard, { password: "" }, "Generate .env Snippet", async v => {
      const r = await api("config/env-export", "POST", v);
      expOut.replaceChildren();
      const pre = el("pre", r.env);
      const copyBtn = el("button", "Copy to Clipboard", "secondary btn-sm");
      copyBtn.type = "button";
      copyBtn.style.marginTop = "10px";
      copyBtn.onclick = async () => {
        await navigator.clipboard.writeText(r.env);
        notice(".env snippet copied to clipboard");
      };
      expOut.append(pre, copyBtn);
    });
    expCard.append(expOut);
  }
}

// ---------- 3. MUSIC & BOT STUDIO ----------
async function music(seq) {
  const isOwner = data.me?.role === "owner";
  const canOperate = isOwner || data.me?.role === "operator";
  const canToggleApp = isOwner || data.me?.role === "policy_admin";
  const m = await api("music");
  if (seq !== renderSeq || !session) return;

  const info = card("External Music Bots", "Create a bot in Bot Apps under My Bot Accounts, select Link music only for the server and configure its token on the standalone service. Manage media sources and cache in the bot admin console.");
  // --- Per-Server Music Bots & Queue Control ---
  const guildCard = card("Server Music Bots & Queues", "Enable/disable the music bot per server, inspect active queues, trigger playback controls, and tune DJ/queue limits.");
  const detailHost = el("div");
  if (!m.guilds.length) {
    guildCard.append(el("p", "No servers exist yet."));
  } else {
    makeTable(guildCard, ["Server", "App Status", "Actions"], m.guilds.map(g => {
      const statusNode = pill(g.app_enabled ? "Enabled" : "Disabled", g.app_enabled ? "ok" : "warn");
      const acts = el("div", null, "controls-strip");
      if (canToggleApp) {
        const tog = el("button", g.app_enabled ? "Disable" : "Enable", "ghost btn-sm");
        tog.type = "button";
        tog.onclick = () => run(async () => {
          await api("music/guilds/" + enc(g.id) + "/app", "PATCH", { enabled: !g.app_enabled });
          notice("Music bot " + (!g.app_enabled ? "enabled" : "disabled") + " for " + g.name);
          await render();
        });
        acts.append(tog);
      }
      {
        const mng = el("button", selectedMusicGuildId === g.id ? "Close" : "Manage", "secondary btn-sm");
        mng.type = "button";
        mng.onclick = () => {
          selectedMusicGuildId = selectedMusicGuildId === g.id ? null : g.id;
          void render();
        };
        acts.append(mng);
      }
      return [
        el("strong", g.name),
        statusNode,
        acts,
      ];
    }));
    guildCard.append(detailHost);
  }

  if (selectedMusicGuildId) {
    try {
      const gs = await api("music/guilds/" + enc(selectedMusicGuildId));
      if (seq !== renderSeq || !session) return;
      const gName = m.guilds.find(x => x.id === selectedMusicGuildId)?.name || selectedMusicGuildId;
      const panel = el("div", null, "music-guild-detail");
      const pHead = el("div", null, "card-head");
      pHead.append(el("h3", "Managing: " + gName));
      if (canOperate) {
        const ctrl = el("div", null, "controls-strip");
        for (const [act, lbl, danger] of [
          [gs.playback.is_playing ? "pause" : "resume", gs.playback.is_playing ? "Pause" : "Resume", false],
          ["skip", "Skip", false],
          ["stop", "Stop", true],
          ["clear_queue", "Clear Queue", true],
        ]) {
          action(ctrl, lbl, async () => {
            await api("music/guilds/" + enc(selectedMusicGuildId) + "/control", "POST", { action: act });
            notice("Executed: " + lbl);
            await render();
          }, danger);
        }
        pHead.append(ctrl);
      }
      panel.append(pHead);

      if (isOwner || data.me?.role === "policy_admin" || data.me?.role === "operator") {
        const st = gs.settings;
        const roleOpts = [["", "Everyone / Admins only"], ...(gs.roles || []).map(r => [r.id, r.name])];
        const plOpts = [["", "None"], ...(gs.playlists || []).map(p => [p.id, p.name])];
        fields(panel, {
          dj_role_id: [st.dj_role_id || "", roleOpts, "DJ Role"],
          queue_mode: [st.queue_mode, [["fair", "FairQueue (interleaved)"], ["linear", "Linear (FIFO)"]], "Queue Mode"],
          repeat_mode: [st.repeat_mode, [["off", "Off"], ["track", "Repeat Track"], ["queue", "Repeat Queue"]], "Repeat Mode"],
          volume: st.volume,
          max_queue_size: st.max_queue_size,
          max_track_secs: st.max_track_secs,
          vote_skip_ratio: st.vote_skip_ratio,
          auto_playlist_id: [st.auto_playlist_id || "", plOpts, "Auto-Playlist"],
          auto_playlist_shuffle: Boolean(st.auto_playlist_shuffle),
          auto_playlist_auto_skip: Boolean(st.auto_playlist_auto_skip),
        }, "Save Server Music Settings", async v => {
          await api("music/guilds/" + enc(selectedMusicGuildId), "PATCH", {
            ...v,
            dj_role_id: v.dj_role_id || null,
            auto_playlist_id: v.auto_playlist_id || null,
          });
          notice("Updated music settings for " + gName);
          await render();
        });
      }

      const qBox = el("div");
      qBox.append(el("h3", "Active Queue (" + (gs.queue?.length || 0) + ")"));
      if (gs.queue?.length) {
        const list = el("div", null, "track-list");
        for (const t of gs.queue.slice(0, 20)) {
          const item = el("div", null, "track-item");
          const l = el("div");
          l.append(
            el("strong", (t.id === gs.playback.current_track_id ? "▶ " : "") + t.title),
            el("small", (t.artist || "Unknown") + " · " + t.source + " · requested by " + (t.requested_by_name || "user") + " · " + fmtDuration(t.duration_ms)),
          );
          item.append(l, pill(t.status, t.status === "ready" || t.status === "playing" ? "ok" : t.status === "error" ? "bad" : ""));
          list.append(item);
        }
        qBox.append(list);
      } else {
        qBox.append(el("p", "Queue is empty."));
      }
      panel.append(qBox);
      detailHost.append(panel);
    } catch (e) {
      detailHost.append(el("p", "Could not load guild music details: " + e.message));
    }
  }

  if (!m.bots.length) info.append(el("p", "No music bots connected."));
  else makeTable(info, ["Bot", "ID", "Version", "Linked servers"], m.bots.map(b => [
    b.username, b.bot_id, b.version, String(b.guild_count)
  ]));
}

// ---------- 4. INSTANCE POLICY ----------
const limits = [
  ["Channels per server", "max_channels_per_guild", 5, 200],
  ["Categories per server", "max_categories_per_guild", 2, 50],
  ["Roles per server", "max_roles_per_guild", 5, 100],
  ["Members per server", "max_members_per_guild", 10, 10000],
  ["File size (MB)", "max_upload_mb", 1, 50],
];

function policy() {
  const current = data.settings;
  const isOwner = data.me?.role === "owner";
  const canEditPolicy = isOwner || data.me?.role === "policy_admin";
  const panel = card("Membership & Primary Hub", canEditPolicy
    ? "The primary hub determines creation quotas. Changing it keeps the installation owner and host."
    : "Read-only view. Editing instance policy requires Installation Owner or Policy Admin role.");
  const { form, submit } = editor(panel, "policy", async values => {
    const hub = values.get("primary_guild_id");
    const patch = {};
    if (hub && hub !== current.primary_guild_id) {
      if (!await confirmDialog("Change the primary hub? Membership and server creation quotas will use the new hub.", { title: "Change Primary Hub", confirmLabel: "Change Hub", danger: true })) return;
      patch.primary_guild_id = hub;
    }
    const registration = values.has("registration") ? "open" : "closed";
    if (registration !== current.registration_mode) patch.registration_mode = registration;
    if (values.has("join") !== current.auto_join_primary) patch.auto_join_primary = values.has("join");
    for (const [, name] of limits) if (+values.get(name) !== current[name]) patch[name] = +values.get(name);
    return Object.keys(patch).length ? patch : null;
  });
  const label = el("label", "Primary hub");
  const select = el("select");
  select.name = "primary_guild_id";
  if (!current.primary_guild_id) select.add(new Option("No hub selected", ""));
  for (const [id, name] of data.guilds) select.add(new Option(name + " · " + id.slice(0, 8), id));
  select.value = current.primary_guild_id || "";
  select.disabled = !isOwner || data.locked.primary_guild_id || !data.guilds.length;
  label.append(select);
  label.append(el("small", "Source: " + (data.sources?.primary_guild_id || (data.locked.primary_guild_id ? "env:TISCORD_PRIMARY_GUILD" : "database")) + (!isOwner ? " (Owner only)" : "")));
  const fieldsBox = el("div", null, "fields");
  fieldsBox.append(label);
  form.append(fieldsBox);
  check(form, "Allow new account registrations", "registration", current.registration_mode === "open");
  check(form, "Automatically join new accounts to the primary hub", "join", current.auto_join_primary);
  form.append(el("hr", null, "sep"), el("h3", "Global Server Limits"));
  if (data.api_max_upload_mb) {
    form.append(el("p", "Effective API & upload ceiling: " + data.api_max_upload_mb + " MB. Lowering limits never deletes existing data."));
  }
  const grid = el("div", null, "fields");
  for (const [title, name, min, max] of limits) field(grid, title, name, current[name], { type: "number", min, max, disabled: !canEditPolicy, envNote: false });
  form.append(grid);
  if (!canEditPolicy) {
    for (const inp of form.querySelectorAll("input, select")) inp.disabled = true;
  } else {
    const previewBox = el("div");
    const actionsBar = el("div", null, "actions");
    const previewBtn = el("button", "Preview impact", "secondary");
    previewBtn.type = "button";
    previewBtn.onclick = () => run(async () => {
      const v = new FormData(form);
      const body = {
        primary_guild_id: v.get("primary_guild_id") || null,
        max_channels_per_guild: +v.get("max_channels_per_guild"),
        max_categories_per_guild: +v.get("max_categories_per_guild"),
        max_roles_per_guild: +v.get("max_roles_per_guild"),
        max_members_per_guild: +v.get("max_members_per_guild"),
      };
      const res = await api("policy/preview", "POST", body);
      previewBox.replaceChildren();
      const box = el("div", null, "preview");
      box.append(el("strong", "Impact preview (no changes applied yet)"));
      const ex = res.exceeding;
      box.append(el("p", "Existing servers above proposed limits — channels: " + ex.channels + ", categories: " + ex.categories + ", roles: " + ex.roles + ", members: " + ex.members + "."));
      if (res.hub_change) {
        const h = res.hub_change;
        box.append(el("p", "Switching primary hub to " + h.new_hub_name + " changes quotas for " + h.changed_users + " of " + h.total_users + " accounts (" + h.gained_creation + " gain, " + h.lost_creation + " lose)."));
      } else {
        box.append(el("p", "Primary hub unchanged."));
      }
      previewBox.append(box);
    });
    actionsBar.append(previewBtn, submit);
    form.append(previewBox, actionsBar);
  }

  const ownerLockedNote = data.locked?.instance_owner_id ? " Managed by TISCORD_INSTANCE_OWNER." : "";
  const ownerCard = card("Installation ownership", "Current installation owner: " + (data.owner_username || current.instance_owner_id || "Unassigned") + ". Independent of Primary Hub ownership. Transferring signs out all panel sessions." + ownerLockedNote);
  if (isOwner && !data.locked?.instance_owner_id) {
    const transferBox = fold(ownerCard, "Transfer installation ownership");
    const lookupRow = el("form", null, "toolbar");
    const search = el("input");
    search.placeholder = "Filter user by username";
    const findBtn = el("button", "Find users", "secondary");
    const formHost = el("div");
    const loadCandidates = async (q = "") => {
      const { users } = await api("users/quota?q=" + enc(q));
      if (!transferBox.isConnected) return;
      formHost.replaceChildren();
      const choicesList = users.filter(u => u.id !== current.instance_owner_id).map(u => [u.id, u.username + " · " + u.id.slice(0, 8)]);
      if (!choicesList.length) { formHost.append(el("p", "No other non-bot accounts matched.")); return; }
      fields(formHost, { target_user_id: [choicesList[0][0], choicesList, "New installation owner"], reason: "", password: "" }, "Transfer installation owner", async v => {
        if (!await confirmDialog("Transfer installation ownership to this account? You will be signed out immediately.", { title: "Transfer Ownership", confirmLabel: "Transfer", danger: true })) return;
        await api("instance-owner", "POST", v);
        reset();
        notice("Installation ownership transferred. Sign in as the new owner.");
      });
    };
    lookupRow.onsubmit = e => { e.preventDefault(); run(() => loadCandidates(search.value)); };
    transferBox.ontoggle = () => { if (transferBox.open && !formHost.childElementCount) run(() => loadCandidates("")); };
    lookupRow.append(search, findBtn);
    transferBox.append(lookupRow, formHost);
  }
}

// ---------- 5. ROLE QUOTAS ----------
function roles() {
  const canEditRoles = data.me?.role === "owner" || data.me?.role === "policy_admin";
  const panel = card(data.settings.primary_guild_name || "No hub selected", canEditRoles
    ? "Servers a member can own. Use 0 to block creation or −1 for unlimited. The highest allowance across roles applies."
    : "Read-only view of Primary Hub role quotas.");
  for (const [id, name, value] of data.roles) {
    if (!canEditRoles) {
      row(panel, name, id.slice(0, 8), pill(value < 0 ? "Unlimited" : String(value)));
      continue;
    }
    const holder = el("div");
    const { form, submit } = editor(holder, "roles/" + enc(id) + "/quota", v => ({ max_owned_servers: +v.get("quota") }), "Save");
    form.className = "controls-strip";
    const inp = el("input");
    Object.assign(inp, { type: "number", name: "quota", value, min: -1, max: 100, required: true });
    inp.style.width = "88px";
    inp.setAttribute("aria-label", name + " quota");
    submit.className = "btn-sm";
    submit.style.marginTop = "0";
    form.append(inp, submit);
    row(panel, name, id.slice(0, 8), holder);
  }
  const diag = card("Support · Why can't a user create a server?", "Inspect any account's effective Hub membership, role quotas, and owned server count.");
  const bar = el("form", null, "toolbar");
  const qInput = el("input");
  qInput.placeholder = "Username or user ID (leave empty to list)";
  const qBtn = el("button", "Check quota");
  const out = el("div");
  const queryQuota = async () => {
    const { users } = await api("users/quota?q=" + enc(qInput.value));
    if (!diag.isConnected) return;
    out.replaceChildren();
    if (!users.length) { out.append(el("p", "No matching accounts.")); return; }
    for (const u of users) {
      const roleSummary = u.hub_roles.length ? u.hub_roles.map(([n, q]) => n + " (" + (q < 0 ? "∞" : q) + ")").join(", ") : "None";
      const hint = (u.primary_guild_name ? "Hub: " + u.primary_guild_name + " · " + (u.is_hub_member ? "Member" : "Not a member") : "No Hub")
        + " · Roles: " + roleSummary + " · Owned: " + u.owned_servers_count + " / " + (u.max_owned_servers < 0 ? "∞" : u.max_owned_servers);
      row(out, u.username, hint + " — " + u.reason, pill(u.can_create_servers ? "Can create" : "Blocked", u.can_create_servers ? "ok" : "warn"));
    }
  };
  bar.onsubmit = e => { e.preventDefault(); run(queryQuota); };
  bar.append(qInput, qBtn);
  diag.append(bar, out);
}

// ---------- 6. NODES & VOICE ----------
function voiceNodeEditor(parent, node) {
  const panel = fold(parent, node ? [node.country, node.region, node.id].join(" · ") : "Add a LiveKit region");
  const path = "voice/nodes/";
  if (node) {
    const stamp = time => time > 1 ? new Date(time * 1000).toLocaleString() : "Pending";
    const status = el("p", "RoomService: " + (node.healthy ? "Connected" : "Unavailable") + " · Last check: " + stamp(node.checked) + " · Last signed webhook: " + stamp(node.last_webhook));
    const traffic = node.traffic_bytes == null ? "No host traffic samples" :
      "Reported host traffic this month (UTC): " + fmtBytes(node.traffic_bytes) + " · Last sample: " + stamp(node.traffic_at);
    const rate = node.traffic_bps == null ? "" : " · Last interval: " + (node.traffic_bps / 1e6).toFixed(2) + " Mbps";
    panel.append(status, el("p", node.rooms + " / " + node.max_rooms + " rooms · " + traffic + rate));
    action(panel, "Check connection", async () => {
      const result = await api(path + enc(node.id) + "/check", "POST", {});
      status.textContent = (result.connected ? "RoomService connected" : "Check DNS, HTTPS certificate and credentials") +
        " · Last signed webhook: " + stamp(result.last_webhook);
    });
  }
  const form = el("form");
  const grid = el("div", null, "fields");
  const id = field(grid, "Node ID", "id", node?.id, { placeholder:"de-fra", pattern:"[A-Za-z0-9_\\-]{1,64}", readOnly:!!node });
  field(grid, "Country code", "country", node?.country, { placeholder:"DE", pattern:"[a-zA-Z]{2}", maxLength:2 });
  field(grid, "Region name", "region", node?.region, { placeholder:"Frankfurt", maxLength:64 });
  field(grid, "Room capacity", "max_rooms", node?.max_rooms ?? 50, { type:"number", min:1, max:4294967295 });
  field(grid, "Public WebSocket origin", "public_url", node?.public_url, { type:"url", placeholder:"wss://voice.example.org" });
  field(grid, "RoomService origin", "control_url", node?.control_url, { type:"url", placeholder:"https://voice.example.org" });
  const credential = { required:!node, type:"password", autocomplete:"new-password", placeholder:node ? "Blank to keep existing pair" : "" };
  field(grid, "LiveKit API key", "key", "", credential);
  field(grid, "LiveKit API secret", "secret", "", { ...credential, minLength:32 });
  choices(grid, "Accept calls", "status", [["active","Active"],["draining","Drain existing calls"],["disabled","Disabled"]], node?.status ?? "active");
  form.append(grid, el("button", node ? "Save region" : "Add region"));
  form.onsubmit = event => {
    event.preventDefault();
    if (!node && data.backends.some(b => b.id === id.value)) {
      notice("This ID already exists. Edit the existing node instead.", true);
      return;
    }
    const values = Object.fromEntries(new FormData(form));
    delete values.id;
    values.max_rooms = Number(values.max_rooms);
    run(async () => {
      await api(path + enc(id.value), "PUT", values);
      form.reset();
      await refresh();
      notice("Region saved. Verify the connection and enable it for a channel below.");
    });
  };
  panel.append(form);
  if (node) action(panel, "Delete region " + node.id, async () => {
    await api(path + enc(node.id), "DELETE");
    await refresh();
  }, true);
}

async function nodes() {
  const isOwner = data.me?.role === "owner";
  const canRoute = isOwner || data.me?.role === "operator";
  const panel = card("API node identity", data.role + " · " + data.node.node_id);
  const { form, submit } = editor(panel, "node", values => {
    const changed = [...values].filter(([key, value]) => value !== data.node[key]);
    return changed.length ? Object.fromEntries(changed) : null;
  }, "Save identity", "PATCH");
  const grid = el("div", null, "fields");
  for (const [key, title] of [["name", "Display name"], ["region", "Region"], ["country_code", "Country code"]]) {
    field(grid, title, key, data.node[key], {
      maxLength: key === "country_code" ? 2 : 64,
      required: key === "name",
      disabled: !isOwner || data.locked[key],
      pattern: key === "country_code" ? "[a-zA-Z]{2}" : ".*",
      hint: data.locked[key] ? "Locked by env (use Environment tab to override)" : ("Source: " + (data.sources?.[key] || "database")),
    });
  }
  form.append(grid);
  if (isOwner && grid.querySelector("input:enabled")) {
    const a = el("div", null, "actions");
    a.append(submit);
    form.append(a);
  }

  const mirrors = card("Fallback connections", "One HTTPS origin per line. Only list trusted mirrors of this installation.");
  if (isOwner) {
    const edit = editor(mirrors, "node", v => ({ fallback_urls: lines(v.get("urls")) }), "Save connections", "PATCH");
    const area = el("textarea", null, "mono-area");
    area.name = "urls";
    area.placeholder = "https://mirror.example.org";
    area.value = data.node.fallback_urls.join("\n");
    const a = el("div", null, "actions");
    a.append(edit.submit);
    edit.form.append(area, a);
  } else {
    mirrors.append(el("pre", data.node.fallback_urls.length ? data.node.fallback_urls.join("\n") : "None configured"));
  }
  inventory();

  if (isOwner) {
    const manager = card("LiveKit regions", "One key pair per node. Set the webhook to the API host at /api/livekit/webhook. Drain calls before rotating credentials. Checks run every 15 seconds.");
    const { nodes: saved } = await api("voice/nodes");
    if (!manager.isConnected) return;
    voiceNodeEditor(manager, null);
    for (const n of saved.sort((a,b) => a.country.localeCompare(b.country) || a.id.localeCompare(b.id))) voiceNodeEditor(manager, n);
  }
  const previewCard = card("Route preview · Where does the next call go?", "Inspect active room placement separately from where the next call will route.");
  if (data.voice_channels?.length) {
    const picker = choices(previewCard, "Voice channel", "channel", data.voice_channels.map(([id, g, n]) => [id, g + " / " + n]), data.voice_channels[0][0]);
    const previewOut = el("div");
    const inspectChannel = async () => {
      const info = await api("channels/" + enc(picker.value) + "/route-preview");
      if (!previewCard.isConnected) return;
      previewOut.replaceChildren();
      const summary = el("div", null, "preview");
      summary.append(
        el("strong", info.active_room ? "Active room: " + info.active_room.backend_id + " (" + info.active_room.room_name + ")" : "Active room: None"),
        el("p", "Next call default: " + (info.next_default || "Unavailable") + " · Region picker: " + (info.shows_picker ? "Shown to users" : "Skipped (single destination)")),
      );
      previewOut.append(summary);
      for (const d of info.destinations) {
        const cap = d.capacity != null ? d.rooms + " / " + d.capacity + " rooms" : d.rooms + " rooms";
        row(previewOut, d.id + " · " + d.region, d.media_policy + " · " + d.status + " · " + cap + " — " + d.reason,
          pill(d.selectable_next ? "Selectable" : "Unavailable", d.selectable_next ? "ok" : "warn"));
      }
    };
    picker.onchange = () => run(inspectChannel);
    previewCard.append(previewOut);
    await inspectChannel();
  } else {
    previewCard.append(el("p", "No voice channels exist yet."));
  }

  const routes = card("Voice routing", data.routes.length ? "Choose one destination to fix the region or several to let the first participant decide. Changes take effect after the call ends. Microphones, cameras, screen video and system audio use the same media node." : "No channels have regional destinations in the media registry.");
  for (const route of data.routes) {
    if (!canRoute) {
      row(routes, route.guild + " / " + route.name, "Candidates: " + route.candidates.join(", "), pill([...(route.allow_default ? ["Default"] : []), ...route.allowed].join(", ")));
      continue;
    }
    const { form, submit } = editor(routes, "channels/" + enc(route.id) + "/regions", v => ({ voice_backends: v.getAll("backend"), allow_default: v.has("allow_default") }), "Save routing");
    form.append(el("h3", route.guild + " / " + route.name));
    const list = el("div", null, "controls-strip");
    const defaultChoice = check(list, "Default", "allow_default", route.allow_default);
    defaultChoice.onclick = () => {
      if (!isOwner && data.me.allowed_hosts?.length) {
        notice("Only an unrestricted operator can change the default route.", true);
        return false;
      }
    };
    for (const id of route.candidates) {
      const b = data.backends.find(item => item.id === id);
      check(list, [b?.country, b?.region, id].filter(Boolean).join(" · "), "backend", route.allowed.includes(id), id);
    }
    form.append(list);
    if (route.allowed.some(id => !route.candidates.includes(id))) form.append(el("p", "Saving will remove destinations missing from the registry."));
    form.append(submit);
  }

  const hybridCard = card("Hybrid outage rooms & device grants", "Each regional backend supports one plaintext text channel, one optional voice channel, and up to 32 device keys.");
  const hy = await api("hybrid");
  if (!hybridCard.isConnected) return;
  if (!hy.authority_enabled) hybridCard.append(el("p", "Peer authority is not configured on this server (TISCORD_PEER_KEY_FILE)."));
  if (hy.rooms.length) {
    for (const r of hy.rooms) {
      row(hybridCard, r.backend + " · " + r.guild_name + " / #" + r.channel_name,
        "Stream head " + r.head + (r.voice_name ? " · Voice: " + r.voice_name : " · No regional voice"),
        pill(r.device_count + " / " + r.max_devices + " devices"));
    }
  } else {
    hybridCard.append(el("p", "No hybrid outage rooms configured yet."));
  }
  const activePeers = hy.peers.filter(p => !p.revoked);
  if (isOwner && activePeers.length && hy.text_channels.length) {
    const grantBox = fold(hybridCard, "Grant regional device access");
    fields(grantBox, {
      backend: [activePeers[0].backend, activePeers.map(p => [p.backend, p.backend + " · " + p.endpoint]), "Regional peer"],
      channel_id: [hy.text_channels[0][0], hy.text_channels.map(([id, , g, n]) => [id, g + " / #" + n]), "Plaintext text channel"],
      voice_channel_id: ["", [["", "None"], ...hy.voice_channels.map(([id, , g, n]) => [id, g + " / " + n])], "Optional voice channel"],
      user_id: "", public_key: "", password: "",
    }, "Grant device", async v => {
      if (!await confirmDialog("Grant regional outage access to this device?", { title: "Grant Regional Device", confirmLabel: "Grant", danger: false })) return;
      await api("hybrid/devices", "POST", { ...v, voice_channel_id: v.voice_channel_id || null });
      await refresh();
      notice("Regional device granted");
    });
  }
  if (hy.devices.length) {
    const devCard = card("Authorized Hybrid devices", "Revoking removes the device immediately on Primary. Offline leases last up to 24 hours.");
    for (const d of hy.devices) {
      if (isOwner) {
        const item = fold(devCard, d.username + " · " + d.backend + " · " + (d.session_valid ? "Valid" : "Expired"));
        item.append(el("pre", "Device ID   " + d.id + "\nPublic key  " + d.public_key));
        fields(item, { reason: "", password: "" }, "Revoke device", async v => {
          if (!await confirmDialog("Revoke regional access for " + d.username + "?", { title: "Revoke Regional Device", confirmLabel: "Revoke", danger: true })) return;
          const res = await api("hybrid/devices/" + enc(d.id) + "/revoke", "POST", v);
          await refresh();
          notice(res.note || "Device revoked");
        });
      } else {
        row(devCard, d.username + " · " + d.backend, "Device " + d.id, pill(d.session_valid ? "Valid" : "Expired"));
      }
    }
  }
}

// ---------- 7. PRIMARY HUB ----------
const permissionNames = ["Administrator","Manage server","Manage roles","Manage channels","Kick","Ban","Send messages","Manage messages","Connect","Speak","Mute","Deafen","Move","Priority speaker","View channel","Soundboard","Poke","Create invites","Attach files","React","Create threads","Mention everyone","View audit","Manage expressions","Manage webhooks","Masquerade","Manage nicknames"];
const permissionChoices = permissionNames.map((name, i) => [String(2 ** i), name]);
const channelOverrideIndices = {
  text: [14, 6, 7, 18, 19, 20, 21, 24, 25],
  voice: [14, 6, 7, 18, 19, 20, 21, 24, 25, 8, 9, 13, 15],
};
function channelOverrideBits(mask, kind) {
  const allowed = (channelOverrideIndices[kind] || channelOverrideIndices.voice).map(i => permissionChoices[i]);
  return [allowed.filter(([bit]) => Math.floor(mask / Number(bit)) % 2).map(([bit]) => bit), allowed];
}
function bits(mask) {
  return [permissionChoices.filter(([bit]) => Math.floor(mask / Number(bit)) % 2).map(([bit]) => bit), permissionChoices];
}
function mask(values, original = 0) {
  return original - original % (2 ** permissionNames.length) + values.reduce((n, bit) => n + Number(bit), 0);
}

async function hub() {
  if (!["owner", "policy_admin"].includes(data.me?.role)) {
    return card("Primary Hub", "Managing the Primary Hub requires the Installation Owner or Policy Admin role.");
  }
  const g = data.hub;
  if (!g) return card("No primary Hub", "Choose a server under Instance Policy.");
  const header = card(g.name, "Changes apply to this Hub only. Use Ctrl or ⌘ to multi-select roles/permissions.");
  const sections = ["General","Channels","Roles","Members","Invites","Integrations","Expressions","AutoMod","Audit log"];
  tabBar(header, sections.map(v => [v, v]), hubSection, v => { hubSection = v; void render(); });

  const path = "hub/guilds/" + enc(g.id);
  const get = suffix => api(path + "/" + suffix);
  const save = async (suffix, method, body) => {
    if (!header.isConnected || data.hub?.id !== g.id) throw Error("Refresh the Hub");
    await api(suffix.startsWith("@") ? "hub/" + suffix.slice(1) : path + suffix, method, body);
    await refresh();
    notice("Changes saved");
  };
  const remove = (parent, title, suffix) => action(parent, title, () => save(suffix, "DELETE"), true);
  const upload = (parent, resource, defaults) => fields(parent, { ...defaults, file: "" }, "Upload", values => {
    const body = new FormData();
    for (const [key, value] of Object.entries(values)) body.set(key, value);
    return save("/" + resource, "POST", body);
  });
  const need = {
    General: ["channels", "members"], Channels: ["categories", "channels", "roles", "members"], Roles: ["roles"],
    Members: ["members", "roles", "bans", "channels"], Invites: ["invites"], Integrations: ["channels", "templates"],
    Expressions: ["emojis", "stickers", "soundboard"], AutoMod: ["automod"], "Audit log": ["audit-logs"],
  }[hubSection];
  const result = Object.fromEntries(await Promise.all(need.map(async key => [key, await get(key)])));
  if (!header.isConnected) return;
  const { channels = [], categories = [], roles = [], members = [] } = result;
  const voice = channels.filter(c => c.kind === "voice").map(c => [c.id, c.name]);
  const users = members.map(m => [m.id, m.username]);
  const custom = roles.filter(r => !r.is_default).map(r => [r.id, r.name]);
  const off = ["", "None"];
  switch (hubSection) {
    case "General": {
      fields(card("Server profile"), {
        name: g.name, description: g.description, afk_channel_id: [g.afk_channel_id || "", [off, ...voice], "AFK channel"],
        afk_timeout_secs: g.afk_timeout_secs, verification_level: [g.verification_level, [[0, "0"], [1, "1"], [2, "2"]]],
        invites_paused: g.invites_paused, hide_members: g.hide_members,
      }, "Save Hub", v => save("", "PATCH", { ...v, verification_level: Number(v.verification_level) }));
      const assetsGrid = el("div", null, "grid-2");
      for (const asset of ["icon", "banner"]) {
        const panel = el("article");
        panel.append(el("h2", titleCase(asset)));
        upload(panel, asset, {});
        if (g[asset + "_updated_at"]) remove(panel, "Remove " + asset, "/" + asset);
        assetsGrid.append(panel);
      }
      content.append(assetsGrid);
      const targets = members.filter(m => !m.is_bot && m.id !== g.owner_id).map(m => [m.id, m.username]);
      const panel = card("Hub ownership", "Current owner · " + (members.find(m => m.id === g.owner_id)?.username || g.owner_id) + ". Installation ownership stays unchanged.");
      if (data.me?.role === "owner" && targets.length) fields(panel, { target_user_id: ["", targets, "New owner"], password: "" }, "Transfer ownership", async v => {
        if (await confirmDialog("Transfer Hub ownership? Enter your owner password or a fresh console code.", { title: "Transfer Hub Ownership", confirmLabel: "Transfer", danger: true })) return save("/transfer", "POST", v);
      });
      break;
    }
    case "Channels": {
      const cats = card("Categories");
      fields(cats, { name: "" }, "Add category", v => save("/categories", "POST", v));
      for (const c of categories) {
        const item = fold(cats, c.name);
        fields(item, { name: c.name, position: c.position }, "Save category", v => save("/categories/" + enc(c.id), "PATCH", v));
        remove(item, "Delete category", "/categories/" + enc(c.id));
      }
      const options = [off, ...categories.map(c => [c.id, c.name])];
      const create = card("New channel", "Private channels start with access limited to selected roles/users plus administrators.");
      fields(create, { name: "", kind: ["text", [["text", "Text"], ["voice", "Voice"]]], category_id: ["", options, "Category"], private: false, role_ids: [[], custom, "Roles"], user_ids: [[], users, "Members"] }, "Create channel", v => {
        if (!v.private && (v.role_ids.length || v.user_ids.length)) throw Error("Select Private to limit access");
        return save(v.private ? "/private-channels" : "/channels", "POST", v);
      });
      const list = card("Channels", "Leave channel password blank to keep current.");
      for (const c of channels) {
        const item = fold(list, c.name + " · " + c.kind + (c.is_private ? " · Private" : ""));
        const url = "/channels/" + enc(c.id);
        fields(item, {
          name: c.name, category_id: [c.category_id || "", options, "Category"], position: c.position,
          ...(c.kind === "voice" ? { bitrate: c.bitrate, user_limit: c.user_limit, channel_password: "" } : { slowmode_secs: c.slowmode_secs }),
        }, "Save channel", v => {
          const payload = { ...v };
          if ("channel_password" in payload) {
            if (payload.channel_password) payload.password = payload.channel_password;
            delete payload.channel_password;
          }
          return save(url, "PATCH", payload);
        });
        if (c.has_password) action(item, "Clear password", () => save(url, "PATCH", { password: "" }), true);
        const box = el("div");
        action(item, "Edit permissions", async () => {
          const existing = await get("channels/" + enc(c.id) + "/overrides");
          box.replaceChildren();
          const targets = [...roles.map(r => ["overrides/" + enc(r.id), "Role · " + r.name]), ...users.map(([id, n]) => ["member-overrides/" + enc(id), n])];
          const target = choices(box, "Role or member", "target", targets, "");
          const pane = el("div");
          box.append(pane);
          target.onchange = () => {
            pane.replaceChildren();
            const r = existing.find(o => (o.role_id ? "overrides/" + enc(o.role_id) : "member-overrides/" + enc(o.user_id)) === target.value);
            const resource = url + "/" + target.value;
            fields(pane, {
              allow_perms: channelOverrideBits(r?.allow_perms || 0, c.kind),
              deny_perms: channelOverrideBits(r?.deny_perms || 0, c.kind),
            }, "Save overrides", v => {
              const overlap = v.allow_perms.filter(bit => v.deny_perms.includes(bit));
              if (overlap.length) throw Error("A permission cannot be both allowed and denied.");
              return save(resource, "PUT", { allow_perms: mask(v.allow_perms, 0), deny_perms: mask(v.deny_perms, 0) });
            });
            if (r) remove(pane, "Reset overrides", resource);
          };
          target.onchange();
        });
        remove(item, "Delete channel and messages", url);
        item.append(box);
      }
      break;
    }
    case "Roles": {
      const panel = card("Roles and permissions", "Manage server creation allowances under Role Quotas.");
      for (const r of [{ name: "", color: "#8294aa", permissions: 0, hoist: false, icon: "" }, ...roles]) {
        const item = r.id ? fold(panel, r.name) : panel;
        const url = "/roles" + (r.id ? "/" + enc(r.id) : "");
        fields(item, {
          ...(!r.is_default && { name: r.name }), color: r.color, icon: r.icon, hoist: r.hoist,
          ...(r.id && !r.is_default && { position: r.position }), permissions: bits(r.permissions),
        }, r.id ? "Save role" : "Create role", v => save(url, r.id ? "PATCH" : "POST", { ...v, permissions: mask(v.permissions, r.permissions) }));
        if (r.id && !r.is_default) remove(item, "Delete role", url);
      }
      break;
    }
    case "Members": {
      const panel = card("Members");
      for (const m of members) {
        const item = fold(panel, m.username + " · " + (m.is_bot ? "Bot" : m.role));
        const url = "/members/" + enc(m.id);
        fields(item, { nickname: m.nickname || "" }, "Save nickname", v => save(url + "/nickname", "PUT", v));
        if (m.id === g.owner_id) continue;
        fields(item, { role: [m.role, [["member", "Member"], ["admin", "Admin"]]] }, "Save access", v => save(url + "/role", "PUT", v));
        if (custom.length) fields(item, { role_ids: [m.roles.map(r => r.id), custom, "Custom roles"] }, "Assign roles", v => save(url + "/roles", "PUT", v));
        fields(item, { duration_secs: 0, reason: "" }, "Set timeout (0 clears)", v => save(url + "/timeout", "PUT", v));
        fields(item, { server_muted: m.server_muted, server_deafened: m.server_deafened, disconnect: false, move_channel_id: ["", [off, ...voice], "Move to"] }, "Apply voice controls", v => {
          if (!v.move_channel_id) delete v.move_channel_id;
          return save("/voice/" + enc(m.id), "POST", v);
        });
        fields(item, { reason: "", delete_message_secs: 0 }, "Ban member", async v => {
          if (await confirmDialog("Ban " + m.username + "?", { title: "Ban Member", confirmLabel: "Ban", danger: true })) return save(url + "?ban=true&" + new URLSearchParams(v), "DELETE");
        });
        remove(item, "Kick " + m.username, url);
      }
      const bans = card("Bans");
      for (const m of result.bans) remove(fold(bans, m.username + " · " + m.reason), "Unban", "/bans/" + enc(m.user_id));
      break;
    }
    case "Invites": {
      const panel = card("Permanent invite", g.invite_code);
      action(panel, "Rotate permanent code", () => save("/invite", "POST"), true);
      const list = card("Invitations", "Use 0 for no limit.");
      fields(list, { max_uses: 0, expires_in_secs: 86400 }, "Create invite", v => save("/invites", "POST", v));
      for (const i of result.invites) remove(fold(list, i.code + " · " + i.uses + " uses · " + (i.expires_at ? new Date(i.expires_at * 1000).toLocaleString() : "No expiry")), "Revoke", "/invites/" + enc(i.code));
      break;
    }
    case "Integrations": {
      if (!g.is_encrypted) {
        fields(card("Add a bot", "Enter the bot account ID. Remove bots under Members."), { bot_id: "" }, "Add bot", v => save("/bots/" + enc(v.bot_id.trim()), "POST", {}));
        const panel = card("Webhooks");
        for (const c of channels.filter(c => c.kind === "text")) {
          const item = fold(panel, c.name);
          const resource = "channels/" + enc(c.id) + "/webhooks";
          fields(item, { name: "", avatar_url: "" }, "Create webhook", v => save("@" + resource, "POST", v));
          const list = el("div");
          action(item, "Load webhooks", async () => {
            const hooks = await api("hub/" + resource);
            list.replaceChildren();
            for (const hook of hooks) {
              const url = "@webhooks/" + enc(hook.id);
              const r = fold(list, hook.name);
              fields(r, { name: hook.name, avatar_url: hook.avatar_url || "" }, "Save webhook", v => save(url, "PATCH", v));
              action(r, "Copy webhook URL", async () => {
                await navigator.clipboard.writeText(location.origin + "/api/webhooks/" + enc(hook.id) + "/" + enc(hook.token));
                notice("Webhook URL copied");
              });
              remove(r, "Delete webhook", url);
            }
          });
          item.append(list);
        }
      }
      const list = card("Server templates");
      fields(list, { name: "", description: "" }, "Save template", v => save("/templates", "POST", v));
      for (const t of result.templates) remove(fold(list, t.name + " · " + t.code), "Delete template", "/templates/" + enc(t.code));
      break;
    }
    case "Expressions":
      for (const resource of ["emojis", "stickers", "soundboard"]) {
        const list = card(titleCase(resource));
        upload(list, resource, { name: "", ...(resource === "stickers" && { description: "" }), ...(resource === "soundboard" && { emoji: "" }) });
        for (const asset of result[resource]) {
          if (asset.builtin) row(list, asset.name, "Built-in clip", pill("Built-in"));
          else remove(fold(list, asset.name), "Delete " + asset.name, "/" + resource + "/" + enc(asset.id));
        }
      }
      break;
    case "AutoMod": {
      const a = result.automod;
      fields(card("AutoMod", "One blocked word per line."), { ...a, blocked_words: a.blocked_words.join("\n"), action: [a.action, [["block", "Block"], ["timeout", "Timeout"]]] }, "Save AutoMod", v => save("/automod", "PUT", v));
      break;
    }
    case "Audit log": {
      const list = card("Hub audit", "Panel actions use the Hub owner's privileges.");
      for (const e of result["audit-logs"]) row(list, e.action, e.actor_name + " · " + new Date(e.created_at * 1000).toLocaleString(), el("small", e.details));
    }
  }
}

// ---------- 8. HOST UPDATES ----------
async function updates() {
  const panel = card("Managed hosts", "Install tiscord-agent on each Linux host to report live CPU, memory, disk, services, sync deploy/.env, restart allowlisted services, and run staged upgrades.");
  const [{ hosts, jobs, now }, actionsRes] = await Promise.all([
    api("hosts"),
    api("host-actions").catch(() => ({ actions: [] })),
  ]);
  const hostActions = actionsRes.actions || [];
  if (!panel.isConnected) return;
  const isOwner = data.me?.role === "owner";
  const canOperate = id => isOwner || (data.me?.role === "operator" && (!data.me.allowed_hosts?.length || data.me.allowed_hosts.includes(id)));
  const types = ["standalone", "primary", "edge", "hybrid", "replica"];
  if (isOwner) {
    const add = fold(panel, "Register a new Linux host");
    const regional = data.backends.filter(b => b.id !== "default").map(b => [b.id, b.id]);
    fields(add, {
      name: "", role: ["standalone", types.map(t => [t, titleCase(t)])],
      backend: ["", [["", "None"], ...regional], "Regional backend (Edge / Hybrid)"], password: "",
    }, "Create enrollment code", async v => {
      const enrollment = await api("hosts", "POST", { ...v, backend: v.backend || null });
      await refresh();
      if (location.hash === "#updates") {
        const code = card("One-time agent code", "Valid for 10 minutes. Copy it now.");
        code.append(el("pre", "Host ID  " + enrollment.id + "\nCode     " + enrollment.code));
        content.prepend(code);
      }
    });
  }
  const active = jobs.find(j => !j.closed);
  const review = active && hosts.find(h => h.id === active.host);
  if (active) {
    const j = active;
    const block = card("Maintenance · " + j.status, (review?.name || j.host) + " · " + j.source_role + " → " + j.target_role + " · " + j.component + " · " + j.target_rev);
    const interrupted = j.status === "running" && now - j.changed >= 7200;
    if (j.status === "draining" && now - j.created >= 3600) block.append(el("p", "Dispatch expired. Cancel and schedule again."));
    if (j.status === "running" && !interrupted) block.append(el("p", "Waiting for the local installer and health report. API restarts require a new sign-in."));
    else if ((interrupted && isOwner) || (!interrupted && canOperate(j.host))) {
      const cancel = j.status === "draining";
      const title = cancel ? "Cancel maintenance" : interrupted ? "Revoke interrupted agent and release" : "Confirm checks and release";
      fields(block, { reason: "", password: "" }, title, async v => {
        if (!await confirmDialog(title + "?", { title, confirmLabel: title, danger: true })) return;
        await api("jobs/" + enc(j.id) + "/close", "POST", { ...v, status: j.status });
        await refresh();
      });
    }
  }
  for (const h of hosts) {
    const online = now - h.seen < 90;
    const status = h.expires ? (h.expires <= now ? "Code expired" : "Awaiting enrollment") : online ? "Online" : "Offline";
    const host = card(h.name + " · " + titleCase(h.role), h.id, [
      pill(status, status === "Online" ? "ok" : "warn"),
      pill((h.backend || "Standby") + " · " + (new Map(data.rooms).get(h.backend) || 0) + " rooms", "info"),
    ]);
    if (h.seen) host.append(el("pre", "Seen      " + new Date(h.seen * 1000).toLocaleString() + "\nCheckout  " + h.revision + "\nStaged    " + (h.approved || "No approved release")));
    if (h.telemetry_at && h.telemetry) {
      const t = h.telemetry;
      const meters = el("div", null, "meter-list");
      if (t.disk_total_bytes) {
        const used = t.disk_total_bytes - (t.disk_free_bytes || 0);
        const pct = (used / t.disk_total_bytes) * 100;
        meter(meters, "Disk", fmtGiB(used) + " / " + fmtGiB(t.disk_total_bytes), pct, pct > 88 ? "bad" : pct > 72 ? "warn" : "ok");
      }
      if (t.mem_total_bytes) {
        const used = t.mem_total_bytes - (t.mem_avail_bytes || 0);
        const pct = (used / t.mem_total_bytes) * 100;
        meter(meters, "Memory", fmtGiB(used) + " / " + fmtGiB(t.mem_total_bytes), pct, pct > 88 ? "bad" : pct > 72 ? "warn" : "ok");
      }
      host.append(meters);
      if (t.services?.length) {
        const sStrip = el("div", null, "controls-strip");
        sStrip.style.marginTop = "10px";
        for (const sv of t.services) sStrip.append(pill(sv.name + ": " + sv.state, sv.state === "running" || sv.state === "active" ? "ok" : "warn"));
        host.append(sStrip);
      }
    }
    if (!active && online && h.approved && h.role !== "replica" && canOperate(h.id)) {
      const components = { primary: ["web"], standalone: ["web", "server", "both", "all"], edge: ["all"], hybrid: ["all"] }[h.role];
      const task = (label, target, parts) => {
        const container = fold(host, label);
        const id = crypto.randomUUID();
        fields(container, { component: [parts[0], parts.map(c => [c, c])], reason: "", password: "" }, "Schedule now", async v => {
          if (!await confirmDialog(label + " on " + h.name + " · " + v.component + " · " + h.approved + "?", { title: label, confirmLabel: "Schedule", danger: true })) return;
          await api("jobs", "POST", { ...v, id, host: h.id, source_role: h.role, target_role: target, source_rev: h.revision, target_rev: h.approved });
          await refresh();
        });
      };
      task("Update node", h.role, components);
      if (isOwner && h.role === "standalone") task("Change node type to Primary", "primary", ["all"]);
    }
    if (canOperate(h.id)) {
      const opsFold = fold(host, "Docker & .env host controls");
      const utilRow = el("div", null, "controls-strip");
      action(utilRow, "Refresh Compose Status", async () => {
        const out = await api("hosts/" + enc(h.id) + "/actions/status", "POST", {});
        notice("Queued: " + out.summary);
        await refresh();
      });
      opsFold.append(utilRow);

      const svcList = h.role === "hybrid"
        ? [["regional", "regional"], ["caddy", "caddy"], ["livekit", "livekit"]]
        : h.role === "edge"
          ? [["livekit", "livekit"], ["caddy", "caddy"]]
          : [["tiscord", "tiscord"], ["livekit", "livekit"], ["caddy", "caddy"]];
      fields(opsFold, {
        service: [svcList[0][0], svcList, "Allowlisted service"],
        recreate: false,
        password: "",
      }, "Restart / Recreate Service", async v => {
        if (!await confirmDialog((v.recreate ? "Recreate " : "Restart ") + v.service + " on " + h.name + "?", { title: "Service Action", confirmLabel: v.recreate ? "Recreate" : "Restart", danger: true })) return;
        const out = await api("hosts/" + enc(h.id) + "/actions/restart-service", "POST", {
          service: v.service,
          recreate: Boolean(v.recreate),
          password: v.password,
        });
        notice("Queued: " + out.summary);
        await refresh();
      });

      if (isOwner) {
        opsFold.append(el("hr", null, "sep"));
        fields(opsFold, {
          recreate_tiscord: true,
          password: "",
        }, "Sync Panel .env to Host", async v => {
          if (!await confirmDialog("Push saved panel overrides to deploy/.env on " + h.name + "?", { title: "Sync .env", confirmLabel: "Push", danger: true })) return;
          const out = await api("hosts/" + enc(h.id) + "/actions/sync-env", "POST", {
            recreate_tiscord: Boolean(v.recreate_tiscord),
            password: v.password,
          });
          notice("Queued: " + out.summary);
          await refresh();
        });
      }
    }
    if (isOwner && active?.host !== h.id) fields(fold(host, "Disconnect agent"), { password: "" }, "Revoke access", async v => {
      if (!await confirmDialog("Revoke this host credential?", { title: "Disconnect Agent", confirmLabel: "Revoke", danger: true })) return;
      await api("hosts/" + enc(h.id) + "/remove", "POST", v);
      await refresh();
    });
  }
  const actCard = card("Remote host actions", "Last 40 allowlisted .env sync, service restart, and status actions dispatched to node_agent.py.");
  if (!hostActions.length) {
    actCard.append(el("p", "No remote host actions queued yet."));
  } else {
    makeTable(actCard, ["Time", "Host", "Action", "Summary", "Status", "Result"], hostActions.map(a => [
      new Date(a.created * 1000).toLocaleString(),
      hosts.find(h => h.id === a.host)?.name || a.host.slice(0, 8),
      el("code", a.kind),
      a.summary,
      pill(a.status, a.status === "done" ? "ok" : a.status === "failed" ? "bad" : a.status === "running" ? "info" : "warn"),
      a.result_note || "—",
    ]));
  }
  const history = card("Maintenance history", "Last 30 jobs");
  if (!jobs.length) history.append(el("p", "No maintenance jobs recorded."));
  for (const j of jobs) row(history, hosts.find(h => h.id === j.host)?.name || j.host,
    new Date(j.created * 1000).toLocaleString() + " · " + j.component + " · " + j.target_rev.slice(0, 12), pill(j.status + (j.closed ? " · closed" : "")));
}

// ---------- 9. RECOVERY & BUDGETS ----------
async function recovery(seq) {
  const isOwner = data.me?.role === "owner";
  const canRecord = isOwner || data.me?.role === "operator";
  const [budgetsRes, recRes, hostsRes] = await Promise.all([api("budgets"), api("recovery"), api("hosts")]);
  if (seq !== renderSeq || !session) return;

  const budgetCard = card("Regional traffic budgets (" + budgetsRes.period_month + ")", budgetsRes.note);
  if (!budgetsRes.budgets.length) budgetCard.append(el("p", "No regional media backends configured."));
  for (const b of budgetsRes.budgets) {
    const pct = b.percent_used != null ? b.percent_used : 0;
    const tone = b.monthly_limit_gb > 0 ? (pct >= b.hard_pct ? "bad" : pct >= b.warn_pct ? "warn" : "ok") : "";
    const txt = b.monthly_limit_gb > 0
      ? b.estimated_gb + " / " + b.monthly_limit_gb + " GB (" + b.percent_used + "%)"
      : b.estimated_gb + " GB (unlimited)";
    meter(budgetCard, b.backend + (b.region ? " · " + b.region : ""), txt, b.monthly_limit_gb > 0 ? pct : 0, tone);
    if (isOwner) {
      fields(fold(budgetCard, "Configure budget · " + b.backend), {
        monthly_limit_gb: b.monthly_limit_gb, warn_pct: b.warn_pct, hard_pct: b.hard_pct, auto_block: b.auto_block,
      }, "Save budget", async v => {
        await api("budgets/" + enc(b.backend), "PUT", v);
        await refresh();
        notice("Regional budget saved");
      });
    }
  }

  const recCard = card("Backup & restore confidence", "Track both backups and verified test-host restore drills.");
  const fmtCheck = (label, item) => {
    if (!item) return row(recCard, label, "None recorded yet.", pill("Missing", "warn"));
    row(recCard, label,
      new Date(item.created_at * 1000).toLocaleString() + " · " + item.target_location + " · " + item.duration_secs + "s · files " + (item.verified_files ? "verified" : "unverified") + " · by " + item.recorded_by,
      pill(item.ok ? "Verified" : "Failed", item.ok ? "ok" : "warn"));
  };
  fmtCheck("Latest successful backup", recRes.last_backup);
  fmtCheck("Latest test-host restore drill", recRes.last_restore_test);

  if (canRecord) {
    const hostOpts = [["", "Primary / Unspecified"], ...hostsRes.hosts.map(h => [h.id, h.name + " (" + h.role + ")"])];
    fields(fold(recCard, "Record backup or restore drill"), {
      kind: ["restore_test", [["restore_test", "Restore test on test host"], ["backup", "Backup"]]],
      host_id: ["", hostOpts, "Host"], target_location: "", duration_secs: 0, verified_files: true, ok: true, notes: "",
    }, "Save check", async v => {
      await api("recovery", "POST", { ...v, host_id: v.host_id || null });
      await refresh();
      notice("Recovery check recorded");
    });
  }

  if (recRes.checks.length) {
    const hist = card("Recovery check history", "Last 30 recorded backups and restore drills.");
    for (const c of recRes.checks) {
      row(hist, titleCase(c.kind) + " · " + c.target_location,
        new Date(c.created_at * 1000).toLocaleString() + " · " + c.duration_secs + "s · " + c.recorded_by + (c.notes ? " — " + c.notes : ""),
        pill(c.ok ? (c.verified_files ? "OK + Files" : "OK") : "Failed", c.ok ? "ok" : "warn"));
    }
  }
}

// ---------- 10. ACCESS & 2FA ----------
async function access() {
  const twofaCard = card("Two-factor authentication (TOTP)", "Protect your panel sign-in with an authenticator app.");
  const status = await api("2fa");
  if (!twofaCard.isConnected) return;
  row(twofaCard, "Status", status.enabled ? "Authenticator code required on every password sign-in." : "Not enabled for this account.",
    pill(status.enabled ? "Enabled" : "Off", status.enabled ? "ok" : "warn"));
  if (!status.enabled) {
    const setupArea = el("div");
    action(twofaCard, "Set up authenticator (TOTP)", async () => {
      const secret = await api("2fa/setup", "POST", {});
      if (!twofaCard.isConnected) return;
      setupArea.replaceChildren();
      const box = el("div", null, "preview");
      box.append(
        el("strong", "Add this key to your authenticator app, then verify a 6-digit code below."),
        el("pre", "Secret       " + secret.secret_base32 + "\notpauth URI  " + secret.otpauth_uri),
      );
      fields(box, { code: "", password: "" }, "Verify & enable 2FA", async v => {
        await api("2fa/enable", "POST", v);
        await refresh();
        notice("Two-factor authentication enabled");
      });
      setupArea.append(box);
    });
    twofaCard.append(setupArea);
  } else {
    fields(fold(twofaCard, "Disable 2FA"), { code: "", password: "" }, "Disable two-factor authentication", async v => {
      if (!await confirmDialog("Disable 2FA on your panel account?", { title: "Disable 2FA", confirmLabel: "Disable", danger: true })) return;
      await api("2fa/disable", "POST", v);
      await refresh();
      notice("Two-factor authentication disabled");
    });
  }

  const rosterCard = card("Panel administrators", "Roles are independent of Primary Hub permissions.");
  const roster = await api("members");
  if (!rosterCard.isConnected) return;
  if (roster.owner) {
    row(rosterCard, roster.owner.username, "Installation owner · Full access", pill(roster.owner.totp_enabled ? "Owner · 2FA" : "Owner", "ok"));
  }
  const hostMap = new Map(roster.hosts.map(([id, name]) => [id, name]));
  const isOwner = data.me?.role === "owner";
  for (const m of roster.members) {
    const scope = m.role === "operator" ? (m.allowed_hosts.length ? " · Hosts: " + m.allowed_hosts.map(id => hostMap.get(id) || id.slice(0, 8)).join(", ") : " · All hosts") : "";
    const detail = titleCase(m.role) + scope + " · Granted by " + m.granted_by;
    if (isOwner) {
      const box = fold(rosterCard, m.username + " · " + titleCase(m.role) + (m.totp_enabled ? " · 2FA" : ""));
      box.append(el("p", detail));
      fields(box, { reason: "", password: "" }, "Revoke panel access", async v => {
        if (!await confirmDialog("Revoke panel access for " + m.username + "?", { title: "Revoke Panel Access", confirmLabel: "Revoke", danger: true })) return;
        await api("members/" + enc(m.user_id) + "/revoke", "POST", v);
        await refresh();
        notice("Panel access revoked");
      });
      if (m.totp_enabled) {
        fields(fold(box, "Reset member 2FA"), { reason: "", password: "" }, "Reset 2FA", async v => {
          if (!await confirmDialog("Reset 2FA for " + m.username + "?", { title: "Reset 2FA", confirmLabel: "Reset", danger: true })) return;
          await api("members/" + enc(m.user_id) + "/reset-2fa", "POST", v);
          await refresh();
          notice("Member 2FA reset");
        });
      }
    } else {
      row(rosterCard, m.username, detail, pill(m.totp_enabled ? "2FA" : titleCase(m.role)));
    }
  }
  if (isOwner) {
    const grantBox = fold(rosterCard, "Grant or update panel administrator");
    const bar = el("form", null, "toolbar");
    const search = el("input");
    search.placeholder = "Filter user by username";
    const findBtn = el("button", "Find users", "secondary");
    const hostForm = el("div");
    const loadUsers = async (q = "") => {
      const { users } = await api("users/quota?q=" + enc(q));
      if (!grantBox.isConnected) return;
      hostForm.replaceChildren();
      const choicesList = users.filter(u => u.id !== roster.owner?.user_id).map(u => [u.id, u.username + " · " + u.id.slice(0, 8)]);
      if (!choicesList.length) { hostForm.append(el("p", "No eligible non-bot accounts found.")); return; }
      const roleChoices = [["policy_admin", "Policy admin"], ["operator", "Operator"], ["auditor", "Auditor"]];
      const hostChoices = roster.hosts.map(([id, name, role]) => [id, name + " (" + role + ")"]);
      fields(hostForm, {
        user_id: [choicesList[0][0], choicesList, "Account"],
        role: ["auditor", roleChoices, "Panel role"],
        ...(hostChoices.length ? { allowed_hosts: [[], hostChoices, "Allowed hosts (Operator only; empty = all)"] } : {}),
        reason: "", password: "",
      }, "Save panel role", async v => {
        if (!await confirmDialog("Grant " + v.role + " access to this account?", { title: "Grant Panel Role", confirmLabel: "Grant", danger: false })) return;
        await api("members", "POST", { ...v, allowed_hosts: v.allowed_hosts || [] });
        await refresh();
        notice("Panel administrator saved");
      });
    };
    bar.onsubmit = e => { e.preventDefault(); run(() => loadUsers(search.value)); };
    grantBox.ontoggle = () => { if (grantBox.open && !hostForm.childElementCount) run(() => loadUsers("")); };
    bar.append(search, findBtn);
    grantBox.append(bar, hostForm);
  }
}

// ---------- 11. ACTIVITY & AUDIT ----------
async function historyList(limit = 50) {
  if (limit === 50) {
    const sessCard = card("Active panel sessions", "In-memory sessions expire after 30 minutes or on API restart.");
    const { sessions } = await api("sessions");
    if (!sessCard.isConnected) return;
    for (const s of sessions) {
      row(sessCard, (s.username ? s.username + " · " : "") + "Session " + s.id,
        "Started " + new Date(s.created * 1000).toLocaleString() + " · Expires " + new Date(s.expires * 1000).toLocaleString(),
        pill(s.current ? "Current" : "Active", s.current ? "ok" : ""));
    }
    if (sessions.some(s => !s.current)) {
      action(sessCard, "Sign out other sessions", async () => {
        const res = await api("sessions", "DELETE");
        await refresh();
        notice("Signed out " + res.revoked + " other session(s)");
      }, true);
    }
    const countBadge = pill("0 events", "info");
    let currentEvents = [];
    const expJsonBtn = el("button", "Export JSON", "secondary btn-sm");
    expJsonBtn.type = "button";
    expJsonBtn.onclick = () => {
      const payload = currentEvents.map(([at, actor, act, target, details]) => ({
        timestamp: new Date(at * 1000).toISOString(),
        unix: at,
        actor,
        action: act,
        target,
        details: (() => { try { return JSON.parse(details); } catch { return details; } })(),
      }));
      downloadBlob("tiscord-audit-" + new Date().toISOString().slice(0, 10) + ".json", JSON.stringify(payload, null, 2), "application/json");
    };
    const expCsvBtn = el("button", "Export CSV", "secondary btn-sm");
    expCsvBtn.type = "button";
    expCsvBtn.onclick = () => {
      const header = ["timestamp", "actor", "action", "target", "details"].join(",");
      const body = currentEvents.map(([at, actor, act, target, details]) => [
        new Date(at * 1000).toISOString(), actor, act, target, details,
      ].map(csvCell).join(","));
      downloadBlob("tiscord-audit-" + new Date().toISOString().slice(0, 10) + ".csv", [header, ...body].join("\n"), "text/csv;charset=utf-8");
    };
    const list = card("Activity & audit log", "Exports contain the current results and may include sensitive audit data.", [countBadge, expJsonBtn, expCsvBtn]);
    const bar = el("form", null, "toolbar");
    const qInput = el("input");
    qInput.placeholder = "Search actor, action, target, or details";
    const actionSel = el("select");
    actionSel.add(new Option("All actions", ""));
    const btn = el("button", "Search");
    const rowsBox = el("div");
    const renderEvents = events => {
      currentEvents = events;
      countBadge.textContent = events.length + " events";
      rowsBox.replaceChildren();
      if (!events.length) { rowsBox.append(el("p", "No matching events.")); return; }
      for (const [at, actor, act, target, details] of events) {
        const item = el("details");
        const formatted = formatDetails(details);
        const evHead = el("div", null, "event-head");
        evHead.append(el("small", "Event payload"));
        const cpBtn = el("button", "Copy JSON", "secondary btn-sm");
        cpBtn.type = "button";
        cpBtn.onclick = () => {
          void navigator.clipboard?.writeText(formatted).then(() => notice("Event JSON copied")).catch(() => notice("Could not copy", true));
        };
        evHead.append(cpBtn);
        item.append(el("summary", act + " · " + target), evHead, el("pre", formatted));
        row(rowsBox, actor, new Date(at * 1000).toLocaleString(), item);
      }
    };
    const loadEvents = async () => {
      const res = await api("events?q=" + enc(qInput.value) + "&action=" + enc(actionSel.value));
      if (!list.isConnected) return;
      const cur = actionSel.value;
      if (actionSel.options.length <= 1) {
        for (const act of res.actions) actionSel.add(new Option(act, act));
        actionSel.value = cur;
      }
      renderEvents(res.events);
    };
    bar.onsubmit = e => { e.preventDefault(); run(loadEvents); };
    actionSel.onchange = () => run(loadEvents);
    bar.append(qInput, actionSel, btn);
    list.append(bar, rowsBox);
    await loadEvents();
    return;
  }
  const list = card("Recent changes", data.events.length ? "Select an event to inspect details." : "No changes recorded yet.");
  for (const [at, actor, act, target, details] of data.events.slice(0, limit)) {
    const item = el("details");
    item.append(el("summary", act), el("small", target), el("pre", formatDetails(details)));
    row(list, actor, new Date(at * 1000).toLocaleString(), item);
  }
}

// ---------- ROUTER ----------
async function render() {
  if (!data) return;
  cancelConfirmation?.();
  const seq = ++renderSeq;
  const current = nav.find(a => a.hash === location.hash) || nav[0];
  for (const a of nav) {
    if (a === current) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  }
  $("#title").textContent = current.textContent.trim();
  content.replaceChildren();
  const views = {
    overview: () => overview(seq),
    config: () => configView(seq),
    music: () => music(seq),
    policy,
    hub,
    roles,
    nodes,
    updates,
    recovery: () => recovery(seq),
    access,
    history: () => historyList(50),
  };
  try {
    await views[current.hash.slice(1)]();
  } catch (e) {
    if (seq === renderSeq && session) notice(e.message, true);
  }
}

window.addEventListener("hashchange", () => { void render(); });
window.addEventListener("pagehide", reset);
