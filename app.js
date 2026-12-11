const KEY = "sentinelai_state_v1";

const HOME = { aman: "India", priya: "India", rohit: "Germany", neha: "United States", admin: "India", dev_ops: "Japan" };
const DEVICES = {
  aman: ["Windows Chrome", "Android App"],
  priya: ["MacBook Safari", "iPhone App"],
  rohit: ["Linux Firefox", "Windows Chrome"],
  neha: ["MacBook Safari", "iPhone App"],
  admin: ["Windows Chrome"],
  dev_ops: ["Linux Firefox", "MacBook Safari"]
};
const COUNTRIES = ["India", "United States", "Germany", "Japan", "Brazil", "Russia", "China", "Nigeria"];
const ALL_DEVICES = ["Windows Chrome", "MacBook Safari", "Android App", "iPhone App", "Linux Firefox", "Unknown Bot"];
const USERS = Object.keys(HOME);

const $ = (s) => document.querySelector(s);
const $$ = (s) => [...document.querySelectorAll(s)];
const rnd = (a, b) => Math.floor(Math.random() * (b - a + 1)) + a;
const pick = (list) => list[rnd(0, list.length - 1)];
const esc = (t) => String(t).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const clock = (t) => new Date(t).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
const randomIp = () => rnd(11, 220) + "." + rnd(0, 255) + "." + rnd(0, 255) + "." + rnd(1, 254);

let state = load();
let lastReport = "";

function load() {
  try {
    const raw = localStorage.getItem(KEY);
    if (raw) return JSON.parse(raw);
  } catch (e) {}
  return { events: [], alerts: [], reports: [], blocked: [] };
}

function save() {
  try {
    localStorage.setItem(KEY, JSON.stringify(state));
  } catch (e) {
    toast("Browser storage is full or blocked");
  }
}

function levelOf(score) {
  if (score >= 85) return "critical";
  if (score >= 70) return "high";
  if (score >= 40) return "medium";
  return "low";
}

function attackType(reasons) {
  const text = reasons.join(" ");
  if (text.includes("Rapid") || text.includes("failed")) return "Brute force";
  if (text.includes("Impossible")) return "Account takeover";
  if (text.includes("block list")) return "Known bad IP";
  if (text.includes("new country")) return "Foreign login";
  return "Suspicious login";
}

function analyze(ev) {
  let score = 0;
  const reasons = [];
  const known = DEVICES[ev.user] || [];

  if (ev.hour < 6 || ev.hour >= 23) {
    score += 22;
    reasons.push("Login at an unusual hour (" + ev.hour + ":00)");
  }
  if (HOME[ev.user] && ev.country !== HOME[ev.user]) {
    score += 25;
    reasons.push("Login from a new country (" + ev.country + ")");
  }
  if (!known.includes(ev.device)) {
    score += 15;
    reasons.push("Device not seen before (" + ev.device + ")");
  }
  if (ev.failed >= 3) {
    score += Math.min(20 + (ev.failed - 3) * 5, 40);
    reasons.push(ev.failed + " failed attempts before this login");
  }
  if (state.blocked.includes(ev.ip)) {
    score += 40;
    reasons.push("IP address is on the block list");
  }

  const lastHour = state.events.filter((e) => ev.time - e.time < 3600000 && ev.time >= e.time);
  if (lastHour.some((e) => e.user === ev.user && e.country !== ev.country)) {
    score += 30;
    reasons.push("Impossible travel between countries");
  }
  const burst = state.events.filter((e) => e.ip === ev.ip && ev.time - e.time < 120000 && ev.time >= e.time).length;
  if (burst >= 4) {
    score += 25;
    reasons.push("Rapid repeated attempts from one IP");
  }

  score = Math.min(score, 100);
  return { score, reasons, level: levelOf(score) };
}

function addEvent(ev) {
  const r = analyze(ev);
  ev.score = r.score;
  ev.level = r.level;
  ev.reasons = r.reasons;
  ev.id = Date.now() + "" + rnd(100, 999);
  state.events.unshift(ev);
  state.events = state.events.slice(0, 300);

  if (r.score >= 40) {
    state.alerts.unshift({
      id: ev.id,
      time: ev.time,
      user: ev.user,
      ip: ev.ip,
      country: ev.country,
      type: attackType(r.reasons),
      reasons: r.reasons,
      score: r.score,
      level: r.level,
      status: "open"
    });
    state.alerts = state.alerts.slice(0, 200);
  }
}

function normalEvent(time) {
  const user = pick(USERS);
  const odd = Math.random() < 0.12;
  return {
    time: time || Date.now(),
    user,
    ip: randomIp(),
    country: odd ? pick(COUNTRIES) : HOME[user],
    device: odd ? pick(ALL_DEVICES) : pick(DEVICES[user]),
    hour: odd ? rnd(0, 5) : rnd(8, 20),
    failed: odd ? rnd(1, 4) : rnd(0, 1)
  };
}

function runNormal() {
  const now = Date.now();
  for (let i = 6; i > 0; i--) addEvent(normalEvent(now - i * 3000));
  save();
  renderAll();
  toast("Added 6 logins");
}

function runAttack() {
  const victim = pick(USERS);
  const ip = randomIp();
  const country = pick(COUNTRIES.filter((c) => c !== HOME[victim]));
  const now = Date.now();
  for (let i = 8; i > 0; i--) {
    addEvent({
      time: now - i * 4000,
      user: victim,
      ip,
      country,
      device: i % 2 ? "Unknown Bot" : "Linux Firefox",
      hour: rnd(1, 4),
      failed: rnd(3, 9)
    });
  }
  save();
  renderAll();
  toast("Attack drill on account: " + victim);
}

function setView(name) {
  $$(".view").forEach((v) => v.classList.toggle("active", v.id === "view-" + name));
  $$(".nav").forEach((n) => n.classList.toggle("active", n.dataset.view === name));
  const titles = { dash: "Security dashboard", alerts: "Alerts", analyze: "Login checker", reports: "Reports" };
  $("#title").textContent = titles[name];
  if (name === "dash") drawChart();
}

function renderStats() {
  const open = state.alerts.filter((a) => a.status === "open");
  const last = state.events.slice(0, 30);
  const avg = last.length ? Math.round(last.reduce((s, e) => s + e.score, 0) / last.length) : 0;
  $("#sEvents").textContent = state.events.length;
  $("#sAlerts").textContent = open.length;
  $("#sRisk").textContent = avg;
  $("#sBlocked").textContent = state.blocked.length;

  const lv = avg >= 60 ? "high" : avg >= 35 ? "medium" : "low";
  const pill = $("#level");
  pill.className = "pill " + lv;
  pill.textContent = lv === "low" ? "Low" : lv === "medium" ? "Elevated" : "High";
}

function renderFeed() {
  const box = $("#feed");
  if (!state.events.length) {
    box.innerHTML = '<p class="empty">No logins yet. Use Add normal logins to start.</p>';
    return;
  }
  box.innerHTML = state.events.slice(0, 25).map((e) =>
    '<div class="row"><span class="dot ' + e.level + '"></span><b>' + esc(e.user) + "</b> from " + esc(e.country) +
    "<small>" + esc(e.ip) + " at " + clock(e.time) + '</small><span class="score">' + e.score + "</span></div>"
  ).join("");
}

function renderTypes() {
  const counts = {};
  state.alerts.forEach((a) => { counts[a.type] = (counts[a.type] || 0) + 1; });
  const list = Object.entries(counts).sort((a, b) => b[1] - a[1]);
  const max = list.length ? list[0][1] : 1;
  $("#types").innerHTML = list.length
    ? list.map(([name, n]) => '<div class="bar">' + esc(name) + " (" + n + ')<div><b style="width:' + (n / max) * 100 + '%"></b></div></div>').join("")
    : '<p class="empty">No attacks detected.</p>';
}

function renderUsers() {
  const totals = {};
  state.alerts.forEach((a) => { totals[a.user] = (totals[a.user] || 0) + a.score; });
  const list = Object.entries(totals).sort((a, b) => b[1] - a[1]).slice(0, 5);
  const max = list.length ? list[0][1] : 1;
  $("#users").innerHTML = list.length
    ? list.map(([name, n]) => '<div class="bar">' + esc(name) + '<div><b style="width:' + (n / max) * 100 + '%"></b></div></div>').join("")
    : '<p class="empty">Nothing risky so far.</p>';
}

function renderAlerts() {
  const f = $("#filter").value;
  const rows = state.alerts.filter((a) => f === "all" || a.level === f);
  $("#alertRows").innerHTML = rows.length
    ? rows.map((a) =>
      "<tr><td>" + clock(a.time) + "</td><td>" + esc(a.user) + "</td><td>" + esc(a.ip) + "</td><td>" + esc(a.country) +
      "</td><td>" + esc(a.type) + '</td><td><span class="pill ' + a.level + '">' + a.score + "</span></td><td>" + a.status + "</td><td>" +
      (a.status === "open"
        ? '<button class="btn small" data-act="resolve" data-id="' + a.id + '">Resolve</button> <button class="btn small" data-act="block" data-id="' + a.id + '">Block IP</button>'
        : "") + "</td></tr>"
    ).join("")
    : '<tr><td colspan="8" class="empty">No alerts match this filter.</td></tr>';
}

function renderSaved() {
  $("#saved").innerHTML = state.reports.length
    ? state.reports.map((r) =>
      '<div class="row"><b>' + esc(r.name) + '</b><small></small><button class="btn small" data-rep="open" data-id="' + r.id +
      '">Open</button><button class="btn small" data-rep="del" data-id="' + r.id + '">Delete</button></div>'
    ).join("")
    : '<p class="empty">No saved reports yet.</p>';
}

function drawChart() {
  const c = $("#chart");
  const ratio = window.devicePixelRatio || 1;
  const w = c.clientWidth;
  const h = 220;
  if (!w) return;
  c.width = w * ratio;
  c.height = h * ratio;
  const g = c.getContext("2d");
  g.scale(ratio, ratio);
  g.clearRect(0, 0, w, h);
  g.font = "11px sans-serif";
  g.lineWidth = 1;

  for (let i = 0; i <= 4; i++) {
    const y = 10 + (i * (h - 30)) / 4;
    g.strokeStyle = "#e3e8ee";
    g.beginPath();
    g.moveTo(30, y);
    g.lineTo(w, y);
    g.stroke();
    g.fillStyle = "#627084";
    g.fillText(100 - i * 25, 2, y + 4);
  }

  const pts = state.events.slice(0, 30).reverse();
  if (pts.length < 2) {
    g.fillText("Waiting for more logins...", w / 2 - 60, h / 2);
    return;
  }

  const step = (w - 44) / (pts.length - 1);
  const yOf = (s) => 10 + ((100 - s) * (h - 30)) / 100;

  g.beginPath();
  pts.forEach((p, i) => {
    const x = 32 + i * step;
    i ? g.lineTo(x, yOf(p.score)) : g.moveTo(x, yOf(p.score));
  });
  g.strokeStyle = "#14213d";
  g.lineWidth = 2;
  g.stroke();

  g.lineTo(32 + (pts.length - 1) * step, h - 20);
  g.lineTo(32, h - 20);
  g.closePath();
  g.fillStyle = "rgba(20, 33, 61, 0.08)";
  g.fill();

  pts.forEach((p, i) => {
    if (p.score >= 40) {
      g.beginPath();
      g.arc(32 + i * step, yOf(p.score), 4, 0, Math.PI * 2);
      g.fillStyle = p.score >= 70 ? "#e4572e" : "#f2a900";
      g.fill();
    }
  });
}

function renderAll() {
  renderStats();
  renderFeed();
  renderTypes();
  renderUsers();
  renderAlerts();
  renderSaved();
  drawChart();
}

function buildReport() {
  const ev = state.events;
  const al = state.alerts;
  const count = (l) => al.filter((a) => a.level === l).length;
  const open = al.filter((a) => a.status === "open").length;
  const tally = (key) => {
    const t = {};
    al.forEach((a) => { t[a[key]] = (t[a[key]] || 0) + 1; });
    return Object.entries(t).sort((a, b) => b[1] - a[1]).slice(0, 3).map(([k, v]) => "  " + k + ": " + v).join("\n") || "  none";
  };

  const tips = [];
  if (al.some((a) => a.type === "Brute force")) tips.push("Turn on rate limiting and lock accounts after repeated failed logins.");
  if (al.some((a) => a.type === "Account takeover")) tips.push("Force a password reset and ask for multi-factor login on affected accounts.");
  if (al.some((a) => a.type === "Foreign login")) tips.push("Consider country based login rules for accounts that never travel.");
  if (open) tips.push("Review the " + open + " open alert(s) and block or resolve each one.");
  if (!tips.length) tips.push("No action needed right now. Keep monitoring.");

  return [
    "SENTINELAI SECURITY REPORT",
    "Created: " + new Date().toLocaleString(),
    "",
    "SUMMARY",
    "  Logins monitored: " + ev.length,
    "  Alerts raised: " + al.length + " (open: " + open + ")",
    "  Critical: " + count("critical") + "   High: " + count("high") + "   Medium: " + count("medium"),
    "  Blocked IPs: " + state.blocked.length,
    "",
    "MOST COMMON ATTACK TYPES",
    tally("type"),
    "",
    "MOST TARGETED ACCOUNTS",
    tally("user"),
    "",
    "COUNTRIES BEHIND ALERTS",
    tally("country"),
    "",
    "RECOMMENDATIONS",
    tips.map((t) => "  - " + t).join("\n")
  ].join("\n");
}

function showResult() {
  const ev = {
    time: Date.now(),
    user: $("#fUser").value,
    country: $("#fCountry").value,
    device: $("#fDevice").value,
    hour: Math.min(23, Math.max(0, Number($("#fHour").value) || 0)),
    failed: Math.max(0, Number($("#fFailed").value) || 0),
    ip: $("#fIp").value.trim() || "0.0.0.0"
  };
  const r = analyze(ev);
  $("#result").innerHTML =
    '<div class="big">' + r.score + '/100 <span class="pill ' + r.level + '">' + r.level + "</span></div>" +
    (r.reasons.length ? "<ul>" + r.reasons.map((x) => "<li>" + esc(x) + "</li>").join("") + "</ul>" : "<p>This login looks normal for this account.</p>");
}

let toastTimer;
function toast(msg) {
  const t = $("#toast");
  t.textContent = msg;
  t.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove("show"), 2200);
}

function fillSelect(sel, list) {
  $(sel).innerHTML = list.map((x) => "<option>" + x + "</option>").join("");
}

$$(".nav").forEach((b) => b.addEventListener("click", () => setView(b.dataset.view)));
$("#simNormal").addEventListener("click", runNormal);
$("#simAttack").addEventListener("click", runAttack);
$("#filter").addEventListener("change", renderAlerts);
$("#check").addEventListener("click", showResult);

$("#reset").addEventListener("click", () => {
  if (!confirm("Delete all saved logins, alerts and reports?")) return;
  state = { events: [], alerts: [], reports: [], blocked: [] };
  save();
  lastReport = "";
  $("#preview").textContent = "Press Generate report to build a summary from the current data.";
  renderAll();
  toast("All data cleared");
});

$("#alertRows").addEventListener("click", (e) => {
  const btn = e.target.closest("button");
  if (!btn) return;
  const alert = state.alerts.find((a) => a.id === btn.dataset.id);
  if (!alert) return;
  if (btn.dataset.act === "block") {
    if (!state.blocked.includes(alert.ip)) state.blocked.push(alert.ip);
    state.alerts.forEach((a) => { if (a.ip === alert.ip) a.status = "blocked"; });
    toast(alert.ip + " is now blocked");
  } else {
    alert.status = "resolved";
    toast("Alert resolved");
  }
  save();
  renderAll();
});

$("#genReport").addEventListener("click", () => {
  lastReport = buildReport();
  $("#preview").textContent = lastReport;
  state.reports.unshift({ id: String(Date.now()), name: "Report " + new Date().toLocaleString(), text: lastReport });
  state.reports = state.reports.slice(0, 20);
  save();
  renderSaved();
  toast("Report saved");
});

$("#dlReport").addEventListener("click", () => {
  if (!lastReport) return toast("Generate a report first");
  const url = URL.createObjectURL(new Blob([lastReport], { type: "text/plain" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = "sentinelai-report.txt";
  a.click();
  URL.revokeObjectURL(url);
});

$("#printReport").addEventListener("click", () => {
  if (!lastReport) return toast("Generate a report first");
  window.print();
});

$("#saved").addEventListener("click", (e) => {
  const btn = e.target.closest("button");
  if (!btn) return;
  const rep = state.reports.find((r) => r.id === btn.dataset.id);
  if (!rep) return;
  if (btn.dataset.rep === "open") {
    lastReport = rep.text;
    $("#preview").textContent = rep.text;
  } else {
    state.reports = state.reports.filter((r) => r.id !== rep.id);
    save();
    renderSaved();
  }
});

window.addEventListener("resize", drawChart);

fillSelect("#fUser", USERS);
fillSelect("#fCountry", COUNTRIES);
fillSelect("#fDevice", ALL_DEVICES);

if (!state.events.length) {
  const now = Date.now();
  for (let i = 12; i > 0; i--) addEvent(normalEvent(now - i * 60000));
  save();
}

renderAll();

setInterval(() => {
  addEvent(normalEvent());
  save();
  renderAll();
}, 7000);
