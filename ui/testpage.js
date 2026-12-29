// 第四阶段 · 独立测试页（只读）。通过回环地址的只读结果流接收当前任务的结果，
// 页面不发送任何命令；重新读取只是再次拉取同一任务的数据。
const $ = (s) => document.querySelector(s);
const esc = (value) =>
  String(value ?? "").replace(
    /[&<>"']/g,
    (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[ch],
  );
const caseId = (location.pathname.split("/")[2] || "").trim();
const key = new URLSearchParams(location.search).get("key") || "";
let data = null;
let socket = null;
let retry = null;
let modQuery = "";
let onlyChanges = false;

function setConn(text, cls) {
  const el = $("#conn");
  if (!el) return;
  el.textContent = text;
  el.className = "conn " + (cls || "");
}
function moduleList(m) {
  const first = Array.isArray(m?.first) ? m.first : [];
  const last = Array.isArray(m?.last) ? m.last : null;
  const f = new Set(first.map((n) => n.toLowerCase()));
  const l = new Set((last || []).map((n) => n.toLowerCase()));
  const names = new Map();
  for (const n of first) names.set(n.toLowerCase(), n);
  for (const n of last || []) if (!names.has(n.toLowerCase())) names.set(n.toLowerCase(), n);
  return [...names.values()].map((name) => {
    const k = name.toLowerCase();
    const a = f.has(k);
    const b = last ? l.has(k) : null;
    const state = b === null ? "缺少最近快照" : a && b ? "仍在" : a ? "不再出现" : "新增";
    return { name, a, b, state, changed: b !== null && a !== b };
  });
}
function renderTests(t) {
  if (!t) return '<p class="muted">尚未生成测试用例。工作台生成后会通过只读结果流推送到本页。</p>';
  const meta =
    `<p class="muted">生成方式 ${esc(t.generator)} · 核对器 ${esc(t.checker === "dll" ? "独立测试程序（TracePiChecks.dll）" : "本地核对器")} · ${esc(t.at)}${t.note ? " · " + esc(t.note) : ""}</p>`;
  if (!t.results?.length) return meta + '<p class="muted">没有可执行的测试用例。</p>';
  const list = `<div class="tests">${t.results
    .map(
      (r) => `<article class="test status-${esc(r.status)}">
      <div class="row"><b>${esc(r.id)} · ${esc(r.title)}</b><span class="badge s-${esc(r.status)}">${esc(r.statusText)}</span><span class="spacer"></span><small class="muted">${esc(r.kindText)}${r.origin ? " · " + esc(r.origin) : ""}</small></div>
      <dl><dt>预期</dt><dd>${esc(r.expected)}</dd><dt>实际</dt><dd>${esc(r.actual)}</dd><dt>证据</dt><dd>${(r.evidence || []).map((e) => "[" + esc(e) + "]").join(" ")}</dd><dt>限制</dt><dd>${esc(r.limitations)}</dd></dl>
    </article>`,
    )
    .join("")}</div>`;
  const invalid = t.invalid?.length
    ? `<div class="invalid"><p><b>无效建议（已单独列出并忽略，不影响其余用例）</b></p><ul>${t.invalid
        .map((i) => `<li>第 ${i.index} 条 · ${esc(i.reason)} <code>${esc(String(i.raw || "").slice(0, 140))}</code></li>`)
        .join("")}</ul></div>`
    : "";
  return meta + list + invalid;
}
function applyFilter() {
  const q = modQuery.trim().toLowerCase();
  document.querySelectorAll("#modules tbody tr").forEach((row) => {
    const name = row.dataset.name || "";
    const diff = row.dataset.diff === "1";
    row.hidden = (!!q && !name.includes(q)) || (onlyChanges && !diff);
  });
}
function render() {
  if (!data) return;
  const c = data.case || {};
  const m = data.modules || { first: [], last: null };
  const labels = data.labels || { first: "第一次", second: "第二次" };
  const mods = moduleList(m);
  const diffs = mods.filter((x) => x.changed).length;
  const observed = c.observedAt ? new Date(c.observedAt).toLocaleString("zh-CN", { hour12: false }) : "—";
  $("#main").innerHTML = `
    <section class="card hero">
      <div class="row"><h1>${esc(c.name || "未知任务")}</h1><span class="spacer"></span><span class="badge">${esc(c.arch || "")}</span></div>
      <p class="muted">任务 ${esc(c.id || "")} · 观测时间 ${esc(observed)} · 映像 ${esc(c.image ?? "—")} 字节 · 最新采样 #${esc(m.samples ?? "—")}</p>
      <p class="muted">只读结果页：显示第三阶段测试判断和第四阶段模块筛选，不会重新启动目标程序。</p>
    </section>
    <section class="card">
      <h2>判断与证据 <span class="count">${esc(data.tests?.total ?? 0)}</span></h2>
      ${renderTests(data.tests)}
    </section>
    <section class="card">
      <div class="row head"><h2>模块搜索与“仅看变化”</h2><span class="count">${mods.length}</span><span class="spacer"></span><small class="muted">${diffs} 项变化（${esc(labels.first)} → ${esc(labels.second)}）</small></div>
      <div class="filter"><input id="modq" type="search" placeholder="搜索模块名" aria-label="搜索模块" value="${esc(modQuery)}" autocomplete="off" spellcheck="false"><label><input id="onlydiff" type="checkbox" ${onlyChanges ? "checked" : ""}> 仅看变化</label></div>
      <div class="scroll"><table id="modules"><thead><tr><th>模块</th><th>${esc(labels.first)}</th><th>${esc(labels.second)}</th><th>变化</th></tr></thead><tbody>
      ${mods
        .map(
          (x) =>
            `<tr data-name="${esc(x.name.toLowerCase())}" data-diff="${x.changed ? "1" : "0"}"><td>${esc(x.name)}</td><td>${x.a ? "✓" : "—"}</td><td>${x.b === null ? "未知" : x.b ? "✓" : "—"}</td><td>${esc(x.state)}</td></tr>`,
        )
        .join("")}
      </tbody></table></div>
    </section>`;
  const input = $("#modq");
  const box = $("#onlydiff");
  if (input) input.oninput = () => ((modQuery = input.value), applyFilter());
  if (box) box.onchange = () => ((onlyChanges = box.checked), applyFilter());
  applyFilter();
}
function connect() {
  clearTimeout(retry);
  try {
    socket?.close();
  } catch {}
  const proto = location.protocol === "https:" ? "wss:" : "ws:";
  const url =
    proto + "//" + location.host + "/ws/test?case=" + encodeURIComponent(caseId) + "&key=" + encodeURIComponent(key);
  setConn("正在连接只读结果流…", "");
  let ws;
  try {
    ws = new WebSocket(url);
  } catch {
    setConn("当前环境不支持 WebSocket，请点击“重新读取”", "bad");
    return;
  }
  socket = ws;
  ws.onopen = () => {
    if (socket === ws) setConn("只读结果流已连接", "ok");
  };
  ws.onmessage = (evt) => {
    if (socket !== ws) return;
    try {
      const msg = JSON.parse(evt.data);
      if (msg.type === "results") {
        data = msg.data;
        render();
      } else if (msg.type === "error") setConn(msg.message || "读取失败", "bad");
    } catch {
      /* Ignore malformed frames; read-only stream. */
    }
  };
  ws.onclose = () => {
    if (socket !== ws) return;
    setConn("结果流已断开，3 秒后重连；也可点击“重新读取”", "bad");
    retry = setTimeout(connect, 3000);
  };
  ws.onerror = () => {
    if (socket === ws) setConn("结果流连接失败", "bad");
  };
}
async function reload() {
  try {
    const r = await fetch("/test-data/" + encodeURIComponent(caseId) + "?key=" + encodeURIComponent(key));
    const body = await r.json();
    if (!r.ok) throw Error(body.error || "读取失败");
    data = body;
    render();
  } catch (err) {
    setConn(err.message || "读取失败，请从工作台重新打开测试页。", "bad");
  }
  connect();
}
$("#reload").onclick = () => void reload();
void reload();
