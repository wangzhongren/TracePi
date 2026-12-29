// 控制面板页面：左侧菜单选择操作，中间上方是描述、输入框与执行按钮，中间下方是返回结果；
// 最右侧上方是最新收到的消息内容，下方是滚动日志。通过绑定任务与脚本编号的访问凭据读取数据、提交操作，并用 SSE 接收日志。
// 在控制台窗口中作为同源 iframe 加载时隐藏页头页脚，并把标题与运行状态通知给标签页宿主。
const $ = (s) => document.querySelector(s);
const embedded = window.parent !== window;
if (embedded) document.body.classList.add("embedded");
let postedHostState = "";
const esc = (value) =>
  String(value ?? "").replace(
    /[&<>"']/g,
    (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[ch],
  );
const parts = location.pathname.split("/").filter(Boolean);
const caseId = parts[1] || "";
const scriptId = parts[2] || "";
const key = new URLSearchParams(location.search).get("key") || "";
const dataUrl = "/panel-data/" + encodeURIComponent(caseId) + "/" + encodeURIComponent(scriptId) + "?key=" + encodeURIComponent(key);
const eventsUrl = "/panel-events/" + encodeURIComponent(caseId) + "/" + encodeURIComponent(scriptId) + "?key=" + encodeURIComponent(key);
const actionUrl = "/panel-action/" + encodeURIComponent(caseId) + "/" + encodeURIComponent(scriptId) + "?key=" + encodeURIComponent(key);
const iconPlay =
  '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M7 5v14l11-7Z"/></svg>';
let data = null;
let sse = null;
let shellBuilt = false;
let menuSig = "";
let selectedId = "";
const drafts = {};
let pendingAction = "";
let lastRun = null;
let formError = "";
let renderedLogCount = -1;
let renderedTail = null;
let renderedResultHtml = null;
let renderedMessageHtml = null;

function fmtTime(value) {
  if (!value) return "—";
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? "—" : d.toLocaleString("zh-CN", { hour12: false });
}
function seconds(value) {
  const n = Number(value);
  return Number.isFinite(n) ? (n / 1000).toFixed(2) : "—";
}
function pretty(text) {
  try {
    return JSON.stringify(JSON.parse(text), null, 2);
  } catch {
    return String(text ?? "");
  }
}
function buttonsOf() {
  const buttons = data?.script?.panel?.buttons;
  return Array.isArray(buttons) ? buttons : [];
}
function eventsOf() {
  const events = data?.events;
  return Array.isArray(events) ? events : [];
}
function selectedButton() {
  const buttons = buttonsOf();
  return buttons.find((b) => b.id === selectedId) || buttons[0] || null;
}
function inputMax() {
  const n = Number(data?.inputMax);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : 4000;
}
function draftFor(button) {
  if (!button) return "";
  if (Object.prototype.hasOwnProperty.call(drafts, button.id)) return drafts[button.id];
  return button.input?.default || "";
}
function sameEvent(a, b) {
  return !!a && !!b && a.script === b.script && a.type === b.type && a.sample === b.sample && a.at === b.at && a.data === b.data;
}
function findLatestPanelResult(events, fromIndex = 0, action = "") {
  for (let i = events.length - 1; i >= fromIndex; i--) {
    const e = events[i];
    if (e.type !== "send") continue;
    try {
      const obj = JSON.parse(e.data);
      if (!obj || obj.tracePi !== "panel" || typeof obj.action !== "string") continue;
      if (action && obj.action !== action) continue;
      return { obj, at: e.at, sample: e.sample, index: i };
    } catch {}
  }
  return null;
}
function buttonLabel(id) {
  return buttonsOf().find((b) => b.id === id)?.label || id;
}
function setConn(text, cls) {
  const el = $("#conn");
  if (!el) return;
  el.textContent = text;
  el.className = "conn " + (cls || "");
}
function postHostState(title, running, error, fatal) {
  if (!embedded) return;
  const sig = JSON.stringify([title, running, error, fatal]);
  if (sig === postedHostState) return;
  postedHostState = sig;
  try {
    window.parent.postMessage(
      { type: "tracepi-panel-state", caseId, scriptId, title, running, error, fatal },
      location.origin,
    );
  } catch {}
}

function showFatal(message) {
  postHostState("控制面板不可用", false, true, true);
  shellBuilt = false;
  menuSig = "";
  renderedLogCount = -1;
  renderedTail = null;
  renderedResultHtml = null;
  renderedMessageHtml = null;
  const main = $("#main");
  if (main) main.innerHTML = `<section class="card hero"><p class="bad">${esc(message)}</p></section>`;
}

function buildShell(script, panel) {
  renderedResultHtml = null;
  renderedMessageHtml = null;
  const events = eventsOf();
  $("#main").innerHTML = `
    <div class="banner warn" id="panel-banner" hidden></div>
    <div class="layout">
      <aside class="col side">
        <section class="card menu-card">
          <div class="card-head"><h2>菜单</h2><span class="count" id="menu-count">0</span><span class="spacer"></span><small class="muted">选择操作</small></div>
          <div class="menu-list" id="menu-list"></div>
        </section>
        <section class="card script-card">
          <div class="card-head"><h2>脚本</h2><span class="spacer"></span><code>${esc(script.id)}</code></div>
          <div class="script-body">
            <p class="purpose">${esc(script.purpose || "（脚本没有填写用途说明）")}</p>
            <div class="muted">注入时间 ${esc(fmtTime(script.injectedAt))} · 注入 #${esc(script.sample)}${panel.registeredAt ? " · 注册 " + esc(fmtTime(panel.registeredAt)) : ""} · 累计回传 ${events.length} 条</div>
            ${panel.description ? `<div class="muted panel-desc">${esc(panel.description)}</div>` : ""}
            <details><summary>脚本源码 · ${(script.source || "").length} 字符</summary><pre><code>${esc(script.source || "")}</code></pre></details>
          </div>
        </section>
      </aside>
      <section class="col center">
        <section class="card desc-card">
          <div class="card-head"><h2>描述</h2><span class="spacer"></span><span id="desc-badge"></span></div>
          <div class="desc-body">
            <div id="desc-text"></div>
            <div id="desc-input"></div>
            <div class="exec-row">
              <button class="exec-btn primary" id="exec-btn" type="button">${iconPlay}<span>执行</span></button>
              <span class="exec-msg" id="op-msg" role="status"></span>
            </div>
          </div>
        </section>
        <section class="card result-card">
          <div class="card-head"><h2>返回结果</h2><span class="spacer"></span><small class="muted">最近一次执行的操作</small></div>
          <div class="result-body" id="result-body"></div>
        </section>
      </section>
      <section class="col right">
        <section class="card message-card">
          <div class="card-head"><h2>收到的消息内容</h2><span class="spacer"></span><small class="muted" id="message-sub"></small></div>
          <div class="message-body" id="message-body"></div>
        </section>
        <section class="card logs-card">
          <div class="card-head"><h2>滚动日志</h2><span class="count" id="log-count">0</span><span class="spacer"></span><small class="muted">实时回传</small></div>
          <div class="log-list" id="logs"></div>
        </section>
      </section>
    </div>`;
}

function renderMenu() {
  const buttons = buttonsOf();
  const list = $("#menu-list");
  if (!list) return;
  list.innerHTML = buttons.length
    ? buttons
        .map(
          (b) => `<button class="menu-item${b.id === selectedId ? " active" : ""}" type="button" data-menu="${esc(b.id)}" title="${esc(b.description || b.label)}">
        <span class="menu-label">${esc(b.label)}</span>
        <span class="menu-meta"><code>${esc(b.id)}</code>${b.input ? '<span class="tag">需输入</span>' : ""}</span>
      </button>`,
        )
        .join("")
    : '<div class="menu-empty">没有注册操作</div>';
  const count = $("#menu-count");
  if (count) count.textContent = String(buttons.length);
  menuSig = JSON.stringify(buttons);
}
function updateMenuActive() {
  for (const item of document.querySelectorAll("#menu-list .menu-item"))
    item.classList.toggle("active", item.dataset.menu === selectedId);
}

function updateInputCount() {
  const btn = selectedButton();
  const el = $("#action-input");
  const out = $("#input-count");
  if (!btn?.input || !el || !out) return;
  out.textContent = el.value.length + " / " + inputMax();
}

function renderDesc() {
  const btn = selectedButton();
  const panel = data.script.panel;
  const descText = $("#desc-text");
  const inputWrap = $("#desc-input");
  const badge = $("#desc-badge");
  if (!descText || !inputWrap || !badge) return;
  if (!btn) {
    badge.innerHTML = "";
    descText.innerHTML = '<p class="desc-empty">左侧没有可执行的菜单操作。</p>';
    inputWrap.innerHTML = "";
    syncExecute();
    updateOpMsg();
    return;
  }
  badge.innerHTML = `<code>${esc(btn.id)}</code>`;
  descText.innerHTML = `<h3 class="desc-title">${esc(btn.label)}</h3><p class="desc-text">${esc(btn.description || panel.description || "执行此操作并在下方查看返回结果。")}</p>`;
  const inp = btn.input;
  if (inp) {
    const value = draftFor(btn);
    const control = inp.multiline
      ? `<textarea id="action-input" class="input-control" rows="5" maxlength="${inputMax()}" placeholder="${esc(inp.placeholder || "")}" spellcheck="false">${esc(value)}</textarea>`
      : `<input id="action-input" class="input-control" type="text" maxlength="${inputMax()}" placeholder="${esc(inp.placeholder || "")}" value="${esc(value)}" autocomplete="off" spellcheck="false">`;
    inputWrap.innerHTML = `<div class="field">
        <label class="field-label" for="action-input"><span>${esc(inp.label || "输入内容")}${inp.required !== false ? '<span class="req" title="必填">*</span>' : '<span class="optional">可选</span>'}</span><span class="field-count" id="input-count"></span></label>
        ${control}
        <div class="field-hint">${inp.multiline ? "支持多行输入，按 Ctrl+Enter 执行" : "按 Enter 执行"}</div>
      </div>`;
    const el = $("#action-input");
    el.addEventListener("input", () => {
      drafts[btn.id] = el.value;
      if (formError) formError = "";
      updateInputCount();
      syncExecute();
      updateOpMsg();
    });
    el.addEventListener("keydown", (e) => {
      if (e.isComposing || e.keyCode === 229) return;
      if (e.key === "Enter" && (!inp.multiline || e.ctrlKey || e.metaKey)) {
        e.preventDefault();
        void executeSelected();
      }
    });
    updateInputCount();
  } else inputWrap.innerHTML = "";
  syncExecute();
  updateOpMsg();
}

function syncExecute() {
  const btn = selectedButton();
  const el = $("#exec-btn");
  if (!el) return;
  const busy = !!pendingAction;
  let reason = "";
  if (!btn) reason = "没有可执行的操作";
  else if (!data?.live) reason = "脚本未运行，无法执行操作";
  else if (busy && pendingAction !== btn.id) reason = "正在执行其他操作…";
  else if (busy) reason = "正在执行…";
  else if (btn.input && btn.input.required !== false && !draftFor(btn).trim())
    reason = "请先填写「" + (btn.input.label || "输入内容") + "」";
  el.disabled = !!reason;
  el.title = reason || "在目标进程中执行此操作";
  el.classList.toggle("busy", busy && pendingAction === btn?.id);
  const label = el.querySelector("span");
  if (label) label.textContent = busy && pendingAction === btn?.id ? "执行中…" : "执行";
}

function updateOpMsg() {
  const el = $("#op-msg");
  if (!el) return;
  const btn = selectedButton();
  let text = "";
  let cls = "";
  if (formError) {
    text = formError;
    cls = "err";
  } else if (pendingAction && btn && pendingAction === btn.id) text = "正在执行操作…";
  else if (pendingAction) text = "正在执行其他操作…";
  else if (!data?.live) text = "脚本未运行，只能查看历史记录";
  else if (lastRun && lastRun.action === btn?.id && lastRun.phase === "error") {
    text = lastRun.error || "操作失败";
    cls = "err";
  } else if (lastRun && lastRun.action === btn?.id && lastRun.phase === "done") text = "已执行：" + lastRun.label;
  else if (lastRun && lastRun.action === btn?.id && lastRun.phase === "waiting") text = "已下发操作，等待脚本返回…";
  el.textContent = text;
  el.className = "exec-msg " + cls;
}

function renderPanelResult(found, run) {
  const { obj, at, sample } = found;
  const ok = obj.ok !== false;
  const inputText =
    typeof obj.input === "string" ? obj.input : run && run.action === obj.action && typeof run.input === "string" ? run.input : null;
  const body = ok
    ? obj.result === undefined
      ? "（处理函数没有返回数据）"
      : pretty(typeof obj.result === "string" ? obj.result : JSON.stringify(obj.result, null, 2))
    : String(obj.error ?? "操作失败");
  const label = run && run.action === obj.action ? run.label : buttonLabel(obj.action);
  return `<div class="result-head"><b>${esc(label)}</b><code>${esc(obj.action)}</code><span class="badge ${ok ? "ok" : "fail"}">${ok ? "成功" : "失败"}</span><span class="muted">${ok ? "返回结果" : "错误信息"}</span></div>
    ${inputText !== null ? `<div class="result-input"><span class="muted">输入</span><code>${esc(inputText === "" ? "（空）" : inputText)}</code></div>` : ""}
    <pre>${esc(body)}</pre>
    <div class="result-meta">采样 #${esc(sample)} · ${esc(seconds(at))}s</div>`;
}

function currentRunResult() {
  if (!lastRun) return null;
  return findLatestPanelResult(eventsOf(), lastRun.baseline, lastRun.action);
}
function settleRun() {
  if (!lastRun) return;
  if (lastRun.phase === "sending" || lastRun.phase === "error") return;
  if (currentRunResult()) lastRun.phase = "done";
}
function renderResult() {
  const body = $("#result-body");
  if (!body) return;
  let html;
  if (!lastRun) {
    const latest = findLatestPanelResult(eventsOf(), 0, "");
    html = latest
      ? renderPanelResult(latest, null)
      : '<p class="result-empty">在左侧菜单选择操作并点击「执行」，返回结果会显示在这里。</p>';
  } else if (lastRun.phase === "sending") {
    html = `<div class="result-pending"><span class="spinner"></span>正在执行操作「${esc(lastRun.label)}」…</div>`;
  } else if (lastRun.phase === "error") {
    html = `<div class="result-head"><b>${esc(lastRun.label)}</b><code>${esc(lastRun.action)}</code><span class="badge fail">失败</span></div><pre class="result-error">${esc(lastRun.error || "操作失败")}</pre>`;
  } else {
    const found = currentRunResult();
    html = found
      ? renderPanelResult(found, lastRun)
      : `<div class="result-pending"><span class="spinner"></span>已下发操作「${esc(lastRun.label)}」，等待脚本返回结果…</div>`;
  }
  if (html === renderedResultHtml) return;
  renderedResultHtml = html;
  body.innerHTML = html;
}

function renderMessage() {
  const body = $("#message-body");
  const sub = $("#message-sub");
  if (!body) return;
  const events = eventsOf();
  const e = events.at(-1);
  let html;
  if (!e) {
    if (sub) sub.textContent = "";
    html = '<p class="message-empty">尚未收到脚本消息。脚本通过 send() 回传的内容会显示在这里。</p>';
  } else {
    if (sub) sub.textContent = "最新 1 条";
    html = `<div class="message-meta"><span class="badge ${e.type === "error" ? "fail" : ""}">${e.type === "error" ? "错误" : "send"}</span><span class="muted">#${esc(e.sample)} · ${esc(seconds(e.at))}s</span></div><pre class="message-content">${esc(pretty(e.data))}</pre>`;
  }
  if (html === renderedMessageHtml) return;
  renderedMessageHtml = html;
  body.innerHTML = html;
}

function logItemHtml(e) {
  return `<div class="log${e.type === "error" ? " err" : ""}"><span class="log-meta">#${esc(e.sample)} · ${esc(seconds(e.at))}s · ${e.type === "error" ? "错误" : "send"}</span><pre>${esc(pretty(e.data))}</pre></div>`;
}
function updateLogs() {
  const list = $("#logs");
  if (!list) return;
  const events = eventsOf();
  const count = $("#log-count");
  if (count) count.textContent = String(events.length);
  if (!events.length) {
    if (renderedLogCount !== 0)
      list.innerHTML = '<div class="log-empty">尚无日志。脚本通过 send() 回传的数据会实时显示在这里。</div>';
    renderedLogCount = 0;
    renderedTail = null;
    return;
  }
  const nearBottom = list.scrollHeight - list.scrollTop - list.clientHeight < 80;
  const tail = events[events.length - 1];
  const contiguous =
    renderedLogCount > 0 && renderedLogCount <= events.length && sameEvent(events[renderedLogCount - 1], renderedTail);
  if (!contiguous) {
    list.innerHTML = "";
    renderedLogCount = 0;
    renderedTail = null;
  } else if (renderedLogCount === events.length) {
    return;
  }
  if (renderedLogCount === 0) {
    const empty = list.querySelector(".log-empty");
    if (empty) empty.remove();
  }
  const html = events.slice(renderedLogCount).map(logItemHtml).join("");
  list.insertAdjacentHTML("beforeend", html);
  renderedLogCount = events.length;
  renderedTail = tail;
  if (nearBottom) list.scrollTop = list.scrollHeight;
}

function updateBanner(script, running) {
  const banner = $("#panel-banner");
  if (!banner) return;
  if (running) {
    banner.hidden = true;
    banner.textContent = "";
    return;
  }
  banner.hidden = false;
  banner.textContent = script.error
    ? "脚本注入或运行失败（" + script.error + "）。当前只能查看脚本与历史消息，无法执行操作。"
    : "脚本当前未运行：只能查看脚本与历史日志，无法执行操作。重新打开 Frida、重新注入并注册控制面板后可继续操作。";
}

function update() {
  if (!data) return;
  const script = data.script;
  const panel = script?.panel;
  if (!script || !panel) {
    showFatal("控制面板不存在或脚本已被移除。");
    return;
  }
  const running = !!data.live;
  document.title = "TracePi · " + (panel.title || "控制面板");
  $("#title").textContent = panel.title || "控制面板";
  const status = $("#status");
  status.textContent = running ? "脚本运行中" : "脚本已停止";
  status.className = "badge " + (running ? "ok" : "");
  postHostState(panel.title || "控制面板", running, !!script.error, false);
  const buttons = buttonsOf();
  if (!shellBuilt) {
    buildShell(script, panel);
    shellBuilt = true;
    selectedId = buttons[0]?.id || "";
    renderMenu();
    renderDesc();
  } else {
    const sig = JSON.stringify(buttons);
    if (sig !== menuSig) {
      if (!buttons.some((b) => b.id === selectedId)) selectedId = buttons[0]?.id || "";
      renderMenu();
      renderDesc();
    }
  }
  updateBanner(script, running);
  settleRun();
  syncExecute();
  renderResult();
  renderMessage();
  updateLogs();
  updateOpMsg();
}

async function refresh() {
  const r = await fetch(dataUrl);
  let result;
  try {
    result = await r.json();
  } catch {
    throw Error("控制面板数据格式错误");
  }
  if (!r.ok) throw Error(result.error || "读取控制面板失败");
  data = result;
  update();
}

async function executeSelected() {
  if (!data || pendingAction) return;
  const btn = selectedButton();
  if (!btn) return;
  if (!data.live) {
    formError = "脚本未运行，无法执行操作。";
    updateOpMsg();
    return;
  }
  const inp = btn.input;
  const value = inp ? draftFor(btn) : undefined;
  if (inp && value.length > inputMax()) {
    formError = "输入内容不能超过 " + inputMax() + " 个字符。";
    updateOpMsg();
    return;
  }
  if (inp && inp.required !== false && !value.trim()) {
    formError = "请输入「" + (inp.label || "输入内容") + "」后再执行。";
    syncExecute();
    updateOpMsg();
    $("#action-input")?.focus();
    return;
  }
  formError = "";
  pendingAction = btn.id;
  lastRun = { action: btn.id, label: btn.label, input: inp ? value : undefined, baseline: eventsOf().length, phase: "sending", error: "" };
  renderResult();
  syncExecute();
  updateOpMsg();
  try {
    const payload = { action: btn.id };
    if (inp) payload.input = value;
    const r = await fetch(actionUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    let result = null;
    try {
      result = await r.json();
    } catch {}
    if (!r.ok) throw Error(result?.error || "操作失败");
    lastRun.phase = "waiting";
  } catch (err) {
    lastRun.phase = "error";
    lastRun.error = err?.message || "操作失败";
  } finally {
    pendingAction = "";
  }
  try {
    await refresh();
  } catch {
    update();
  }
}

document.addEventListener("click", (e) => {
  const menu = e.target.closest("#menu-list .menu-item[data-menu]");
  if (menu && data) {
    const id = menu.dataset.menu;
    if (id === selectedId) return;
    selectedId = id;
    formError = "";
    updateMenuActive();
    renderDesc();
    renderResult();
    return;
  }
  if (e.target.closest("#exec-btn")) void executeSelected();
});

function connect() {
  try {
    sse?.close();
  } catch {}
  const es = new EventSource(eventsUrl);
  sse = es;
  es.onopen = () => {
    setConn("实时日志已连接", "ok");
    refresh().catch(() => {});
  };
  es.onerror = () => setConn("实时连接中断，正在重连…", "bad");
  es.onmessage = (ev) => {
    if (sse !== es) return;
    let payload;
    try {
      payload = JSON.parse(ev.data);
    } catch {
      return;
    }
    if (!payload || payload.id !== caseId || payload.script?.id !== scriptId) return;
    data = payload;
    update();
  };
}

async function boot() {
  if (!/^[0-9a-f-]{36}$/.test(caseId) || !/^p[0-9]{1,6}$/.test(scriptId) || !key) {
    showFatal("控制面板地址无效或不完整，请从工作台重新打开。");
    setConn("地址无效", "bad");
    return;
  }
  try {
    await refresh();
    connect();
  } catch (err) {
    showFatal(err.message || "读取控制面板失败");
    setConn("读取失败", "bad");
  }
}
void boot();
