// 注入器控制面板页面：独立的控制面板页，通过任务+脚本访问凭据读取面板元数据，并直连本机 TracePiHooks.dll 的 WebSocket 执行动作与接收事件。
// 左侧菜单选择操作，中间上方是描述、输入框与执行按钮，中间下方是返回结果；最右侧上方是最新收到的消息内容，下方是滚动日志。
// 在控制台窗口中作为同源 iframe 加载时隐藏页头页脚，并把标题与运行状态通知给标签页宿主。页面会轮询任务状态，注入器启动或重连后自动连接。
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
const dataUrl = "/injector-panel-data/" + encodeURIComponent(caseId) + "/" + encodeURIComponent(scriptId) + "?key=" + encodeURIComponent(key);
const iconPlay =
  '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M7 5v14l11-7Z"/></svg>';
const INJ_STATUS_TEXT = { starting: "注入中", running: "注入运行中", stopping: "停止中", stopped: "已停止", failed: "注入失败", exited: "目标已退出" };
const MAX_EVENTS = 5000;

let data = null;
let shellBuilt = false;
let menuSig = "";
let selectedId = "";
const drafts = {};
let pendingAction = "";
let lastRun = null;
let formError = "";
let renderedLogCount = -1;
let renderedTail = null;
let renderedFirstSeq = null;
let renderedResultHtml = null;
let renderedMessageHtml = null;

let sock = null;
let sockPort = 0;
let sockWantPort = 0;
let sockState = "idle";
let sockError = "";
let reconnectTimer = null;
let dataTimer = null;
let actionTimer = null;
let reqId = 0;
const pending = new Map();
let actions = [];
let events = [];
let replies = {};
let hello = null;
let helloPid = null;

function fmtTime(value) {
  if (!value) return "—";
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? "—" : d.toLocaleString("zh-CN", { hour12: false });
}
function clockTime(value) {
  const t = Number(value);
  if (!Number.isFinite(t) || t <= 0) return "—";
  const d = new Date(t);
  return Number.isNaN(d.getTime()) ? "—" : d.toLocaleTimeString("zh-CN", { hour12: false });
}
function prettyValue(value) {
  if (typeof value === "string") {
    try {
      return JSON.stringify(JSON.parse(value), null, 2);
    } catch {
      return value;
    }
  }
  if (value === undefined) return "";
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value ?? "");
  }
}
function panel() {
  const p = data?.script?.panel;
  return p && typeof p === "object" ? p : null;
}
function rawButtons() {
  const buttons = panel()?.buttons;
  return Array.isArray(buttons) ? buttons : [];
}
function findAction(btn) {
  const prefix = scriptId + "_";
  return (
    actions.find((a) => a && a.id === prefix + btn.id) ||
    actions.find((a) => a && typeof a.id === "string" && a.id.startsWith(prefix) && a.id.slice(prefix.length) === btn.id) ||
    actions.find((a) => a && a.label && btn.label && a.label === btn.label) ||
    actions.find((a) => a && typeof a.id === "string" && a.id.endsWith("_" + btn.id)) ||
    null
  );
}
function buttonsOf() {
  return rawButtons().map((b) => {
    const act = findAction(b);
    return { ...b, actionId: act?.id || "", available: !hello || !!act };
  });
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
function buttonLabel(id) {
  return rawButtons().find((b) => b.id === id)?.label || id;
}
function lastSeq() {
  return events.length ? events[events.length - 1].seq ?? 0 : 0;
}
function eventDataObj(value) {
  if (typeof value === "string") {
    try {
      return JSON.parse(value);
    } catch {
      return null;
    }
  }
  return value && typeof value === "object" ? value : null;
}
function panelEnvelope(value) {
  const obj = eventDataObj(value);
  return obj && obj.tracePi === "panel" && typeof obj.action === "string" ? obj : null;
}
function eventError(e) {
  const obj = panelEnvelope(e?.data);
  if (obj) return obj.ok === false;
  return e?.phase === "error";
}
function eventTag(e) {
  if (e.hook) return e.hook + (e.phase ? " · " + e.phase : "");
  if (e.phase === "message") return "send";
  return e.phase || "事件";
}
function messageTag(e) {
  if (eventError(e)) return "错误";
  if (e.hook) return e.phase || "hook";
  return e.phase === "message" ? "send" : e.phase || "事件";
}
function findResult(action, baselineSeq = 0) {
  for (let i = events.length - 1; i >= 0; i--) {
    const e = events[i];
    if (baselineSeq && (e.seq ?? 0) <= baselineSeq) continue;
    const obj = panelEnvelope(e.data);
    if (!obj) continue;
    if (action && obj.action !== action) continue;
    return { env: obj, seq: e.seq, time: e.time };
  }
  if (action) {
    const reply = replies[action];
    if (reply) return { env: reply, seq: null, time: reply.at };
  }
  return null;
}
function wsReady() {
  return sockState === "open" && !!sock && sock.readyState === WebSocket.OPEN;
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
    window.parent.postMessage({ type: "tracepi-panel-state", caseId, scriptId, title, running, error, fatal }, location.origin);
  } catch {}
}

function showFatal(message) {
  postHostState("控制面板不可用", false, true, true);
  shellBuilt = false;
  menuSig = "";
  renderedLogCount = -1;
  renderedTail = null;
  renderedFirstSeq = null;
  renderedResultHtml = null;
  renderedMessageHtml = null;
  const main = $("#main");
  if (main) main.innerHTML = `<section class="card hero"><p class="bad">${esc(message)}</p></section>`;
}

function buildShell(script, p) {
  renderedResultHtml = null;
  renderedMessageHtml = null;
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
            <div class="muted" id="script-meta"></div>
            ${p.description ? `<div class="muted panel-desc">${esc(p.description)}</div>` : ""}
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
          (b) => `<button class="menu-item${b.id === selectedId ? " active" : ""}${b.available ? "" : " unavailable"}" type="button" data-menu="${esc(b.id)}" title="${esc(b.description || b.label)}">
        <span class="menu-label">${esc(b.label)}</span>
        <span class="menu-meta"><code>${esc(b.id)}</code>${b.input ? '<span class="tag">需输入</span>' : ""}${b.available ? "" : '<span class="tag missing">未注册</span>'}</span>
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
  const p = panel();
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
  const missing = btn.available ? "" : '<p class="bad" style="margin-top:0">当前 DLL 未注册该动作，无法执行；请重新打包并启动注入器。</p>';
  descText.innerHTML = `<h3 class="desc-title">${esc(btn.label)}</h3><p class="desc-text">${esc(btn.description || p?.description || "执行此操作并在下方查看返回结果。")}</p>${missing}`;
  const inp = btn.input;
  if (inp) {
    const value = draftFor(btn);
    const max = inputMax();
    const control = inp.multiline
      ? `<textarea id="action-input" class="input-control" rows="5" maxlength="${max}" placeholder="${esc(inp.placeholder || "")}" spellcheck="false">${esc(value)}</textarea>`
      : `<input id="action-input" class="input-control" type="text" maxlength="${max}" placeholder="${esc(inp.placeholder || "")}" value="${esc(value)}" autocomplete="off" spellcheck="false">`;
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
  else if (data?.injector?.status !== "running") reason = "注入器未运行，无法执行操作";
  else if (!wsReady()) reason = "尚未连接 DLL WebSocket，无法执行操作";
  else if (!btn.available) reason = "当前 DLL 未注册该动作";
  else if (busy && pendingAction !== btn.id) reason = "正在执行其他操作…";
  else if (busy) reason = "正在执行…";
  else if (btn.input && btn.input.required !== false && !draftFor(btn).trim())
    reason = "请先填写「" + (btn.input.label || "输入内容") + "」";
  el.disabled = !!reason;
  el.title = reason || "通过 DLL WebSocket 在目标进程中执行此操作";
  el.classList.toggle("busy", busy && pendingAction === btn?.id);
  const label = el.querySelector("span");
  if (label) label.textContent = busy && pendingAction === btn?.id ? "执行中…" : "执行";
}

function updateOpMsg() {
  const el = $("#op-msg");
  if (!el) return;
  const btn = selectedButton();
  const running = data?.injector?.status === "running";
  let text = "";
  let cls = "";
  if (formError) {
    text = formError;
    cls = "err";
  } else if (pendingAction && btn && pendingAction === btn.id) text = "正在执行操作…";
  else if (pendingAction) text = "正在执行其他操作…";
  else if (!running) text = "注入器未运行，只能查看历史记录";
  else if (!wsReady()) text = sockError || "等待 DLL WebSocket 连接…";
  else if (btn && !btn.available) {
    text = "当前 DLL 未注册该动作";
    cls = "err";
  } else if (lastRun && lastRun.action === btn?.id && lastRun.phase === "error") {
    text = lastRun.error || "操作失败";
    cls = "err";
  } else if (lastRun && lastRun.action === btn?.id && lastRun.phase === "done") {
    const found = findResult(lastRun.action, lastRun.baselineSeq || 0);
    if (found && found.env.ok === false) {
      text = "操作返回失败：" + (found.env.error || "未知错误");
      cls = "err";
    } else text = "已执行：" + lastRun.label;
  } else if (lastRun && lastRun.action === btn?.id && lastRun.phase === "waiting") text = "已下发操作，等待 DLL 返回…";
  el.textContent = text;
  el.className = "exec-msg " + cls;
}

function renderPanelResult(found, run) {
  const { env, seq, time } = found;
  const ok = env.ok !== false;
  const inputText =
    typeof env.input === "string" ? env.input : run && run.action === env.action && typeof run.input === "string" ? run.input : null;
  const body = ok ? (env.result === undefined ? "（处理函数没有返回数据）" : prettyValue(env.result)) : String(env.error ?? "操作失败");
  const label = run && run.action === env.action ? run.label : buttonLabel(env.action);
  const meta = seq != null ? `事件 #${esc(String(seq))} · ${esc(clockTime(time))}` : time ? esc(fmtTime(time)) : "";
  return `<div class="result-head"><b>${esc(label)}</b><code>${esc(env.action)}</code><span class="badge ${ok ? "ok" : "fail"}">${ok ? "成功" : "失败"}</span><span class="muted">${ok ? "返回结果" : "错误信息"}</span></div>
    ${inputText !== null ? `<div class="result-input"><span class="muted">输入</span><code>${esc(inputText === "" ? "（空）" : inputText)}</code></div>` : ""}
    <pre${ok ? "" : ' class="result-error"'}>${esc(body)}</pre>
    ${meta ? `<div class="result-meta">${meta}</div>` : ""}`;
}

function currentRunResult() {
  if (!lastRun) return null;
  return findResult(lastRun.action, lastRun.baselineSeq || 0);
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
    const latest = findResult("", 0);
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
      : `<div class="result-pending"><span class="spinner"></span>已下发操作「${esc(lastRun.label)}」，等待 DLL 返回结果…</div>`;
  }
  if (html === renderedResultHtml) return;
  renderedResultHtml = html;
  body.innerHTML = html;
}

function renderMessage() {
  const body = $("#message-body");
  const sub = $("#message-sub");
  if (!body) return;
  const e = events.at(-1);
  let html;
  if (!e) {
    if (sub) sub.textContent = "";
    html = '<p class="message-empty">尚未收到脚本消息。钩子事件与动作回传的内容会显示在这里。</p>';
  } else {
    if (sub) sub.textContent = "最新 1 条";
    const bad = eventError(e);
    html = `<div class="message-meta"><span class="badge ${bad ? "fail" : ""}">${esc(messageTag(e))}</span><span class="muted">#${esc(String(e.seq ?? ""))} · ${esc(clockTime(e.time))}</span></div><pre class="message-content">${esc(prettyValue(e.data))}</pre>`;
  }
  if (html === renderedMessageHtml) return;
  renderedMessageHtml = html;
  body.innerHTML = html;
}

function logItemHtml(e) {
  const bad = eventError(e);
  return `<div class="log${bad ? " err" : ""}"><span class="log-meta">#${esc(String(e.seq ?? ""))} · ${esc(clockTime(e.time))} · ${esc(eventTag(e))}</span><pre>${esc(prettyValue(e.data))}</pre></div>`;
}
function updateLogs() {
  const list = $("#logs");
  if (!list) return;
  const count = $("#log-count");
  if (count) count.textContent = String(events.length);
  if (!events.length) {
    if (renderedLogCount !== 0) list.innerHTML = '<div class="log-empty">尚无日志。钩子事件与动作回传会实时显示在这里。</div>';
    renderedLogCount = 0;
    renderedTail = null;
    renderedFirstSeq = null;
    return;
  }
  const nearBottom = list.scrollHeight - list.scrollTop - list.clientHeight < 80;
  const firstSeq = events[0].seq;
  const contiguous =
    renderedLogCount > 0 &&
    renderedLogCount <= events.length &&
    renderedFirstSeq === firstSeq &&
    events[renderedLogCount - 1] &&
    events[renderedLogCount - 1].seq === renderedTail;
  if (!contiguous) {
    list.innerHTML = events.map(logItemHtml).join("");
  } else if (renderedLogCount === events.length) {
    return;
  } else {
    list.insertAdjacentHTML("beforeend", events.slice(renderedLogCount).map(logItemHtml).join(""));
  }
  renderedLogCount = events.length;
  renderedFirstSeq = firstSeq;
  renderedTail = events[events.length - 1].seq;
  if (nearBottom) list.scrollTop = list.scrollHeight;
}

function paintLive() {
  updateHeader();
  renderResult();
  renderMessage();
  updateLogs();
  syncExecute();
  updateOpMsg();
}

function updateHeader() {
  if (!data) return;
  const script = data.script;
  const p = script?.panel;
  if (!script || !p) return;
  const injStatus = data.injector?.status || "";
  const running = injStatus === "running";
  const live = running && wsReady();
  document.title = "TracePi · " + (p.title || "注入器控制面板");
  $("#title").textContent = (p.title || "控制面板") + " · " + scriptId;
  const status = $("#status");
  if (live) {
    status.textContent = "注入运行中";
    status.className = "badge ok";
  } else if (running && sockState === "connecting") {
    status.textContent = "正在连接…";
    status.className = "badge";
  } else if (running) {
    status.textContent = "连接已断开";
    status.className = "badge";
  } else if (injStatus) {
    status.textContent = INJ_STATUS_TEXT[injStatus] || injStatus;
    status.className = "badge";
  } else {
    status.textContent = "未注入";
    status.className = "badge";
  }
  if (live) {
    setConn(
      "DLL WebSocket 已连接 · PID " + (data.injector.pid ?? "—") + " · 端口 " + (data.injector.port ?? data.packaging?.port ?? "—"),
      "ok",
    );
  } else if (running) {
    setConn(
      sockState === "connecting"
        ? "正在连接 ws://127.0.0.1:" + (sockPort || data.injector.port || "") + "…"
        : sockError || "DLL WebSocket 连接断开，正在重连…",
      "bad",
    );
  } else {
    setConn("等待注入器启动…", "");
  }
  postHostState((p.title || "控制面板") + " · " + scriptId, live, !!script.error || !!data.injector?.error, false);
  const banner = $("#panel-banner");
  if (banner) {
    let msg = "";
    if (!live) {
      if (!running) {
        msg = data.injector?.error
          ? "注入器错误：" + data.injector.error + "。请在工作台「测试」视图点击「启动并注入」重新启动，或让注入助手重载注入器；启动后本页面会自动连接。"
          : "注入器当前未运行（" + status.textContent + "）。请在工作台「测试」视图点击「启动并注入」，或让注入助手启动/重载注入器；启动后本页面会自动连接 DLL WebSocket。";
      } else if (sockState === "connecting") {
        msg = "正在连接 DLL WebSocket（ws://127.0.0.1:" + (sockPort || data.injector?.port || "") + "）…";
      } else {
        msg = (sockError ? sockError + "；" : "") + "DLL WebSocket 尚未连接，正在自动重试…";
      }
    }
    banner.hidden = !msg;
    banner.textContent = msg;
  }
  const meta = $("#script-meta");
  if (meta) {
    const bits = [];
    if (data.packaging?.dllFile)
      bits.push("DLL " + data.packaging.dllFile + (data.packaging.arch ? "（" + data.packaging.arch + "）" : ""));
    if (data.injector?.pid) bits.push("PID " + data.injector.pid);
    const port = data.injector?.port ?? data.packaging?.port;
    if (port) bits.push("端口 " + port);
    bits.push("事件 " + events.length + " 条");
    meta.textContent = bits.join(" · ");
  }
}

function update() {
  if (!data) return;
  const script = data.script;
  const p = script?.panel;
  if (!script || !p) {
    showFatal("控制面板不存在或脚本已被移除。");
    return;
  }
  const buttons = buttonsOf();
  if (!shellBuilt) {
    buildShell(script, p);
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
  updateHeader();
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
  syncSocket();
}

function clearActionTimer() {
  if (actionTimer) {
    clearTimeout(actionTimer);
    actionTimer = null;
  }
}
function sendCmd(cmd, fields = {}, kind = cmd, extra = {}) {
  const ws = sock;
  if (!ws || ws.readyState !== WebSocket.OPEN) return "";
  const id = "r" + ++reqId;
  pending.set(id, { kind, ...extra });
  ws.send(JSON.stringify({ id, cmd, ...fields }));
  return id;
}
function fetchEvents(since) {
  sendCmd("events", { since, limit: 512 }, "events");
}
function dropSocket() {
  const old = sock;
  sock = null;
  if (old) {
    old.onopen = old.onmessage = old.onclose = old.onerror = null;
    try {
      old.close();
    } catch {}
  }
  pending.clear();
  clearActionTimer();
}
function desiredPort() {
  if (!data || data.injector?.status !== "running") return 0;
  const port = Number(data.injector.port ?? data.packaging?.port ?? 0);
  return Number.isInteger(port) && port > 0 && port <= 65535 ? port : 0;
}
function closeSocket() {
  if (reconnectTimer) {
    clearTimeout(reconnectTimer);
    reconnectTimer = null;
  }
  dropSocket();
  if (pendingAction) pendingAction = "";
  if (lastRun && ["sending", "waiting"].includes(lastRun.phase)) {
    lastRun.phase = "error";
    lastRun.error = "注入器已停止或 WebSocket 已关闭";
  }
  sockPort = 0;
  sockWantPort = 0;
  sockState = "idle";
  sockError = "";
  updateHeader();
  syncExecute();
  renderResult();
  updateOpMsg();
}
function scheduleReconnect(port) {
  if (reconnectTimer) return;
  reconnectTimer = setTimeout(() => {
    reconnectTimer = null;
    if (desiredPort() === port) connectSocket(port);
    else refresh().catch(() => {});
  }, 1200);
}
function connectSocket(port) {
  if (reconnectTimer) {
    clearTimeout(reconnectTimer);
    reconnectTimer = null;
  }
  const hadPending = pendingAction;
  dropSocket();
  if (hadPending) {
    pendingAction = "";
    if (lastRun && ["sending", "waiting"].includes(lastRun.phase)) {
      lastRun.phase = "error";
      lastRun.error = "注入器会话已变化，操作未完成";
    }
  }
  sockPort = port;
  sockWantPort = port;
  sockState = "connecting";
  sockError = "";
  let ws;
  try {
    ws = new WebSocket("ws://127.0.0.1:" + port);
  } catch (e) {
    sockState = "error";
    sockError = "无法创建 WebSocket 连接：" + (e.message || e);
    update();
    scheduleReconnect(port);
    return;
  }
  sock = ws;
  ws.onopen = () => {
    if (sock !== ws) return;
    sockState = "open";
    sockError = "";
    updateHeader();
    syncExecute();
    updateOpMsg();
  };
  ws.onmessage = (ev) => {
    if (sock !== ws) return;
    let msg;
    try {
      msg = JSON.parse(ev.data);
    } catch {
      return;
    }
    handleMessage(msg);
  };
  ws.onerror = () => {
    if (sock !== ws) return;
    sockError = "无法连接 ws://127.0.0.1:" + port + "（等待 TracePiHooks.dll 的 WebSocket 服务就绪…）";
    updateHeader();
    updateOpMsg();
  };
  ws.onclose = () => {
    if (sock !== ws) return;
    sock = null;
    sockState = "closed";
    pending.clear();
    clearActionTimer();
    if (pendingAction) {
      const btnId = pendingAction;
      pendingAction = "";
      if (lastRun && lastRun.action === btnId && ["sending", "waiting"].includes(lastRun.phase)) {
        lastRun.phase = "error";
        lastRun.error = "WebSocket 连接已断开";
      }
    }
    updateHeader();
    syncExecute();
    renderResult();
    updateOpMsg();
    if (desiredPort() === port) scheduleReconnect(port);
  };
  updateHeader();
  syncExecute();
  updateOpMsg();
}
function syncSocket() {
  const port = desiredPort();
  if (!port) {
    if (sock || reconnectTimer || sockState !== "idle") closeSocket();
    return;
  }
  if (sock && sockPort === port && (sockState === "open" || sockState === "connecting")) return;
  if (!sock && reconnectTimer) {
    if (sockWantPort !== port) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
      connectSocket(port);
    }
    return;
  }
  if (sock && sockPort !== port) {
    connectSocket(port);
    return;
  }
  if (!sock) connectSocket(port);
}

function addEvent(raw) {
  if (!raw || typeof raw.seq !== "number" || raw.script !== scriptId) return;
  if (events.length && raw.seq <= events[events.length - 1].seq) {
    if (events.some((e) => e.seq === raw.seq)) return;
  }
  events.push(raw);
  events.sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0));
  if (events.length > MAX_EVENTS) events = events.slice(-MAX_EVENTS);
  const env = panelEnvelope(raw.data);
  if (env && lastRun && lastRun.phase !== "error" && env.action === lastRun.action && (!env.script || env.script === scriptId)) {
    lastRun.phase = "done";
  }
  paintLive();
}
function mergeEvents(list) {
  const bySeq = new Map(events.map((e) => [e.seq, e]));
  let changed = false;
  for (const raw of list) {
    if (!raw || typeof raw.seq !== "number" || raw.script !== scriptId) continue;
    if (!bySeq.has(raw.seq)) {
      bySeq.set(raw.seq, raw);
      changed = true;
    }
  }
  if (!changed) return;
  events = [...bySeq.values()].sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0));
  if (events.length > MAX_EVENTS) events = events.slice(-MAX_EVENTS);
  settleRun();
  paintLive();
}

function handleMessage(msg) {
  if (msg.type === "hello") {
    sockState = "open";
    sockError = "";
    const newSession = helloPid === null || msg.pid !== helloPid;
    if (newSession) {
      events = [];
      replies = {};
      lastRun = null;
      pendingAction = "";
      formError = "";
      clearActionTimer();
      renderedLogCount = -1;
      renderedTail = null;
      renderedFirstSeq = null;
      renderedResultHtml = null;
      renderedMessageHtml = null;
    }
    helloPid = msg.pid ?? helloPid;
    hello = msg;
    actions = Array.isArray(msg.actions) ? msg.actions : [];
    update();
    fetchEvents(newSession ? 0 : lastSeq());
    return;
  }
  if (msg.type === "event") {
    addEvent(msg);
    return;
  }
  if (msg.type !== "reply") return;
  const info = pending.get(msg.id);
  if (info) pending.delete(msg.id);
  const kind = info?.kind || "";
  if (kind === "events") {
    if (msg.ok && Array.isArray(msg.result?.events)) mergeEvents(msg.result.events);
    return;
  }
  if (kind === "cp-action") {
    clearActionTimer();
    const btnId = info?.buttonId || "";
    let env;
    if (msg.ok) {
      const res = msg.result;
      env =
        res && typeof res === "object" && res.tracePi === "panel"
          ? res
          : { tracePi: "panel", script: scriptId, action: btnId, ok: true, result: res };
    } else {
      env = { tracePi: "panel", script: scriptId, action: btnId, ok: false, error: msg.error || "动作执行失败" };
    }
    env.at = Date.now();
    if (btnId) replies[btnId] = env;
    if (lastRun && lastRun.action === btnId && lastRun.phase !== "error") {
      if (msg.ok) lastRun.phase = "done";
      else {
        lastRun.phase = "error";
        lastRun.error = msg.error || "动作执行失败";
      }
    }
    if (pendingAction === btnId) pendingAction = "";
    paintLive();
    fetchEvents(lastSeq());
    return;
  }
}

async function executeSelected() {
  if (!data || pendingAction || !wsReady()) {
    if (!wsReady() && data?.injector?.status === "running") {
      formError = "尚未连接 DLL WebSocket，无法执行操作。";
      updateOpMsg();
    }
    return;
  }
  const btn = selectedButton();
  if (!btn) return;
  if (!btn.available) {
    formError = "当前 DLL 未注册该动作，无法执行。";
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
  lastRun = {
    action: btn.id,
    actionId: btn.actionId,
    label: btn.label,
    input: inp ? value : undefined,
    baselineSeq: lastSeq(),
    phase: "sending",
    error: "",
  };
  delete replies[btn.id];
  renderResult();
  syncExecute();
  updateOpMsg();
  const id = sendCmd("action", { action: btn.actionId, args: inp ? { input: value } : {} }, "cp-action", { buttonId: btn.id });
  if (!id) {
    pendingAction = "";
    lastRun.phase = "error";
    lastRun.error = "WebSocket 未连接，命令发送失败";
    renderResult();
    syncExecute();
    updateOpMsg();
    return;
  }
  lastRun.phase = "waiting";
  clearActionTimer();
  const runBtn = btn.id;
  actionTimer = setTimeout(() => {
    actionTimer = null;
    if (!pendingAction) return;
    pendingAction = "";
    if (lastRun && lastRun.action === runBtn && ["sending", "waiting"].includes(lastRun.phase)) {
      lastRun.phase = "error";
      lastRun.error = "等待 DLL 回复超时";
    }
    renderResult();
    syncExecute();
    updateOpMsg();
  }, 15000);
  syncExecute();
  updateOpMsg();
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

async function boot() {
  if (!/^[0-9a-f-]{36}$/.test(caseId) || !/^p[0-9]{1,6}$/.test(scriptId) || !key) {
    showFatal("控制面板地址无效或不完整，请从工作台重新打开。");
    setConn("地址无效", "bad");
    return;
  }
  try {
    await refresh();
  } catch (err) {
    showFatal(err.message || "读取控制面板失败");
    setConn("读取失败", "bad");
    return;
  }
  dataTimer = setInterval(() => {
    refresh().catch(() => {});
  }, 1500);
}
void boot();
