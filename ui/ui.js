import { bindRecords, records } from "./records.js";
import { Marked } from "/marked.esm.js";
const $ = (s) => document.querySelector(s);
// 标题栏的「分析助手」「注入助手」页签决定当前对话助手与下方工具栏：两个助手各有自己的视图。
let view = "static";
const analysisViews = { static: "静态分析", frida: "Frida 注入", panels: "控制面板", records: "记录与报告" };
const injectViews = { "inject-scripts": "注入脚本", "inject-package": "打包脚本", package: "打包会话", "inject-test": "测试" };
const panelViews = { ...analysisViews, ...injectViews };
const viewsFor = (assistant) => (assistant === "inject" ? injectViews : analysisViews);
const assistantLastViews = { analysis: "static", inject: "inject-scripts" };
const targetViews = {
  "sections-card": "static",
  "imports-card": "static",
  "exports-card": "static",
  "assets-card": "static",
  "dynamic-card": "frida",
  "watch-card": "frida",
  "inj-card": "inject-scripts",
  "scripts-card": "inject-scripts",
  "package-card": "package",
  "package-scripts-card": "inject-package",
  "inject-test-card": "inject-test",
  "panels-card": "panels",
  "tests-card": "records",
  "testpage-card": "records",
  "report-card": "records",
};
const glyphs = {
  bubble: "M5 4h14a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H9l-6 4V6a2 2 0 0 1 2-2ZM8 9h8m-8 4h5",
  inspect: "M4 4h16q2 0 2 2v12q0 2-2 2H4q-2 0-2-2V6q0-2 2-2ZM15 4v16",
  alert: "M10.5 4q1.5-2.7 3 0l8 14q1 2-1 2h-17q-2 0-1-2ZM12 9v4m0 3v.1",
  trash: "M3 6h18M9 6V3h6v3M6 6l1 15h10l1-15M10 10v7m4-7v7",
  plus: "M12 5v14M5 12h14",
  panel: "M4 3h16q2 0 2 2v14q0 2-2 2H4q-2 0-2-2V5q0-2 2-2ZM9 3v18",
  search: "M18 10.5a7.5 7.5 0 1 1-15 0 7.5 7.5 0 1 1 15 0M16 16l5 5",
  down: "m6 9 6 6 6-6",
  right: "m9 6 6 6-6 6",
  up: "M12 20V4m-7 7 7-7 7 7",
  arrow: "M4 12h16m-6-6 6 6-6 6",
  check: "m5 12 4 4L19 6",
  done: "M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M7.5 12l3 3 6-6",
  box: "m3 7 9-5 9 5-9 5ZM3 7v10l9 5 9-5V7M12 12v10M8 4.4l9 5",
  help: "M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M9 9a3 3 0 1 1 4 2.8q-1 .5-1 2M12 17h.01",
  settings:
    "M10 2h4l.7 2.3 2 .9L19 4l2.5 3.5-1.6 2 .2 2.5 2 1.5-1.6 4-2.5-.2-1.7 1.6L16 21.4l-4 .6-1.4-2.1-2.2-.6L6 20.4l-3-3 1-2.5-.6-2.2L1.5 11 2.4 7l2.5-.5 1.6-1.6L7 2.8ZM16 12a4 4 0 1 1-8 0 4 4 0 1 1 8 0",
  file: "M5 2h9l5 5v14H5zM14 2v6h5M8 12h8m-8 4h5",
  binary: "M5 2h9l5 5v15H5q-1 0-1-1V3q0-1 1-1M14 2v6h5M8 12h2v5H8zM14 12h1v5m-1 0h2",
  copy: "M10 8h9q2 0 2 2v9q0 2-2 2h-9q-2 0-2-2v-9q0-2 2-2ZM15 5V4a1 1 0 0 0-1-1H4a1 1 0 0 0-1 1v10a1 1 0 0 0 1 1h1",
  play: "M6 4.7q0-1.9 1.7-.9l12 7.3q1.5.9 0 1.8l-12 7.3q-1.7 1-1.7-.9Z",
  pause: "M8 5v14M16 5v14",
  sliders: "M4 7h8M16 7h4M4 17h4M12 17h8M14 4v6M8 14v6",
  layers: "m2 7 10-5 10 5-10 5ZM2 12l10 5 10-5M2 17l10 5 10-5",
  spark:
    "M10 3c-1.4 6.1-2.4 7-8 9 5.6 1.6 6.6 2.6 8 9 1.5-6.4 2.4-7.4 8-9-5.6-2-6.5-2.9-8-9ZM19 2v6m-3-3h6M19 16v5m-2.5-2.5h5",
  cpu: "M5 5h14v14H5zM9 9h6v6H9zM9 2v3m6-3v3M9 19v3m6-3v3M2 9h3m-3 6h3m14-6h3m-3 6h3",
  link: "M6 3h5v5H6zM14 16h5v5h-5zM4 16h5v5H4zM8.5 8v4h8v4M8 12H6.5v4",
  download: "M12 3v12m-5-5 5 5 5-5M4 16v4h16v-4",
  close: "m6 6 12 12M6 18 18 6",
  refresh: "M3 4v6h6M3 10a9 9 0 1 1 1 7",
  pulse: "M2 12h5l4-9 4 18 3-9h4",
  image: "M4 4h16q1 0 1 1v14q0 1-1 1H4q-1 0-1-1V5q0-1 1-1ZM4 16l5-4 4 3 3-2 4 3M9 9h.01",
};
const icon = (n) =>
  `<svg aria-hidden="true" viewBox="0 0 24 24" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round" fill="none"><path d="${glyphs[n]}"/></svg>`;
document.querySelectorAll("[data-i]").forEach((e) => (e.outerHTML = icon(e.dataset.i)));
const esc = (s) =>
  String(s ?? "").replace(
    /[&<>"']/g,
    (t) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[t],
  );
// Markdown 渲染：用 marked 渲染模型回复与思考内容；原始 HTML 一律转义，链接仅允许 http(s)/mailto。
const safeHref = (href, image = false) => {
  const raw = String(href || "").trim();
  if (/^(https?:|mailto:)/i.test(raw)) return raw;
  if (image && /^data:image\/(png|jpe?g|webp|gif);base64,/i.test(raw)) return raw;
  return "";
};
const markdown = new Marked({
  gfm: true,
  breaks: true,
  renderer: {
    html({ text }) {
      return esc(text);
    },
    link({ href, title, tokens }) {
      const text = this.parser.parseInline(tokens);
      const url = safeHref(href);
      if (!url) return text;
      return `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer"${title ? ` title="${esc(title)}"` : ""}>${text}</a>`;
    },
    image({ href, title, text }) {
      const url = safeHref(href, true);
      if (!url) return esc(text || "");
      return `<img src="${esc(url)}" alt="${esc(text || "")}"${title ? ` title="${esc(title)}"` : ""} loading="lazy">`;
    },
  },
});
function renderMarkdown(text) {
  try {
    return markdown.parse(String(text ?? ""), { async: false });
  } catch {
    return esc(text);
  }
}
const hex = (n) => "0x" + n.toString(16).toUpperCase().padStart(8, "0");
const bytes = (n) =>
  n < 1024 ? n + " B" : n < 1048576 ? (n / 1024).toFixed(1) + " KB" : (n / 1048576).toFixed(2) + " MB";
const colors = ["#4269ed", "#20b8a4", "#8e73ef", "#eda74d", "#63aeed", "#e47d9d", "#607396"];
const color = (i) => colors[i % colors.length];
const when = (t) =>
  new Date(t).toLocaleString("zh-CN", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  });
const modal = $("#modal");
let data,
  c,
  s,
  metric = "size",
  busy = false,
  timer;
let model = "";
const narrow = matchMedia("(max-width: 830px)");
let panelOpen = !narrow.matches;
const modelName = () =>
  model.startsWith("custom:") ? data.settings.profiles[model.slice(7)]?.name : model.split("/").at(-1);
const activeModel = () => {
  const a = data.settings.active;
  return data.models.includes(a) || (a.startsWith("custom:") && data.settings.profiles[a.slice(7)]) ? a : "";
};
let chat = [];
let assistantView = "analysis";
const assistantDrafts = { analysis: "", inject: "" };
const assistantLabels = { analysis: "分析助手", inject: "注入助手" };
let selectedScripts = new Set();
let knownScriptIds = new Set();
let packagePort = 17654;
let refreshingPkgChat = false;
// 「测试」视图的注入器 WebSocket 实时连接状态（只连接当前任务的 TracePiHooks.dll）。
const injectorWs = {
  want: "",
  sock: null,
  caseId: "",
  port: 0,
  state: "idle",
  error: "",
  status: null,
  events: [],
  result: null,
  inputs: {},
  panel: {
    script: "",
    button: "",
    drafts: {},
    pending: "",
    lastRun: null,
    error: "",
    replies: {},
    tabsKey: "",
    menuKey: "",
    scriptSig: "",
    descKey: "",
    renderedResultHtml: null,
    renderedMessageHtml: null,
    renderedLogsSig: "",
    emptyKey: "",
  },
  pending: new Map(),
  ids: 0,
  retry: null,
  poll: null,
};
const PACKAGE_WS_PROTOCOL = [
  "连接：ws://127.0.0.1:<端口>（DLL 加载后自动启动，仅绑定本机回环地址）",
  "连接建立后先收到 {\"type\":\"hello\",...}（含 hooks、actions、events.lastSeq）。",
  "命令（JSON）：{\"id\":\"1\",\"cmd\":\"list\"}",
  "  list / status          查看 DLL、PID、钩子与动作列表",
  "  enable / disable       {\"id\":\"2\",\"cmd\":\"disable\",\"hook\":\"<钩子 id 或脚本 id>\"}",
  "  action                 {\"id\":\"3\",\"cmd\":\"action\",\"action\":\"<动作 id>\",\"args\":{...}}（别名 invoke / call）",
  "  events                 {\"id\":\"4\",\"cmd\":\"events\",\"since\":0,\"limit\":100}（最多 512 条环形缓存）",
  "  ping                   {\"id\":\"5\",\"cmd\":\"ping\"}",
  "回复：{\"type\":\"reply\",\"id\":\"1\",\"ok\":true,\"result\":...} 或 {\"ok\":false,\"error\":\"...\"}",
  "事件：{\"type\":\"event\",\"seq\":1,\"time\":...,\"pid\":...,\"tid\":...,\"hook\":\"...\",\"script\":\"...\",\"phase\":\"enter\",\"data\":{...}}",
].join("\n");
const isPackableScript = (v) => !!v?.panel && Array.isArray(v.panel.buttons) && v.panel.buttons.length > 0;
function reconcileScripts(scripts) {
  const packable = new Set(scripts.filter(isPackableScript).map((v) => v.id));
  for (const id of [...selectedScripts]) if (!packable.has(id)) selectedScripts.delete(id);
  for (const id of packable) if (!knownScriptIds.has(id)) selectedScripts.add(id);
  knownScriptIds = packable;
}
// 待发送的图片附件：{ name, mime, data(base64), preview(data URL) }。
let attachments = [];
const MAX_IMAGES = 4;
const MAX_IMAGE_BYTES = 8 * 1024 * 1024;
const IMAGE_MIMES = ["image/png", "image/jpeg", "image/webp", "image/gif"];
const compactSidebar = matchMedia("(max-width: 1040px)");
const syncSidebar = () => document.body.classList.toggle("hide", compactSidebar.matches);
syncSidebar();
compactSidebar.addEventListener("change", syncSidebar);

function toast(text, sticky = false) {
  clearTimeout(timer);
  $("#toast").textContent = text;
  $("#toast").hidden = false;
  if (!sticky) timer = setTimeout(() => ($("#toast").hidden = true), 4200);
}
const imageSrc = (im) =>
  im.preview ||
  `/image/${c.id}/${encodeURIComponent(im.file)}?token=${encodeURIComponent($('meta[name="local"]').content)}`;
function renderAttachments() {
  const box = $("#attachments");
  if (!box) return;
  box.hidden = !attachments.length;
  box.innerHTML = attachments
    .map(
      (a, i) =>
        `<div class="attachment"><img src="${a.preview}" alt="${esc(a.name)}"><button type="button" data-act="unattach" data-i="${i}" title="移除图片" aria-label="移除 ${esc(a.name)}">${icon("close")}</button><span>${esc(a.name)}</span></div>`,
    )
    .join("");
}
async function addImages(files) {
  for (const file of [...files]) {
    if (!IMAGE_MIMES.includes(file.type)) {
      toast("仅支持 PNG、JPEG、WebP、GIF 图片。");
      continue;
    }
    if (attachments.length >= MAX_IMAGES) {
      toast("每条消息最多附带 " + MAX_IMAGES + " 张图片。");
      break;
    }
    if (file.size > MAX_IMAGE_BYTES) {
      toast("图片过大（最大 8 MB）：" + (file.name || "图片"));
      continue;
    }
    const preview = await new Promise((resolve) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result || ""));
      reader.onerror = () => resolve("");
      reader.readAsDataURL(file);
    });
    const match = /^data:([^;]+);base64,(.*)$/.exec(preview);
    if (!match) {
      toast("读取图片失败：" + (file.name || "图片"));
      continue;
    }
    attachments.push({ name: (file.name || "粘贴的图片").slice(0, 120), mime: match[1], data: match[2], preview });
  }
  renderAttachments();
}
async function api(op, args = {}) {
  let r;
  try {
    r = await fetch("/api", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-TracePi": $('meta[name="local"]').content },
      body: JSON.stringify({ op, ...args }),
    });
  } catch {
    throw Error("无法连接本地 TracePi 服务：请刷新页面，或确认 TracePi 服务窗口仍在运行。");
  }
  const result = await r.json();
  if (!r.ok) throw Error(result.error || "工作台连接失败");
  return result;
}
async function streamAsk(args, onEvent) {
  let r;
  try {
    r = await fetch("/api", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-TracePi": $('meta[name="local"]').content },
      body: JSON.stringify({ op: "ask", stream: true, ...args }),
    });
  } catch {
    throw Error("无法连接本地 TracePi 服务：请刷新页面，或确认 TracePi 服务窗口仍在运行。");
  }
  if (!r.ok) {
    let message = "工作台连接失败";
    try {
      message = (await r.json()).error || message;
    } catch {}
    throw Error(message);
  }
  const reader = r.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "",
    result;
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    let index;
    while ((index = buffer.indexOf("\n")) >= 0) {
      const line = buffer.slice(0, index).trim();
      buffer = buffer.slice(index + 1);
      if (!line) continue;
      let event;
      try {
        event = JSON.parse(line);
      } catch {
        continue;
      }
      if (event.type === "result") result = event.result;
      else if (event.type === "error") throw Error(event.error || "模型请求失败或超时，请检查 Pi 的模型连接。");
      else onEvent?.(event);
    }
  }
  if (!result) throw Error("模型请求中断，请重试。");
  return result;
}
async function task(label, fn) {
  if (busy) return;
  busy = true;
  document.body.classList.add("busy");
  toast(label, true);
  try {
    await fn();
    if ($("#toast").textContent === label) $("#toast").hidden = true;
  } catch (e) {
    toast(e.message || "操作失败");
  } finally {
    document.body.classList.remove("busy");
    busy = false;
  }
}
function load(x) {
  if (x.cancelled) return;
  if (c?.id !== x.record?.id) {
    panelOpen = !narrow.matches;
    // 正在观测的任务默认打开 Frida 注入视图，其余任务默认显示静态分析。
    view = x.record?.phase === "observing" ? "frida" : "static";
    attachments = [];
    assistantView = "analysis";
    assistantLastViews.analysis = view;
    assistantLastViews.inject = "inject-scripts";
    if (c) {
      assistantDrafts.analysis = "";
      assistantDrafts.inject = "";
    }
    selectedScripts = new Set();
    knownScriptIds = new Set();
    packagePort = x.record?.packaging?.port ?? 17654;
  }
  data = x;
  c = data.record;
  s = c?.sample;
  metric = "size";
  chat = c?.chat ?? [];
  model = activeModel();
  if (c) reconcileScripts(c.injections?.scripts ?? []);
  if (c?.packaging?.port) packagePort = c.packaging.port;
  render();
  window.scrollTo(0, 0);
}
function history() {
  const q = $("#filter").value.trim().toLowerCase();
  let list = data.history.slice();
  if (c && !list.some((a) => a.id === c.id))
    list.unshift({ id: c.id, name: s.name, phase: c.phase, example: c.example, created: c.created });
  $("#history").innerHTML =
    list
      .filter((h) => h.name.toLowerCase().includes(q))
      .map(
        (h) => `
    <button data-act="history" data-id="${esc(h.id)}" class="case ${c?.id === h.id ? "on" : ""}">${icon("file")}
    <div><strong>${esc(h.name)}</strong><small>${h.example ? "示例 · " : when(h.created) + " · "}${{ static: "静态完成", observing: "观测中", ended: "待生成报告", failed: "启动失败", complete: "报告已生成" }[h.phase]}${h.turns ? " · " + h.turns + " 条" : ""}</small></div></button>`,
      )
      .join("") || `<p class="muted" style="padding:10px">${q ? "暂无匹配记录" : "暂无分析记录"}</p>`;
}
function syncPanels() {
  const control = $("#focus");
  if (!control) return;
  $("#main").classList.toggle("panel-open", panelOpen);
  control.hidden = false;
  control.setAttribute("aria-controls", "inspector");
  control.setAttribute("aria-expanded", panelOpen);
  control.innerHTML =
    icon(narrow.matches && panelOpen ? "bubble" : "inspect") +
    (narrow.matches ? (panelOpen ? "返回对话" : "分析面板") : panelOpen ? "收起分析" : "展开分析");
}
narrow.addEventListener("change", () => {
  panelOpen = !narrow.matches;
  syncPanels();
});
const needsAdmin = (x) => x?.elevation === "requireAdministrator" || x?.elevation === "highestAvailable";
const elevationLabels = { asInvoker: "普通权限", highestAvailable: "以最高可用权限运行", requireAdministrator: "需要管理员权限" };
const originLabels = { same: "同目录伴随", embedded: "嵌入资源", system: "系统", other: "其他路径", unknown: "—" };
const dirOf = (p) => {
  const i = Math.max(p.lastIndexOf("\\"), p.lastIndexOf("/"));
  return i > 0 ? p.slice(0, i) : p;
};
function sampleHeader() {
  if (!c) return "";
  return `<div class="file"><span class="fileico">${icon("binary")}</span>
    <div class="name"><div class="row"><h1 title="${esc(s.path)}">${esc(s.name)}</h1>${c.example ? '<span class="badge">示例</span>' : ""}${s.kind === "dll" ? '<span class="badge">DLL</span>' : ""}${needsAdmin(s) ? '<span class="badge admin" title="程序清单要求提升权限；需以管理员身份运行 TracePi 才能用 Frida 启动">需要管理员权限</span>' : ""}</div>
    <div class="meta">${esc(s.format)}<i></i>${esc(s.arch)}<i></i>${bytes(s.bytes)}<i></i>${esc(s.subsystem)}</div></div>
    <button class="icon" data-act="hash" aria-label="复制 SHA-256" title="复制 SHA-256 · ${esc(s.sha)}">${icon("copy")}</button></div>`;
}
const live = () => c?.phase === "observing";
const pendingReport = () => live() || c?.phase === "ended";
function monitorTitle() {
  if (live()) return "Frida 观测中";
  return c.dynamic?.status === "exited" ? "程序已退出" : "观测已断开";
}
function sampleText() {
  return `${c.dynamic.samples} 次采样 · ${Math.floor(c.dynamic.elapsed / 1000)} 秒`;
}
function errorBanner() {
  if (!c.error) return "";
  const elevate =
    data?.elevated === false && (needsAdmin(s) || /0x2e4|管理员权限/.test(c.error))
      ? ' <button class="outline" type="button" data-act="frida-elevate">以管理员身份重新启动</button>'
      : "";
  return `<p class="bad">上次启动失败：${esc(c.error)}${elevate}</p>`;
}
function observationControls() {
  if (!c) return "";
  if (pendingReport())
    return `<section class="monitor">
    <div class="row"><b>${monitorTitle()}</b><span class="spacer"></span><small id="sample-count">${sampleText()}</small></div>
    <p>${live() ? "操作程序后可在主对话中提问。关闭「Frida 注入」开关或点击下方按钮结束观测，默认保留程序运行。" : "已保留最后一次有效快照，可继续提问；也可以重新打开「Frida 注入」开关再次运行程序继续观测。"}</p>
    ${live() ? '<label class="review"><input id="close-target" type="checkbox">同时结束本次启动的主进程（未保存内容会丢失）</label>' : ""}
    <button class="primary" data-act="finish">${icon("file")}${live() ? "停止并生成报告" : "生成报告"}</button>
    </section>`;
  const download = c.report
    ? `<button class="outline preview" data-act="jump" data-target="report-card">${icon("file")}逆向报告</button><button class="icon" data-act="export" title="导出报告" aria-label="导出报告">${icon("download")}</button>`
    : "";
  if (c.phase === "complete")
    return `<div class="row status-line"><span class="intro good">${icon("done")}报告已生成 · 任务仍可继续分析</span><span class="spacer"></span>${download}</div>
      ${errorBanner()}
      <p class="muted status-line">打开「Frida 注入」开关可再次确认运行并在同一任务里继续观测；停止时会按最新记录重新生成报告并更新测试。</p>`;
  if (c.error) return errorBanner();
  return "";
}
function syncViewTabs() {
  document.querySelectorAll(".view-tabs[data-tabs]").forEach((box) => {
    box.hidden = box.dataset.tabs !== assistantView;
  });
  document.querySelectorAll(".view-tab").forEach((btn) => {
    const owner = btn.closest(".view-tabs")?.dataset.tabs || "analysis";
    const on = owner === assistantView && btn.dataset.view === view;
    btn.classList.toggle("on", on);
    btn.setAttribute("aria-pressed", on ? "true" : "false");
  });
  document.querySelectorAll(".assistant-tab").forEach((btn) => {
    const on = btn.dataset.assistant === assistantView;
    btn.classList.toggle("on", on);
    btn.setAttribute("aria-selected", on ? "true" : "false");
  });
}
function render() {
  $("#model").innerHTML =
    icon("cpu") + "<span>" + esc(model ? modelName() : "连接模型") + "</span>" + icon("down");
  $("#crumb").innerHTML = c ? icon("right") + "<span>" + esc(s.name) + "</span>" : "";
  history();
  $("#main").innerHTML = `${assistant()}
    <section id="inspector" aria-label="分析面板">
      <div class="inspector-body">${sampleHeader()}${observationControls()}<div class="stack" id="result"></div></div>
    </section>`;
  syncPanels();
  syncViewTabs();
  showResult();
  if (c) showChat();
  renderAttachments();
  $("textarea").value = assistantDrafts[assistantView] || "";
  syncStream();
  syncAnswerControls();
}
function syncAnswerControls() {
  const send = $(".send");
  if (send) send.hidden = answering;
  const pause = $(".pause-answer");
  if (!pause) return;
  pause.hidden = !answering;
  pause.disabled = stoppingAnswer;
  const label = pause.querySelector("span");
  if (label) label.textContent = stoppingAnswer ? "正在暂停…" : "暂停";
}
async function stopAnswer() {
  if (!answering || stoppingAnswer) return;
  stoppingAnswer = true;
  syncAnswerControls();
  try {
    await api("ask-stop");
  } catch (e) {
    toast(e.message || "暂停回复失败");
  } finally {
    stoppingAnswer = false;
    syncAnswerControls();
  }
}
function saveDraft() {
  const editor = $("textarea");
  if (editor && (editor.dataset.case === c?.id || !editor.dataset.case)) assistantDrafts[assistantView] = editor.value;
}
function switchAssistant(target, nextView) {
  const next = target === "inject" ? "inject" : "analysis";
  const changed = next !== assistantView;
  if (changed) {
    saveDraft();
    assistantLastViews[assistantView] = view;
    assistantView = next;
  }
  const views = viewsFor(assistantView);
  const remembered = assistantLastViews[assistantView];
  view = nextView && views[nextView] ? nextView : views[remembered] ? remembered : Object.keys(views)[0];
  assistantLastViews[assistantView] = view;
  return changed;
}
function refreshInspectorPreservingScroll() {
  const body = $(".inspector-body");
  const offset = body?.scrollTop || 0;
  const logs = panelLogPositions();
  showResult();
  restorePanelLogs(logs);
  if (body) body.scrollTop = offset;
}
function selectedScriptIds() {
  return (c?.injections?.scripts ?? []).filter((v) => selectedScripts.has(v.id) && isPackableScript(v)).map((v) => v.id);
}
function updatePackageCard() {
  const el = $("#package-card");
  if (!el) return;
  el.outerHTML = packageCard();
}
function updatePackageSelectionLabel() {
  const label = $("#package-selected-count");
  if (!label) return;
  const packable = (c?.injections?.scripts ?? []).filter(isPackableScript).length;
  label.textContent = `已选 ${selectedScriptIds().length} / ${packable} 个可转换脚本`;
}
function openPanel(target) {
  const next = target ? (target.startsWith("panel-") ? "panels" : targetViews[target]) : "";
  if (next && panelViews[next]) {
    const owner = injectViews[next] ? "inject" : "analysis";
    if (owner !== assistantView) {
      switchAssistant(owner, next);
      panelOpen = true;
      render();
      const el = typeof target === "string" && target ? document.getElementById(target) : null;
      if (el) el.scrollIntoView({ block: "start", behavior: "smooth" });
      return;
    }
    view = next;
    assistantLastViews[assistantView] = view;
  }
  panelOpen = true;
  syncPanels();
  syncViewTabs();
  const body = $(".inspector-body");
  if (body) body.scrollTop = 0;
  showResult(target);
}
function sections() {
  const total = s.sections.reduce((acc, v) => acc + v[metric], 0);
  return `<section class="card" id="sections-card"><div class="card-head">${icon("layers")}<h2>PE 区段</h2><span class="count">${s.sections.length}</span>
    <span class="spacer"></span><div class="tabs">
    <button data-act="size" class="${metric === "size" ? "on" : ""}">文件大小</button><button data-act="virtual" class="${metric === "virtual" ? "on" : ""}">虚拟大小</button></div></div>
    <div class="band">${s.sections
      .map((v, i) => {
        if (!v[metric]) return "";
        const pct = (v[metric] / total) * 100,
          name = esc(v.name);
        return `<button data-act="section" data-n="${i}" title="${name} · ${v[metric]} B · ${pct.toFixed(2)}%" style="flex:${v[metric]} 1 0;background:${color(i)}" aria-label="查看 ${name}">${pct > 20 ? name + " <em>" + pct.toFixed(1) + "%</em>" : ""}</button>`;
      })
      .join("")}</div>
    <div class="scroll"><table><thead><tr><th>区段名</th><th>RVA</th><th>${metric === "size" ? "文件" : "虚拟"}大小</th><th>权限</th><th>信息熵</th></tr></thead>
    <tbody>${s.sections
      .map(
        (
          v,
          i,
        ) => `<tr data-n="${i}"><td><span class="swatch" style="background:${color(i)}"></span>${esc(v.name)}</td>
    <td>${hex(v.rva)}</td><td title="${v[metric]} B">${bytes(v[metric])}</td><td><span class="perm">${esc(v.flags)}</span></td>
    <td><span class="ent">${v.entropy.toFixed(2)}<span class="meter"><div style="background:${color(i)};width:${(v.entropy / 8) * 100}%"></div></span></span></td></tr>`,
      )
      .join("")}</tbody></table></div></section>`;
}
function imports() {
  return `<section class="card" id="imports-card"><div class="card-head">${icon("link")}<h2>导入表</h2><span class="count">${s.importTotal}</span><span class="spacer"></span><span class="muted">${s.importCount} 个导入符号</span></div>
  ${s.imports.map((i) => `<details><summary>${icon("right")}<b>${esc(i.name)}</b><span class="spacer"></span><span class="muted">${i.count} 个符号</span></summary><div class="symbols">${i.symbols.map((n) => "<code>" + esc(n) + "</code>").join("")}${i.symbols.length < i.count ? "仅列出前 200 个" : ""}</div></details>`).join("") || '<div class="text">未解析到普通导入项。</div>'}
  ${s.importTotal > 128 ? '<div class="text">仅展示前 128 个库。</div>' : ""}</section>
  <section class="card"><div class="card-head">${icon("file")}<h2>文件信息</h2></div><div class="text"><p>入口 RVA　${hex(s.entry)}　 ·　 映像大小　${bytes(s.image)}</p>${s.kind === "dll" ? "<p>样本类型　DLL（动态链接库，只支持静态分析）</p>" : ""}${s.elevation ? `<p>执行级别　${esc(s.elevation)}${elevationLabels[s.elevation] ? `（${esc(elevationLabels[s.elevation])}）` : ""}</p>` : ""}${s.overlay ? `<p>覆盖层　PE 末尾还有 ${bytes(s.overlay)} 附加数据（未解析）</p>` : ""}<p>路径　${esc(s.path)}</p><p>SHA-256　<code>${esc(s.sha)}</code></p></div></section>`;
}
function exportsCard() {
  const ex = s.exports ?? [];
  if (!ex.length) return "";
  const total = s.exportTotal ?? ex.length;
  return `<section class="card" id="exports-card"><div class="card-head">${icon("link")}<h2>导出表</h2><span class="count">${total}</span><span class="spacer"></span><span class="muted">${ex.length} 个已列出</span></div>
  <div class="symbols">${ex.map((e) => `<code title="序号 ${e.ordinal}${e.forwarder ? " · 转发到 " + esc(e.forwarder) : ""}">${esc(e.name)}${e.forwarder ? " → " + esc(e.forwarder) : ""}</code>`).join("")}</div>
  ${total > ex.length ? '<div class="text">仅列出前 200 个符号。</div>' : ""}</section>`;
}
function researchCard() {
  return `<section class="card" id="research-card"><div class="card-head">${icon("binary")}<h2>静态研究</h2></div><div class="text"><p>让 AI 先静态研究程序，再用 Frida 调试验证：AI 通过已有的 shell 能力运行 <code>worker.py</code> 的静态研究命令（只读取文件，不运行程序）——<code>peinfo</code> 查看 PE/编译信息与 PDB，<code>strings</code> 搜索 ASCII/UTF-16 字符串，<code>functions</code> 列出函数，<code>disasm</code> 反汇编代码（注释标出导入 API），<code>xrefs</code> 查找交叉引用；也可用 <code>file</code> 参数分析同目录伴随 DLL/EXE 的同等内容。</p><p>例如：“先用静态研究看看入口函数做了什么”“搜索登录相关字符串，找到引用它的函数并读汇编”“分析同目录的 Helper.dll 导出和调用关系”。Frida 只作为调试和验证运行时行为的手段。</p></div></section>`;
}
function assets() {
  const res = s.resources ?? [],
    files = s.files ?? [];
  if (!res.length && !files.length && !s.overlay) return "";
  const peCount = res.filter((r) => r.pe).length;
  const seen = new Set((c.dynamic?.modulesSeen ?? []).map((n) => n.toLowerCase()));
  const kindText = { dll: "DLL", exe: "EXE", file: "文件" };
  return `<section class="card" id="assets-card"><div class="card-head">${icon("file")}<h2>资源与同目录文件</h2><span class="count">${res.length + files.length}</span></div>
  ${s.overlay ? `<div class="text"><p>覆盖层：PE 最后一个区段之后还有 <strong>${bytes(s.overlay)}</strong> 附加数据（未解析）。</p></div>` : ""}
  ${
    res.length
      ? `<div class="text"><p><b>嵌入资源</b> ${s.resourceTotal ?? res.length} 项${peCount ? `，其中 ${peCount} 项以 MZ/PE 头开头，疑似嵌入的 DLL 或 EXE` : ""}。</p></div>
    <div class="scroll"><table><thead><tr><th>类型</th><th>名称</th><th>语言</th><th>大小</th><th>嵌入 PE</th></tr></thead><tbody>${res
      .map(
        (r) =>
          `<tr><td>${esc(r.type)}</td><td>${esc(r.name)}</td><td>${r.lang || "—"}</td><td title="${r.size} B">${bytes(r.size)}</td><td>${r.pe ? `<span class="badge admin">${esc(r.pe.arch)} ${esc(r.pe.format)}</span>` : "—"}</td></tr>`,
      )
      .join("")}</tbody></table></div>${(s.resourceTotal ?? res.length) > res.length ? `<div class="text">仅列出前 ${res.length} 项资源。</div>` : ""}`
      : ""
  }
  ${
    files.length
      ? `<div class="text"><p><b>同目录文件</b> ${s.fileTotal ?? files.length} 个${(s.fileTotal ?? files.length) > files.length ? `（仅列出前 ${files.length} 个）` : ""}。DLL/EXE 可与静态导入表和运行时模块对照；“分析”会把它作为新样本打开静态信息。</p></div>
    <div class="scroll"><table><thead><tr><th>文件</th><th>类型</th><th>架构</th><th>大小</th><th>导出</th><th>关联</th><th></th></tr></thead><tbody>${files
      .map((f) => {
        const key = f.name.toLowerCase();
        const imported = s.imports.some((i) => i.name.toLowerCase() === key);
        const loaded = seen.has(key);
        const tags =
          [
            imported ? '<span class="badge">导入表</span>' : "",
            loaded ? '<span class="badge">运行时已加载</span>' : "",
          ]
            .filter(Boolean)
            .join(" ") || "—";
        return `<tr><td>${esc(f.name)}</td><td>${esc(kindText[f.kind] || "文件")}</td><td>${esc(f.arch || "—")}${f.format ? " " + esc(f.format) : ""}</td><td title="${f.size} B">${bytes(f.size)}</td><td>${f.exports === undefined ? "—" : f.exports}</td><td>${tags}</td><td>${f.kind === "dll" || f.kind === "exe" ? `<button class="outline" type="button" data-act="sibling" data-name="${esc(f.name)}">分析</button>` : ""}</td></tr>`;
      })
      .join("")}</tbody></table></div>`
      : ""
  }
  </section>`;
}
const thinkingLabels = { off: "关闭", minimal: "极低", low: "低", medium: "中", high: "高", xhigh: "极高", max: "最高" };
function thinkingSelect() {
  const info = data?.thinking || { level: "off", effective: "off", levels: [] };
  const levels = Array.isArray(info.levels) ? info.levels : [];
  const enabled = !!model && levels.length > 1;
  const current = enabled ? (levels.includes(info.effective) ? info.effective : levels[0]) : "off";
  const title = !model
    ? "连接模型后可调节思考强度"
    : !enabled
      ? "当前模型不支持调节思考强度"
      : "思考强度随模型配置保存，用于后续模型请求";
  const options = enabled
    ? levels.map((l) => `<option value="${esc(l)}" ${l === current ? "selected" : ""}>${esc(thinkingLabels[l] || l)}</option>`).join("")
    : `<option value="off">${model ? "不支持" : "未连接"}</option>`;
  return `<label class="thinking" title="${esc(title)}"><span>思考强度</span><select id="thinking-level" aria-label="思考强度" ${enabled ? "" : "disabled"}>${options}</select></label>`;
}
function switchHtml(id, label, checked, disabled, title) {
  return `<label class="switch" title="${esc(title)}"><input type="checkbox" id="${id}" role="switch" ${checked ? "checked" : ""} ${disabled ? "disabled" : ""}><span class="knob"></span><span class="switch-label">${esc(label)}</span></label>`;
}
function fridaSwitch() {
  if (assistantView === "inject") return injectorSwitch();
  const on = live();
  const dll = s?.kind === "dll";
  const canStart = !!c && !dll && ["static", "failed", "complete", "ended"].includes(c.phase);
  const disabled = !on && !canStart;
  let title = !c
    ? "请先选择程序"
    : dll
      ? "DLL 不能直接运行，只支持静态分析；可在加载它的 EXE 任务中打开 Frida 观测运行时模块"
      : on
        ? "关闭：停止 Frida 观测并生成报告（默认保留程序运行）"
        : c.phase === "complete"
          ? "重新打开：再次确认运行并启动 Frida，在同一任务里继续观测"
          : c.phase === "ended"
            ? "重新打开：再次确认运行并启动 Frida"
            : "打开并确认后：用 Frida Spawn 在本机运行程序（无沙箱）";
  if (!on && canStart && needsAdmin(s) && data?.elevated === false)
    title = "该程序要求管理员权限：打开开关后会请求以管理员身份重新启动 TracePi。" + title;
  return switchHtml("frida-switch", "Frida 注入", on, disabled, title);
}
function fridaConfirm() {
  if (!c || !s || s.kind === "dll") return;
  if (live()) return openPanel("dynamic-card");
  if (!["static", "failed", "complete", "ended"].includes(c.phase)) return;
  const previous = chat.findLast((t) => t.q && !t.action && !t.error)?.q ?? "";
  const again = c.phase === "complete" || c.phase === "ended";
  // 清单声明需要提升权限，或上次启动因 0x2e4 被拒绝：普通权限下必然失败，直接提供一键提权重启。
  const adminLevel = needsAdmin(s) ? s.elevation : /0x2e4|管理员权限/.test(c.error || "") ? "" : null;
  const canElevate = adminLevel !== null && data?.elevated === false;
  const levelText = adminLevel ? `（${esc(adminLevel)}）` : "";
  const admin =
    adminLevel === null
      ? ""
      : data?.elevated === true
        ? `<p class="muted">该程序要求管理员权限${levelText}；TracePi 正以管理员身份运行，可直接启动。</p>`
        : canElevate
          ? `<p class="bad">该程序要求管理员权限${levelText}，Frida 以普通权限无法启动它（Win32 错误 740 / 0x2e4）。点击下方按钮后 Windows 会弹出 UAC 确认，同意后 TracePi 将以管理员身份重新启动并回到当前任务，再确认一次即可运行。也可以关闭 TracePi 后右键「启动工作台.cmd」选择「以管理员身份运行」。</p>`
          : `<p class="bad">该程序要求管理员权限${levelText}；若启动失败（错误 0x2e4），请以管理员身份运行 TracePi。</p>`;
  popup(
    again || c.error ? "重新运行并启动 Frida？" : "在本机运行并启动 Frida？",
    `<p class="target-path" dir="ltr">${esc(s.path)}</p>
    ${c.error ? `<p class="bad">上次启动失败：${esc(c.error)}</p>` : ""}
    ${admin}
    ${
      again
        ? `<p class="muted">${
            c.phase === "complete"
              ? "将开始新的观测会话：停止时会按最新记录重新生成报告并更新测试结果；对话、功能文档、调用记录和注入数据保留。"
              : "将开始新的观测会话，替换当前尚未生成报告的观测快照；对话、功能文档和调用记录保留。"
          }</p>`
        : ""
    }
    <div class="warning">${icon("alert")}<span>在本机直接运行，无沙箱。程序可读写文件、联网并留下子进程。仅运行可信且获授权的程序。</span></div>
    ${
      model && !canElevate
        ? `<label class="review"><input id="fridaReview" type="checkbox">同时使用 Pi 研判并写入报告</label>
      <div id="fridaReviewOptions" hidden><input id="fridaGoal" maxlength="350" aria-label="分析目标" placeholder="留空沿用最近的分析问题" value="${esc(previous.slice(0, 350))}">
      <p>将目标和分析证据发送给 ${esc(modelName())}。</p></div>`
        : ""
    }`,
    canElevate ? "以管理员身份重新启动" : "确认运行并启动",
    canElevate ? "frida-elevate" : "frida-start",
  );
}
async function toggleFrida(el) {
  if (el.checked) {
    el.checked = false;
    fridaConfirm();
    return;
  }
  if (!live()) {
    el.checked = false;
    return;
  }
  el.disabled = true;
  const closeTarget = !!$("#close-target")?.checked;
  try {
    await task("正在停止 Frida 并整理报告…", async () => {
      const x = await api("finish", { id: c.id, confirm: true, closeTarget });
      load(x);
      toast("Frida 已停止，报告已生成；可随时重新打开开关继续观测。");
    });
  } finally {
    // 停止失败（例如本地服务已断开）时把开关恢复到真实状态，避免界面卡在错误的状态。
    if (el.isConnected) {
      el.disabled = false;
      el.checked = live();
    }
  }
}
function panelLogs(scriptId, events) {
  const list = events.filter((e) => e.script === scriptId);
  if (!list.length)
    return '<div class="panel-empty muted">尚无日志。脚本通过 send() 回传的数据会实时流式显示在这里。</div>';
  return list
    .map(
      (e) =>
        `<div class="panel-log${e.type === "error" ? " err" : ""}"><span class="panel-log-meta">#${e.sample} · ${(Number(e.at) / 1000).toFixed(2)}s${e.type === "error" ? " · 错误" : ""}</span><code>${esc(e.data)}</code></div>`,
    )
    .join("");
}
// 「控制面板」视图：集中列出当前任务的全部已注册控制面板（含已停止的历史面板），点击在控制台窗口中打开标签页。
function panels() {
  const scripts = (c?.injections?.scripts ?? [])
    .filter((s) => s.panel)
    .sort((a, b) => String(b.panel.registeredAt || "").localeCompare(String(a.panel.registeredAt || "")));
  return `<section class="card panel-card" id="panels-card"><div class="card-head">${icon("sliders")}<h2>控制面板</h2><span class="count">${scripts.length}</span><span class="spacer"></span><small class="record-mode">全部控制面板 · 点击在控制台窗口中以标签页打开</small></div>
  <div class="text"><p>这里列出当前任务的全部控制面板。控制台窗口把多个控制面板合并为标签页，在标签页中左侧菜单选择操作，中间查看描述、填写输入并执行、查看返回结果，右侧查看收到的消息内容与滚动日志。每个面板右侧的「删除」按钮可移除不需要或过时的控制面板，脚本记录、源码与已回传的事件会保留。只有已注册且带触发按钮的控制面板脚本才能转为 MinHook DLL。</p></div>
  <div class="panel-list">${
    scripts.length
      ? scripts
          .map((s) => {
            const p = s.panel;
            const running = live() && !s.removedAt && !s.error;
            const bidir = isPackableScript(s);
            const status = s.error ? "失败" : running ? "运行中" : s.removedAt ? "已停止" : "未运行";
            return `<div class="panel-item ${running ? "running" : ""}" id="panel-${esc(s.id)}">
      <div class="panel-item-head">
        <button class="panel-open-btn" type="button" data-act="open-panel-page" data-script="${esc(s.id)}" title="在控制台窗口中打开控制面板标签页">
          <span class="panel-open-main">
            <span class="panel-open-title">${icon("spark")}<strong>${esc(p.title)}</strong></span>
            <span class="panel-open-badges"><span class="badge ${running ? "panel-live" : ""}">${esc(status)}</span><span class="badge ${bidir ? "panel-live" : ""}">${bidir ? "双向通信 · " + p.buttons.length + " 个操作" : "仅日志"}</span></span>
            <span class="panel-open-meta"><code>${esc(s.id)}</code> · 注入 #${s.sample} · 回传 ${s.events} 条 · 点击在控制台标签页中打开</span>
          </span>
          <span class="panel-open-arrow">${icon("right")}</span>
        </button>
        <button class="panel-delete" type="button" data-act="delete-panel" data-script="${esc(s.id)}" title="删除控制面板「${esc(p.title)}」" aria-label="删除控制面板 ${esc(p.title)}">${icon("trash")}<span>删除</span></button>
      </div>
      <div class="panel-item-body">
        <div class="script-purpose">${esc(s.purpose || "（未填写用途说明）")}</div>
        ${p.description ? `<div class="panel-item-desc">${esc(p.description)}</div>` : ""}
        <details class="script-source"><summary>查看脚本 · ${(s.source || "").length} 字符</summary><pre><code>${esc(s.source || "")}</code></pre></details>
      </div>
    </div>`;
          })
          .join("")
      : '<div class="panel-empty muted">当前任务还没有已注册的控制面板。Frida 运行时，可让注入助手编写并注入脚本后注册控制面板。</div>'
  }</div></section>`;
}
function scriptStatus(s) {
  if (s.error) return "失败：" + s.error;
  if (s.removedAt) return "已停止";
  return live() ? "运行中" : "未运行";
}
// 「注入脚本」视图（注入助手工具栏）的脚本列表：显示每个脚本的用途与源码；只有已注册双向控制面板的脚本可转为 MinHook，打包选择在「打包脚本」视图。
function scriptsCard() {
  const scripts = c?.injections?.scripts ?? [];
  const panelIds = new Set(scripts.filter((s) => s.panel).map((s) => s.id));
  const events = (c?.injections?.events ?? []).filter((e) => !panelIds.has(e.script));
  const packableCount = scripts.filter(isPackableScript).length;
  return `<section class="card inj-card" id="scripts-card"><div class="card-head">${icon("spark")}<h2>注入脚本</h2><span class="count">${scripts.length}</span><span class="spacer"></span><small class="record-mode">${packableCount} 个可转 MinHook · 在「打包脚本」中选择</small></div>
    <div class="text"><p>${live() ? "Frida 运行中，注入已自动开启：主聊天或「注入助手」可以让 AI 编写 Frida 注入脚本并注入当前进程，日志通过流式通道实时回传，不限制条数或长度。" : "观测已结束，注入脚本已停止，以下为已回传的数据；仍可在「注入助手」中查看脚本控制面板。"}只有已注册控制面板且能双向通信（带触发按钮的 handlers）的脚本才需要转为 MinHook；普通探针脚本不转换，可在注入助手工具栏的「打包脚本」视图中勾选脚本，再在「打包会话」中开启打包。</p></div>
    ${
      scripts.length
        ? `<div class="script-list">${scripts
            .map((s) => {
              const packable = isPackableScript(s);
              const badge = packable
                ? `<span class="badge panel-live">双向控制面板 · ${s.panel.buttons.length} 个操作</span>`
                : s.panel
                  ? '<span class="badge">控制面板无按钮 · 不可转换</span>'
                  : '<span class="badge">普通脚本 · 不转换</span>';
              return `<div class="script-item ${packable ? "" : "not-packable"}">
          <div class="script-main">
            <div class="script-head"><code>${esc(s.id)}</code><span class="badge">${esc(scriptStatus(s))}</span>${badge}<span class="muted">注入 #${s.sample} · 回传 ${s.events} 条</span></div>
            <div class="script-purpose">${esc(s.purpose || "（脚本没有填写用途说明）")}</div>
            <div class="muted script-hint">${packable ? "已注册双向控制面板：可在「打包脚本」视图中勾选，将转换为 MinHook 钩子/动作，并可通过 WebSocket 触发操作、接收事件。" : "未注册带触发按钮的控制面板：只保留为 Frida 注入脚本，不转换为 MinHook。"}</div>
            <details class="script-source"><summary>查看脚本源码 · ${(s.source || "").length} 字符</summary><pre><code>${esc(s.source || "")}</code></pre></details>
          </div>
        </div>`;
            })
            .join("")}</div>`
        : '<div class="text"><p class="muted">当前任务还没有注入脚本。Frida 运行期间，可在注入助手对话中让 AI 编写并注入脚本，注册控制面板后会出现在这里。</p></div>'
    }
    ${
      events.length
        ? `<div class="scroll inj-events"><table><thead><tr><th>脚本</th><th>采样</th><th>数据</th></tr></thead><tbody>${events
            .map((e) => `<tr><td>${esc(e.script)}</td><td>#${e.sample}</td><td><code>${esc(e.data)}</code></td></tr>`)
            .join("")}</tbody></table></div>`
        : panelIds.size
          ? '<div class="text"><p class="muted">控制面板脚本的日志请在控制台窗口的标签页中查看（点击上方控制面板条目打开）。</p></div>'
          : scripts.length
            ? '<div class="text"><p>尚未收到脚本回传的数据。</p></div>'
            : ""
    }</section>`;
}
function packagingStatusText(p) {
  return { preparing: "准备中", converting: "注入助手转换脚本中", building: "编译 MinHook DLL 中", ready: "打包完成", failed: "打包失败" }[p.status] || p.status;
}
// 「打包脚本」视图（注入助手工具栏）的脚本选择：只把可转换的双向控制面板脚本列为可勾选项，其余脚本折叠显示为不可转换。
function packageScriptsCard() {
  const scripts = c?.injections?.scripts ?? [];
  const packable = scripts.filter(isPackableScript);
  const blocked = scripts.filter((v) => !isPackableScript(v));
  const selected = packable.filter((v) => selectedScripts.has(v.id));
  return `<section class="card package-scripts-card" id="package-scripts-card"><div class="card-head">${icon("check")}<h2>选择打包脚本</h2><span class="count">${packable.length}</span><span class="spacer"></span><small class="record-mode" id="package-selected-count">已选 ${selected.length} / ${packable.length} 个可转换脚本</small></div>
  <div class="text"><p>勾选要转换为 MinHook 的脚本：只有已注册控制面板且带触发按钮（能双向通信）的脚本才能转换，新注册的可转换脚本默认已勾选；普通探针脚本不转换。选好后切换到工具栏的「打包会话」开启打包。</p></div>
  ${
    packable.length
      ? `<div class="scripts-head-actions"><button class="outline" type="button" data-act="select-all-scripts">全选可转换</button><button class="outline" type="button" data-act="select-none-scripts">清空选择</button><button class="outline" type="button" data-act="jump" data-target="package-card">前往打包会话</button><span class="muted">展开可查看用途与脚本源码</span></div>
    <div class="script-list">${packable
      .map((s) => {
        const on = selectedScripts.has(s.id);
        return `<div class="script-item ${on ? "on" : ""}">
          <input type="checkbox" data-script-select="${esc(s.id)}" ${on ? "checked" : ""} aria-label="选择脚本 ${esc(s.id)} 用于 MinHook 打包">
          <div class="script-main">
            <div class="script-head"><code>${esc(s.id)}</code><span class="badge">${esc(scriptStatus(s))}</span><span class="badge panel-live">双向控制面板 · ${s.panel.buttons.length} 个操作</span><span class="muted">注入 #${s.sample} · 回传 ${s.events} 条</span></div>
            <div class="script-purpose">${esc(s.purpose || "（脚本没有填写用途说明）")}</div>
            <div class="muted script-hint">控制面板：${esc(s.panel.title)}</div>
            <details class="script-source"><summary>查看脚本源码 · ${(s.source || "").length} 字符</summary><pre><code>${esc(s.source || "")}</code></pre></details>
          </div>
        </div>`;
      })
      .join("")}</div>`
      : '<div class="text"><p class="muted">当前没有可转换的双向控制面板脚本：需要先在 Frida 运行期间注册带触发按钮的控制面板。</p></div>'
  }
  ${
    blocked.length
      ? `<details class="blocked-scripts"><summary>不可转换的脚本 · ${blocked.length} 个（普通脚本或控制面板没有按钮）</summary><div class="script-list">${blocked
          .map(
            (s) => `<div class="script-item not-packable"><div class="script-main"><div class="script-head"><code>${esc(s.id)}</code><span class="badge">${esc(scriptStatus(s))}</span>${s.panel ? '<span class="badge">控制面板无按钮 · 不可转换</span>' : '<span class="badge">普通脚本 · 不转换</span>'}<span class="muted">注入 #${s.sample} · 回传 ${s.events} 条</span></div><div class="script-purpose">${esc(s.purpose || "（脚本没有填写用途说明）")}</div></div></div>`,
          )
          .join("")}</div></details>`
      : ""
  }
  </section>`;
}
// 打包会话视图（注入助手工具栏）：只把选中的双向控制面板脚本交给注入助手转换并编译为带 WebSocket 服务的 DLL。
function packageCard() {
  const p = c?.packaging;
  const scripts = c?.injections?.scripts ?? [];
  const packable = scripts.filter(isPackableScript);
  const selected = scripts.filter((s) => selectedScripts.has(s.id) && isPackableScript(s));
  const running = !!p && ["preparing", "converting", "building"].includes(p.status);
  const archOk = ["x64", "x86"].includes(c?.sample?.arch);
  const port = p?.port ?? packagePort;
  const logs = p?.logs ?? [];
  return `<section class="card package-card" id="package-card"><div class="card-head">${icon("binary")}<h2>MinHook 打包会话</h2>${p ? `<span class="badge pkg-${esc(p.status)}">${esc(packagingStatusText(p))}</span>` : ""}<span class="spacer"></span><small class="record-mode">${esc(c?.sample?.arch || "")} · 端口 ${esc(String(port))}</small></div>
  <div class="text"><p>只转换选中的双向控制面板脚本（左侧操作按钮 + 日志/事件回传）：先在工具栏的「打包脚本」视图勾选脚本，再由注入助手转换为 MinHook 原生钩子与动作并编译为 <code>TracePiHooks.dll</code>；DLL 内置 WebSocket 服务（仅监听 127.0.0.1），外部客户端可发送命令管理或触发动作，钩子数据会以事件消息推送出来。</p>
  ${!archOk ? `<p class="bad">当前样本架构 ${esc(c?.sample?.arch || "未知")} 不受支持：MinHook 打包仅支持 x64 / x86（ARM64 不支持）。</p>` : ""}
  ${!packable.length ? '<p class="muted">当前没有可转换的控制面板脚本：需要先在 Frida 运行期间注册带触发按钮的双向控制面板。</p>' : ""}</div>
  <div class="package-form">
    <button class="outline" type="button" data-act="jump" data-target="package-scripts-card">${icon("check")}选择脚本</button>
    <label class="port-field">WebSocket 端口 <input id="package-port" type="number" min="1024" max="65535" value="${esc(String(port))}" ${running ? "disabled" : ""}></label>
    <span class="muted">已选 ${selected.length} / ${packable.length} 个控制面板脚本</span>
    <span class="spacer"></span>
    <button class="primary" type="button" data-act="package-start" ${running || !selected.length || !archOk ? "disabled" : ""}>${icon("play")}${running ? "打包中…" : p ? "重新开启打包会话" : "开启打包会话"}</button>
  </div>
  <div class="selected-summary">${selected.length ? selected.map((s) => `<span class="chip" title="${esc(s.purpose || "")}"><code>${esc(s.id)}</code>${esc((s.purpose || "未填写用途").slice(0, 60))}</span>`).join("") : `<span class="muted">${packable.length ? "请先在工具栏的「打包脚本」视图中勾选至少一个双向控制面板脚本。" : "注册带按钮的控制面板后，可在「打包脚本」视图中选择脚本并开启打包会话。"}</span>`}</div>
  ${
    p
      ? `<div class="package-status">
    <p><strong>${esc(packagingStatusText(p))}</strong> · ${esc(p.stage || "")}${p.model ? " · 模型 " + esc(p.model) : ""} · 已尝试 ${p.attempts ?? 0} 次 · 会话 ${esc(String(p.id || "").slice(0, 8))}</p>
    ${p.error ? `<p class="bad">${esc(p.error)}</p>` : ""}
    ${
      p.dllFile
        ? `<div class="pkg-result"><div><strong>TracePiHooks.dll</strong> <span class="muted">${bytes(p.dllBytes || 0)} · SHA-256 ${esc(String(p.dllSha || "").slice(0, 16))}…</span><br><code>cases/${esc(c.id)}/package/${esc(p.dllFile)}</code></div><span class="spacer"></span><button class="outline" type="button" data-act="download-package">${icon("download")}下载 DLL</button></div>
    <div class="ws-info"><p>WebSocket：<code>ws://127.0.0.1:${esc(String(p.port))}</code>（DLL 加载后自动启动；可用环境变量 <code>TRACEPI_WS_PORT</code> 覆盖，或调用导出函数 <code>TracePiStart(port)</code>；<code>TRACEPI_HOOKS_DISABLED=1</code> 可让钩子默认停用）。</p>
    <details><summary>外部调度协议与命令</summary><pre><code>${esc(PACKAGE_WS_PROTOCOL)}</code></pre></details></div>`
        : ""
    }
    <div class="pkg-actions">
      <button class="outline" type="button" data-act="package-build" ${p.sourceFile ? "" : "disabled"} title="${p.sourceFile ? "用当前 hooks.gen.cpp 重新编译" : "还没有生成的 hooks.gen.cpp"}">${icon("refresh")}重新编译</button>
      <button class="outline" type="button" data-act="fix-package">${icon("spark")}${p.status === "failed" ? "让注入助手修复" : "让注入助手调整"}</button>
    </div>
    ${logs.length ? `<details class="pkg-logs" ${running ? "open" : ""}><summary>打包过程日志 · ${logs.length} 条</summary><div class="pkg-log-list">${logs.map((l) => `<div class="pkg-log"><span class="panel-log-meta">${new Date(l.at).toLocaleTimeString("zh-CN", { hour12: false })}</span><span>${esc(l.text)}</span></div>`).join("")}</div></details>` : ""}
    ${p.buildLog ? `<details class="pkg-buildlog"><summary>编译器输出</summary><pre><code>${esc(p.buildLog)}</code></pre></details>` : ""}
  </div>`
      : ""
  }
  </section>`;
}
const injectorActive = (inj = c?.injector) => ["starting", "running", "stopping"].includes(inj?.status);
function injectorStatusText(inj) {
  return { starting: "启动中", running: "注入运行中", stopping: "正在停止", stopped: "已停止", failed: "注入失败", exited: "目标进程已退出" }[inj?.status] || "未注入";
}
function injectorReadiness() {
  if (!c) return "请先选择程序。";
  if (s?.kind === "dll") return "DLL 不能直接运行，请选择加载它的 EXE 任务。";
  const p = c.packaging;
  if (!p || p.status !== "ready" || !p.dllFile) return "请先在「打包会话」中完成打包，生成 TracePiHooks.dll。";
  if (!["x64", "x86"].includes(s?.arch)) return "注入器仅支持 x64 / x86 样本。";
  return "";
}
function injectorSwitchState() {
  const status = c?.injector?.status;
  const active = ["starting", "running", "stopping"].includes(status);
  const reason = injectorReadiness();
  const disabled = active ? status !== "running" : !!reason;
  let title;
  if (!c) title = "请先选择程序";
  else if (reason) title = reason;
  else if (status === "starting") title = "注入器正在启动程序并注入 TracePiHooks.dll…";
  else if (status === "stopping") title = "正在停止注入器会话…";
  else if (active) title = "关闭：停止注入器会话并停用目标进程中的 TracePiHooks 钩子与 WebSocket（默认保留程序运行）";
  else title = "打开并确认后：用注入器在本机运行程序并注入 TracePiHooks.dll（无沙箱）";
  return { on: active, disabled, title };
}
function injectorSwitch() {
  const state = injectorSwitchState();
  return switchHtml("injector-switch", "注入器注入", state.on, state.disabled, state.title);
}
function syncInjectorCompose() {
  const el = $("#injector-switch");
  if (!el || !c) return;
  const state = injectorSwitchState();
  el.checked = state.on;
  el.disabled = state.disabled;
  const label = el.closest(".switch");
  if (label) label.title = state.title;
}
function injectorConfirm() {
  if (!c || !s) return;
  const reason = injectorReadiness();
  if (reason) {
    toast(reason);
    return;
  }
  const p = c.packaging;
  popup(
    "用注入器运行并注入 TracePiHooks.dll？",
    `<p class="target-path" dir="ltr">${esc(s.path)}</p>
    <p>将启动新的目标进程，并在挂起状态用注入器把 <code>${esc(p.dllFile || "TracePiHooks.dll")}</code>（${esc(s.arch || "")}）注入后恢复运行；DLL 会安装 MinHook 钩子并启动 WebSocket 服务 <code>ws://127.0.0.1:${esc(String(p.port))}</code>。</p>
    <div class="warning">${icon("alert")}<span>注入器会在本机直接运行目标程序，无沙箱。程序与钩子动作可读写文件、联网并留下子进程；仅运行可信且获授权的程序。</span></div>
    <p class="muted">注入完成后会自动切到「测试」视图，可实时查看钩子、触发动作与事件；关闭「注入器注入」开关会调用 TracePiStop 停用钩子与 WebSocket，目标进程默认保留运行。</p>`,
    "确认注入",
    "injector-start",
  );
}
async function toggleInjector(el) {
  if (el.checked) {
    el.checked = false;
    injectorConfirm();
    return;
  }
  const status = c?.injector?.status;
  if (!c || !["starting", "running"].includes(status)) {
    el.checked = ["starting", "running", "stopping"].includes(status);
    return;
  }
  await stopInjectorSession(el);
}
async function stopInjectorSession(el) {
  if (!c || !injectorActive()) return;
  if (el) el.disabled = true;
  try {
    await task("正在停止注入器并停用 TracePiHooks 钩子…", async () => {
      const x = await api("injector-stop", { id: c.id });
      load(x);
      toast("注入器会话已停止：钩子与 WebSocket 已停用（目标进程保留运行）。");
    });
  } finally {
    if (el?.isConnected) {
      const state = injectorSwitchState();
      el.disabled = state.disabled;
      el.checked = state.on;
    }
  }
}
function injectorTestCard() {
  const p = c?.packaging;
  const inj = c?.injector;
  const status = inj?.status;
  const active = injectorActive(inj);
  const busy = status === "starting" || status === "stopping";
  const reason = injectorReadiness();
  const ready = !!p && p.status === "ready" && !reason;
  const port = inj?.port ?? p?.port;
  return `<section class="card injector-test-card" id="inject-test-card">
    <div class="card-head">${icon("play")}<h2>注入器测试</h2><span class="badge ${status === "running" ? "panel-live" : ""}">${esc(injectorStatusText(inj))}</span><span class="spacer"></span><small class="record-mode">${esc(s?.arch || "")}${port ? " · 端口 " + esc(String(port)) : ""}</small></div>
    <div class="text"><p>用注入器在本机启动目标程序并注入已打包的 <code>TracePiHooks.dll</code>（挂起启动 → 远程 LoadLibrary → 恢复运行），然后在下方控制面板中直接执行打包脚本的菜单操作，并实时查看钩子与 WebSocket 事件。也可以在聊天框下方切换「注入器注入」开关执行同样的注入会话。</p>
    ${inj?.error ? `<p class="bad">${esc(inj.error)}</p>` : ""}
    ${!ready && !active ? `<p class="bad">${esc(reason || "当前没有可测试的 TracePiHooks.dll。")}</p>` : ""}
    ${ready ? `<p class="muted">DLL ${esc(p.dllFile || "TracePiHooks.dll")}（${bytes(p.dllBytes || 0)}）· ${p.scripts?.length ?? 0} 个脚本 · 目标 ${esc(s.path)}</p>` : ""}</div>
    <div class="package-form">
      ${
        active
          ? `<button class="outline" type="button" data-act="injector-stop" ${busy ? "disabled" : ""}>${icon("pause")}停止注入</button>`
          : `<button class="primary" type="button" data-act="injector-request" ${ready ? "" : "disabled"}>${icon("play")}启动并注入</button>`
      }
      ${!ready ? `<button class="outline" type="button" data-act="jump" data-target="package-card">${icon("binary")}前往打包会话</button>` : ""}
      <span class="spacer"></span>
      <small class="muted">${active ? `目标 PID ${esc(String(inj?.pid ?? "—"))}${inj?.base ? " · DLL 基址 " + esc(inj.base) : ""}` : status ? "上次会话：" + esc(injectorStatusText(inj)) : "尚未使用注入器"}</small>
    </div>
    ${
      status === "running"
        ? `<div class="injtest-ws" id="injtest-ws">
      <div id="injtest-ws-head"></div>
      <div id="injtest-panels"></div>
      <div id="injtest-hooks"></div>
      <div id="injtest-actions"></div>
      <div id="injtest-result"></div>
      <div id="injtest-events"></div>
    </div>`
        : active
          ? `<div class="text"><p class="muted">${status === "stopping" ? "正在停止注入器会话…" : "注入器正在启动目标程序并注入 TracePiHooks.dll，完成后这里会自动连接 WebSocket 测试通道。"}</p></div>`
          : `<div class="text"><p class="muted">${status ? "注入器已停止或目标进程已退出。" : "尚未注入。"}再次打开「注入器注入」开关会启动新的目标进程并重新连接测试通道；停止注入只停用钩子与 WebSocket，目标进程默认保留运行。</p></div>`
    }
  </section>`;
}
function injectorPanelModel() {
  const actions = injectorWs.status?.actions ?? [];
  const scriptsMeta = c?.injections?.scripts ?? [];
  const packed = Array.isArray(c?.packaging?.scripts) ? c.packaging.scripts : [];
  const order = [];
  const seen = new Set();
  const add = (id) => {
    if (id && !seen.has(id)) {
      seen.add(id);
      order.push(id);
    }
  };
  for (const id of packed) add(id);
  for (const a of actions) add(a?.script || "");
  if (!order.length) for (const s of scriptsMeta) if (s.panel) add(s.id);
  const out = [];
  for (const id of order) {
    if (!id) continue;
    const meta = scriptsMeta.find((s) => s.id === id);
    const panel = meta?.panel;
    const scriptActions = actions.filter(
      (a) => a && (a.script === id || (!a.script && typeof a.id === "string" && a.id.startsWith(id + "_"))),
    );
    let buttons;
    if (panel?.buttons?.length) {
      buttons = panel.buttons.map((b) => {
        const direct = scriptActions.find((a) => a.id === id + "_" + b.id);
        const suffix = scriptActions.find((a) => typeof a.id === "string" && a.id.endsWith("_" + b.id));
        const byLabel = scriptActions.find((a) => a.label && b.label && a.label === b.label);
        const act = direct || suffix || byLabel || null;
        return { ...b, actionId: act?.id || "", available: !!act };
      });
    } else {
      buttons = scriptActions.map((a) => {
        const prefix = id + "_";
        const bid = typeof a.id === "string" && a.id.startsWith(prefix) ? a.id.slice(prefix.length) : String(a.id || "");
        return { id: bid, label: a.label || bid, description: "", actionId: a.id, available: true };
      });
    }
    if (!buttons.length) continue;
    out.push({
      id,
      title: panel?.title || id,
      purpose: meta?.purpose || panel?.description || "",
      description: panel?.description || "",
      buttons,
    });
  }
  return out;
}
function injectorMatchedActionIds() {
  const ids = new Set();
  for (const s of injectorPanelModel()) for (const b of s.buttons) if (b.actionId) ids.add(b.actionId);
  return ids;
}
function injcpContext() {
  const model = injectorPanelModel();
  const p = injectorWs.panel;
  let script = model.find((s) => s.id === p.script);
  if (!script) {
    script = model[0];
    if (script) p.script = script.id;
  }
  let btn = script?.buttons.find((b) => b.id === p.button);
  if (!btn && script) {
    btn = script.buttons[0];
    p.button = btn?.id || "";
  }
  return { model, script: script || null, btn: btn || null };
}
function injcpDraftKey(script, btn) {
  return script.id + ":" + btn.id;
}
function injcpDraft(script, btn) {
  if (!btn) return "";
  const key = injcpDraftKey(script, btn);
  if (Object.prototype.hasOwnProperty.call(injectorWs.panel.drafts, key)) return injectorWs.panel.drafts[key];
  return btn.input?.default || "";
}
function injcpTime(value) {
  const t = Number(value);
  if (!Number.isFinite(t) || t <= 0) return "—";
  const d = new Date(t);
  return Number.isNaN(d.getTime()) ? "—" : d.toLocaleTimeString("zh-CN", { hour12: false });
}
function injcpDataObj(data) {
  if (typeof data === "string") {
    try {
      return JSON.parse(data);
    } catch {
      return null;
    }
  }
  return data && typeof data === "object" ? data : null;
}
function injcpPanelEnv(data) {
  const obj = injcpDataObj(data);
  return obj && obj.tracePi === "panel" && typeof obj.action === "string" ? obj : null;
}
function injcpPretty(value) {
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
function injcpEventsOf(scriptId) {
  return injectorWs.events.filter((e) => e && e.script === scriptId);
}
function injcpLastSeq() {
  const events = injectorWs.events;
  return events.length ? events[events.length - 1].seq ?? 0 : 0;
}
function injcpFindResult(scriptId, action, baselineSeq = 0) {
  const events = injectorWs.events;
  for (let i = events.length - 1; i >= 0; i--) {
    const e = events[i];
    if (!e || e.script !== scriptId) continue;
    if (baselineSeq && (e.seq ?? 0) <= baselineSeq) continue;
    const obj = injcpPanelEnv(e.data);
    if (!obj) continue;
    if (action && obj.action !== action) continue;
    return { env: obj, seq: e.seq, time: e.time };
  }
  if (action) {
    const reply = injectorWs.panel.replies[scriptId + ":" + action];
    if (reply) return { env: reply, seq: null, time: reply.at };
  }
  return null;
}
function injcpButtonLabel(script, id) {
  return script?.buttons.find((b) => b.id === id)?.label || id;
}
function injcpEventError(e) {
  if (!e) return false;
  const obj = injcpPanelEnv(e.data);
  if (obj) return obj.ok === false;
  return e.phase === "error";
}
function injcpEventTag(e) {
  if (e.hook) return e.phase || "hook";
  if (e.phase === "message") return "send";
  return e.phase || "事件";
}
function injcpRenderPanelResult(env, run, script, found) {
  const ok = env.ok !== false;
  const inputText =
    typeof env.input === "string" ? env.input : run && run.action === env.action && typeof run.input === "string" ? run.input : null;
  const body = ok
    ? env.result === undefined
      ? "（处理函数没有返回数据）"
      : injcpPretty(env.result)
    : String(env.error ?? "操作失败");
  const label = run && run.action === env.action ? run.label : injcpButtonLabel(script, env.action);
  const meta = found?.seq != null ? `采样 #${esc(String(found.seq))} · ${esc(injcpTime(found.time))}` : found?.time ? esc(injcpTime(found.time)) : "";
  return `<div class="injcp-result-head"><b>${esc(label)}</b><code>${esc(env.action)}</code><span class="badge ${ok ? "ok" : "fail"}">${ok ? "成功" : "失败"}</span><span class="muted">${ok ? "返回结果" : "错误信息"}</span></div>
    ${inputText !== null ? `<div class="injcp-result-input"><span class="muted">输入</span><code>${esc(inputText === "" ? "（空）" : inputText)}</code></div>` : ""}
    <pre${ok ? "" : ' class="injcp-result-error"'}>${esc(body)}</pre>
    ${meta ? `<div class="injcp-result-meta">${meta}</div>` : ""}`;
}
function renderInjcpDesc(script, btn) {
  const host = $("#injcp-desc");
  if (!host) return;
  const badge = $("#injcp-desc-badge");
  if (!btn) {
    if (badge) badge.innerHTML = "";
    host.innerHTML = `<p class="injcp-empty">左侧没有可执行的操作。</p>
      <div class="exec-row"><button class="exec-btn" id="injcp-exec-btn" type="button" data-act="injcp-run" disabled>${icon("play")}<span>执行</span></button><span class="exec-msg" id="injcp-op-msg" role="status"></span></div>`;
    paintInjcpExec();
    return;
  }
  if (badge) badge.innerHTML = `<code>${esc(btn.id)}</code>`;
  const inp = btn.input;
  let inputHtml = "";
  if (inp) {
    const value = injcpDraft(script, btn);
    const max = 4000;
    const control = inp.multiline
      ? `<textarea id="injcp-input" class="injcp-input-control" data-injcp-input="1" rows="4" maxlength="${max}" placeholder="${esc(inp.placeholder || "")}" spellcheck="false">${esc(value)}</textarea>`
      : `<input id="injcp-input" class="injcp-input-control" data-injcp-input="1" type="text" maxlength="${max}" placeholder="${esc(inp.placeholder || "")}" value="${esc(value)}" autocomplete="off" spellcheck="false">`;
    inputHtml = `<div class="injcp-field">
      <label class="injcp-field-label" for="injcp-input"><span>${esc(inp.label || "输入内容")}${inp.required !== false ? '<span class="req" title="必填">*</span>' : '<span class="optional">可选</span>'}</span><span class="injcp-field-count" id="injcp-input-count"></span></label>
      ${control}
      <div class="injcp-field-hint">${inp.multiline ? "支持多行输入，按 Ctrl+Enter 执行" : "按 Enter 执行"}</div>
    </div>`;
  }
  const desc = btn.description || script.description || "执行此操作并在下方查看返回结果。";
  host.innerHTML = `<h3 class="injcp-desc-title">${esc(btn.label)}</h3>
    <p class="injcp-desc-text">${esc(desc)}</p>
    ${btn.available ? "" : '<p class="warn">当前 DLL 未注册该动作，无法执行；请重新打包并启动注入器。</p>'}
    ${inputHtml}
    <div class="exec-row"><button class="exec-btn" id="injcp-exec-btn" type="button" data-act="injcp-run">${icon("play")}<span>执行</span></button><span class="exec-msg" id="injcp-op-msg" role="status"></span></div>`;
  updateInjcpInputCount();
  paintInjcpExec();
}
function updateInjcpInputCount() {
  const el = $("#injcp-input");
  const out = $("#injcp-input-count");
  if (el && out) out.textContent = el.value.length + " / 4000";
}
function injcpSocketOpen() {
  return injectorWs.state === "open" && !!injectorWs.sock && injectorWs.sock.readyState === WebSocket.OPEN;
}
function injcpExecState() {
  const p = injectorWs.panel;
  const { script, btn } = injcpContext();
  const open = injcpSocketOpen();
  let reason = "";
  if (!btn) reason = "没有可执行的操作";
  else if (!script) reason = "没有可用的脚本";
  else if (!btn.available) reason = "当前 DLL 未注册该动作";
  else if (!open) reason = "测试连接未就绪，无法执行";
  else if (p.pending && p.pending !== btn.id) reason = "正在执行其他操作…";
  else if (p.pending === btn.id) reason = "正在执行…";
  else if (btn.input && btn.input.required !== false && !injcpDraft(script, btn).trim())
    reason = "请先填写「" + (btn.input.label || "输入内容") + "」";
  return { reason, busy: p.pending === btn.id, open, script, btn };
}
function paintInjcpExec() {
  const el = $("#injcp-exec-btn");
  if (!el) return;
  const p = injectorWs.panel;
  const { reason, busy, open, script, btn } = injcpExecState();
  el.disabled = !!reason;
  el.title = reason || "通过 DLL WebSocket 在目标进程中执行此操作";
  el.classList.toggle("busy", busy);
  const label = el.querySelector("span");
  if (label) label.textContent = busy ? "执行中…" : "执行";
  const msg = $("#injcp-op-msg");
  if (!msg) return;
  let text = "";
  let cls = "";
  const run = p.lastRun;
  if (p.error) {
    text = p.error;
    cls = "err";
  } else if (p.pending && btn && p.pending === btn.id) text = "正在执行操作…";
  else if (p.pending) text = "正在执行其他操作…";
  else if (!btn) text = "";
  else if (!btn.available) {
    text = "当前 DLL 未注册该动作";
    cls = "err";
  } else if (!open) text = "WebSocket 未连接，只能查看历史记录";
  else if (run && run.script === script?.id && run.action === btn.id) {
    if (run.phase === "error") {
      text = run.error || "操作失败";
      cls = "err";
    } else if (run.phase === "done") {
      const found = injcpFindResult(script.id, run.action, run.baselineSeq || 0);
      if (found && found.env.ok === false) {
        text = "操作返回失败：" + (found.env.error || "未知错误");
        cls = "err";
      } else text = "已执行：" + run.label;
    } else if (run.phase === "waiting") text = "已下发操作，等待 DLL 返回…";
    else text = "正在下发操作…";
  }
  msg.textContent = text;
  msg.className = "exec-msg " + cls;
}
function paintInjcpResult() {
  const host = $("#injcp-result");
  if (!host) return;
  const p = injectorWs.panel;
  const { script } = injcpContext();
  if (!script) return;
  const run = p.lastRun && p.lastRun.script === script.id ? p.lastRun : null;
  let html;
  if (!run) {
    const latest = injcpFindResult(script.id, "");
    html = latest
      ? injcpRenderPanelResult(latest.env, null, script, latest)
      : '<p class="injcp-empty">在左侧菜单选择操作并点击「执行」，返回结果会显示在这里。</p>';
  } else if (run.phase === "error") {
    html = `<div class="injcp-result-head"><b>${esc(run.label)}</b><code>${esc(run.action)}</code><span class="badge fail">失败</span><span class="muted">错误信息</span></div><pre class="injcp-result-error">${esc(run.error || "操作失败")}</pre>`;
  } else if (run.phase === "sending") {
    html = `<div class="injcp-result-pending"><span class="injcp-spinner"></span>正在执行操作「${esc(run.label)}」…</div>`;
  } else {
    const found = injcpFindResult(script.id, run.action, run.baselineSeq || 0);
    html = found
      ? injcpRenderPanelResult(found.env, run, script, found)
      : `<div class="injcp-result-pending"><span class="injcp-spinner"></span>已下发操作「${esc(run.label)}」，等待 DLL 返回结果…</div>`;
  }
  if (html === p.renderedResultHtml) return;
  p.renderedResultHtml = html;
  host.innerHTML = html;
}
function paintInjcpMessage() {
  const host = $("#injcp-message");
  if (!host) return;
  const p = injectorWs.panel;
  const { script } = injcpContext();
  if (!script) return;
  const events = injcpEventsOf(script.id);
  const e = events.at(-1);
  const sub = $("#injcp-message-sub");
  let html;
  if (!e) {
    if (sub) sub.textContent = "";
    html = '<p class="injcp-empty">尚未收到脚本消息。脚本回传与钩子事件会显示在这里。</p>';
  } else {
    if (sub) sub.textContent = "最新 1 条";
    const bad = injcpEventError(e);
    html = `<div class="injcp-msg-meta"><span class="badge ${bad ? "fail" : ""}">${esc(bad ? "错误" : injcpEventTag(e))}</span><span class="muted">#${esc(String(e.seq ?? ""))} · ${esc(injcpTime(e.time))}</span></div><pre class="injcp-message-content">${esc(injcpPretty(e.data))}</pre>`;
  }
  if (html === p.renderedMessageHtml) return;
  p.renderedMessageHtml = html;
  host.innerHTML = html;
}
function injcpLogItemHtml(e) {
  const bad = injcpEventError(e);
  return `<div class="injcp-log${bad ? " err" : ""}"><span class="injcp-log-meta">#${esc(String(e.seq ?? ""))} · ${esc(injcpTime(e.time))} · ${esc(injcpEventTag(e))}</span><pre>${esc(injcpPretty(e.data))}</pre></div>`;
}
function paintInjcpLogs() {
  const list = $("#injcp-logs");
  if (!list) return;
  const p = injectorWs.panel;
  const { script } = injcpContext();
  if (!script) return;
  const events = injcpEventsOf(script.id);
  const count = $("#injcp-log-count");
  if (count) count.textContent = String(events.length);
  const sig = `${script.id}#${events.length}#${events[0]?.seq ?? ""}#${events.at(-1)?.seq ?? ""}`;
  if (sig === p.renderedLogsSig) return;
  p.renderedLogsSig = sig;
  if (!events.length) {
    list.innerHTML = '<div class="injcp-log-empty">尚无日志。脚本回传与钩子事件会实时显示在这里。</div>';
    return;
  }
  const nearBottom = list.scrollHeight - list.scrollTop - list.clientHeight < 80;
  list.innerHTML = events.map(injcpLogItemHtml).join("");
  if (nearBottom) list.scrollTop = list.scrollHeight;
}
function injcpShellHtml() {
  return `<div class="injcp" id="injcp">
    <div class="injcp-head">
      <div class="injtest-section-title">控制面板<span class="spacer"></span><small class="muted">通过 DLL WebSocket 实时执行，与「分析助手 → 控制面板」的菜单一致</small></div>
      <div class="injcp-tabs" id="injcp-tabs"></div>
    </div>
    <div class="injcp-layout">
      <div class="injcp-side">
        <section class="card injcp-card">
          <div class="injcp-card-head"><h3>菜单</h3><span class="count" id="injcp-menu-count">0</span><span class="spacer"></span><small class="muted">选择操作</small></div>
          <div class="injcp-menu-list" id="injcp-menu"></div>
        </section>
        <section class="card injcp-card">
          <div class="injcp-card-head"><h3>脚本</h3><span class="spacer"></span><code id="injcp-script-id"></code></div>
          <div class="injcp-script-body" id="injcp-script"></div>
        </section>
      </div>
      <section class="injcp-center">
        <section class="card injcp-card">
          <div class="injcp-card-head"><h3>描述</h3><span class="spacer"></span><span id="injcp-desc-badge"></span></div>
          <div class="injcp-desc-body" id="injcp-desc"></div>
        </section>
        <section class="card injcp-card">
          <div class="injcp-card-head"><h3>返回结果</h3><span class="spacer"></span><small class="muted">最近一次执行的操作</small></div>
          <div class="injcp-result-body" id="injcp-result"></div>
        </section>
      </section>
      <section class="injcp-right">
        <section class="card injcp-card">
          <div class="injcp-card-head"><h3>收到的消息内容</h3><span class="spacer"></span><small class="muted" id="injcp-message-sub"></small></div>
          <div class="injcp-message-body" id="injcp-message"></div>
        </section>
        <section class="card injcp-card injcp-logs-card">
          <div class="injcp-card-head"><h3>滚动日志</h3><span class="count" id="injcp-log-count">0</span><span class="spacer"></span><small class="muted">实时回传</small></div>
          <div class="injcp-log-list" id="injcp-logs"></div>
        </section>
      </section>
    </div>
  </div>`;
}
function paintInjectorPanels() {
  const host = $("#injtest-panels");
  if (!host) return;
  const p = injectorWs.panel;
  const model = injectorPanelModel();
  if (!model.length) {
    if (p.emptyKey !== "1") {
      p.emptyKey = "1";
      host.innerHTML = `<div class="injcp"><div class="injtest-section-title">控制面板</div><p class="muted">DLL 尚未注册控制面板动作，或当前打包未包含带控制面板的脚本。下方「钩子」与「事件」仍可查看实时状态。</p></div>`;
    }
    return;
  }
  p.emptyKey = "";
  const { script, btn } = injcpContext();
  if (!script) return;
  if (!host.querySelector("#injcp")) {
    host.innerHTML = injcpShellHtml();
    p.tabsKey = "";
    p.menuKey = "";
    p.scriptSig = "";
    p.descKey = "";
    p.renderedResultHtml = null;
    p.renderedMessageHtml = null;
    p.renderedLogsSig = "";
  }
  const tabsKey = script.id + "|" + model.map((s) => `${s.id}:${s.title}`).join("|");
  const tabs = $("#injcp-tabs");
  if (tabs && p.tabsKey !== tabsKey) {
    p.tabsKey = tabsKey;
    tabs.innerHTML = model
      .map(
        (s) =>
          `<button class="injcp-tab${s.id === script.id ? " on" : ""}" type="button" data-act="injcp-tab" data-script="${esc(s.id)}" title="${esc(s.title)}"><code>${esc(s.id)}</code><span class="injcp-tab-title">${esc(s.title)}</span><span class="count">${s.buttons.length}</span></button>`,
      )
      .join("");
  }
  const menuKey = script.id + "#" + (btn?.id || "") + "#" + script.buttons.map((b) => `${b.id}:${b.available ? b.actionId || "1" : "0"}`).join(",");
  const menu = $("#injcp-menu");
  if (menu && p.menuKey !== menuKey) {
    p.menuKey = menuKey;
    menu.innerHTML =
      script.buttons
        .map(
          (b) =>
            `<button class="injcp-menu-item${b.id === btn?.id ? " active" : ""}${b.available ? "" : " unavailable"}" type="button" data-act="injcp-select" data-button="${esc(b.id)}" title="${esc(b.description || b.label)}"><span class="injcp-menu-label">${esc(b.label)}</span><span class="injcp-menu-meta"><code>${esc(b.id)}</code>${b.input ? '<span class="tag">需输入</span>' : ""}${b.available ? "" : '<span class="tag warn-tag">未注册</span>'}</span></button>`,
        )
        .join("") || '<div class="injcp-menu-empty">没有注册操作</div>';
    const count = $("#injcp-menu-count");
    if (count) count.textContent = String(script.buttons.length);
  }
  const events = injcpEventsOf(script.id);
  const scriptSig = `${script.id}#${events.length}#${script.purpose || ""}`;
  const scriptInfo = $("#injcp-script");
  if (scriptInfo && p.scriptSig !== scriptSig) {
    p.scriptSig = scriptSig;
    const sid = $("#injcp-script-id");
    if (sid) sid.textContent = script.id;
    scriptInfo.innerHTML = `<p class="injcp-purpose">${esc(script.purpose || "（脚本没有填写用途说明）")}</p><div class="muted">已打包脚本 · 回传 ${events.length} 条</div>`;
  }
  const descKey = `${script.id}#${btn?.id || ""}#${btn?.available ? btn?.actionId || "" : "0"}#${JSON.stringify(btn?.input || null)}`;
  if (p.descKey !== descKey || !$("#injcp-desc")?.childNodes.length) {
    p.descKey = descKey;
    renderInjcpDesc(script, btn);
  }
  paintInjcpExec();
  paintInjcpResult();
  paintInjcpMessage();
  paintInjcpLogs();
}
function runInjcpAction() {
  const p = injectorWs.panel;
  if (p.pending) return;
  const { script, btn } = injcpContext();
  if (!script || !btn) return;
  if (!btn.available) {
    p.error = "当前 DLL 未注册该动作，无法执行。";
    paintInjcpExec();
    return;
  }
  if (!injcpSocketOpen()) {
    p.error = "测试连接未就绪，无法执行操作。";
    paintInjcpExec();
    return;
  }
  const inp = btn.input;
  const value = inp ? injcpDraft(script, btn) : undefined;
  if (inp && value.length > 4000) {
    p.error = "输入内容不能超过 4000 个字符。";
    paintInjcpExec();
    return;
  }
  if (inp && inp.required !== false && !value.trim()) {
    p.error = "请输入「" + (inp.label || "输入内容") + "」后再执行。";
    paintInjcpExec();
    $("#injcp-input")?.focus();
    return;
  }
  p.error = "";
  p.pending = btn.id;
  p.lastRun = {
    script: script.id,
    action: btn.id,
    actionId: btn.actionId,
    label: btn.label,
    input: inp ? value : undefined,
    phase: "sending",
    error: "",
    baselineSeq: injcpLastSeq(),
  };
  delete p.replies[script.id + ":" + btn.id];
  paintInjcpResult();
  paintInjcpExec();
  const id = sendInjectorCmd(
    "action",
    { action: btn.actionId, args: inp ? { input: value } : {} },
    "cp-action",
    { scriptId: script.id, buttonId: btn.id, actionId: btn.actionId },
    { quiet: true },
  );
  if (!id) {
    p.pending = "";
    p.lastRun.phase = "error";
    p.lastRun.error = "测试连接尚未建立：请确认「注入器注入」正在运行。";
    paintInjcpResult();
    paintInjcpExec();
    return;
  }
  p.lastRun.phase = "waiting";
  paintInjcpExec();
}
function injectorWsHeadHtml() {
  const ws = injectorWs;
  const stateText = { idle: "未连接", connecting: "正在连接…", open: "已连接", closed: "连接已断开", error: "连接失败" }[ws.state] || ws.state;
  const info = ws.state === "open" && ws.status;
  return `<div class="injtest-bar"><span class="badge ${ws.state === "open" ? "panel-live" : ""}">${esc(stateText)}</span>
    <code>ws://127.0.0.1:${esc(String(ws.port || ""))}</code>
    ${info ? `<span class="muted">DLL ${esc(ws.status.dll || "TracePiHooks")} · PID ${esc(String(ws.status.pid ?? "—"))} · ${esc(ws.status.arch || "")}</span>` : ""}
    ${ws.error ? `<span class="bad">${esc(ws.error)}</span>` : ""}
    <span class="spacer"></span>
    <button class="outline" type="button" data-act="injector-ws-refresh" ${ws.state === "open" ? "" : "disabled"}>${icon("refresh")}刷新状态</button>
    <button class="outline" type="button" data-act="injector-ws-events" ${ws.state === "open" ? "" : "disabled"}>${icon("pulse")}读取事件</button>
    <button class="outline" type="button" data-act="injector-ws-ping" ${ws.state === "open" ? "" : "disabled"}>Ping</button>
  </div>`;
}
function injectorHooksHtml() {
  const hooks = injectorWs.status?.hooks ?? [];
  return `<div class="injtest-section-title">钩子 <span class="count">${hooks.length}</span></div>
  ${
    hooks.length
      ? `<div class="scroll"><table><thead><tr><th>钩子</th><th>脚本</th><th>目标</th><th>状态</th><th>命中</th><th>操作</th></tr></thead><tbody>${hooks
          .map((h) => {
            const state = h.installed
              ? h.enabled
                ? '<span class="badge panel-live">已启用</span>'
                : '<span class="badge">已停用</span>'
              : `<span class="badge">${h.error ? "安装失败：" + esc(h.error) : "等待模块加载"}</span>`;
            return `<tr><td><code>${esc(h.id)}</code></td><td>${esc(h.script || "")}</td><td><code>${esc(h.target || "")}</code></td><td>${state}</td><td>${esc(String(h.hits ?? 0))}</td><td>${
              h.installed
                ? `<button class="outline" type="button" data-act="injector-hook" data-hook="${esc(h.id)}" data-mode="${h.enabled ? "disable" : "enable"}">${h.enabled ? "停用" : "启用"}</button>`
                : "—"
            }</td></tr>`;
          })
          .join("")}</tbody></table></div>`
      : '<p class="muted">DLL 尚未上报钩子。</p>'
  }`;
}
function injectorActionsHtml() {
  const matched = injectorMatchedActionIds();
  const actions = (injectorWs.status?.actions ?? []).filter((a) => a && !matched.has(a.id));
  if (!actions.length) return "";
  return `<div class="injtest-section-title">其他动作 <span class="count">${actions.length}</span></div>
  <div class="injtest-actions-list">${actions
    .map(
      (a) => `<div class="injtest-action-row">
    <div class="injtest-action-name"><code>${esc(a.id)}</code> <span class="muted">${esc(a.script || "")}${a.label ? " · " + esc(a.label) : ""}</span></div>
    <input type="text" data-injector-input="${esc(a.id)}" value="${esc(injectorWs.inputs[a.id] || "")}" placeholder="可选输入（作为动作的 input，例如 1|20）" aria-label="动作 ${esc(a.id)} 的输入">
    <button class="outline" type="button" data-act="injector-action" data-action="${esc(a.id)}">${icon("play")}执行</button>
  </div>`,
    )
    .join("")}</div>`;
}
function injectorResultHtml() {
  const item = injectorWs.result;
  if (!item) return '<div class="injtest-section-title">返回结果</div><p class="muted">尚未执行动作或命令。</p>';
  return `<div class="injtest-section-title">返回结果 <span class="muted">${esc(item.label)}</span></div>
  <pre class="injtest-result"><code>${esc(JSON.stringify(item.payload, null, 2))}</code></pre>`;
}
function injectorEventsHtml() {
  const events = injectorWs.events;
  const lastSeq = events.length ? events[events.length - 1].seq : injectorWs.status?.events?.lastSeq ?? 0;
  return `<div class="injtest-section-title">事件 <span class="count">${events.length}</span><span class="spacer"></span><span class="muted">最新序号 ${esc(String(lastSeq))} · 最多显示 300 条</span></div>
  <div class="scroll injtest-events-list" id="injtest-events-list">${
    events.length
      ? `<table><thead><tr><th>#</th><th>钩子</th><th>脚本</th><th>阶段</th><th>数据</th></tr></thead><tbody>${events
          .map(
            (e) =>
              `<tr><td>${esc(String(e.seq ?? ""))}</td><td><code>${esc(e.hook || "")}</code></td><td>${esc(e.script || "")}</td><td>${esc(e.phase || "")}</td><td><code>${esc(typeof e.data === "string" ? e.data : JSON.stringify(e.data ?? {}))}</code></td></tr>`,
          )
          .join("")}</tbody></table>`
      : '<p class="muted">尚未收到事件。钩子触发时会实时显示在这里。</p>'
  }</div>`;
}
function paintInjectorWs(part = "all") {
  if (!$("#injtest-ws")) return;
  if (part === "all" || part === "head") {
    const head = $("#injtest-ws-head");
    if (head) head.innerHTML = injectorWsHeadHtml();
  }
  if (part === "all" || part === "hooks") {
    const hooks = $("#injtest-hooks");
    if (hooks) hooks.innerHTML = injectorHooksHtml();
  }
  if (part === "all" || part === "actions") {
    const actions = $("#injtest-actions");
    if (actions) actions.innerHTML = injectorActionsHtml();
  }
  if (part === "all" || part === "result") {
    const result = $("#injtest-result");
    if (result) result.innerHTML = injectorResultHtml();
  }
  if (part === "all" || part === "events" || part === "panels") paintInjectorPanels();
  if (part === "all" || part === "events") paintInjectorEvents();
}
function paintInjectorEvents() {
  const events = $("#injtest-events");
  if (!events) return;
  const list = $("#injtest-events-list");
  const stick = !list || list.scrollHeight - list.scrollTop - list.clientHeight < 40;
  events.innerHTML = injectorEventsHtml();
  if (stick) {
    const next = $("#injtest-events-list");
    if (next) next.scrollTop = next.scrollHeight;
  }
}
function closeInjectorSocket() {
  if (injectorWs.retry) {
    clearTimeout(injectorWs.retry);
    injectorWs.retry = null;
  }
  if (injectorWs.poll) {
    clearInterval(injectorWs.poll);
    injectorWs.poll = null;
  }
  const sock = injectorWs.sock;
  injectorWs.sock = null;
  injectorWs.want = "";
  injectorWs.state = "idle";
  injectorWs.error = "";
  injectorWs.status = null;
  injectorWs.events = [];
  injectorWs.result = null;
  injectorWs.pending.clear();
  injectorWs.panel.pending = "";
  injectorWs.panel.lastRun = null;
  injectorWs.panel.error = "";
  injectorWs.panel.replies = {};
  if (sock) {
    sock.onopen = sock.onmessage = sock.onclose = sock.onerror = null;
    try {
      sock.close();
    } catch {}
  }
}
function scheduleInjectorRetry() {
  if (!injectorWs.want || injectorWs.retry) return;
  injectorWs.retry = setTimeout(() => {
    injectorWs.retry = null;
    if (!injectorWs.want || !c || view !== "inject-test" || c.injector?.status !== "running") return;
    if (injectorWs.want !== `${c.id}:${c.injector.port ?? c.packaging?.port ?? ""}`) return;
    connectInjectorSocket();
  }, 1200);
}
function sendInjectorCmd(cmd, fields = {}, kind = cmd, extra = {}, opts = {}) {
  const sock = injectorWs.sock;
  if (!sock || sock.readyState !== WebSocket.OPEN) {
    if (!opts.quiet) toast("测试连接尚未建立：请确认「注入器注入」正在运行。");
    return "";
  }
  const id = String(++injectorWs.ids);
  injectorWs.pending.set(id, { cmd, kind, ...extra, quiet: !!opts.quiet });
  sock.send(JSON.stringify({ id, cmd, ...fields }));
  return id;
}
function handleInjectorMessage(msg) {
  if (msg.type === "hello") {
    injectorWs.state = "open";
    injectorWs.error = "";
    injectorWs.status = msg;
    injectorWs.result = null;
    injectorWs.events = [];
    injectorWs.pending.clear();
    Object.assign(injectorWs.panel, {
      pending: "",
      lastRun: null,
      error: "",
      replies: {},
      tabsKey: "",
      menuKey: "",
      scriptSig: "",
      descKey: "",
      renderedResultHtml: null,
      renderedMessageHtml: null,
      renderedLogsSig: "",
      emptyKey: "",
    });
    paintInjectorWs("all");
    if (injectorWs.poll) clearInterval(injectorWs.poll);
    injectorWs.poll = setInterval(() => {
      if (injectorWs.state !== "open" || !injectorWs.sock || injectorWs.pending.size > 6) return;
      sendInjectorCmd("list", {}, "list", {}, { quiet: true });
    }, 2000);
    sendInjectorCmd("list", {}, "list");
    sendInjectorCmd("events", { since: 0, limit: 300 }, "events");
    return;
  }
  if (msg.type === "event") {
    if (typeof msg.seq === "number" && injectorWs.events.some((e) => e.seq === msg.seq)) return;
    injectorWs.events.push(msg);
    if (injectorWs.events.length > 300) injectorWs.events = injectorWs.events.slice(-300);
    injectorWs.events.sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0));
    const panelState = injectorWs.panel;
    const env = msg.script ? injcpPanelEnv(msg.data) : null;
    if (
      env &&
      panelState.lastRun &&
      panelState.lastRun.phase !== "error" &&
      env.action === panelState.lastRun.action &&
      (!env.script || env.script === panelState.lastRun.script)
    ) {
      panelState.lastRun.phase = "done";
    }
    paintInjectorEvents();
    paintInjectorPanels();
    return;
  }
  if (msg.type !== "reply") return;
  const info = injectorWs.pending.get(msg.id);
  if (info) injectorWs.pending.delete(msg.id);
  const kind = info?.kind || "";
  if (kind === "list") {
    if (msg.ok && msg.result) {
      injectorWs.status = msg.result;
      if (info?.quiet) {
        paintInjectorWs("head");
        paintInjectorWs("hooks");
        paintInjectorWs("panels");
      } else {
        paintInjectorWs("head");
        paintInjectorWs("hooks");
        paintInjectorWs("actions");
        paintInjectorWs("panels");
      }
    } else if (!info?.quiet) {
      injectorWs.result = { label: "刷新状态", payload: { ok: false, error: msg.error || "刷新状态失败" } };
      paintInjectorWs("result");
    }
    return;
  }
  if (kind === "events") {
    if (msg.ok && msg.result?.events) {
      const list = Array.isArray(msg.result.events) ? msg.result.events : [];
      const bySeq = new Map(injectorWs.events.map((e) => [e.seq, e]));
      for (const ev of list) if (ev && typeof ev.seq === "number") bySeq.set(ev.seq, ev);
      injectorWs.events = [...bySeq.values()].sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0)).slice(-300);
      if (injectorWs.status && msg.result.lastSeq !== undefined)
        injectorWs.status.events = { ...(injectorWs.status.events || {}), lastSeq: msg.result.lastSeq };
      paintInjectorWs("events");
      paintInjectorWs("head");
    }
    return;
  }
  if (kind === "cp-action") {
    const panelState = injectorWs.panel;
    const key = `${info?.scriptId || ""}:${info?.buttonId || ""}`;
    let env;
    if (msg.ok) {
      const res = msg.result;
      env =
        res && typeof res === "object" && res.tracePi === "panel"
          ? res
          : { tracePi: "panel", script: info?.scriptId || "", action: info?.buttonId || "", ok: true, result: res };
    } else {
      env = { tracePi: "panel", script: info?.scriptId || "", action: info?.buttonId || "", ok: false, error: msg.error || "动作执行失败" };
    }
    env.at = Date.now();
    if (info?.buttonId) panelState.replies[key] = env;
    const run = panelState.lastRun;
    if (run && run.script === info?.scriptId && run.action === info?.buttonId) {
      if (msg.ok) run.phase = "done";
      else {
        run.phase = "error";
        run.error = msg.error || "动作执行失败";
      }
    }
    if (panelState.pending === info?.buttonId) panelState.pending = "";
    paintInjectorWs("panels");
    sendInjectorCmd("list", {}, "list", {}, { quiet: true });
    sendInjectorCmd("events", { since: 0, limit: 300 }, "events");
    return;
  }
  if (kind === "action") {
    injectorWs.result = {
      label: `动作 ${info?.action || ""}`,
      payload: msg.ok ? msg.result : { ok: false, error: msg.error || "动作执行失败" },
    };
    paintInjectorWs("result");
    paintInjectorWs("panels");
    sendInjectorCmd("list", {}, "list", {}, { quiet: true });
    sendInjectorCmd("events", { since: 0, limit: 300 }, "events");
    return;
  }
  if (kind === "hook") {
    injectorWs.result = {
      label: `${info?.mode === "enable" ? "启用" : "停用"}钩子 ${info?.hook || ""}`,
      payload: msg.ok ? msg.result : { ok: false, error: msg.error || "操作失败" },
    };
    paintInjectorWs("result");
    sendInjectorCmd("list", {}, "list", {}, { quiet: true });
    return;
  }
  if (kind === "ping") {
    injectorWs.result = {
      label: "Ping",
      payload: msg.ok ? msg.result : { ok: false, error: msg.error || "Ping 失败" },
    };
    paintInjectorWs("result");
    return;
  }
  if (!msg.ok) {
    injectorWs.result = { label: "命令失败", payload: { ok: false, error: msg.error || "命令失败" } };
    paintInjectorWs("result");
  }
}
function connectInjectorSocket() {
  const want = injectorWs.want;
  if (!want || !c) return;
  const split = want.lastIndexOf(":");
  const caseId = split >= 0 ? want.slice(0, split) : want;
  const port = Number(split >= 0 ? want.slice(split + 1) : 0);
  const previousCase = injectorWs.caseId;
  if (injectorWs.retry) {
    clearTimeout(injectorWs.retry);
    injectorWs.retry = null;
  }
  if (injectorWs.poll) {
    clearInterval(injectorWs.poll);
    injectorWs.poll = null;
  }
  const old = injectorWs.sock;
  injectorWs.sock = null;
  if (old) {
    old.onopen = old.onmessage = old.onclose = old.onerror = null;
    try {
      old.close();
    } catch {}
  }
  injectorWs.caseId = caseId;
  injectorWs.port = port;
  injectorWs.pending.clear();
  if (previousCase !== caseId) {
    injectorWs.inputs = {};
    injectorWs.result = null;
    injectorWs.panel.script = "";
    injectorWs.panel.button = "";
    injectorWs.panel.drafts = {};
  }
  Object.assign(injectorWs.panel, {
    pending: "",
    lastRun: null,
    error: "",
    replies: {},
    tabsKey: "",
    menuKey: "",
    scriptSig: "",
    descKey: "",
    renderedResultHtml: null,
    renderedMessageHtml: null,
    renderedLogsSig: "",
    emptyKey: "",
  });
  injectorWs.status = null;
  injectorWs.events = [];
  injectorWs.state = "connecting";
  injectorWs.error = "";
  paintInjectorWs("all");
  let sock;
  try {
    sock = new WebSocket("ws://127.0.0.1:" + port);
  } catch (e) {
    injectorWs.state = "error";
    injectorWs.error = "无法创建 WebSocket 连接：" + (e.message || e);
    paintInjectorWs("all");
    scheduleInjectorRetry();
    return;
  }
  injectorWs.sock = sock;
  sock.onopen = () => {
    if (injectorWs.sock !== sock) return;
    injectorWs.state = "open";
    injectorWs.error = "";
    paintInjectorWs("head");
  };
  sock.onmessage = (ev) => {
    if (injectorWs.sock !== sock) return;
    let msg;
    try {
      msg = JSON.parse(ev.data);
    } catch {
      return;
    }
    handleInjectorMessage(msg);
  };
  sock.onerror = () => {
    if (injectorWs.sock !== sock) return;
    injectorWs.error = `无法连接 ws://127.0.0.1:${port}（等待 TracePiHooks.dll 的 WebSocket 服务就绪…）`;
    paintInjectorWs("head");
  };
  sock.onclose = () => {
    if (injectorWs.sock !== sock) return;
    injectorWs.sock = null;
    injectorWs.pending.clear();
    if (injectorWs.poll) {
      clearInterval(injectorWs.poll);
      injectorWs.poll = null;
    }
    injectorWs.state = "closed";
    injectorWs.error = "WebSocket 连接已断开（目标进程可能已退出或注入器已停止）。";
    if (["sending", "waiting"].includes(injectorWs.panel.lastRun?.phase)) injectorWs.panel.lastRun = null;
    injectorWs.panel.pending = "";
    injectorWs.panel.replies = {};
    paintInjectorWs("all");
    scheduleInjectorRetry();
  };
}
function syncInjectorSocket() {
  const running = c?.injector?.status === "running";
  const want = view === "inject-test" && running ? `${c.id}:${c.injector.port ?? c.packaging?.port ?? ""}` : "";
  if (injectorWs.want !== want) {
    closeInjectorSocket();
    injectorWs.want = want;
    if (want) connectInjectorSocket();
    return;
  }
  if (want) paintInjectorWs("all");
}
function dynamic() {
  const d = c.dynamic,
    x = data.comparison;
  let head = `<section class="card" id="dynamic-card"><div class="card-head">${icon("pulse")}<h2>Frida 动态观测</h2><span class="spacer"></span>${c.phase === "complete" ? `<button class="outline" data-act="jump" data-target="tests-card">${icon("check")}查看测试</button>` : ""}</div>`;
  if (!d)
    return (
      head +
      `<div class="text">${c.error ? '<p class="bad">观测未完成 · ' + esc(c.error) + "</p>" : ""}
    <p>验证主模块的运行架构和映像大小，并确认哪些静态导入库出现在运行时模块列表中。</p>
    <p>Frida 以 Spawn 方式启动所选程序。观测期间可以操作程序和连续提问。停止观测后才生成报告。</p></div></section>`
    );
  const origins = new Map((x.origins ?? []).map((o) => [o.name.toLowerCase(), o]));
  return (
    head +
    `<div class="text"><p>Frida ${esc(d.frida)}　·　${d.mode === "spawn" ? "Spawn　·　" : ""}PID ${d.pid}　·　<span id="elapsed">${d.elapsed} ms</span></p>
    ${d.interactive ? `<p>${{ running: "自动刷新模块快照，提问时会再次采样。", exited: "程序已自行退出。", detached: "已停止观测，未主动关闭程序。", terminated: "已按选择结束主进程。", disconnected: "观测连接中断，程序状态未知。" }[d.status] || ""}</p>` : ""}
    <p>实际架构 <strong>${esc(d.first.arch)}</strong>，与静态记录${x.archMatch ? "一致" : "有差异"}。主模块映像为 ${bytes(d.first.image)}，与 PE 头${x.imageMatch ? "一致" : "有差异"}。</p>
    <p>已列出的 ${s.imports.length} 个导入库中，${x.matched.length} 个同名模块已加载。</p>
    ${x.missing.length ? "<p>未观察到同名模块　" + esc(x.missing.join("、")) + "</p>" : ""}
    ${d.last ? "" : '<p class="bad">仅获取了第一次快照。</p>'}</div></section>
    <section class="card"><div class="card-head">${icon("layers")}<h2>模块清单</h2><span class="count">${x.modules.length}</span><span class="spacer"></span><button class="outline" data-record="modules">导出模块 CSV</button></div>
    ${d.modulesTruncated ? '<p class="bad">清单已达到 2048 项上限。</p>' : ""}
    <div class="scroll"><table><thead><tr><th>模块</th><th>来源</th><th>所在目录</th><th>直接导入</th><th>${d.mode === "spawn" ? "恢复前" : "首次快照"}</th><th>${d.interactive ? "最新快照" : d.mode === "spawn" ? "恢复后" : "第二次"}</th></tr></thead><tbody>
    ${x.modules
      .map((n) => {
        const o = origins.get(n.toLowerCase());
        return `<tr><td>${esc(n)}</td><td>${o ? esc(originLabels[o.origin] || o.origin) : "—"}</td><td class="muted" title="${esc(o?.path || "")}">${esc(o?.path ? dirOf(o.path) : "—")}</td><td>${x.matched.some((v) => v.toLowerCase() === n.toLowerCase()) ? "是" : "—"}</td><td>${d.first.modules.includes(n) ? "✓" : "—"}</td><td>${d.last?.modules.includes(n) ? "✓" : "—"}</td></tr>`;
      })
      .join("")}</tbody></table></div></section>`
  );
}
// ---------- 第二阶段：功能观察面板 ----------
function ruleText(steps) {
  return (steps || [])
    .map((step) =>
      step.op === "changes"
        ? "changes（相邻快照全部差异）"
        : step.op === "select"
          ? "select（" + step.contains.join("、") + "）"
          : "imports（静态导入同名核对）",
    )
    .join(" → ");
}
function watchRows(rows) {
  if (!rows || !rows.length)
    return `<div class="text"><p>尚未记录到模块变化。没有变化不能说明功能未执行。</p></div>`;
  return `<div class="scroll"><table><thead><tr><th>采样</th><th>模块</th><th>变化</th><th>次数</th><th>静态同名导入</th><th>基线已存在</th><th>结论</th></tr></thead><tbody>${rows
    .map(
      (r) =>
        `<tr class="${r.selected ? "hit" : ""}"><td>${r.firstSample} → ${r.lastSample}</td><td>${esc(r.module)}</td><td>${esc(r.directionText || (r.direction === "appeared" ? "新出现" : "不再出现"))}</td><td>${r.count}</td><td>${r.importsChecked === false && !r.directImport ? "—" : r.directImport ? "是" : "否"}</td><td>${r.baselineExisted ? "是" : "否"}</td><td>${esc(r.conclusion)}</td></tr>`,
    )
    .join("")}</tbody></table></div>`;
}
function watchPanel() {
  const w = data.watch;
  if (!c || !w) return "";
  const rounds = w.rounds ?? [];
  const note =
    "模块变化只说明采样时刻的列表差异（时间相关，待验证），不能证明函数被调用；功能观察与函数调用分开记录，不计入调用次数。";
  if (!rounds.length)
    return `<section class="card watch-card" id="watch-card"><div class="card-head">${icon("pulse")}<h2>功能观察</h2><span class="count">0</span></div>
      <div class="text"><p>没有功能目标。在对话里说出想研究的功能（例如“我要分析导出 PDF 功能”），工作台会立即取新快照作为基线，并持续比较相邻有效采样。</p><p class="muted">${note}</p></div></section>`;
  const active = w.active;
  const pending = w.pending;
  const auto = c.autoReview ?? w.autoReview ?? { enabled: false, requests: 0 };
  const latestAssessment = active?.assessments?.at(-1);
  let html = `<section class="card watch-card" id="watch-card"><div class="card-head">${icon("pulse")}<h2>功能观察</h2><span class="count">${rounds.length}</span><span class="spacer"></span><small class="record-mode">${esc(active ? "观察中" : pending ? "等待启动" : live() ? "等待下一个功能" : "已封存")}</small></div>`;
  if (active) {
    const v = active.view;
    html += `<div class="text watch-now">
      <p><strong>${esc(active.name)}</strong> · 第 ${active.round} 轮 · <span id="watch-range">采样 #${active.startSample}–#${active.currentSample}</span> · <span id="watch-samples">有效采样 ${active.validSamples} 次</span> · 变化 ${active.changeCount} 项 · <span id="watch-updated">最后更新 ${active.lastSampleAt ? when(active.lastSampleAt) : "—"}</span></p>
      <p>规则 第 ${v.revision} 版 · ${esc(v.source)} · ${esc(v.stepsText)} · 生效采样 #${v.effectiveSample}${v.recomputeFrom !== undefined ? ` · 回算 #${v.recomputeFrom}–#${v.recomputeTo}` : ""}${v.note ? " · " + esc(v.note) : ""}</p>
      ${v.selectTerms && v.selectTerms.length ? `<p>筛选词 ${esc(v.selectTerms.join("、"))} · ${v.matchedCount ? "匹配 " + v.matchedCount + " 项" : "未命中，仍保留全部原始变化"}</p>` : ""}
      ${active.ruleError ? `<p class="bad">最近规则请求：${esc(active.ruleError.reason)}</p>` : ""}
      ${active.truncated ? '<p class="bad">模块列表达到上限，部分采样已跳过差异对比，未产生变化条目的采样不代表没有变化。</p>' : ""}
      ${active.gaps?.length ? `<p class="bad">数据缺口 ${active.gaps.length} 处：${esc(active.gaps.slice(0, 4).map((g) => "采样 #" + g.afterSample + " 后（" + g.reason + "）").join("；"))}</p>` : ""}
    </div>
    ${watchRows(v.rows)}
    ${live() ? `<div class="watch-review"><label class="review"><input id="autoReview" type="checkbox" ${auto.enabled ? "checked" : ""} ${model ? "" : "disabled"}>变化时自动研判（仅在出现新变化组合时请求模型）</label>
      <p class="muted">${auto.enabled ? `模型 ${esc(auto.model || modelName())} · 已请求 ${auto.requests ?? 0} 次` : model ? "关闭时仍持续本地采样与筛选。" : "连接模型后可用；关闭时仍持续本地采样。"}${auto.lastError ? " · " + esc(auto.lastError) : ""}</p></div>` : ""}
    ${latestAssessment ? `<div class="assessment"><b>模型研判（${esc(latestAssessment.model)} · 采样 #${latestAssessment.sample} · 模型推断，需核对）</b><p>${esc(latestAssessment.hypothesis)}</p><p class="muted">证据 ${latestAssessment.evidenceRefs.length ? latestAssessment.evidenceRefs.map((r) => "[" + esc(r) + "]").join(" ") : "无有效引用"}${latestAssessment.limitations.length ? " · 限制 " + esc(latestAssessment.limitations.join("；")) : ""}</p></div>` : ""}`;
  } else if (pending) {
    html += `<div class="text"><p><strong>${esc(pending.name)}</strong> · 第 ${pending.round} 轮 · 等待启动</p><p>确认运行并启动 Frida 并取得有效快照后，才会以该快照为基线开始观察。</p></div>`;
  } else {
    html += `<div class="text"><p>等待下一个功能。${live() ? "Frida 会话保持运行，空闲期间仍保留会话快照。" : "当前没有进行中的功能观察。"}</p></div>`;
  }
  const ended = rounds.filter((r) => r.status === "ended");
  if (ended.length)
    html += ended
      .map(
        (r) =>
          `<details class="round"><summary>${icon("right")}<b>第 ${r.round} 轮 · ${esc(r.name)}</b><span class="muted">${esc(r.endReasonText || "已结束")} · 采样 #${r.startSample}–#${r.endSample ?? r.startSample} · 有效采样 ${r.validSamples} 次 · 变化 ${r.changeCount} 项 · 规则第 ${r.view.revision} 版 ${esc(r.view.source)}</span></summary>
          <div class="text"><p>规则：${esc(r.view.stepsText)} · 生效采样 #${r.view.effectiveSample}${r.view.recomputeFrom !== undefined ? ` · 回算 #${r.view.recomputeFrom}–#${r.view.recomputeTo}` : ""}${r.gaps?.length ? ` · 数据缺口 ${r.gaps.length} 处` : ""}${r.truncated ? " · 列表截断" : ""}</p>
          ${r.assessments?.length ? r.assessments.slice(-2).map((a) => `<p><b>模型研判（${esc(a.model)}，采样 #${a.sample}）</b>：${esc(a.hypothesis)} ${a.evidenceRefs.map((x) => "[" + esc(x) + "]").join(" ")}</p>`).join("") : ""}</div>
          ${watchRows(r.view.rows)}</details>`,
      )
      .join("");
  const rep = w.repeat;
  if (rep && (rep.repeated.length || rep.once.length || rep.idle.length))
    html += `<div class="text repeat">
      <p><b>重复出现</b>：${rep.repeated.length ? esc(rep.repeated.map((e) => `${e.feature} · ${e.module}（${e.directionText}，第 ${e.rounds.join("、")} 轮）`).join("；")) : "无"}</p>
      <p><b>只出现一次</b>：${rep.once.length ? esc(rep.once.map((e) => `${e.feature} · ${e.module}（${e.directionText}）`).join("；")) : "无"}</p>
      <p><b>空闲时也出现</b>：${rep.idle.length ? esc(rep.idle.map((e) => `${e.module}（${e.directionText}）`).join("；")) : "无"}</p></div>`;
  if (w.idle?.changes?.length)
    html += `<details class="round"><summary>${icon("right")}<b>空闲采样变化</b><span class="muted">无功能目标期间 · ${w.idle.changes.length} 项</span></summary>${watchRows(
      w.idle.changes.map((ch) => ({
        firstSample: ch.firstSample,
        lastSample: ch.lastSample,
        module: ch.module,
        directionText: ch.direction === "appeared" ? "新出现" : "不再出现",
        count: ch.count,
        directImport: ch.directImport,
        importsChecked: true,
        baselineExisted: false,
        selected: false,
        conclusion: ch.direction === "appeared" ? "同期变化，待验证" : "仅说明快照差异",
      })),
    )}</details>`;
  html += `<div class="text"><p class="muted">${note}</p></div></section>`;
  return html;
}

// ---------- 测试用例、DLL 与独立测试页 ----------
function testReadinessReason() {
  if (!c) return "尚未选择程序。";
  if (c.phase === "failed") return "观测失败：" + (c.error || "动态观测未完成") + "。已停止测试。";
  if (c.phase === "observing") return "Frida 正在观测中：停止观测并生成报告后，可按最新记录生成或核对测试用例。";
  if (c.phase === "ended") return "尚未生成观测报告：请先在右侧生成报告，再从同一份记录生成测试用例。";
  if (c.phase !== "complete") return "生成观测报告后才能生成测试用例。";
  if (!c.dynamic?.first) return "缺少首次观测 D1，无法生成测试用例。";
  if (c.dynamic.sha !== s.sha) return "静态与动态记录的样本摘要不一致，拒绝出具测试结论。";
  return "";
}
function testResultsHtml(t) {
  if (!t) return "";
  let html = "";
  if (t.results?.length)
    html += `<div class="test-list">${t.results
      .map(
        (r) => `<article class="test-item status-${r.status}">
      <div class="row"><b>${esc(r.id)} · ${esc(r.title)}</b><span class="badge test-status ${r.status}">${esc(r.statusText)}</span><span class="spacer"></span><small class="muted">${esc(r.kindText)}${r.module ? " · " + esc(r.module) : ""}${r.origin ? " · " + esc(r.origin) : ""}</small></div>
      <dl class="test-detail"><dt>预期</dt><dd>${esc(r.expected)}</dd><dt>实际</dt><dd>${esc(r.actual)}</dd><dt>证据</dt><dd>${(r.evidence || []).map((e) => "[" + esc(e) + "]").join(" ")}</dd><dt>限制</dt><dd>${esc(r.limitations)}</dd></dl>
    </article>`,
      )
      .join("")}</div>`;
  else html += "<p>没有可执行的测试用例。</p>";
  if (t.invalid?.length)
    html += `<div class="invalid"><p><b>无效建议（已单独列出并忽略，不影响其余用例）</b></p><ul>${t.invalid
      .map((i) => `<li>第 ${i.index} 条 · ${esc(i.reason)} <code>${esc(String(i.raw || "").slice(0, 140))}</code></li>`)
      .join("")}</ul></div>`;
  return html;
}
function reviewHtml(t) {
  if (!t?.review?.length) return "";
  return `<section class="card"><div class="card-head">${icon("file")}<h2>本地复核 · 功能文档与调用记录</h2><span class="count">${t.review.length}</span></div>
    <div class="review-list">${t.review
      .map(
        (r) => `<div class="review-item"><div class="row"><b>${esc(r.feature)}</b><span class="badge test-status ${r.status}">${esc(r.statusText)}</span><small class="muted">调用 ${r.calls} 次</small></div>
        <p>预期：${esc(r.expected || "—")}</p>
        <p>观察：${esc(r.values.map((v) => `${v.functionName}(${v.inputs}) → ${v.returnValue}${v.outputs !== "—" ? " · 出参 " + v.outputs : ""}`).join("；") || "—")}</p>
        <p class="muted">${esc(r.note)} ${esc(r.limitations)}</p></div>`,
      )
      .join("")}</div></section>`;
}
function testsPanel() {
  const reason = testReadinessReason();
  if (reason)
    return `<section class="card" id="tests-card"><div class="card-head">${icon("check")}<h2>测试用例 · 从观测记录生成</h2></div><div class="text"><p class="bad">${esc(reason)}</p><p>测试只读取同一份观测记录，不会重新启动目标程序。</p></div></section>`;
  const t = c.tests,
    dll = c.dll;
  const canAI = !!model;
  return `<section class="card" id="tests-card"><div class="card-head">${icon("spark")}<h2>测试用例 · 从观测记录生成</h2><span class="count">${t?.results?.length ?? 0}</span></div>
    <div class="text">
      <p>模型只提出候选数据，结果由本地独立核对器按固定规则计算：通过、有差异或证据不足。仅接受 architecture_match、image_match、module_presence、module_diff 四种检查类型与当前任务真实存在的证据编号；模型不能直接把判断标为通过。</p>
      <div class="record-actions">
        ${canAI ? `<button class="primary" data-act="tests-gen" data-origin="AI">${icon("spark")}AI 生成测试用例</button>` : ""}
        <button class="${canAI ? "outline" : "primary"}" data-act="tests-gen" data-origin="local">${icon("check")}${canAI ? "本地默认用例" : "生成测试用例"}</button>
        ${t ? `<button class="outline" data-act="tests-run">${icon("refresh")}重新测试</button>` : ""}
      </div>
      ${t ? `<p class="muted">生成方式 ${esc(t.generator)} · 核对器 ${t.checker === "dll" ? "独立测试程序（TracePiChecks.dll）" : "本地核对器"} · ${esc(when(t.at))}${t.note ? " · " + esc(t.note) : ""}</p>` : ""}
      ${t ? '<p class="muted">重新测试只读取同一份记录，不会重新启动 EXE；原始观测记录保持不变。重新打开「Frida 注入」开关再次观测并停止后，测试结果会按最新记录自动更新。</p>' : ""}
    </div>
    ${t ? `<div class="text test-results">${testResultsHtml(t)}</div>` : ""}
    </section>
    ${t ? reviewHtml(t) : ""}
    <section class="card dll-card"><div class="card-head">${icon("binary")}<h2>DLL 生成 · 托管类库</h2>${dll?.ok ? '<span class="count">已生成</span>' : ""}<span class="spacer"></span><button class="outline" data-act="dll-build" ${t?.candidates?.length ? "" : "disabled"}>${icon("play")}${dll?.ok ? "重新生成测试 DLL" : "生成测试 DLL"}</button></div>
      <div class="text">
        <p>把固定的比较规则编译为独立测试程序引用的托管类库（TracePiChecks.dll）与独立测试程序（TracePiTestRunner.exe）。AI 只生成用例数据；类库读取数据并返回结果，不加载进被分析程序。</p>
        ${
          dll?.ok
            ? `<p>位置 <code>cases/${esc(c.id)}/tests/${esc(dll.dll)}</code>（${bytes(dll.dllBytes)}，SHA-256 <code>${esc(String(dll.dllSha).slice(0, 16))}…</code>）<br>独立测试程序 <code>${esc(dll.runner)}</code>（${bytes(dll.runnerBytes)}）· ${esc(dll.compiler || "")} · ${esc(when(dll.at))}</p>
          ${dll.output && dll.output !== "无警告或错误。" ? `<details><summary>查看编译输出</summary><pre>${esc(dll.output)}</pre></details>` : ""}
          ${t?.consistentWithJs === true ? '<p class="good">独立测试程序核对结果与本地核对器一致。</p>' : t?.consistentWithJs === false ? '<p class="bad">独立测试程序与本地核对器结果不一致，已采用本地核对器结果，请检查。</p>' : ""}`
            : dll && !dll.ok
              ? `<p class="bad">上次生成失败：${esc(dll.error || "")}</p>`
              : ""
        }
      </div></section>`;
}
function moduleRows() {
  const d = c.dynamic;
  if (!d || !d.first) return [];
  const first = d.first.modules,
    last = d.last?.modules ?? null;
  const f = new Set(first.map((n) => n.toLowerCase()));
  const l = new Set((last ?? []).map((n) => n.toLowerCase()));
  const names = new Map();
  for (const n of first) names.set(n.toLowerCase(), n);
  for (const n of last ?? []) if (!names.has(n.toLowerCase())) names.set(n.toLowerCase(), n);
  return [...names.values()].map((name) => {
    const k = name.toLowerCase();
    const inFirst = f.has(k),
      inLast = last ? l.has(k) : null;
    const state =
      inLast === null
        ? "缺少最近快照，仅比较首次"
        : inFirst && inLast
          ? "仍在"
          : inFirst
            ? "不再出现"
            : "新增";
    return { name, inFirst, inLast, state, changed: inLast !== null && inFirst !== inLast };
  });
}
function testPagePanel() {
  const reason = testReadinessReason();
  const t = c.tests;
  const mods = moduleRows();
  const diffs = mods.filter((m) => m.changed).length;
  const spawn = c.dynamic?.mode === "spawn";
  return `<section class="card" id="testpage-card"><div class="card-head">${icon("check")}<h2>独立测试页</h2>${t ? `<span class="count">${t.results.length} 项</span>` : ""}<span class="spacer"></span>
      <button class="primary" data-act="open-test-page" ${reason ? "disabled" : ""}>${icon("play")}打开独立测试页</button>
      ${t ? `<button class="outline" data-act="tests-run">${icon("refresh")}重新测试</button>` : ""}</div>
    <div class="text">
      <p>顶部显示任务名与观测时间，中部为各项判断及证据，下方支持模块搜索与“仅看变化”筛选。独立测试页通过本地回环地址的只读结果流（WebSocket）接收本任务结果，校验页面来源与任务访问凭据；服务不接收脚本、进程操作或文件路径，也不需要模型密钥。</p>
      ${reason ? `<p class="bad">${esc(reason)}</p>` : t ? "" : '<p class="muted">尚未生成测试用例：可先在上方“测试用例”中生成，测试页仍可查看模块列表。</p>'}
      <p><b>${esc(s.name)}</b>${c.observedAt ? " · 观测时间 " + esc(new Date(c.observedAt).toLocaleString("zh-CN", { hour12: false })) : ""}</p>
    </div>
    ${t ? `<div class="text test-results">${testResultsHtml(t)}</div>` : ""}
    <div class="card-head sub"><h2>模块搜索与筛选</h2><span class="count">${mods.length}</span><span class="spacer"></span><span class="muted">${diffs} 项变化（${spawn ? "恢复前 → 最近快照" : "第一次 → 第二次"}）</span></div>
    <div class="module-filter"><input id="mod-search" aria-label="搜索模块" placeholder="搜索模块名" autocomplete="off"><label><input type="checkbox" id="mod-changes"> 仅看变化</label></div>
    <div class="scroll"><table class="module-table"><thead><tr><th>模块</th><th>${spawn ? "恢复前" : "第一次"}</th><th>${spawn ? "最近快照" : "第二次"}</th><th>变化</th></tr></thead><tbody>
    ${mods
      .map(
        (m) =>
          `<tr data-name="${esc(m.name.toLowerCase())}" data-diff="${m.changed ? "1" : "0"}"><td>${esc(m.name)}</td><td>${m.inFirst ? "✓" : "—"}</td><td>${m.inLast === null ? "未知" : m.inLast ? "✓" : "—"}</td><td>${esc(m.state)}</td></tr>`,
      )
      .join("")}</tbody></table></div>
  </section>`;
}
function applyModuleFilter() {
  const q = ($("#mod-search")?.value || "").trim().toLowerCase();
  const only = !!$("#mod-changes")?.checked;
  document.querySelectorAll(".module-table tbody tr").forEach((row) => {
    const name = row.dataset.name || "";
    const diff = row.dataset.diff === "1";
    row.hidden = (!!q && !name.includes(q)) || (only && !diff);
  });
}

function report() {
  let inTable = false,
    html = "";
  for (const line of c.report.split("\n")) {
    if (line.startsWith("|")) {
      if (!inTable) html += '<div class="scroll"><table>';
      inTable = true;
      if (!/^\|(?:\s*:?-{3,}:?\s*\|)+$/.test(line))
        html +=
          "<tr>" +
          line
            .slice(1, -1)
            .split(/(?<!\\)\|/)
            .map((v) => "<td>" + esc(v.replace(/\\(.)/g, "$1")) + "</td>")
            .join("") +
          "</tr>";
      continue;
    }
    if (inTable) {
      html += "</table></div>";
      inTable = false;
    }
    const text = esc(line.replace(/\\(.)/g, "$1"));
    if (line.startsWith("## ")) html += "<h3>" + text.slice(3) + "</h3>";
    else if (line.startsWith("**") && line.endsWith("**"))
      html += "<p><strong>" + text.slice(2, -2) + "</strong></p>";
    else if (line && !line.startsWith("# ")) html += "<p>" + text + "</p>";
  }
  return `<section class="card" id="report-card"><div class="card-head">${icon("file")}<h2>逆向分析报告</h2><span class="spacer"></span><button class="icon" data-act="copy" title="复制 Markdown">${icon("copy")}</button></div><div class="report">${html}</div></section>`;
}
function inspectorContent() {
  if (!c)
    return `<div class="unloaded">
    <div class="fileico">${icon("binary")}</div><h2>等待选择程序</h2>
    <p>选择 EXE 后，右侧可按工具栏切换分析助手（静态分析、Frida 注入、控制面板、记录与报告）与注入助手（注入脚本、打包脚本、打包会话、测试）的视图。</p>
    <button class="outline" disabled>${icon("play")}启动 Frida</button>
    <small>完成静态分析后可用</small></div>`;
  if (view === "static") return [sections(), imports(), exportsCard(), assets(), researchCard()].join("");
  if (view === "frida") return [dynamic(), watchPanel()].join("");
  if (view === "panels") return panels();
  if (view === "inject-scripts") return scriptsCard();
  if (view === "inject-package") return packageScriptsCard();
  if (view === "package") return packageCard();
  if (view === "inject-test") return injectorTestCard();
  const parts = [records(c, !!model)];
  if (c.phase === "complete" || c.tests) parts.push(testsPanel(), testPagePanel());
  if (c.report) parts.push(report());
  return parts.join("");
}
function panelLogPositions() {
  const out = {};
  document.querySelectorAll(".panel-logs").forEach((el) => {
    out[el.dataset.script] = { top: el.scrollTop, bottom: el.scrollHeight - el.scrollTop - el.clientHeight };
  });
  return out;
}
function restorePanelLogs(before) {
  document.querySelectorAll(".panel-logs").forEach((el) => {
    const prev = before[el.dataset.script];
    if (!prev) el.scrollTop = el.scrollHeight;
    else if (prev.bottom < 40) el.scrollTop = el.scrollHeight;
    else el.scrollTop = prev.top;
  });
}
function showResult(target) {
  const result = $("#result");
  if (!result) return;
  const logs = panelLogPositions();
  result.innerHTML = inspectorContent();
  restorePanelLogs(logs);
  syncInjectorSocket();
  if (typeof target === "string" && target) {
    const el = document.getElementById(target);
    if (el) el.scrollIntoView({ block: "start", behavior: "smooth" });
  }
}
function injectIntro() {
  if (!c)
    return `<div class="welcome"><img src="/logo.svg" width="52" alt="">
    <h2>注入助手</h2>
    <p>选择程序后，可以让注入助手编写并测试 Frida 注入脚本、注册控制面板，或开启 MinHook 打包会话生成带 WebSocket 服务的 DLL；打包完成后可在「测试」视图用「注入器注入」验证钩子、动作与事件。</p>
    <button class="primary" data-act="new">${icon("file")}选择程序</button></div><div id="chat"></div>`;
  const p = c.packaging;
  return `<div class="summary"><div class="intro">${icon("spark")}注入助手</div>
    <p>负责编写和测试 Frida 注入脚本、注册控制面板，以及把选中的双向控制面板脚本转换为 MinHook 原生钩子并编译为带 WebSocket 服务的 DLL。</p>
    <div class="note">${live() ? "Frida 正在运行，可直接让注入助手编写并注入脚本；工具栏的「注入脚本」「打包脚本」「打包会话」可分别查看脚本、勾选要打包的脚本并开启打包。" : c.injections?.scripts?.length ? "已有注入脚本可在工具栏的「注入脚本」查看用途与源码、在「打包脚本」勾选要转换的脚本、在「打包会话」开启打包；需要在 Frida 观测中继续注入测试时，请切换到分析助手并打开聊天框下方的「Frida 注入」开关。" : "需要编写并注入 Frida 脚本时，请切换到分析助手并打开聊天框下方的「Frida 注入」开关启动观测。"}${p ? " 当前打包状态：" + esc(packagingStatusText(p)) + "。" : ""}${p?.status === "ready" ? " 打包已完成：可在工具栏「测试」视图或聊天框下方的「注入器注入」开关启动并注入 TracePiHooks.dll。" : ""}</div></div><div id="chat"></div>`;
}
function intro() {
  if (assistantView === "inject") return injectIntro();
  if (!c)
    return `<div class="welcome"><img src="/logo.svg" width="52" alt="">
    <h2>想分析哪个 Windows 程序？</h2>
    <p>选择本机 EXE 或 DLL 开始静态分析，然后在这里连续提问。</p>
    <button class="primary" data-act="new">${icon("file")}选择程序</button></div>`;
  const d = c.dynamic,
    x = data.comparison;
  const text = d
    ? `主模块为 <strong>${esc(d.first.arch)}</strong>，${x.modules.length} 个运行时模块中，有 <strong>${x.matched.length}</strong> 个与静态导入库同名。`
    : `样本为 <strong>${esc(s.arch)} ${esc(s.format)}</strong> ${s.kind === "dll" ? "DLL" : "程序"}，包含 <strong>${s.sections.length}</strong> 个区段${s.exports?.length ? `，导出 <strong>${s.exportTotal ?? s.exports.length}</strong> 个符号` : ""}，从 <strong>${s.importTotal}</strong> 个库导入了 <strong>${s.importCount}</strong> 个符号。`;
  const hint = pendingReport()
    ? live()
      ? "在聊天里描述操作和结果；Frida 运行中注入已自动开启，可让 AI 编写 Frida 注入脚本并注册控制面板。分析助手工具栏的「控制面板」列出当前任务的全部已注册控制面板，点击后在控制台窗口的标签页中操作：左侧菜单选择操作，中间是描述、输入与返回结果，右侧是收到的消息与滚动日志。"
      : "在聊天里描述操作和结果，功能文档与调用表会随对话更新。"
    : c.phase === "failed"
      ? "尚未生成报告，请检查错误信息。"
      : c.report
        ? "报告已生成。任务不会锁定：重新打开「Frida 注入」开关可继续观测，停止时会按最新记录更新报告与测试。"
        : d
          ? "快照只说明模块加载情况，无法确认具体函数是否已执行。"
          : s.kind === "dll"
            ? "DLL 不能直接运行，只支持静态分析。可以先让 AI 静态研究导出表、字符串、函数与汇编、交叉引用和同目录文件，或回到加载它的 EXE 任务开启 Frida 观测。"
            : "先让 AI 静态研究程序（PE 信息、字符串、函数与汇编、交叉引用、同目录 DLL），形成假设后再打开「Frida 注入」开关调试验证。分析助手工具栏的「静态分析」可切换查看导出表、嵌入资源、覆盖层和同目录 DLL/EXE 等静态信息。";
  const title = pendingReport()
    ? monitorTitle()
    : c.phase === "failed"
      ? "启动失败"
      : c.report
        ? "报告已生成"
        : d
          ? "快照已保留"
          : "静态分析完成";
  return `<div class="summary"><div class="intro">${icon(pendingReport() ? "pulse" : c.phase === "failed" ? "alert" : "done")}${title}</div>
    <p>${text}</p><div class="note">${hint}</div></div><div id="chat"></div>`;
}
function assistant() {
  const isInject = assistantView === "inject";
  const suggestions = isInject
    ? `<div class="suggestions"><button type="button" data-act="inject-prompt" data-text="查看当前任务的注入脚本与打包状态">查看注入状态</button><button type="button" data-act="inject-prompt" data-text="根据静态研究结论，设计并注入一个能验证核心功能的 Frida 脚本">设计注入脚本</button><button type="button" data-act="inject-prompt" data-text="修复打包编译错误">修复打包错误</button></div>`
    : `<div class="suggestions"><button type="button" data-act="deps">${icon("link")}分析依赖</button><button type="button" data-act="explain">${icon("layers")}解读区段</button><button type="button" data-act="advance">${pendingReport() ? "查看观测" : c.report ? "查看报告" : "继续验证"} ${icon("arrow")}</button></div>`;
  return `<section class="assistant" aria-label="助手对话">
    <div class="card-head">${icon("spark")}<h2>Pi 助手</h2><span class="spacer"></span>
    ${pendingReport() ? `<button class="live-badge ${live() ? "running" : ""}" data-act="monitor"><i></i><span>${monitorTitle()}</span><small id="live-count">${live() ? c.dynamic.samples + " 次采样" : "待生成报告"}</small></button>` : ""}
     ${c ? `<button class="icon" data-act="clear" title="清空${assistantLabels[assistantView]}对话" aria-label="清空${assistantLabels[assistantView]}对话">${icon("trash")}</button>` : ""}</div>
    <div class="messages" aria-live="polite">${intro()}</div>
    <div class="compose">
    ${c ? suggestions : ""}
    <form><div id="attachments" class="attachments" hidden></div><textarea maxlength="4000" data-case="${esc(c?.id)}" rows="2" aria-label="向${assistantLabels[assistantView]}提问" placeholder="${isInject ? (c ? "让注入助手编写/注入 Frida 脚本、注册控制面板，或修复 MinHook 打包编译错误…（可粘贴或添加图片）" : "请先选择程序，再让注入助手编写或打包脚本…") : pendingReport() ? (live() ? "描述操作或已脱敏日志，也可说「我要分析导出功能」开始观察…" : "描述刚才的操作、结果或已脱敏日志…") : c ? "输入问题，或说「查看报告」…（可粘贴或添加图片）" : "可以先写下问题，选择程序后再发送…"}"></textarea>
    <div class="row"><button class="muted" type="button" data-act="settings">${esc(model ? modelName() : isInject ? "连接模型（注入助手需要）" : "本地问答 · 连接模型")}</button>${fridaSwitch()}${thinkingSelect()}<span class="spacer"></span><button class="icon attach" type="button" data-act="attach" title="添加图片（也可直接粘贴截图）" aria-label="添加图片">${icon("image")}</button><input id="image-input" type="file" accept="image/png,image/jpeg,image/webp,image/gif" multiple hidden><button class="outline pause-answer" type="button" data-act="stop-answer" title="暂停当前回复并保留已生成内容" aria-label="暂停回复" hidden>${icon("pause")}<span>暂停</span></button><button class="primary send" type="submit" title="${c ? "发送" : "请先选择程序"}" aria-label="发送" ${c ? "" : "disabled"}>${icon("up")}</button></div></form>
    </div>
  </section>`;
}

function recordingSummary(r) {
  if (!r) return "";
  const parts = [
    r.source,
    r.names.slice(0, 2).join("、"),
    r.docs && `更新 ${r.docs} 份文档`,
    r.added && `新增 ${r.added} 条调用`,
    r.updated && `补充 ${r.updated} 条调用`,
    r.limit && "记录已达上限",
  ].filter(Boolean);
  return `<button class="chat-cta recorded" data-act="monitor">${icon("done")}${esc(parts.join(" · "))}</button>`;
}
function showChat() {
  const labels = {
    static: "查看静态证据",
    dynamic: "查看运行快照",
    run: "核对 Frida 运行目标",
    report: "查看报告",
    export: "下载 Markdown",
    pick: "选择文件",
    settings: "配置模型",
    watch: "查看功能观察",
    package: "查看打包会话",
  };
  const inject = assistantView === "inject";
  const visible = chat
    .map((turn, index) => ({ turn, index }))
    .filter(({ turn }) => (inject ? turn.assistant === "inject" : turn.assistant !== "inject"));
  $("#chat").innerHTML = visible
    .map(({ turn: { q, a, thinking, images, action, source, time, pending, error, paused, recording }, index }) => {
      const pics = images?.length
        ? `<div class="own-pics">${images.map((im) => `<img src="${esc(imageSrc(im))}" alt="${esc(im.name || "图片")}" loading="lazy">`).join("")}</div>`
        : "";
      const user = (q ? `<div class="msg own">${esc(q)}</div>` : "") + pics;
      const meta =
        esc(source || "Pi") +
        (time
          ? "　" + new Date(time).toLocaleTimeString("zh-CN", { hour: "2-digit", minute: "2-digit" })
          : "");
      if (action === "run" || action === "resume")
        action = c.dynamic && c.phase !== "complete" ? "dynamic" : "run";
      const button = labels[action]
        ? `<button class="chat-cta" data-act="chatstep" data-step="${action}">${labels[action]} ${icon("arrow")}</button>`
        : "";
      const think = thinking
        ? `<details class="think"><summary>${icon("right")}<span class="think-label">深度思考 · ${thinking.length} 字</span></summary><div class="think-text md">${renderMarkdown(thinking)}</div></details>`
        : "";
      const shown = pending && !a ? "正在分析…" : a || (paused ? "已暂停生成。" : "");
      const content = error || (pending && !a) ? esc(shown) : renderMarkdown(shown);
      const pausedNote =
        paused && a ? `<div class="paused-note">${icon("pause")}已暂停生成，以上为已保留的部分内容</div>` : "";
      return `${user}<div class="turn ${error ? "error" : ""} ${paused ? "paused" : ""}"><div class="speaker">${icon("spark")}${meta}</div>${think}<div class="msg ${error ? "" : "md"} ${pending ? "typing" : ""}">${content}</div>${pausedNote}${recordingSummary(recording)}${button}${error ? `<button class="chat-cta" data-act="retry" data-index="${index}">重试</button>` : ""}</div>`;
    })
    .join("");
  $(".assistant").classList.toggle("has-chat", visible.length > 0);
  const list = $(".messages");
  if (list) list.scrollTop = list.scrollHeight;
}
function popup(title, body, ok = "", action = "close") {
  modal.innerHTML = `<div class="row"><h2>${title}</h2><span class="spacer"></span><button class="icon" aria-label="关闭" data-act="close">${icon("close")}</button></div>${body}
  <div class="row">${ok ? '<button class="outline" data-act="close">取消</button>' : ""}<button class="primary" data-act="${action}">${ok || "知道了"}</button></div>`;
  modal.showModal();
}

const services = {
  openai: {
    label: "OpenAI",
    base: "https://api.openai.com/v1",
    example: "gpt-4.1-mini",
    method: "Chat Completions",
  },
  anthropic: {
    label: "Anthropic",
    base: "https://api.anthropic.com",
    example: "claude-sonnet-4-5",
    method: "Messages",
  },
};
let setupKind,
  drafts = {};
modal.addEventListener("close", () => {
  drafts = {};
  modal.replaceChildren();
  modal.classList.remove("setup");
});
function settings() {
  drafts = {};
  const active = model.startsWith("custom:") ? model.slice(7) : model ? "pi" : "local";
  setupKind = active === "local" ? "openai" : active;
  modal.classList.add("setup");
  modal.innerHTML = `<div class="row"><span class="setting-icon">${icon("cpu")}</span><h2>模型设置</h2><span class="spacer"></span><button class="icon" aria-label="关闭设置" data-act="close">${icon("close")}</button></div>
    <div class="current">当前使用　<strong>${esc(modelName() || "本地问答")}</strong></div>
    <div class="service-tabs">${Object.entries({
      openai: "OpenAI",
      anthropic: "Anthropic",
      ...(data.models.length ? { pi: "Pi 已接入" } : {}),
      local: "本地问答",
    })
      .map(([id, label]) => `<button data-act="service" data-kind="${id}">${label}</button>`)
      .join("")}</div>
    <div id="fields"></div><div id="feedback" role="status" hidden></div>
    <div class="row"><button class="muted" data-act="remove">移除配置</button><span class="spacer"></span><button class="outline" data-act="test">测试连接</button><button class="primary" data-act="save">保存并使用</button></div>`;
  showFields();
  modal.showModal();
}
function readFields() {
  if (setupKind === "pi") return { active: $("#choose").value };
  if (setupKind === "local") return { active: "" };
  return {
    kind: setupKind,
    name: $("#modelId").value.trim(),
    baseUrl: $("#endpoint").value.trim(),
    key: $("#secret").value.trim(),
    clearKey: !!$("#clearKey")?.checked,
  };
}
function showFields() {
  modal.querySelectorAll("[data-kind]").forEach((b) => {
    b.classList.toggle("on", b.dataset.kind === setupKind);
    b.setAttribute("aria-pressed", b.dataset.kind === setupKind);
  });
  const def = services[setupKind],
    saved = data.settings.profiles[setupKind],
    item = drafts[setupKind] ?? saved;
  $("#feedback").hidden = true;
  modal.querySelector('[data-act="remove"]').hidden = !saved;
  modal.querySelector('[data-act="test"]').hidden = !def;
  const info = `<div class="privacy">发送问题或启用研判时，将把当前任务的近期对话和分析证据发给所选服务。不会上传 EXE。</div>`;
  if (!def) {
    $("#fields").innerHTML =
      setupKind === "pi"
        ? `<label for="choose">Pi 模型</label><select id="choose">${data.models.map((m) => `<option value="${esc(m)}" ${m === (item?.active || model) ? "selected" : ""}>${esc(m)}</option>`).join("")}</select>${info}`
        : `<p>使用本地规则解读 PE 信息、查看依赖和推进验证。无需 API Key，不会调用外部模型。</p>`;
    return;
  }
  $("#fields").innerHTML = `<div class="subtle">兼容 ${def.label} ${def.method} 接口</div>
    <label for="endpoint">Base URL</label><input id="endpoint" type="url" spellcheck="false" autocomplete="off" maxlength="1000" placeholder="${def.base}" value="${esc(item?.baseUrl ?? def.base)}">
    <div class="hint">${setupKind === "openai" ? "通常以 /v1 结尾，自动补全 /chat/completions。" : "自动补全 /v1/messages，也可填写完整接口地址。"}</div>
    <label for="secret">API Key ${saved?.hasKey ? "<small>已加密保存</small>" : ""}</label>
    <div class="key-field"><input id="secret" type="password" maxlength="4000" autocomplete="new-password" spellcheck="false" placeholder="${saved?.hasKey ? "留空保留当前密钥" : "输入密钥，本机免认证服务可留空"}"><button type="button" data-act="reveal">显示</button></div>
    ${saved?.hasKey ? '<label class="clear-key"><input type="checkbox" id="clearKey"> 不使用已保存的密钥</label>' : ""}
    <label for="modelId">模型名称</label><input id="modelId" spellcheck="false" autocomplete="off" maxlength="180" placeholder="例如 ${def.example}" value="${esc(item?.name)}">
    <div class="hint">请填写服务商提供的模型 ID。密钥由 Windows 当前用户加密保存。</div>${info}`;
  if (item?.key) $("#secret").value = item.key;
  if ($("#clearKey")) $("#clearKey").checked = !!item?.clearKey;
  for (const el of $("#fields").querySelectorAll("input"))
    el.oninput = () => {
      $("#feedback").hidden = true;
    };
}
function feedback(text, bad = false) {
  const el = $("#feedback");
  el.textContent = text;
  el.hidden = false;
  el.classList.toggle("bad", bad);
}
async function configure(op) {
  let config = readFields();
  if (op === "remove") {
    if (!window.confirm("移除该接口的配置及本机保存的密钥？")) return;
    config = { remove: setupKind };
  }
  busy = true;
  modal.querySelectorAll("button,input,select").forEach((x) => (x.disabled = true));
  feedback(op === "test" ? "正在发送一条简短的测试消息，不含样本和对话…" : "正在保存…");
  try {
    if (op === "test") {
      const result = await api("probe", { config });
      feedback("连接成功 · " + result.elapsed + " ms　已收到模型回复，配置尚未变更。");
    } else {
      const saved = await api("settings", { config });
      data.settings = saved;
      if (saved.thinkingInfo) data.thinking = saved.thinkingInfo;
      model = activeModel();
      modal.close();
      render();
      toast(op === "remove" ? "配置已移除" : "已切换到 " + (modelName() || "本地问答"));
    }
  } catch (e) {
    feedback(e.message, true);
  } finally {
    busy = false;
    modal.querySelectorAll("button,input,select").forEach((x) => (x.disabled = false));
  }
}
modal.addEventListener("cancel", (e) => {
  if (busy) e.preventDefault();
});
let polling = false;
let answering = false;
let stoppingAnswer = false;
const watchSignature = (w) =>
  JSON.stringify(w, (k, v) => (k === "lastSampleAt" || k === "currentSample" || k === "validSamples" ? undefined : v));
function updateWatchCounters() {
  const a = data.watch?.active;
  if (!a) return;
  if ($("#watch-range")) $("#watch-range").textContent = `采样 #${a.startSample}–#${a.currentSample}`;
  if ($("#watch-samples")) $("#watch-samples").textContent = `有效采样 ${a.validSamples} 次`;
  if ($("#watch-updated"))
    $("#watch-updated").textContent = "最后更新 " + (a.lastSampleAt ? new Date(a.lastSampleAt).toLocaleTimeString("zh-CN", { hour12: false }) : "—");
}
function updateLive(result) {
  if (!c || (result.id && result.id !== c.id)) return;
  const liveNow = live() && !!result.dynamic;
  if (liveNow && result.dynamic.samples < c.dynamic.samples) return;
  const prevPkg = c.packaging;
  const prevInjector = c.injector;
  const pkgChanged = result.packaging !== undefined && JSON.stringify(prevPkg ?? null) !== JSON.stringify(result.packaging);
  const injectorChanged = result.injector !== undefined && JSON.stringify(prevInjector ?? null) !== JSON.stringify(result.injector);
  const injChanged = result.injections !== undefined && JSON.stringify(c.injections ?? null) !== JSON.stringify(result.injections);
  const changed = liveNow && JSON.stringify(c.dynamic.last) !== JSON.stringify(result.dynamic.last);
  const watchChanged = liveNow && result.watch !== undefined && watchSignature(data.watch) !== watchSignature(result.watch);
  if (liveNow) {
    c.dynamic = result.dynamic;
    data.comparison = result.comparison;
  }
  if (result.watches) c.watches = result.watches;
  if (result.idle) c.idle = result.idle;
  if (result.watch !== undefined) data.watch = result.watch;
  if (result.autoReview) c.autoReview = result.autoReview;
  if (result.injections !== undefined) {
    c.injections = result.injections;
    reconcileScripts(c.injections?.scripts ?? []);
  }
  if (result.packaging !== undefined) c.packaging = result.packaging;
  if (result.injector !== undefined) c.injector = result.injector ?? undefined;
  if (injectorChanged) syncInjectorCompose();
  if (liveNow && result.phase !== c.phase) {
    c.phase = result.phase;
    const item = data.history.find((h) => h.id === c.id);
    if (item) item.phase = c.phase;
    render();
    return;
  }
  if (liveNow) {
    const badge = $(".live-badge");
    if (badge) badge.classList.remove("stale");
    if ($("#live-count")) $("#live-count").textContent = c.dynamic.samples + " 次采样";
    if ($("#sample-count")) $("#sample-count").textContent = sampleText();
    if ($("#elapsed")) $("#elapsed").textContent = c.dynamic.elapsed + " ms";
    updateWatchCounters();
  }
  if (changed || watchChanged || injChanged) {
    const summary = document.createElement("div");
    summary.innerHTML = intro();
    $(".summary")?.replaceWith(summary.firstElementChild);
  }
  if (
    (view === "frida" && (changed || watchChanged || injChanged)) ||
    (view === "panels" && injChanged) ||
    ((view === "inject-scripts" || view === "inject-package" || view === "package") && (injChanged || pkgChanged)) ||
    (view === "inject-test" && (injChanged || pkgChanged || injectorChanged))
  ) {
    const body = $(".inspector-body");
    const offset = body?.scrollTop || 0;
    const logs = panelLogPositions();
    showResult();
    restorePanelLogs(logs);
    if (body) body.scrollTop = offset;
  }
  if (pkgChanged) {
    const prevStatus = prevPkg?.status;
    const nextStatus = c.packaging?.status;
    if (prevStatus !== nextStatus && ["ready", "failed"].includes(nextStatus)) void refreshPackageChat(c.id);
  }
}
async function refreshPackageChat(id) {
  if (refreshingPkgChat || answering) return;
  refreshingPkgChat = true;
  try {
    const x = await api("state", { id });
    if (c?.id !== id) return;
    data.history = x.history ?? data.history;
    data.comparison = x.comparison ?? data.comparison;
    data.watch = x.watch ?? data.watch;
    c = x.record;
    chat = c.chat ?? [];
    model = activeModel();
    if ($("#chat")) {
      const summary = document.createElement("div");
      summary.innerHTML = intro();
      $(".summary")?.replaceWith(summary.firstElementChild);
      showChat();
    }
  } catch {
  } finally {
    refreshingPkgChat = false;
  }
}
// 实时更新：优先使用 SSE 流（服务端在采样、脚本事件或打包进度产生时立即推送），断开时回退到轮询。
let sse = null,
  sseOpen = false,
  sseCase = "";
function closeStream() {
  if (sse) sse.close();
  sse = null;
  sseOpen = false;
  sseCase = "";
}
function syncStream() {
  if (typeof EventSource === "undefined") return;
  const want = c ? c.id : "";
  if (sse && sseCase === want) return;
  closeStream();
  sseCase = want;
  if (!want) return;
  const token = $('meta[name="local"]').content;
  const es = new EventSource("/events?case=" + encodeURIComponent(want) + "&token=" + encodeURIComponent(token));
  sse = es;
  es.onopen = () => {
    if (sse === es) sseOpen = true;
  };
  es.onerror = () => {
    if (sse === es) sseOpen = false;
  };
  es.onmessage = (ev) => {
    if (sse !== es || c?.id !== want) return;
    let result;
    try {
      result = JSON.parse(ev.data);
    } catch {
      return;
    }
    void applyLive(result);
  };
}
async function applyLive(result) {
  if (!result || c?.id !== result.id) return;
  if (result.phase !== c.phase) {
    if (answering || busy) return;
    const id = c.id;
    try {
      const state = await api("state", { id });
      if (!busy && c?.id === id) load(state);
    } catch {}
    return;
  }
  updateLive(result);
}
const packagingBusy = () => !!c?.packaging && ["preparing", "converting", "building"].includes(c.packaging.status);
async function pollObservation() {
  if ((!live() && !packagingBusy()) || polling || (busy && !answering) || sseOpen) return;
  const id = c.id;
  polling = true;
  try {
    const result = await api("poll", { id });
    if (c?.id !== id || (busy && !answering)) return;
    if (!live() && !packagingBusy()) return;
    if (result.phase !== c.phase) {
      if (answering) return;
      const state = await api("state", { id });
      if (!busy && c?.id === id) load(state);
    } else updateLive(result);
  } catch {
    if (live() && c.id === id) {
      $(".live-badge").classList.add("stale");
      $("#live-count").textContent = "同步中断";
      $("#sample-count").textContent = "同步中断，正在重试";
    }
  } finally {
    polling = false;
  }
}
setInterval(pollObservation, 2000);
document.addEventListener("visibilitychange", () => {
  if (!document.hidden) void pollObservation();
});
async function ask(q, images = []) {
  const text = String(q ?? "").trim();
  if ((!text && !images.length) || busy || !c) return;
  const assistant = assistantView;
  if (assistant === "inject" && !model) {
    toast("注入助手需要先连接模型：请点击模型设置配置并连接服务。");
    return;
  }
  if (images.length && !model) {
    toast("发送图片需要先连接支持图片输入的模型。");
    return;
  }
  const msg = {
    q: text || "请查看图片",
    a: "",
    pending: true,
    ...(assistant === "inject" ? { assistant: "inject" } : {}),
    ...(images.length ? { images: images.map((im) => ({ preview: im.preview, name: im.name })) } : {}),
    stream: { text: "", thinkingText: "", tool: "", retry: "" },
  };
  chat = [...chat, msg];
  assistantDrafts[assistant] = "";
  attachments = [];
  renderAttachments();
  $("textarea").value = "";
  answering = true;
  stoppingAnswer = false;
  syncAnswerControls();
  document.body.classList.add("busy");
  busy = true;
  showChat();
  // 流式渲染：模型增量直接写入当前待回复气泡（Markdown 实时渲染），思考内容实时写入默认折叠的详情块。
  const turn = document.querySelector("#chat .turn:last-child");
  const bubble = turn?.querySelector(".msg");
  const think = document.createElement("details");
  think.className = "think";
  think.hidden = true;
  think.innerHTML = `<summary>${icon("right")}<span class="think-label">深度思考</span></summary><div class="think-text md"></div>`;
  const thinkLabel = think.querySelector(".think-label");
  const thinkText = think.querySelector(".think-text");
  if (turn && bubble) turn.insertBefore(think, bubble);
  const status = document.createElement("div");
  status.className = "stream-status";
  status.hidden = true;
  turn?.appendChild(status);
  let frame = 0;
  const paint = () => {
    frame = 0;
    if (!bubble || !bubble.isConnected) return;
    const text = msg.stream.text;
    const thinking = msg.stream.thinkingText;
    if (text) {
      bubble.innerHTML = renderMarkdown(text);
      bubble.classList.add("md");
    } else {
      bubble.textContent = thinking ? "正在思考…" : assistant === "inject" ? "正在处理…" : "正在分析…";
      bubble.classList.remove("md");
    }
    bubble.classList.toggle("typing", !text);
    think.hidden = !thinking;
    if (thinking) {
      thinkLabel.textContent = (text ? "深度思考" : "正在深度思考") + " · " + thinking.length + " 字";
      thinkText.innerHTML = renderMarkdown(thinking);
      thinkText.scrollTop = thinkText.scrollHeight;
    }
    status.className = "stream-status" + (msg.stream.retry ? " retry" : "");
    status.textContent = msg.stream.retry || msg.stream.tool;
    status.hidden = !status.textContent;
    const list = $(".messages");
    if (list) list.scrollTop = list.scrollHeight;
  };
  const onStream = (event) => {
    if (event.type === "message_start") {
      msg.stream.text = "";
      msg.stream.tool = "";
      msg.stream.retry = "";
    } else if (event.type === "retry") {
      msg.stream.retry = event.active
        ? `模型服务暂时不可用，${Math.max(1, Math.ceil((Number(event.delayMs) || 0) / 1000))} 秒后自动重试（第 ${event.attempt}/${event.maxAttempts} 次）…`
        : "";
      if (event.active) {
        msg.stream.text = "";
        msg.stream.tool = "";
      }
    } else if (event.type === "text") {
      msg.stream.text += event.delta || "";
    } else if (event.type === "thinking") {
      msg.stream.thinkingText += event.delta || "";
    } else if (event.type === "tool_start") {
      msg.stream.tool = "正在调用工具：" + (event.name || "");
    } else if (event.type === "tool_end") {
      msg.stream.tool = (event.isError ? "工具出错：" : "工具完成：") + (event.name || "");
    } else return;
    msg.a = msg.stream.text;
    if (!frame) frame = requestAnimationFrame(paint);
  };
  paint();
  try {
    const result = await streamAsk(
      {
        id: c.id,
        question: text,
        model,
        assistant,
        ...(images.length
          ? { images: images.map(({ data, mime, name }) => ({ data, mimeType: mime, name })) }
          : {}),
      },
      onStream,
    );
    chat = result.chat;
    c.chat = chat;
    updateLive(result);
    if (result.watches) c.watches = result.watches;
    if (result.watch !== undefined) data.watch = result.watch;
    if (result.autoReview) c.autoReview = result.autoReview;
    const watchMoved = result.action === "watch";
    if (result.features || watchMoved) {
      c.features = result.features ?? c.features;
      c.calls = result.calls ?? c.calls;
      if (watchMoved) {
        const body = $(".inspector-body");
        const offset = body?.scrollTop || 0;
        showResult();
        if (body) body.scrollTop = offset;
      } else {
        const panel = $("#result .records");
        if (panel) panel.outerHTML = records(c, !!model);
      }
    }
    const target = { static: "sections-card", dynamic: "dynamic-card", report: "report-card", watch: "watch-card" }[result.action];
    if (target && !narrow.matches) openPanel(target);
    const entry = data.history.find((item) => item.id === c.id);
    if (entry) entry.turns = chat.length;
    history();
  } catch (e) {
    if (msg.stream.thinkingText) msg.thinking = msg.stream.thinkingText;
    msg.a = e.message;
    msg.error = true;
    msg.pending = false;
    msg.action = "settings";
  } finally {
    if (frame) cancelAnimationFrame(frame);
    answering = false;
    stoppingAnswer = false;
    busy = false;
    document.body.classList.remove("busy");
    syncAnswerControls();
    showChat();
    $("textarea").focus({ preventScroll: true });
  }
}
async function toggleAutoReview(el) {
  const enabled = el.checked;
  el.disabled = true;
  try {
    const x = await api("auto-review", { id: c.id, enabled, model });
    data = x;
    c = x.record;
    data.watch = x.watch ?? data.watch;
    const body = $(".inspector-body");
    const offset = body?.scrollTop || 0;
    history();
    render();
    const next = $(".inspector-body");
    if (next) next.scrollTop = offset;
    toast(enabled ? "已开启变化时自动研判：仅在新变化组合时请求模型，关闭不影响采样。" : "已关闭变化时自动研判，本地采样继续。");
  } catch (err) {
    el.checked = !enabled;
    el.disabled = false;
    toast(err.message);
  }
}
async function setThinking(level) {
  const el = $("#thinking-level");
  if (el) el.disabled = true;
  try {
    const r = await api("thinking", { level });
    data.settings = r.settings;
    data.thinking = r.thinking;
    if (el) {
      el.value = r.thinking.effective;
      const levels = r.thinking.levels || [];
      el.disabled = !(model && levels.length > 1);
    }
    toast(
      "思考强度已设为「" +
        (thinkingLabels[r.thinking.level] || r.thinking.level) +
        "」" +
        (r.thinking.effective !== r.thinking.level
          ? "（当前模型实际为「" + (thinkingLabels[r.thinking.effective] || r.thinking.effective) + "」）"
          : ""),
    );
  } catch (e) {
    if (el) {
      el.value = data.thinking?.effective || "off";
      el.disabled = false;
    }
    toast(e.message || "设置思考强度失败");
  }
}
document.addEventListener("change", (e) => {
  if (e.target.id === "image-input") {
    void addImages(e.target.files || []);
    e.target.value = "";
    return;
  }
  if (e.target.matches?.("[data-script-select]")) {
    const id = e.target.dataset.scriptSelect;
    if (e.target.checked) selectedScripts.add(id);
    else selectedScripts.delete(id);
    e.target.closest(".script-item")?.classList.toggle("on", e.target.checked);
    updatePackageSelectionLabel();
    updatePackageCard();
    return;
  }
  if (e.target.id === "fridaReview") $("#fridaReviewOptions").hidden = !e.target.checked;
  if (e.target.id === "mod-changes") applyModuleFilter();
  if (e.target.id === "autoReview") toggleAutoReview(e.target);
  if (e.target.id === "thinking-level") setThinking(e.target.value);
  if (e.target.id === "frida-switch") void toggleFrida(e.target);
  if (e.target.id === "injector-switch") void toggleInjector(e.target);
});
document.addEventListener("paste", (e) => {
  if (!e.target.matches?.(".compose textarea")) return;
  const files = [...(e.clipboardData?.items || [])]
    .filter((item) => item.kind === "file" && item.type.startsWith("image/"))
    .map((item) => item.getAsFile())
    .filter(Boolean);
  if (files.length) void addImages(files);
});
document.addEventListener("input", (e) => {
  if (e.target.id === "mod-search") applyModuleFilter();
  if (e.target.id === "package-port") {
    const n = Number(e.target.value);
    if (Number.isInteger(n) && n >= 1024 && n <= 65535) packagePort = n;
    return;
  }
  if (e.target.matches?.("[data-injector-input]")) {
    injectorWs.inputs[e.target.dataset.injectorInput] = e.target.value;
    return;
  }
  if (e.target.matches?.("[data-injcp-input]")) {
    const { script, btn } = injcpContext();
    if (script && btn) {
      injectorWs.panel.drafts[injcpDraftKey(script, btn)] = e.target.value;
      injectorWs.panel.error = "";
      updateInjcpInputCount();
      paintInjcpExec();
    }
    return;
  }
  if (e.target.matches?.(".compose textarea")) assistantDrafts[assistantView] = e.target.value;
});
const filterInput = $("#filter");
if (filterInput) filterInput.oninput = history;
document.addEventListener("submit", (e) => {
  e.preventDefault();
  ask($("textarea").value, attachments.slice());
});
document.addEventListener("keydown", (e) => {
  if (e.target.matches(".compose textarea") && e.key === "Enter" && !e.shiftKey && !e.isComposing) {
    e.preventDefault();
    ask(e.target.value, attachments.slice());
    return;
  }
  if (e.target.matches?.("[data-injcp-input]") && e.key === "Enter" && !e.isComposing && e.keyCode !== 229) {
    const { btn } = injcpContext();
    if (!btn?.input?.multiline || e.ctrlKey || e.metaKey) {
      e.preventDefault();
      runInjcpAction();
    }
    return;
  }
  if (e.key === "Escape" && compactSidebar.matches) document.body.classList.add("hide");
});
document.addEventListener("click", async (e) => {
  if (compactSidebar.matches && !e.target.closest("aside,[data-act=sidebar]"))
    document.body.classList.add("hide");
  const b = e.target.closest("button[data-act]");
  if (!b) return;
  let a = b.dataset.act;
  if (a === "close") {
    modal.close();
    return;
  }
  if (a === "sidebar") {
    document.body.classList.toggle("hide");
    return;
  }
  if (a === "stop-answer") {
    void stopAnswer();
    return;
  }
  if (a === "focus") {
    panelOpen = !panelOpen;
    syncPanels();
    if (!panelOpen) {
      if (narrow.matches) $(".messages").scrollTop = $(".messages").scrollHeight;
      $("textarea").focus({ preventScroll: true });
    }
    return;
  }
  if (a === "tab" || a === "monitor") {
    if (b.matches(".live-badge")) openPanel("dynamic-card");
    else if (b.matches(".recorded")) openPanel("tests-card");
    else openPanel();
    return;
  }
  if (a === "jump") {
    openPanel(b.dataset.target);
    return;
  }
  if (a === "view") {
    const next = b.dataset.view;
    if (viewsFor(assistantView)[next]) {
      view = next;
      assistantLastViews[assistantView] = view;
    }
    panelOpen = true;
    syncPanels();
    syncViewTabs();
    const inspector = $(".inspector-body");
    if (inspector) inspector.scrollTop = 0;
    showResult();
    return;
  }
  if (a === "injector-request") {
    injectorConfirm();
    return;
  }
  if (a === "injector-ws-refresh") {
    sendInjectorCmd("list", {}, "list");
    return;
  }
  if (a === "injector-ws-events") {
    sendInjectorCmd("events", { since: 0, limit: 300 }, "events");
    return;
  }
  if (a === "injector-ws-ping") {
    sendInjectorCmd("ping", {}, "ping");
    return;
  }
  if (a === "injector-hook") {
    const hook = b.dataset.hook || "";
    const mode = b.dataset.mode === "enable" ? "enable" : "disable";
    sendInjectorCmd(mode, { hook }, "hook", { hook, mode });
    return;
  }
  if (a === "injector-action") {
    const action = b.dataset.action || "";
    const input = (injectorWs.inputs[action] || "").trim();
    sendInjectorCmd("action", { action, args: input ? { input } : {} }, "action", { action });
    return;
  }
  if (a === "injcp-tab") {
    const script = b.dataset.script || "";
    const p = injectorWs.panel;
    if (!script || p.script === script) return;
    p.script = script;
    p.button = "";
    p.error = "";
    p.pending = "";
    p.descKey = "";
    paintInjectorPanels();
    return;
  }
  if (a === "injcp-select") {
    const button = b.dataset.button || "";
    const p = injectorWs.panel;
    if (!button || p.button === button) return;
    p.button = button;
    p.error = "";
    paintInjectorPanels();
    return;
  }
  if (a === "injcp-run") {
    runInjcpAction();
    return;
  }
  if (busy) {
    if (a === "finish" && answering) toast("正在等待 AI 回复，请在本轮结束后停止观测。");
    if (a === "panel-trigger") toast("工作台正忙，请稍后再触发面板按钮。");
    return;
  }
  if (compactSidebar.matches && b.closest("aside") && a !== "search") document.body.classList.add("hide");
  if (a === "assistant-tab") {
    const target = b.dataset.assistant === "inject" ? "inject" : "analysis";
    if (target === assistantView) return;
    switchAssistant(target);
    render();
    $("textarea").focus({ preventScroll: true });
    return;
  }
  if (a === "inject-prompt") {
    assistantDrafts.inject = b.dataset.text || "";
    if ($("textarea")) {
      $("textarea").value = assistantDrafts.inject;
      $("textarea").focus();
    }
    return;
  }
  if (a === "injector-stop") {
    await stopInjectorSession();
    return;
  }
  if (a === "select-all-scripts" || a === "select-none-scripts") {
    const scripts = c?.injections?.scripts ?? [];
    selectedScripts = new Set(a === "select-all-scripts" ? scripts.filter(isPackableScript).map((v) => v.id) : []);
    refreshInspectorPreservingScroll();
    return;
  }
  if (a === "package-start") {
    if (!c) return;
    if (!model) {
      toast("开启打包会话需要先连接模型：请先在模型设置中配置并连接服务。");
      return;
    }
    const scripts = selectedScriptIds();
    if (!scripts.length) {
      toast("请先在工具栏的「打包脚本」视图中勾选至少一个双向控制面板脚本。");
      return;
    }
    const port = Number($("#package-port")?.value ?? packagePort);
    if (!Number.isInteger(port) || port < 1024 || port > 65535) {
      toast("WebSocket 端口应为 1024–65535 之间的整数。");
      return;
    }
    packagePort = port;
    await task("注入助手正在把选中的脚本转换为 MinHook DLL…", async () => {
      const x = await api("package-start", { id: c.id, scripts, port, model });
      switchAssistant("inject", "package");
      load(x);
      openPanel("package-card");
      toast("打包会话已开启：已切换到注入助手，进度与结果显示在「打包会话」和注入助手对话中。");
    });
    return;
  }
  if (a === "package-build") {
    if (!c) return;
    await task("正在用当前 hooks.gen.cpp 重新编译 MinHook DLL…", async () => {
      const x = await api("package-build", { id: c.id });
      load(x);
      openPanel("package-card");
      toast(x.record?.packaging?.status === "ready" ? "重新编译成功：TracePiHooks.dll 已更新。" : "重新编译失败，请查看打包卡片中的错误。");
    });
    return;
  }
  if (a === "download-package") {
    if (!c || c.packaging?.status !== "ready" || !c.packaging.dllFile) return toast("打包会话尚未生成可下载的 DLL。");
    const link = document.createElement("a");
    link.href = "/package/" + encodeURIComponent(c.id) + ".dll";
    link.download = "TracePiHooks-" + c.id.slice(0, 8) + "-" + c.packaging.arch + ".dll";
    link.click();
    toast("已请求下载，项目内副本位于 cases/" + c.id + "/package/" + c.packaging.dllFile);
    return;
  }
  if (a === "fix-package") {
    if (!c) return;
    const p = c.packaging;
    switchAssistant("inject", "package");
    const arch = c.sample.arch;
    const port = p?.port ?? packagePort;
    assistantDrafts.inject =
      p?.status === "failed"
        ? `请检查当前任务的 MinHook 打包会话（cases/${c.id}/package）编译错误并修复：\n${String(p.error || "编译失败").slice(0, 600)}\n\n请读取 cases/${c.id}/package/ 下的 hooks.gen.cpp、package.json 与 build.log，修复后运行 node packager.mjs build "cases/${c.id}/package" ${arch} ${port} 重新编译，并说明修改内容。`
        : `请查看当前任务的 MinHook 打包会话（cases/${c.id}/package），检查 hooks.gen.cpp 的钩子与动作实现并说明或调整；如需修改请直接编辑，然后运行 node packager.mjs build "cases/${c.id}/package" ${arch} ${port} 重新编译。`;
    render();
    openPanel("package-card");
    $("textarea").focus({ preventScroll: true });
    return;
  }
  if (a === "chatstep") {
    a = b.dataset.step;
    if (a === "package") {
      openPanel("package-card");
      return;
    }
    if (["static", "dynamic", "report", "watch"].includes(a)) {
      openPanel({ static: "sections-card", dynamic: "dynamic-card", report: "report-card", watch: "watch-card" }[a]);
      return;
    }
    if (a === "run") {
      fridaConfirm();
      return;
    }
    if (a === "pick") a = "new";
  }
  if (a === "attach") {
    $("#image-input")?.click();
    return;
  }
  if (a === "unattach") {
    attachments.splice(Number(b.dataset.i), 1);
    renderAttachments();
    return;
  }
  if (a === "service") {
    drafts[setupKind] = readFields();
    setupKind = b.dataset.kind;
    showFields();
    return;
  }
  if (a === "reveal") {
    const secret = $("#secret");
    secret.type = secret.type === "password" ? "text" : "password";
    b.textContent = secret.type === "text" ? "隐藏" : "显示";
    return;
  }
  if (["save", "test", "remove"].includes(a)) {
    await configure(a);
    return;
  }
  if (a === "retry") {
    const item = chat[Number(b.dataset.index)];
    const imgs = (item?.images || [])
      .filter((im) => im.preview)
      .map((im) => {
        const mime = (/^data:([^;]+);/.exec(im.preview) || [])[1] || "image/png";
        return { name: im.name, mime, data: im.preview.slice(im.preview.indexOf(",") + 1), preview: im.preview };
      });
    chat = chat.filter((v, i) => i !== Number(b.dataset.index));
    ask(item?.q, imgs);
    return;
  }
  if (a === "tests-gen") {
    const origin = b.dataset.origin === "local" ? "local" : "AI";
    const label = origin === "AI" ? "AI 正在根据观测记录生成候选测试用例…" : "正在生成测试用例…";
    await task(label, async () => {
      const x = await api("tests-generate", { id: c.id, origin, ...(origin === "AI" ? { model } : {}) });
      load(x);
      openPanel("tests-card");
      toast("测试用例已生成：" + (x.record.tests?.results.length ?? 0) + " 项。");
    });
    return;
  }
  if (a === "tests-run") {
    await task("正在按同一份记录重新测试（不会重新启动程序）…", async () => {
      const x = await api("tests-run", { id: c.id });
      load(x);
      openPanel(c.tests ? "tests-card" : "testpage-card");
      toast("已重新测试：只读取同一份记录，原始观测记录不变。");
    });
    return;
  }
  if (a === "dll-build") {
    await task("正在编译托管类库与独立测试程序…", async () => {
      try {
        const x = await api("dll-build", { id: c.id });
        load(x);
        openPanel("tests-card");
        toast(x.record.tests?.consistentWithJs ? "测试 DLL 已生成，独立测试程序核对结果一致。" : "测试 DLL 已生成。");
      } catch (err) {
        try {
          load(await api("state", { id: c.id }));
        } catch {}
        throw err;
      }
    });
    return;
  }
  if (a === "delete-panel") {
    if (!c) return;
    const sid = b.dataset.script;
    const script = (c.injections?.scripts ?? []).find((v) => v.id === sid);
    if (!script?.panel) return toast("控制面板不存在或已被删除。");
    const title = script.panel.title || sid;
    if (!window.confirm(`删除控制面板「${title}」？\n脚本记录、源码与已回传的事件会保留，只移除控制面板。`)) return;
    const offset = $(".inspector-body")?.scrollTop || 0;
    await task("正在删除控制面板…", async () => {
      const x = await api("panel-delete", { id: c.id, script: sid });
      load(x);
      const body = $(".inspector-body");
      if (body) body.scrollTop = Math.min(offset, body.scrollHeight);
      toast("已删除控制面板：" + title);
    });
    return;
  }
  if (a === "open-panel-page") {
    if (!c) return;
    const sid = b.dataset.script;
    let res;
    try {
      res = await api("panel-window", { id: c.id, script: sid });
    } catch (err) {
      toast(err.message);
      return;
    }
    if (res.opened) {
      toast(res.mode === "electron" ? "已在控制台窗口中打开控制面板标签页。" : "已打开控制面板窗口。");
      return;
    }
    const win = window.open("about:blank", "_blank");
    if (win) {
      try {
        win.opener = null;
      } catch {}
      win.location.href = res.url;
    } else {
      try {
        await navigator.clipboard.writeText(res.url);
        toast("浏览器阻止了新窗口，控制面板地址已复制到剪贴板（含访问凭据，请勿外传）。");
      } catch {
        toast("浏览器阻止了新窗口，请允许弹窗后重试。");
      }
    }
    return;
  }
  if (a === "open-test-page") {
    if (!c || testReadinessReason()) return toast(testReadinessReason() || "暂不能打开独立测试页。");
    const win = window.open("about:blank", "_blank");
    try {
      const res = await api("test-page", { id: c.id });
      if (win) {
        try {
          win.opener = null;
        } catch {}
        win.location.href = res.url;
      } else {
        try {
          await navigator.clipboard.writeText(res.url);
          toast("浏览器阻止了新窗口，测试页地址已复制到剪贴板（含任务凭据，请勿外传）。");
        } catch {
          toast("浏览器阻止了新窗口，请允许弹窗后重试。");
        }
      }
    } catch (err) {
      try {
        win?.close();
      } catch {}
      toast(err.message);
    }
    return;
  }
  if (a === "advance") {
    if (pendingReport()) openPanel("dynamic-card");
    else ask(c.report ? "查看报告" : "继续验证");
    return;
  }
  if (a === "finish" && b.matches(".monitor button") && pendingReport()) {
    const closeTarget = live() && $("#close-target").checked;
    b.disabled = true;
    await task("正在结束观测并整理报告…", async () => {
      const x = await api("finish", { id: c.id, confirm: true, closeTarget });
      load(x);
      openPanel("report-card");
      toast("观测已结束，报告已生成。");
    });
    b.disabled = false;
    return;
  }
  if (a === "new" || a === "demo" || a === "history") {
    const op = a === "new" ? "pick" : a === "demo" ? "demo" : "state";
    await task(op === "pick" ? "请选择本机 EXE，随后将自动进行静态分析…" : "正在读取分析记录…", async () =>
      load(await api(op, { id: b.dataset.id })),
    );
  } else if (a === "search") {
    $("#filter").hidden = !$("#filter").hidden;
    $("#filter").value = "";
    history();
    $("#filter").focus();
  } else if (a === "size" || a === "virtual") {
    metric = a;
    showResult();
  } else if (a === "section") {
    document.querySelectorAll(".focus").forEach((el) => el.classList.remove("focus"));
    const row = $('tr[data-n="' + b.dataset.n + '"]');
    row.classList.add("focus");
    row.scrollIntoView({ block: "nearest" });
    b.classList.add("focus");
  } else if (a === "sibling") {
    if (!c) return;
    const name = b.dataset.name;
    await task("正在静态分析 " + name + "…", async () => load(await api("sibling", { id: c.id, name })));
  } else if (a === "panel-trigger") {
    if (!c || !live()) return;
    const script = b.dataset.script,
      action = b.dataset.action;
    const label = b.textContent.trim();
    b.disabled = true;
    try {
      await api("panel-trigger", { id: c.id, script, action });
      toast("已触发面板按钮：" + (label || action));
    } catch (err) {
      toast(err.message || "触发面板按钮失败");
    } finally {
      if (b.isConnected) b.disabled = false;
    }
  } else if (a === "frida-elevate") {
    if (!c) return;
    const id = c.id;
    if (modal.open) modal.close();
    await task("正在请求管理员权限，请在 Windows 提示框中点击「是」…", async () => {
      const r = await api("elevate");
      location.href = r.origin + "/?case=" + encodeURIComponent(id) + "&frida=1";
    });
  } else if (a === "frida-start") {
    if (!c || !["static", "failed", "complete", "ended"].includes(c.phase)) {
      modal.close();
      return;
    }
    const review = $("#fridaReview")?.checked ? { model, goal: ($("#fridaGoal").value || "").slice(0, 350) } : {};
    const id = c.id;
    const sha = s.sha;
    modal.close();
    await task(review.model ? "Pi 正在核对静态证据，随后启动 Frida…" : "Frida 正在启动程序…", async () => {
      const x = await api("observe", { id, sha, confirm: true, ...review });
      load(x);
      openPanel("dynamic-card");
      toast(
        x.record.error
          ? "启动失败，请检查右侧提示。"
          : x.record.phase === "observing"
            ? "Frida 已启动，可边操作边提问。"
            : "程序已退出，等待手动生成报告。",
      );
    });
  } else if (a === "injector-start") {
    if (!c) return;
    const id = c.id;
    if (modal.open) modal.close();
    await task("注入器正在启动程序并注入 TracePiHooks.dll…", async () => {
      const x = await api("injector-start", { id });
      switchAssistant("inject", "inject-test");
      load(x);
      openPanel("inject-test-card");
      toast("注入器注入已开始：已切换到注入助手「测试」视图，可实时查看钩子、动作与事件。");
    });
  } else if (a === "export") {
    const link = document.createElement("a");
    link.href = "/report/" + encodeURIComponent(c.id) + ".md";
    link.download = "TracePi-" + c.id.slice(0, 8) + ".md";
    link.click();
    toast("已请求下载，项目内副本位于 cases/" + c.id + "/report.md");
  } else if (a === "hash" || a === "copy") {
    try {
      await navigator.clipboard.writeText(a === "hash" ? s.sha : c.report);
      toast("已复制到剪贴板");
    } catch {
      toast("复制失败，请检查浏览器剪贴板权限。");
    }
  } else if (a === "explain" || a === "deps") ask(a === "deps" ? "查看依赖摘要" : "解读区段分布");
  else if (a === "clear") {
    const inject = assistantView === "inject";
    const hasVisible = chat.some((t) => (inject ? t.assistant === "inject" : t.assistant !== "inject"));
    if (!hasVisible) return toast(assistantLabels[assistantView] + "还没有对话。");
    popup(
      "清空" + assistantLabels[assistantView] + "对话？",
      "<p>将清除当前任务中" + assistantLabels[assistantView] + "的聊天和提问历史。另一个助手的对话、功能文档、调用记录、报告、注入脚本和打包记录都会保留。</p>",
      "清空对话",
      "clear-confirm",
    );
  } else if (a === "clear-confirm") {
    modal.close();
    const assistant = assistantView;
    await task("正在清空…", async () => {
      const result = await api("clear", { id: c.id, assistant });
      chat = result.chat;
      c.chat = chat;
      if (assistantView === assistant) showChat();
      const entry = data.history.find((item) => item.id === c.id);
      if (entry) entry.turns = chat.length;
      history();
      toast(assistantLabels[assistant] + "的对话已清空");
    });
  } else if (a === "settings") settings();
  else if (a === "help")
    popup(
      "使用 TracePi",
      `<p><strong>1　静态分析（静态研究优先）</strong><br>分析助手工具栏的「静态分析」把右侧面板切换到静态分析视图；点击「新建分析」选择本机 EXE 或 DLL，样本大小不设限制。此阶段只读取文件。点击色块定位区段，展开导入库查看符号；「导出表」列出 DLL/EXE 的导出符号；「资源与同目录文件」列出嵌入资源（以 MZ/PE 头开头的会标记为疑似嵌入 DLL/EXE）、PE 末尾覆盖层，以及同目录的 DLL/EXE/资源文件，并与导入表、运行时模块对照，DLL/EXE 可点「分析」单独打开静态信息。连接模型后，可让 AI 通过 shell 运行 worker.py 的静态研究命令（peinfo/strings/functions/disasm/xrefs：PE/编译信息与 PDB、字符串搜索、函数列表、反汇编与交叉引用），并能以同目录伴随 DLL/EXE 为目标做同样的静态研究。工作流是先完成静态研究形成假设，再用 Frida 调试和验证运行时行为。需要确认目标界面或操作后的界面变化时，AI 可通过 shell 运行 worker.py shot 截取目标进程窗口（PNG 保存到 cases/<任务 ID>/screenshots/）并用 read 查看截图（需支持图片输入的模型）。DLL 不能直接运行，只支持静态分析。</p>
  <p><strong>2　Frida 注入与注入器注入（调试与验证）</strong><br>聊天框下方的开关随助手页签切换：分析助手中是「Frida 注入」，用于启动和停止 Frida 观测，是静态研究之后的调试验证手段：AI 会先静态定位候选函数、字符串和 API，再注入调试脚本核对。打开后核对程序路径并确认，即在本机直接运行程序并启动 Frida，无沙箱，仅运行可信且获授权的程序；再次关闭会停止观测并生成报告（默认保留程序运行）。若程序清单要求管理员权限（requireAdministrator），打开 Frida 注入开关时会弹出 UAC 请求以管理员身份重新启动 TracePi 并回到当前任务（也可关闭 TracePi 后右键「启动工作台.cmd」以管理员身份运行）。只要没有手动停止且目标程序仍在运行，观测会一直存在：会话意外断开或 TracePi 重启后会自动重新连接到同一进程继续观测。任务不会锁定：生成报告后重新打开「Frida 注入」开关可再次确认运行并在同一任务里继续观察，停止时会按最新记录重新生成报告并更新测试结果。注入助手中的「注入器注入」开关用于把已打包的 TracePiHooks.dll 注入目标进程并进入测试，详见第 6 节。</p>
  <p><strong>3　Frida 注入与控制面板</strong><br>分析助手工具栏的「Frida 注入」把右侧面板切换到 Frida 注入视图，显示 Frida 动态观测、模块清单与功能观察；「控制面板」显示当前任务的全部已注册控制面板（含已停止的历史面板）。Frida 运行期间注入自动开启：连接模型后，主聊天可以直接编写 Frida 脚本并通过 frida_inject 注入当前进程，脚本用 send() 回传的数据会实时流式显示在该页面，不限制条数或长度。AI 可参照模板 templates/frida-panel.js 编写脚本，注入测试通过后把正在运行的脚本注册为控制面板。「控制面板」视图列出全部已注册的控制面板脚本（标题、状态、用途与可展开的脚本源码），点击条目会在控制台窗口中以标签页打开该控制面板：标签页左侧是菜单（选择操作），中间上方显示所选操作的描述，操作声明了 input 时会显示输入框和「执行」按钮，中间下方显示最近一次操作的返回结果；最右侧上方是最新收到的消息内容，下方是滚动日志（send() 回传，不限制条数或长度）。每个面板右侧有「删除」按钮，确认后可移除不需要或过时的控制面板，脚本记录、源码与已回传事件会保留。模型编写的脚本会在目标进程内执行，请先核对脚本内容；脚本错误不影响观测，观测结束后只能查看脚本与历史日志。注入助手工具栏的「注入脚本」视图会显示每个脚本的用途、状态和源码；只有已注册且带触发按钮的双向控制面板脚本可在「打包脚本」视图中勾选并转为 MinHook，普通探针脚本不会转换。</p>
  <p><strong>6　两个助手页签与 MinHook 打包</strong><br>标题栏（顶部）是「分析助手」与「注入助手」两个助手页签，点击后切换到对应助手的对话与下方工具栏（分析助手工具栏：静态分析、Frida 注入、控制面板、记录与报告；注入助手工具栏：注入脚本、打包脚本、打包会话、测试），各自保存独立的对话历史：分析助手负责静态研究、Frida 调试验证、功能观察和报告；注入助手负责编写/注入 Frida 脚本、注册控制面板，以及处理 MinHook 打包会话。在注入助手工具栏的「打包脚本」视图中勾选一个或多个双向控制面板脚本（已注册带触发按钮的控制面板；普通脚本列在不可转换的折叠区），再在「打包会话」视图点击「开启打包会话」，点击后会话与对话会自动切到注入助手；注入助手会把选中的控制面板脚本转换为 MinHook 原生钩子与动作源码 hooks.gen.cpp，并编译为 <code>TracePiHooks.dll</code>（需要项目 .venv 中的 ziglang；仅支持 x64 / x86 样本）。外部可通过 WebSocket 的 action 命令触发原控制面板按钮对应的动作，并通过事件接收原日志数据。DLL 内置 WebSocket 服务（默认端口 17654，仅监听 127.0.0.1），加载到目标进程后自动启动，外部客户端可发送 JSON 命令（list/enable/disable/action/events/ping）管理或触发钩子，钩子数据会以 event 消息推送，并支持 events 命令补读最多 512 条环形缓存。打包失败时可点「重新编译」，或点「让注入助手修复」切换到注入助手让它读取源码与编译日志排查。打包会话开始、完成或失败以及重新编译时，都会在「注入助手」对话中显示一条来源为「打包会话」的消息，点击消息下方的「查看打包会话」可跳回「打包会话」视图。打包完成后可切换到注入助手工具栏的「测试」视图，或在聊天框下方打开「注入器注入」开关：注入器会以挂起方式启动目标程序、远程 LoadLibrary 注入 TracePiHooks.dll 后恢复运行；「测试」视图自动连接 ws://127.0.0.1:端口，实时显示钩子（可启用/停用并查看命中次数）、动作（可填写 input 并执行，查看 JSON 返回结果）与事件流。停止注入会调用 TracePiStop 停用钩子与 WebSocket，目标进程默认保留运行。</p>
  <p><strong>4　持续功能观察</strong><br>Frida 观测中，在聊天里说出想研究的功能，例如“我要分析导出 PDF 功能”。工作台立即取新快照作为基线，之后后台持续采样并把相邻快照的模块差异写入功能观察表（时间相关，待验证，不等于函数调用）。说“重点看打印相关的变化”可生成新版筛选规则，“再测一次导出 PDF”归档新一轮，“现在分析打印功能”切换目标，“这项操作完成了”结束当前时段并保留 Frida 会话。周期约 2 秒，与页面是否打开无关。</p>
  <p><strong>5　测试与 DLL、测试页面</strong><br>在右侧面板生成观测报告后，从同一份记录生成测试用例（AI 提案或本地默认），结果分为通过、有差异、证据不足；还可把固定的比较规则编译为托管类库 TracePiChecks.dll 与独立测试程序并打开只读独立测试页，支持模块搜索与“仅看变化”筛选。重新观测并停止后，测试结果会按最新记录自动更新。</p>
  <p><strong>逆向报告</strong><br>停止观测后保存到项目 cases 目录，可预览或导出 Markdown，报告会附上功能观察、注入采集与测试结果。</p><p>在中间连续提问；标题栏的「分析助手」「注入助手」页签同时切换对话助手与下方工具栏，两个助手各有专属工具：分析助手工具栏包含「静态分析」（区段、导入表、文件信息、导出表、资源与同目录文件、静态研究说明）、「Frida 注入」（动态观测、模块清单与功能观察）、「控制面板」（当前任务的全部控制面板，点击后在控制台窗口的标签页中操作）、「记录与报告」（功能文档与调用记录、测试和报告）；注入助手工具栏包含「注入脚本」（注入脚本列表、用途与源码）、「打包脚本」（勾选要转换的双向控制面板脚本）、「打包会话」（开启打包会话、查看编译结果与下载 DLL）、「测试」（用「注入器注入」启动程序并注入 TracePiHooks.dll，顶部控制面板按打包脚本切换菜单操作、描述/输入/执行与返回结果、收到的消息与滚动日志，下方实时显示钩子、动作与事件）。回复过程中输入框右侧会显示「暂停」按钮，点击后中止当前模型请求并保留已生成的内容。对话回复与思考过程用 Markdown 渲染，思考内容默认折叠可展开；输入框可点击图片按钮或粘贴截图（每条最多 4 张），图片随问题发送给支持图片输入的模型，并保存在任务目录供以后查看。试试“先静态研究入口函数”“搜索字符串并找到引用函数”“查看依赖摘要”“继续验证”“下载报告”；在注入助手页签可让它编写 Frida 脚本、注册控制面板或修复打包错误。模型设置支持 OpenAI 和 Anthropic 接口，分析助手未连接时使用本地规则，注入助手需要连接模型。</p>`,
    );
});
try {
  bindRecords({ current: () => c, api, refresh: showResult, toast });
  const query = new URLSearchParams(location.search);
  const wanted = /^[a-f0-9-]{36}$/.test(query.get("case") || "") ? query.get("case") : "";
  const initial = await api("state", wanted ? { id: wanted } : {});
  load(initial, ["observing", "ended"].includes(initial.record?.phase) ? 1 : 0);
  // 以管理员身份重新启动后回到原任务：清理一次性参数，并直接打开运行确认框，再确认一次即可启动。
  if (wanted || query.has("frida")) window.history.replaceState(null, "", location.pathname);
  if (query.get("frida") === "1" && c && ["static", "failed", "complete", "ended"].includes(c.phase)) fridaConfirm();
} catch (e) {
  $("#main").textContent = "无法载入工作台。" + e.message;
}
