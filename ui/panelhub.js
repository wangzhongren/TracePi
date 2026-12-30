// 控制台窗口：把多个控制面板合并为同一窗口内的标签页，每个标签页用同源 iframe 承载独立控制面板页面。
const $ = (selector) => document.querySelector(selector);
const tabsEl = $("#tabs");
const framesEl = $("#frames");
const emptyEl = $("#empty-state");
const tabs = [];
let activeKey = null;
let nextKey = 0;

// 只接受同源的 /panel/<任务 ID>/<脚本编号>?key=... 或 /injector-panel/<任务 ID>/<脚本编号>?key=... 地址。
function normalizePanelUrl(raw) {
  if (typeof raw !== "string" || !raw) return null;
  let url;
  try {
    url = new URL(raw, location.origin);
  } catch {
    return null;
  }
  if (url.origin !== location.origin) return null;
  const panelMatch = /^\/panel\/([a-f0-9-]{36})\/(p[0-9]{1,6})$/.exec(url.pathname);
  const injectorMatch = /^\/injector-panel\/([a-f0-9-]{36})\/(p[0-9]{1,6})$/.exec(url.pathname);
  const match = panelMatch || injectorMatch;
  if (!match || !url.searchParams.get("key")) return null;
  const kind = injectorMatch ? "injector" : "panel";
  return {
    id: kind + ":" + match[1] + "/" + match[2],
    caseId: match[1],
    scriptId: match[2],
    relative: url.pathname + url.search,
    title: kind === "injector" ? "注入器控制面板" : "控制面板",
    running: false,
    error: false,
  };
}

// 第二个 Electron 实例会把控制台窗口地址（或直接的面板地址）转给已打开的窗口。
function resolveIncoming(raw) {
  if (typeof raw !== "string" || !raw) return null;
  let url;
  try {
    url = new URL(raw, location.origin);
  } catch {
    return null;
  }
  if (url.origin !== location.origin) return null;
  if (url.pathname === "/panel-hub") return normalizePanelUrl(url.searchParams.get("open"));
  return normalizePanelUrl(url.pathname + url.search);
}

function updateEmpty() {
  emptyEl.hidden = tabs.length > 0;
}

function activate(key) {
  activeKey = key;
  for (const tab of tabs) {
    const on = tab.key === key;
    tab.el.classList.toggle("active", on);
    tab.frame.classList.toggle("active", on);
    tab.main.setAttribute("aria-selected", String(on));
    tab.main.tabIndex = on ? 0 : -1;
    if (on) tab.el.scrollIntoView({ block: "nearest", inline: "nearest" });
  }
}

function setTabTitle(tab, title) {
  if (typeof title !== "string" || !title.trim()) return;
  tab.title = title.trim();
  tab.label.textContent = tab.title;
  tab.el.title = tab.title;
  tab.frame.title = tab.title;
}

function addTab(panel) {
  const existing = tabs.find((tab) => tab.id === panel.id);
  if (existing) {
    activate(existing.key);
    return existing;
  }
  const key = String(++nextKey);
  const frame = document.createElement("iframe");
  frame.className = "panel-frame";
  frame.title = panel.title;

  const el = document.createElement("div");
  el.className = "tab";
  el.dataset.key = key;
  el.title = panel.title;

  const main = document.createElement("button");
  main.type = "button";
  main.className = "tab-main";
  main.setAttribute("role", "tab");
  main.setAttribute("aria-selected", "false");
  const dot = document.createElement("span");
  dot.className = "tab-dot";
  const label = document.createElement("span");
  label.className = "tab-title";
  label.textContent = panel.title;
  main.append(dot, label);

  const close = document.createElement("button");
  close.type = "button";
  close.className = "tab-close";
  close.setAttribute("aria-label", "关闭标签页");
  close.title = "关闭标签页";
  close.textContent = "×";
  el.append(main, close);

  const tab = { ...panel, key, el, frame, main, label };
  tabs.push(tab);
  tabsEl.append(el);
  framesEl.append(frame);
  frame.src = panel.relative;
  activate(key);
  updateEmpty();
  return tab;
}

function closeTab(key) {
  const index = tabs.findIndex((tab) => tab.key === key);
  if (index < 0) return;
  const [tab] = tabs.splice(index, 1);
  tab.frame.remove();
  tab.el.remove();
  if (!tabs.length) {
    activeKey = null;
    updateEmpty();
    if (window.tracepiConsole?.closeWindow) window.tracepiConsole.closeWindow();
    else window.close();
    return;
  }
  if (activeKey === key) activate(tabs[Math.min(index, tabs.length - 1)].key);
}

tabsEl.addEventListener("click", (event) => {
  const close = event.target.closest(".tab-close");
  if (close) {
    const tabEl = close.closest(".tab");
    if (tabEl) closeTab(tabEl.dataset.key);
    return;
  }
  const main = event.target.closest(".tab-main");
  if (main) {
    const tabEl = main.closest(".tab");
    if (tabEl) activate(tabEl.dataset.key);
  }
});

tabsEl.addEventListener("auxclick", (event) => {
  if (event.button !== 1) return;
  const tabEl = event.target.closest(".tab");
  if (tabEl) {
    event.preventDefault();
    closeTab(tabEl.dataset.key);
  }
});

document.addEventListener("keydown", (event) => {
  if (!event.ctrlKey || event.altKey || event.metaKey || !tabs.length) return;
  if (event.key === "Tab") {
    event.preventDefault();
    const index = tabs.findIndex((tab) => tab.key === activeKey);
    const step = event.shiftKey ? -1 : 1;
    activate(tabs[(index + step + tabs.length) % tabs.length].key);
  } else if (!event.shiftKey && event.key.toLowerCase() === "w") {
    event.preventDefault();
    closeTab(activeKey);
  }
});

// 子页面每次更新标题、运行状态或出错时通知宿主标签页。
window.addEventListener("message", (event) => {
  if (event.origin !== location.origin || !event.data || event.data.type !== "tracepi-panel-state") return;
  const tab = tabs.find((item) => item.frame.contentWindow === event.source);
  if (!tab) return;
  if (event.data.caseId && event.data.caseId !== tab.caseId) return;
  if (event.data.scriptId && event.data.scriptId !== tab.scriptId) return;
  setTabTitle(tab, event.data.fatal ? "控制面板不可用" : event.data.title);
  tab.running = !!event.data.running;
  tab.error = !!event.data.error;
  tab.el.classList.toggle("live", tab.running && !tab.error);
  tab.el.classList.toggle("err", tab.error);
});

window.tracepiConsole?.onOpen?.((raw) => {
  const panel = resolveIncoming(raw);
  if (panel) addTab(panel);
});

const initial = normalizePanelUrl(new URLSearchParams(location.search).get("open") || "");
if (initial) addTab(initial);
updateEmpty();
