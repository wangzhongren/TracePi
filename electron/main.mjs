// TracePi 桌面窗口：Electron 主进程，加载主工作台或控制台窗口（仅限本机 127.0.0.1）。
// 控制台窗口只保留一个实例，多个控制面板以标签页形式在同一个窗口中打开。
import { app, BrowserWindow, Menu, shell, ipcMain } from "electron";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const PRELOAD = fileURLToPath(new URL("./preload.cjs", import.meta.url));

function parseTarget(args = process.argv) {
  const raw = args.find((arg) => /^https?:\/\//i.test(arg)) || "";
  try {
    const url = new URL(raw);
    if (url.protocol !== "http:" || url.hostname !== "127.0.0.1") return null;
    if (url.pathname === "/") return { kind: "main", url, origin: url.origin };
    if (url.pathname === "/panel-hub") return { kind: "console", url, origin: url.origin };
    if (
      (/^\/panel\/[a-f0-9-]{36}\/p[0-9]{1,6}$/.test(url.pathname) ||
        /^\/injector-panel\/[a-f0-9-]{36}\/p[0-9]{1,6}$/.test(url.pathname)) &&
      url.searchParams.get("key")
    ) {
      const hub = new URL("/panel-hub", url.origin);
      hub.searchParams.set("open", url.pathname + url.search);
      return { kind: "console", url: hub, origin: url.origin };
    }
  } catch {}
  return null;
}

const target = parseTarget();
const mainMode = target?.kind === "main";
const consoleMode = target?.kind === "console";
const WEB_PREFERENCES = {
  contextIsolation: true,
  nodeIntegration: false,
  sandbox: true,
  webSecurity: true,
  spellcheck: false,
};

// 主工作台允许的本机页面：根地址（含提权后跳转到新端口）与独立测试页；控制台窗口只允许同源。
function allowedInApp(raw) {
  try {
    const url = new URL(raw);
    if (url.protocol !== "http:" || url.hostname !== "127.0.0.1") return false;
    if (!mainMode) return url.origin === target.origin;
    return url.pathname === "/" || url.pathname.startsWith("/test/") || url.pathname.startsWith("/injector-panel/");
  } catch {
    return false;
  }
}

function openExternal(raw) {
  try {
    const url = new URL(raw);
    if (["http:", "https:", "mailto:"].includes(url.protocol)) void shell.openExternal(url.href).catch(() => {});
  } catch {}
}

function childWindowOptions() {
  return {
    width: 1440,
    height: 900,
    minWidth: 900,
    minHeight: 600,
    show: true,
    autoHideMenuBar: true,
    backgroundColor: "#f3f6fb",
    webPreferences: WEB_PREFERENCES,
  };
}

function guardContents(contents) {
  if (!target) return;
  contents.on("will-navigate", (event, next) => {
    if (allowedInApp(next)) return;
    event.preventDefault();
    if (mainMode) openExternal(next);
  });
  contents.on("will-redirect", (event, next) => {
    if (!allowedInApp(next)) event.preventDefault();
  });
  contents.setWindowOpenHandler(({ url: next }) => {
    if (mainMode && (next === "about:blank" || allowedInApp(next)))
      return { action: "allow", overrideBrowserWindowOptions: childWindowOptions() };
    if (mainMode) openExternal(next);
    return { action: "deny" };
  });
}

app.setName(mainMode ? "TracePi" : "TracePi 控制面板");
app.setAppUserModelId(mainMode ? "TracePi" : "TracePi.Panel");
try {
  app.setPath("userData", join(app.getPath("appData"), "TracePi", mainMode ? "main-window" : "panel-window"));
} catch {}

// 控制台窗口使用单实例锁：再次点击控制面板时由已打开的窗口接收新标签页地址。
const gotLock = !consoleMode || app.requestSingleInstanceLock();
let mainWindow = null;
let pageLoaded = false;
const pendingOpen = [];

function flushPendingOpen() {
  if (!mainWindow || mainWindow.isDestroyed() || !pageLoaded) return;
  for (const url of pendingOpen.splice(0)) mainWindow.webContents.send("tracepi-panel:open", url);
}

if (!gotLock) {
  app.quit();
} else {
  if (consoleMode) {
    app.on("second-instance", (_event, commandLine) => {
      const next = parseTarget(commandLine);
      if (!next || next.kind !== "console") return;
      pendingOpen.push(next.url.href);
      if (mainWindow && !mainWindow.isDestroyed()) {
        if (mainWindow.isMinimized()) mainWindow.restore();
        mainWindow.show();
        mainWindow.focus();
        flushPendingOpen();
      }
    });
    ipcMain.on("tracepi-panel:close-window", (event) => {
      const win = BrowserWindow.fromWebContents(event.sender);
      if (win && !win.isDestroyed()) win.close();
    });
  }
  app.on("web-contents-created", (event, contents) => {
    if (contents.getType() === "window") guardContents(contents);
  });
  app.on("window-all-closed", () => app.quit());
  app.whenReady().then(() => {
    if (!target) {
      app.quit();
      return;
    }
    Menu.setApplicationMenu(null);
    createWindow();
  });
}

function createWindow() {
  const win = new BrowserWindow({
    width: mainMode ? 1440 : 1320,
    height: mainMode ? 930 : 880,
    minWidth: mainMode ? 1024 : 900,
    minHeight: mainMode ? 640 : 600,
    show: false,
    backgroundColor: "#f3f6fb",
    title: mainMode ? "TracePi" : "TracePi 控制面板",
    autoHideMenuBar: true,
    webPreferences: consoleMode ? { ...WEB_PREFERENCES, preload: PRELOAD } : WEB_PREFERENCES,
  });
  mainWindow = win;
  win.setMenuBarVisibility(false);
  win.once("ready-to-show", () => win.show());
  if (consoleMode) {
    pageLoaded = false;
    win.webContents.on("did-finish-load", () => {
      pageLoaded = true;
      flushPendingOpen();
    });
  }
  win.on("closed", () => {
    if (mainWindow === win) mainWindow = null;
  });
  void win.loadURL(target.url.href);
}
