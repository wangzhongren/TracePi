// TracePi 桌面窗口：Electron 主进程，加载主工作台或独立控制面板（仅限本机 127.0.0.1）。
import { app, BrowserWindow, Menu, shell } from "electron";
import { join } from "node:path";

function parseTarget() {
  const raw = process.argv.slice(1).find((arg) => /^https?:\/\//i.test(arg)) || "";
  try {
    const url = new URL(raw);
    if (url.protocol !== "http:" || url.hostname !== "127.0.0.1") return null;
    if (url.pathname === "/") return { kind: "main", url, origin: url.origin };
    if (/^\/panel\/[a-f0-9-]{36}\/p[0-9]{1,6}$/.test(url.pathname) && url.searchParams.get("key"))
      return { kind: "panel", url, origin: url.origin };
  } catch {}
  return null;
}

const target = parseTarget();
const mainMode = target?.kind === "main";
const WEB_PREFERENCES = {
  contextIsolation: true,
  nodeIntegration: false,
  sandbox: true,
  webSecurity: true,
  spellcheck: false,
};

// 主工作台允许的本机页面：根地址（含提权后跳转到新端口）与独立测试页；控制面板只允许同源。
function allowedInApp(raw) {
  try {
    const url = new URL(raw);
    if (url.protocol !== "http:" || url.hostname !== "127.0.0.1") return false;
    if (!mainMode) return url.origin === target.origin;
    return url.pathname === "/" || url.pathname.startsWith("/test/");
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
app.on("web-contents-created", (event, contents) => {
  if (contents.getType() === "window") guardContents(contents);
});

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
    webPreferences: WEB_PREFERENCES,
  });
  win.setMenuBarVisibility(false);
  win.once("ready-to-show", () => win.show());
  void win.loadURL(target.url.href);
}

app.whenReady().then(() => {
  if (!target) {
    app.quit();
    return;
  }
  Menu.setApplicationMenu(null);
  createWindow();
});
app.on("window-all-closed", () => app.quit());
