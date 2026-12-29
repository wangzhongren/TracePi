// 桌面窗口启动器：主工作台与控制台窗口优先用 Electron，其次 Edge 应用窗口（无地址栏/标签页）；主工作台最后回退到默认浏览器。
import { spawn } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = dirname(fileURLToPath(import.meta.url));

export function electronExecutable() {
  const pkg = join(root, "node_modules", "electron");
  try {
    const name = readFileSync(join(pkg, "path.txt"), "utf8").trim();
    if (name) {
      const exe = join(pkg, "dist", name);
      if (existsSync(exe)) return exe;
    }
  } catch {}
  const fallback = join(pkg, "dist", process.platform === "win32" ? "electron.exe" : "electron");
  return existsSync(fallback) ? fallback : null;
}

export function edgeExecutable() {
  const bases = [process.env["ProgramFiles(x86)"], process.env["ProgramFiles"], process.env["LocalAppData"]];
  for (const base of bases) {
    if (!base) continue;
    const exe = join(base, "Microsoft", "Edge", "Application", "msedge.exe");
    if (existsSync(exe)) return exe;
  }
  return null;
}

function launch(exe, args, env = process.env) {
  const child = spawn(exe, args, { detached: true, stdio: "ignore", env });
  child.on("error", () => {});
  child.unref();
  return { opened: true, pid: child.pid };
}

function openElectron(url, env = process.env) {
  const exe = electronExecutable();
  if (!exe) return { opened: false, reason: "未找到 Electron 运行时，请重新运行 启动工作台.cmd 安装依赖。" };
  const childEnv = { ...env };
  delete childEnv.ELECTRON_RUN_AS_NODE;
  try {
    return { ...launch(exe, [join(root, "electron"), url], childEnv), mode: "electron" };
  } catch (err) {
    return { opened: false, reason: err?.message || "无法启动 Electron 窗口" };
  }
}

export function openEdgeAppWindow(url, { width = 1320, height = 880 } = {}) {
  const exe = edgeExecutable();
  if (!exe) return { opened: false, reason: "未找到 Edge" };
  try {
    return {
      ...launch(exe, ["--app=" + url, "--window-size=" + width + "," + height], process.env),
      mode: "edge-app",
    };
  } catch (err) {
    return { opened: false, reason: err?.message || "无法启动 Edge 应用窗口" };
  }
}

// 把单个控制面板地址转换成控制台窗口地址：控制台窗口读取 open 参数，在标签页中加载该面板。
export function panelHubUrl(url) {
  const panel = new URL(url);
  if (panel.pathname === "/panel-hub") return panel;
  const hub = new URL("/panel-hub", panel.origin);
  hub.searchParams.set("open", panel.pathname + panel.search);
  return hub;
}

export function openPanelWindow(url, { env = process.env } = {}) {
  return openElectron(panelHubUrl(url).href, env);
}

export function openPanel(url) {
  const electron = openPanelWindow(url);
  if (electron.opened) return electron;
  const edge = openEdgeAppWindow(url);
  if (edge.opened) return edge;
  return { opened: false, reason: electron.reason || edge.reason || "无法打开控制台窗口" };
}

export function openMainWindow(url, { env = process.env } = {}) {
  const electron = openElectron(url, env);
  if (electron.opened) return electron;
  const edge = openEdgeAppWindow(url, { width: 1440, height: 930 });
  if (edge.opened) return edge;
  try {
    const child = spawn("rundll32.exe", ["url.dll,FileProtocolHandler", url], {
      detached: true,
      stdio: "ignore",
      windowsHide: true,
      env,
    });
    child.on("error", () => {});
    child.unref();
    return { opened: true, mode: "browser" };
  } catch (err) {
    return { opened: false, reason: electron.reason || err?.message || "无法打开工作台窗口" };
  }
}
