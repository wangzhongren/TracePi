import { test } from "node:test";
import assert from "node:assert/strict";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import { spawnSync } from "node:child_process";
import { createServer } from "node:net";
import { root, Workflow, register } from "../.pi/extensions/reverse.ts";
import { compilePackage, findZig } from "../packager.mjs";
import { compileInjector } from "../injector.mjs";
import { ModelSettings } from "../models.mjs";

mkdirSync(join(root, ".local"), { recursive: true });
const temp = mkdtempSync(join(root, ".local", "injector-"));
process.env.PI_CODING_AGENT_DIR = join(temp, "pi");
const { start } = await import("../start.mjs");

const exampleSource = readFileSync(join(root, "native", "example_hooks.cpp"), "utf8");
const utf8Source =
  exampleSource +
  `
// 回归：模拟按字节硬切中文字符串、以及字符串中混入孤立 UTF-8 首字节的情况。
static tp::Json P1Utf8Action(const tp::Json& /*args*/) {
  const std::string name = "\\xE8\\xAE\\xA4\\xE7\\x9F\\xA5";  // 认知
  const std::string bad = name.substr(0, 4);              // 认 + 知的首字节 0xE7，非法 UTF-8
  tp::Json out = tp::Json::object();
  out.set("truncated", tp::Utf8Truncate(name, 4));        // 只保留完整字符「认」
  out.set("bad", bad);
  tp::EmitEvent("p1", tp::obj({{"kind", std::string("utf8-regression")}, {"bad", bad}}));
  return out;
}
TP_ADD_ACTION("p1_utf8", "p1", "UTF-8 截断测试", P1Utf8Action);
`;
const sleep = (ms) => new Promise((ok) => setTimeout(ok, ms));

function freePort() {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const port = server.address().port;
      server.close(() => resolve(port));
    });
  });
}

function compileTarget(arch) {
  const zig = findZig();
  assert.ok(zig, "需要项目 .venv 中的 ziglang");
  const triple = arch === "x64" ? "x86_64-windows-gnu" : "x86-windows-gnu";
  const exe = join(temp, "inject_target_" + arch + ".exe");
  const result = spawnSync(
    zig,
    ["c++", "-target", triple, "-O2", "-std=c++17", join(root, "test", "fixtures", "inject_target.cpp"), "-o", exe],
    { cwd: root, encoding: "utf8", windowsHide: true, timeout: 60000 },
  );
  assert.equal(result.status, 0, (result.stdout || "") + (result.stderr || "") + (result.error?.message || ""));
  assert.ok(existsSync(exe));
  return exe;
}

function makeSample(arch, exePath, overrides = {}) {
  return {
    name: "inject_target.exe",
    path: exePath,
    sha: "injectorsha",
    bytes: 4096,
    arch,
    format: arch === "x64" ? "PE32+" : "PE32",
    kind: "exe",
    entry: 0x1000,
    image: 0x10000,
    subsystem: "Console",
    pefile: "test",
    importTotal: 1,
    importCount: 1,
    sections: [],
    imports: [{ name: "KERNEL32.dll", count: 1, symbols: ["Sleep"] }],
    exports: [],
    files: [],
    ...overrides,
  };
}

function seedCase(flow, opts) {
  const id = randomUUID();
  const dir = join(flow.dir, id);
  mkdirSync(join(dir, "package"), { recursive: true });
  if (opts.dllPath) copyFileSync(opts.dllPath, join(dir, "package", "TracePiHooks.dll"));
  const record = {
    id,
    created: new Date().toISOString(),
    example: false,
    phase: "ended",
    sample: opts.sample,
    chat: [],
    injections: { scripts: [], events: [], ...(opts.injections || {}) },
    ...(opts.packaging === null
      ? {}
      : {
          packaging: {
            id: "pkg-" + id.slice(0, 8),
            createdAt: new Date().toISOString(),
            updatedAt: new Date().toISOString(),
            scripts: ["p1"],
            scriptSummaries: [],
            arch: opts.sample.arch,
            port: opts.port ?? 17654,
            status: "ready",
            stage: "打包完成",
            attempts: 1,
            dir: "package",
            dllFile: "TracePiHooks.dll",
            logs: [],
            ...(opts.packaging || {}),
          },
        }),
  };
  writeFileSync(join(dir, "case.json"), JSON.stringify(record));
  return { id, dir };
}

async function connectWs(url, timeout = 8000) {
  const deadline = Date.now() + timeout;
  let lastError;
  while (Date.now() < deadline) {
    try {
      const ws = new WebSocket(url);
      const messages = [];
      const waiters = [];
      ws.onmessage = (ev) => {
        let msg;
        try {
          msg = JSON.parse(ev.data);
        } catch {
          return;
        }
        messages.push(msg);
        for (let i = waiters.length - 1; i >= 0; i--) {
          if (waiters[i].pred(msg)) {
            const waiter = waiters.splice(i, 1)[0];
            clearTimeout(waiter.timer);
            waiter.resolve(msg);
          }
        }
      };
      await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error("ws open timeout")), 2000);
        ws.onopen = () => {
          clearTimeout(timer);
          resolve();
        };
        ws.onerror = () => {
          clearTimeout(timer);
          reject(new Error("ws error"));
        };
      });
      return {
        ws,
        messages,
        waitFor(pred, ms = 6000, label = "message") {
          const found = messages.find(pred);
          if (found) return Promise.resolve(found);
          return new Promise((resolve, reject) => {
            const entry = { pred, resolve };
            entry.timer = setTimeout(() => {
              const index = waiters.indexOf(entry);
              if (index >= 0) waiters.splice(index, 1);
              reject(new Error("timeout waiting for " + label));
            }, ms);
            waiters.push(entry);
          });
        },
      };
    } catch (err) {
      lastError = err;
      await sleep(150);
    }
  }
  throw lastError || new Error("WebSocket 连接失败");
}

async function runInjection(t, arch) {
  const zig = findZig();
  assert.ok(zig, "需要项目 .venv 中的 ziglang");
  const injector = compileInjector(arch);
  assert.equal(injector.ok, true, injector.error);
  assert.ok(existsSync(injector.exePath), "注入器应已编译");
  const exe = compileTarget(arch);
  const port = await freePort();
  const pkgDir = join(temp, "pkg-" + arch + "-" + randomUUID().slice(0, 8));
  const built = compilePackage({ dir: pkgDir, arch, source: utf8Source, port });
  assert.equal(built.ok, true, built.error || built.log);
  const flow = new Workflow(join(temp, "cases-" + arch + "-" + randomUUID().slice(0, 8)));
  const { id, dir } = seedCase(flow, { sample: makeSample(arch, exe), dllPath: built.dllPath, port });
  const started = await flow.startInjector(id);
  t.after(async () => {
    try {
      if (started.injector.pid) process.kill(started.injector.pid);
    } catch {}
    await flow.stopInjector(id).catch(() => {});
  });
  assert.equal(started.injector.status, "running");
  assert.equal(started.injector.arch, arch);
  assert.equal(started.injector.port, port);
  assert.ok(started.injector.pid > 0);
  assert.match(started.injector.base, /^0x[0-9A-F]+$/i);
  const saved = JSON.parse(readFileSync(join(dir, "case.json"), "utf8"));
  assert.equal(saved.injector.status, "running");
  assert.equal(saved.injector.pid, started.injector.pid);
  await assert.rejects(flow.startInjector(id), /正在运行|请先停止/);

  const sock = await connectWs("ws://127.0.0.1:" + port);
  t.after(() => {
    try {
      sock.ws.close();
    } catch {}
  });
  const hello = await sock.waitFor((m) => m.type === "hello", 6000, "hello");
  assert.equal(hello.dll, "TracePiHooks");
  assert.equal(hello.arch, arch);
  assert.equal(hello.pid, started.injector.pid);
  assert.equal(hello.hooks[0].id, "p1_sleep");
  assert.equal(hello.actions[0].id, "p1_status");

  let list = null;
  for (let i = 0; i < 40; i++) {
    sock.ws.send(JSON.stringify({ id: "list-" + i, cmd: "list" }));
    const reply = await sock.waitFor((m) => m.type === "reply" && m.id === "list-" + i, 3000, "list reply");
    if (reply.ok && reply.result.hooks[0]?.installed && reply.result.hooks[0]?.enabled) {
      list = reply.result;
      break;
    }
    await sleep(150);
  }
  assert.ok(list, "钩子应在目标进程加载后安装并启用");

  sock.ws.send(JSON.stringify({ id: "act-1", cmd: "action", action: "p1_status", args: {} }));
  const action = await sock.waitFor((m) => m.type === "reply" && m.id === "act-1", 6000, "action reply");
  assert.equal(action.ok, true);
  assert.equal(action.result.pid, started.injector.pid);
  assert.equal(action.result.ok, true);

  sock.ws.send(JSON.stringify({ id: "utf8-1", cmd: "action", action: "p1_utf8", args: {} }));
  const utf8 = await sock.waitFor((m) => m.type === "reply" && m.id === "utf8-1", 6000, "utf8 reply");
  assert.equal(utf8.ok, true, utf8.error);
  assert.equal(utf8.result.truncated, "认");
  assert.equal(utf8.result.bad, "认\uFFFD");
  sock.ws.send(JSON.stringify({ id: "ev-utf8", cmd: "events", since: 0, limit: 512 }));
  const evReply = await sock.waitFor((m) => m.type === "reply" && m.id === "ev-utf8", 6000, "utf8 events reply");
  assert.equal(evReply.ok, true, evReply.error);
  const utf8Event = evReply.result.events.find((ev) => ev.data && ev.data.kind === "utf8-regression");
  assert.ok(utf8Event, "应能通过 events 回读含中文的 UTF-8 事件");
  assert.equal(utf8Event.data.bad, "认\uFFFD");

  const event = await sock.waitFor((m) => m.type === "event" && m.hook === "p1_sleep" && m.phase === "enter", 6000, "Sleep enter 事件");
  assert.equal(event.script, "p1");
  assert.equal(typeof event.data.ms, "number");

  sock.ws.send(JSON.stringify({ id: "dis-1", cmd: "disable", hook: "p1_sleep" }));
  const disabled = await sock.waitFor((m) => m.type === "reply" && m.id === "dis-1", 3000, "disable reply");
  assert.equal(disabled.ok, true, disabled.error);
  sock.ws.send(JSON.stringify({ id: "list-disabled", cmd: "list" }));
  const listDisabled = await sock.waitFor((m) => m.type === "reply" && m.id === "list-disabled", 3000, "list disabled");
  assert.equal(listDisabled.result.hooks[0].enabled, false);
  sock.ws.send(JSON.stringify({ id: "en-1", cmd: "enable", hook: "p1" }));
  const enabled = await sock.waitFor((m) => m.type === "reply" && m.id === "en-1", 3000, "enable reply");
  assert.equal(enabled.ok, true, enabled.error);

  sock.ws.close();
  const stopped = await flow.stopInjector(id);
  assert.equal(stopped.injector.status, "stopped");
  assert.equal(stopped.injector.pid, started.injector.pid);
  let alive = false;
  try {
    process.kill(started.injector.pid, 0);
    alive = true;
  } catch {}
  assert.equal(alive, true, "停止注入应默认保留目标进程运行");
  await sleep(400);
  await assert.rejects(connectWs("ws://127.0.0.1:" + port, 1600), /ws|timeout|连接/, "TracePiStop 后 WebSocket 应停止监听");
  const again = await flow.stopInjector(id);
  assert.equal(again.injector.status, "stopped");
}

test("package_injector tool: build, start, reload (kills old target) and stop", { timeout: 120000 }, async (t) => {
  const flow = new Workflow(join(temp, "tool-" + randomUUID().slice(0, 8)));
  const exe = compileTarget("x64");
  const port = await freePort();
  const { id, dir } = seedCase(flow, {
    sample: makeSample("x64", exe),
    port,
    packaging: { arch: "x64", port, scripts: ["p1"], sourceFile: "hooks.gen.cpp" },
  });
  writeFileSync(join(dir, "package", "hooks.gen.cpp"), utf8Source);
  const tools = {};
  const fakePi = {
    on() {},
    setActiveTools() {},
    registerTool(def) {
      tools[def.name] = def;
    },
    registerCommand() {},
  };
  register(fakePi, flow, () => flow.read(id));
  const tool = tools.package_injector;
  assert.ok(tool, "应注册 package_injector 工具");
  const call = async (action) => {
    const res = await tool.execute("tool-call-" + action, { action });
    return JSON.parse(res.content[0].text);
  };
  let pid1 = 0,
    pid2 = 0;
  t.after(async () => {
    for (const pid of [pid1, pid2]) {
      if (!pid) continue;
      try {
        process.kill(pid);
      } catch {}
    }
    await flow.stopInjector(id).catch(() => {});
  });
  const built = await call("build");
  assert.equal(built.ok, true, built.error || built.packaging?.error);
  assert.equal(built.packaging.status, "ready");
  assert.ok(existsSync(join(dir, "package", "TracePiHooks.dll")));
  const started = await call("start");
  assert.equal(started.ok, true, started.error);
  assert.equal(started.injector.status, "running");
  pid1 = started.injector.pid;
  assert.ok(pid1 > 0);
  const refused = await call("build");
  assert.equal(refused.ok, false, "注入器运行中 build 应拒绝覆盖正在使用的 DLL");
  assert.match(refused.error, /reload/);
  writeFileSync(join(dir, "package", "hooks.gen.cpp"), utf8Source.replace("读取状态", "读取状态 v2"));
  const reloaded = await call("reload");
  assert.equal(reloaded.ok, true, reloaded.error);
  assert.equal(reloaded.injector.status, "running");
  assert.equal(reloaded.packaging.status, "ready");
  assert.equal(reloaded.closedTarget?.killed, true);
  pid2 = reloaded.injector.pid;
  assert.ok(pid2 > 0 && pid2 !== pid1);
  await sleep(300);
  let oldAlive = false;
  try {
    process.kill(pid1, 0);
    oldAlive = true;
  } catch {}
  assert.equal(oldAlive, false, "reload 应结束旧目标进程");
  const sock = await connectWs("ws://127.0.0.1:" + port);
  t.after(() => {
    try {
      sock.ws.close();
    } catch {}
  });
  const hello = await sock.waitFor((m) => m.type === "hello", 6000, "hello");
  assert.equal(hello.pid, pid2);
  assert.equal(hello.actions.find((a) => a.id === "p1_status")?.label, "读取状态 v2");
  const stopped = await call("stop");
  assert.equal(stopped.ok, true);
  assert.equal(stopped.injector.status, "stopped");
  const startRefused = await call("start");
  assert.equal(startRefused.ok, false, "停止后旧目标进程仍存活时 start 应提示使用 reload");
  assert.match(startRefused.error, /reload|仍在运行/);
  let targetAlive = false;
  try {
    process.kill(pid2, 0);
    targetAlive = true;
  } catch {}
  assert.equal(targetAlive, true, "stop 应保留目标进程运行");
});

test("injector: builds for x64/x86, injects TracePiHooks.dll and exposes hooks, actions and events", { timeout: 180000 }, async (t) => {
  await t.test("x64 注入、测试与停止", async (t) => {
    await runInjection(t, "x64");
  });
  await t.test("x86 注入、测试与停止", async (t) => {
    await runInjection(t, "x86");
  });
  await t.test("注入前置条件与错误状态", async () => {
    const flow = new Workflow(join(temp, "cases-errors-" + randomUUID().slice(0, 8)));
    const noPackage = seedCase(flow, { sample: makeSample("x64", "C:\\missing\\Demo.exe"), packaging: null });
    await assert.rejects(flow.startInjector(noPackage.id), /请先在「打包会话」中完成打包/);
    const dllCase = seedCase(flow, {
      sample: makeSample("x64", "C:\\missing\\Demo.dll", { kind: "dll" }),
      port: 17654,
    });
    await assert.rejects(flow.startInjector(dllCase.id), /DLL 样本不能直接运行/);
    const missingTarget = seedCase(flow, {
      sample: makeSample("x64", join(temp, "does-not-exist.exe")),
      port: 17654,
    });
    await assert.rejects(flow.startInjector(missingTarget.id), /目标程序不存在/);
  });
  await t.test("HTTP API: injector-start / injector-stop", async (t) => {
    const dir = join(temp, "api-" + randomUUID().slice(0, 8));
    const pre = new ModelSettings(join(dir, ".settings"));
    await pre.update({ kind: "openai", baseUrl: "http://127.0.0.1:9/v1", key: "fixture-key", name: "fixture" }, []);
    const flow = new Workflow(dir);
    const exe = compileTarget("x64");
    const port = await freePort();
    const built = compilePackage({ dir: join(temp, "api-pkg-" + randomUUID().slice(0, 8)), arch: "x64", source: exampleSource, port });
    assert.equal(built.ok, true, built.error || built.log);
    const { id } = seedCase(flow, {
      sample: makeSample("x64", exe),
      dllPath: built.dllPath,
      port,
      injections: {
        scripts: [
          {
            id: "p1",
            purpose: "注入器控制面板测试脚本",
            source: "// p1 source",
            injectedAt: new Date().toISOString(),
            sample: 1,
            panel: {
              title: "测试控制面板",
              description: "用于验证独立注入器控制面板页面。",
              registeredAt: new Date().toISOString(),
              buttons: [
                { id: "status", label: "读取状态", description: "读取目标进程状态" },
                { id: "echo", label: "回显输入", input: { label: "内容", default: "hi", required: true } },
              ],
            },
          },
        ],
      },
    });
    const opened = [];
    const instance = await start({
      dir,
      sampleInterval: 0,
      openPanelWindow: (url) => {
        opened.push(url);
        return { opened: true, mode: "test" };
      },
    });
    t.after(async () => {
      try {
        await instance.flow.stopInjector(id);
      } catch {}
      instance.server.close();
      instance.pi.session.dispose();
    });
    const html = await (await fetch(instance.origin)).text();
    const token = html.match(/name="local" content="([^"]+)"/)[1];
    const headers = { "Content-Type": "application/json", Origin: instance.origin, "X-TracePi": token };
    const send = async (op, fields = {}) => {
      const r = await fetch(instance.origin + "/api", { method: "POST", headers, body: JSON.stringify({ op, ...fields }) });
      const result = await r.json();
      assert.ok(r.ok, result.error);
      return result;
    };
    const state = await send("state", { id });
    assert.equal(state.record.id, id);
    const started = await send("injector-start", { id });
    assert.equal(started.record.injector.status, "running");
    assert.ok(started.record.injector.pid > 0);
    t.after(() => {
      try {
        process.kill(started.record.injector.pid);
      } catch {}
    });
    const panelPage = await send("injector-panel-page", { id, script: "p1" });
    assert.match(panelPage.url, new RegExp("/injector-panel/" + id + "/p1\\?key=[0-9a-f-]{36}$"));
    const pageRes = await fetch(panelPage.url);
    assert.equal(pageRes.status, 200);
    const pageHtml = await pageRes.text();
    assert.match(pageHtml, /injpanel\.js/);
    assert.match(pageRes.headers.get("content-security-policy") || "", /connect-src 'self' ws:\/\/127\.0\.0\.1:\*/);
    const dataRes = await fetch(instance.origin + "/injector-panel-data/" + id + "/p1?key=" + panelPage.key);
    assert.equal(dataRes.status, 200);
    const payload = await dataRes.json();
    assert.equal(payload.script.id, "p1");
    assert.equal(payload.script.panel.title, "测试控制面板");
    assert.equal(payload.script.panel.buttons.length, 2);
    assert.equal(payload.packaging.port, port);
    assert.equal(payload.injector.status, "running");
    assert.equal(payload.injector.pid, started.record.injector.pid);
    assert.equal((await fetch(instance.origin + "/injector-panel-data/" + id + "/p1?key=bad")).status, 403);
    assert.equal((await fetch(instance.origin + "/injector-panel/" + id + "/p1")).status, 403);
    const panelWindow = await send("injector-panel-window", { id, script: "p1" });
    assert.equal(panelWindow.opened, true);
    assert.equal(opened.length, 1);
    assert.match(opened[0], new RegExp("/injector-panel/" + id + "/p1\\?key="));
    assert.match(panelWindow.url, new RegExp("/injector-panel/" + id + "/p1\\?key="));
    const missingPanel = await fetch(instance.origin + "/api", {
      method: "POST",
      headers,
      body: JSON.stringify({ op: "injector-panel-page", id, script: "p9" }),
    });
    assert.equal(missingPanel.status, 400);
    const stopped = await send("injector-stop", { id });
    assert.equal(stopped.record.injector.status, "stopped");
  });
});
