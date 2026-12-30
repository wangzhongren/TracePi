import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import { spawn, spawnSync } from "node:child_process";
import { createServer } from "node:net";
import { root, Workflow, evidence } from "../.pi/extensions/reverse.ts";
import { compilePackage, findZig } from "../packager.mjs";
import { extractHooksSource } from "../packaging.mjs";
import { promptFor, dialogue } from "../conversation.mjs";
import { ModelSettings } from "../models.mjs";

mkdirSync(join(root, ".local"), { recursive: true });
const temp = mkdtempSync(join(root, ".local", "packaging-"));
process.env.PI_CODING_AGENT_DIR = join(temp, "pi");
const { start } = await import("../start.mjs");

const exampleSource = readFileSync(join(root, "native", "example_hooks.cpp"), "utf8");
const sleep = (ms) => new Promise((ok) => setTimeout(ok, ms));

function makeSample(arch = "x64") {
  return {
    name: "Demo.exe",
    path: "C:\\demo\\Demo.exe",
    sha: "pkgsha123",
    bytes: 2048,
    arch,
    format: arch === "x64" ? "PE32+" : "PE32",
    entry: 0x1000,
    image: 0x10000,
    subsystem: "Windows GUI",
    pefile: "test",
    importTotal: 1,
    importCount: 2,
    sections: [{ name: ".text", rva: 0x1000, size: 512, virtual: 512, flags: "R-X", entropy: 5.1 }],
    imports: [{ name: "KERNEL32.dll", count: 2, symbols: ["Sleep", "ExitProcess"] }],
    exports: [],
    files: [],
  };
}
function makeInjectScript() {
  return {
    id: "f1",
    purpose: "记录 Sleep 调用的毫秒参数",
    source:
      "const p = Module.getExportByName('KERNEL32.dll', 'Sleep'); Interceptor.attach(p, { onEnter(args) { send({ ms: args[0].toInt32() }); } });",
    sample: 1,
    injectedAt: new Date().toISOString(),
    events: 0,
    panel: {
      title: "Sleep 控制面板",
      description: "记录并查询 Sleep 调用",
      buttons: [
        { id: "status", label: "读取状态", description: "返回当前状态" },
        {
          id: "send",
          label: "发送文本",
          description: "向目标发送文本",
          input: { label: "文本内容", placeholder: "输入要发送的文本", required: true, multiline: true },
        },
      ],
      registeredAt: new Date().toISOString(),
    },
  };
}
function seedCase(flow, opts = {}) {
  const id = randomUUID();
  const c = {
    id,
    created: new Date().toISOString(),
    example: false,
    phase: "static",
    sample: makeSample(opts.arch),
    chat: opts.chat ?? [],
    injections: { scripts: [makeInjectScript()], events: [] },
  };
  mkdirSync(join(flow.dir, id), { recursive: true });
  writeFileSync(join(flow.dir, id, "case.json"), JSON.stringify(c));
  flow.current = c;
  return c;
}
async function waitPackage(flow, id, timeout = 40000) {
  const deadline = Date.now() + timeout;
  for (;;) {
    const c = flow.current?.id === id ? flow.current : flow.read(id);
    const p = c.packaging;
    if (p && ["ready", "failed"].includes(p.status)) return c;
    if (Date.now() > deadline) throw Error("打包会话超时：" + JSON.stringify(p?.status) + " " + p?.stage);
    await sleep(100);
  }
}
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
function waitLine(child, pattern, timeout = 15000) {
  return new Promise((resolve, reject) => {
    let out = "";
    let err = "";
    const timer = setTimeout(() => {
      cleanup();
      reject(Error("等待进程输出超时：" + out + " " + err));
    }, timeout);
    const onData = (chunk) => {
      out += chunk.toString("utf8");
      if (pattern.test(out)) {
        cleanup();
        resolve(out);
      }
    };
    const onErr = (chunk) => {
      err += chunk.toString("utf8");
    };
    const onExit = (code) => {
      cleanup();
      reject(Error("进程提前退出 " + code + "：" + out + " " + err));
    };
    const cleanup = () => {
      clearTimeout(timer);
      child.stdout.off("data", onData);
      child.stderr.off("data", onErr);
      child.off("exit", onExit);
    };
    child.stdout.on("data", onData);
    child.stderr.on("data", onErr);
    child.on("exit", onExit);
  });
}
function connectWs(url) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url);
    const inbox = [];
    const waiters = [];
    const deliver = (msg) => {
      for (let i = 0; i < waiters.length; i++) {
        if (waiters[i].pred(msg)) {
          const waiter = waiters.splice(i, 1)[0];
          clearTimeout(waiter.timer);
          waiter.resolve(msg);
          return;
        }
      }
      inbox.push(msg);
    };
    ws.addEventListener("message", (ev) => {
      try {
        deliver(JSON.parse(ev.data));
      } catch {}
    });
    ws.addEventListener("error", () => reject(Error("WebSocket 连接失败")));
    ws.addEventListener("open", () => {
      resolve({
        ws,
        send(obj) {
          ws.send(JSON.stringify(obj));
        },
        waitFor(pred, timeout = 10000, label = "message") {
          const index = inbox.findIndex(pred);
          if (index >= 0) return Promise.resolve(inbox.splice(index, 1)[0]);
          return new Promise((ok, fail) => {
            const entry = { pred, resolve: ok, timer: undefined };
            entry.timer = setTimeout(() => {
              const at = waiters.indexOf(entry);
              if (at >= 0) waiters.splice(at, 1);
              fail(Error("等待超时：" + label));
            }, timeout);
            waiters.push(entry);
          });
        },
      });
    });
  });
}

test("inject assistant history and prompts stay separate from analysis", () => {
  const id = randomUUID();
  const c = {
    id,
    phase: "static",
    sample: makeSample("x64"),
    created: new Date().toISOString(),
    example: false,
    chat: [
      { q: "分析依赖", a: "分析回答", source: "Pi", phase: "static", time: 1 },
      { q: "写一个 Sleep 钩子", a: "注入回答", assistant: "inject", source: "fixture", phase: "static", time: 2 },
      { q: "", a: "打包会话完成：...", assistant: "inject", action: "package", source: "打包会话", phase: "static", time: 3 },
    ],
    injections: { scripts: [makeInjectScript()], events: [] },
    packaging: {
      id: "pk1",
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      scripts: ["f1"],
      scriptSummaries: [{ id: "f1", purpose: "记录 Sleep 调用的毫秒参数", sourceBytes: 100 }],
      arch: "x64",
      port: 18080,
      status: "ready",
      stage: "打包完成",
      attempts: 1,
      dir: "package",
      dllFile: "TracePiHooks.dll",
      dllBytes: 1234,
      dllSha: "abcdef",
      logs: [],
    },
  };
  const model = {
    id: "m",
    provider: "p",
    api: "openai",
    baseUrl: "http://127.0.0.1:1",
    input: ["text"],
    output: ["text"],
  };
  const analysis = dialogue(c, model, "analysis");
  assert.equal(analysis.length, 2);
  assert.ok(JSON.stringify(analysis).includes("分析依赖"));
  assert.ok(!JSON.stringify(analysis).includes("写一个 Sleep 钩子"));
  const inject = dialogue(c, model, "inject");
  assert.equal(inject.length, 2);
  assert.ok(JSON.stringify(inject).includes("写一个 Sleep 钩子"));
  assert.ok(!JSON.stringify(inject).includes("分析依赖"));
  assert.ok(dialogue(c, model).length === 2, "默认仍是分析助手历史");

  const injectPrompt = promptFor(c, "把刚才的脚本打包", "chat", "inject");
  assert.match(injectPrompt, /^\/skill:inject/);
  assert.ok(injectPrompt.includes(id));
  assert.ok(injectPrompt.includes("ws://127.0.0.1:18080"));
  assert.ok(injectPrompt.includes("记录 Sleep 调用的毫秒参数"));
  const analysisPrompt = promptFor(c, "分析依赖", "chat", "analysis");
  assert.match(analysisPrompt, /^\/skill:reverse/);
  assert.ok(!analysisPrompt.includes("/skill:inject"));
  assert.equal(promptFor(c, "原始打包提示词", "package"), "原始打包提示词");
});

test("extractHooksSource reads tagged and fenced model output", () => {
  assert.equal(extractHooksSource("说明\n<tracepi-hooks>\n#include \"tracepi_runtime.hpp\"\nint x;\n</tracepi-hooks>\n结尾"), '#include "tracepi_runtime.hpp"\nint x;');
  assert.match(extractHooksSource("```cpp\n#include \"tracepi_runtime.hpp\"\n```"), /tracepi_runtime\.hpp/);
  assert.equal(extractHooksSource("没有源码"), "");
});

test("only bidirectional control-panel scripts can be converted to MinHook", async () => {
  const flow = new Workflow(join(temp, "eligibility"));
  const agent = {
    model: "fixture/openai",
    async ask() {
      throw Error("不应调用模型");
    },
  };
  const plain = seedCase(flow);
  plain.injections.scripts = [{ ...makeInjectScript(), id: "f1", panel: undefined }];
  await assert.rejects(flow.startPackaging(plain.id, { scripts: ["f1"] }, agent), /控制面板/);
  plain.injections.scripts = [{ ...makeInjectScript(), id: "f1", panel: { title: "仅日志", buttons: [], registeredAt: new Date().toISOString() } }];
  await assert.rejects(flow.startPackaging(plain.id, { scripts: ["f1"] }, agent), /触发按钮|双向/);
  assert.equal(flow.current.packaging, undefined);
});

test("packaging session converts selected scripts, retries after compile errors and produces a real DLL", async () => {
  const flow = new Workflow(join(temp, "flow"));
  const c = seedCase(flow);
  const agent = (replies) => {
    const prompts = [];
    return {
      model: "fixture/openai",
      prompts,
      async ask(record, prompt) {
        prompts.push({ caseId: record.id, prompt });
        const next = replies[Math.min(prompts.length - 1, replies.length - 1)];
        return typeof next === "function" ? next(prompt) : next;
      },
    };
  };
  const good = agent([`<tracepi-hooks>${exampleSource}</tracepi-hooks>`]);
  await assert.rejects(flow.startPackaging(c.id, { scripts: [] }, good), /至少一个/);
  await assert.rejects(flow.startPackaging(c.id, { scripts: ["f1"], port: 80 }, good), /端口/);
  await assert.rejects(flow.startPackaging(c.id, { scripts: ["missing"] }, good), /不存在/);
  const arm = seedCase(flow, { arch: "arm64" });
  await assert.rejects(flow.startPackaging(arm.id, { scripts: ["f1"] }, good), /仅支持 x64 与 x86/);
  flow.current = c;

  const port = await freePort();
  const retry = agent([
    "<tracepi-hooks>// 缺少运行时头文件与注册\nint broken = 1;</tracepi-hooks>",
    `<tracepi-hooks>${exampleSource}</tracepi-hooks>`,
  ]);
  const started = await flow.startPackaging(c.id, { scripts: ["f1"], port }, retry);
  assert.ok(["preparing", "converting", "building"].includes(started.packaging.status));
  assert.equal(started.packaging.port, port);
  const done = await waitPackage(flow, c.id);
  assert.equal(done.packaging.status, "ready", done.packaging.error);
  assert.equal(done.packaging.attempts, 2);
  assert.equal(retry.prompts.length, 2);
  assert.ok(retry.prompts[0].prompt.includes("记录 Sleep 调用的毫秒参数"));
  assert.ok(retry.prompts[0].prompt.includes("KERNEL32.dll!Sleep"));
  assert.ok(retry.prompts[0].prompt.includes("Sleep 控制面板"));
  assert.ok(retry.prompts[0].prompt.includes("\"id\": \"status\""));
  assert.ok(retry.prompts[0].prompt.includes("文本内容"), "面板按钮的输入声明应交给打包提示词");
  assert.ok(retry.prompts[0].prompt.includes("从 args 读取输入文本"));
  assert.ok(retry.prompts[1].prompt.includes("上一次生成未通过编译"));
  assert.ok(retry.prompts[1].prompt.includes("tracepi_runtime.hpp"));
  assert.equal(done.packaging.dllFile, "TracePiHooks.dll");
  assert.ok(done.packaging.dllBytes > 50000);
  assert.match(done.packaging.dllSha, /^[a-f0-9]{64}$/);
  const pkgDir = join(flow.dir, c.id, "package");
  for (const name of ["hooks.gen.cpp", "TracePiHooks.dll", "package.json", "scripts.json", "build.log"])
    assert.ok(existsSync(join(pkgDir, name)), name);
  const manifest = JSON.parse(readFileSync(join(pkgDir, "package.json"), "utf8"));
  assert.equal(manifest.status, "ready");
  assert.equal(manifest.port, port);
  assert.equal(manifest.websocket, "ws://127.0.0.1:" + port);
  assert.equal(manifest.dll.file, "TracePiHooks.dll");
  assert.deepEqual(manifest.scripts, ["f1"]);
  const scriptManifest = JSON.parse(readFileSync(join(pkgDir, "scripts.json"), "utf8"));
  assert.equal(scriptManifest.scripts.length, 1);
  assert.ok(scriptManifest.scripts[0].source.includes("Interceptor.attach"));
  assert.equal(scriptManifest.scripts[0].panel.title, "Sleep 控制面板");
  assert.equal(scriptManifest.scripts[0].panel.buttons[0].id, "status");
  assert.equal(scriptManifest.scripts[0].panel.buttons[0].description, "返回当前状态");
  assert.equal(scriptManifest.scripts[0].panel.buttons[1].input.label, "文本内容");
  assert.equal(scriptManifest.scripts[0].panel.buttons[1].input.required, true);
  assert.equal(scriptManifest.scripts[0].panel.buttons[1].input.multiline, true);
  const pkgChat = done.chat.filter((t) => t.assistant === "inject" && t.action === "package");
  assert.equal(pkgChat.length, 2);
  assert.match(pkgChat[0].a, /打包会话已开始/);
  assert.ok(pkgChat[0].a.includes("f1"));
  assert.equal(pkgChat[1].source, "打包会话");
  assert.match(pkgChat[1].a, /打包会话完成/);
  assert.match(pkgChat[1].a, new RegExp("ws://127.0.0.1:" + port));
  const ev = evidence(done).packaging;
  assert.equal(ev.status, "ready");
  assert.equal(ev.port, port);
  assert.equal(ev.dll.file, "TracePiHooks.dll");
  assert.ok(JSON.stringify(evidence(done)).includes("记录 Sleep 调用的毫秒参数"));

  const rebuilt = await flow.rebuildPackage(c.id);
  assert.equal(rebuilt.packaging.status, "ready", rebuilt.packaging.error);
  assert.ok(existsSync(join(pkgDir, "TracePiHooks.dll")));
});

test("packaging session fails cleanly after repeated invalid output", async () => {
  const flow = new Workflow(join(temp, "failflow"));
  const c = seedCase(flow);
  const prompts = [];
  const bad = {
    model: "fixture/openai",
    async ask(record, prompt) {
      prompts.push(prompt);
      return "<tracepi-hooks>int still_broken = 1;</tracepi-hooks>";
    },
  };
  const started = await flow.startPackaging(c.id, { scripts: ["f1"] }, bad);
  assert.equal(started.packaging.status, "preparing");
  const done = await waitPackage(flow, c.id);
  assert.equal(done.packaging.status, "failed");
  assert.equal(done.packaging.attempts, 3);
  assert.equal(prompts.length, 3);
  assert.ok(prompts[2].includes("上一次生成未通过编译"));
  assert.match(done.packaging.error, /tracepi_runtime/);
  const pkgChat = done.chat.filter((t) => t.action === "package" && t.assistant === "inject");
  assert.ok(pkgChat.length >= 2);
  assert.match(pkgChat[0].a, /打包会话已开始/);
  assert.match(pkgChat.at(-1).a, /打包会话失败/);
  assert.equal(JSON.parse(readFileSync(join(flow.dir, c.id, "package", "package.json"), "utf8")).status, "failed");
});

test("packaged MinHook DLL runs in a target process and serves hooks/actions/events over WebSocket", { timeout: 90000 }, async (t) => {
  const zig = findZig();
  assert.ok(zig, "需要项目 .venv 中的 ziglang");
  const pkgDir = join(temp, "native-pkg");
  const built = compilePackage({ dir: pkgDir, arch: "x64", source: exampleSource, port: 17654 });
  assert.equal(built.ok, true, built.error || built.log);
  const dll = readFileSync(built.dllPath);
  assert.equal(dll.subarray(0, 2).toString("ascii"), "MZ");
  const pe = dll.readUInt32LE(0x3c);
  assert.equal(dll.readUInt16LE(pe + 4), 0x8664, "DLL 应为 x64 PE");
  const x86Dir = join(temp, "native-x86");
  const built86 = compilePackage({ dir: x86Dir, arch: "x86", source: exampleSource, port: 17654 });
  assert.equal(built86.ok, true, built86.error || built86.log);
  const dll86 = readFileSync(built86.dllPath);
  assert.equal(dll86.readUInt16LE(dll86.readUInt32LE(0x3c) + 4), 0x14c, "DLL 应为 x86 PE");

  const harnessExe = join(temp, "native_harness.exe");
  const cc = spawnSync(
    zig,
    ["c++", "-target", "x86_64-windows-gnu", "-O2", "-std=c++17", join(root, "test", "fixtures", "native_harness.cpp"), "-o", harnessExe],
    { cwd: root, encoding: "utf8", windowsHide: true, timeout: 60000 },
  );
  assert.equal(cc.status, 0, (cc.stdout || "") + (cc.stderr || "") + (cc.error?.message || ""));
  const port = await freePort();
  const child = spawn(harnessExe, [built.dllPath, String(port)], {
    cwd: temp,
    stdio: ["pipe", "pipe", "pipe"],
    windowsHide: true,
  });
  let ws;
  t.after(() => {
    try {
      ws?.close();
    } catch {}
    try {
      child.kill();
    } catch {}
  });
  const loaded = await waitLine(child, /loaded 0/);
  assert.match(loaded, /loaded 0/);
  const sock = await connectWs("ws://127.0.0.1:" + port);
  ws = sock.ws;
  const hello = await sock.waitFor((m) => m.type === "hello", 10000, "hello");
  assert.equal(hello.dll, "TracePiHooks");
  assert.equal(hello.arch, "x64");
  assert.equal(hello.pid, child.pid);
  assert.equal(hello.port, port);
  assert.equal(hello.hooks.length, 1);
  assert.equal(hello.hooks[0].id, "p1_sleep");
  assert.equal(hello.hooks[0].installed, true);
  assert.equal(hello.hooks[0].enabled, true);
  assert.equal(hello.actions[0].id, "p1_status");

  const enter = await sock.waitFor((m) => m.type === "event" && m.hook === "p1_sleep" && m.phase === "enter", 10000, "Sleep enter 事件");
  assert.equal(enter.script, "p1");
  assert.equal(typeof enter.data.ms, "number");
  assert.equal(typeof enter.seq, "number");
  assert.equal(enter.pid, child.pid);

  sock.send({ id: "1", cmd: "list" });
  const list = await sock.waitFor((m) => m.type === "reply" && m.id === "1");
  assert.equal(list.ok, true);
  assert.equal(list.result.dll, "TracePiHooks");
  assert.ok(list.result.hooks[0].hits > 0);
  assert.ok(list.result.events.lastSeq >= 1);

  sock.send({ id: "2", cmd: "action", action: "p1_status", args: {} });
  const action = await sock.waitFor((m) => m.type === "reply" && m.id === "2");
  assert.equal(action.ok, true);
  assert.equal(action.result.ok, true);
  assert.equal(action.result.pid, child.pid);

  sock.send({ id: "3", cmd: "disable", hook: "p1_sleep" });
  const disabled = await sock.waitFor((m) => m.type === "reply" && m.id === "3");
  assert.equal(disabled.ok, true, disabled.error);
  sock.send({ id: "4", cmd: "list" });
  const list2 = await sock.waitFor((m) => m.type === "reply" && m.id === "4");
  assert.equal(list2.result.hooks[0].enabled, false);

  sock.send({ id: "5", cmd: "enable", hook: "p1" });
  const enabled = await sock.waitFor((m) => m.type === "reply" && m.id === "5");
  assert.equal(enabled.ok, true, enabled.error);
  sock.send({ id: "6", cmd: "list" });
  const list3 = await sock.waitFor((m) => m.type === "reply" && m.id === "6");
  assert.equal(list3.result.hooks[0].enabled, true);

  sock.send({ id: "7", cmd: "events", since: 0, limit: 5 });
  const evs = await sock.waitFor((m) => m.type === "reply" && m.id === "7");
  assert.equal(evs.ok, true);
  assert.ok(evs.result.events.length > 0);
  assert.ok(evs.result.lastSeq >= 1);

  sock.send({ id: "8", cmd: "ping" });
  const pong = await sock.waitFor((m) => m.type === "reply" && m.id === "8");
  assert.deepEqual(pong.result, { pong: true });

  sock.send({ id: "9", cmd: "unknown-command" });
  const bad = await sock.waitFor((m) => m.type === "reply" && m.id === "9");
  assert.equal(bad.ok, false);
  assert.match(bad.error, /未知命令/);

  ws.close();
  child.stdin.write("quit\n");
  const code = await new Promise((resolve) => child.once("exit", resolve));
  assert.equal(code, 0);
});

test("HTTP API: assistant-scoped clear, inject asks, package session, download and SSE payload", { timeout: 90000 }, async (t) => {
  const dir = join(temp, "api");
  const pre = new ModelSettings(join(dir, ".settings"));
  await pre.update({ kind: "openai", baseUrl: "http://127.0.0.1:9/v1", key: "fixture-key", name: "fixture" }, []);
  const instance = await start({ dir, sampleInterval: 0 });
  const { origin, pi, server, flow } = instance;
  t.after(() => {
    server.close();
    pi.session.dispose();
  });
  const html = await (await fetch(origin)).text();
  const token = html.match(/name="local" content="([^"]+)"/)[1];
  const headers = { "Content-Type": "application/json", Origin: origin, "X-TracePi": token };
  const send = async (op, fields = {}) => {
    const r = await fetch(origin + "/api", { method: "POST", headers, body: JSON.stringify({ op, ...fields }) });
    const result = await r.json();
    assert.ok(r.ok, result.error);
    return result;
  };
  const asks = [];
  pi.ask = async (c, question, model, mode, onEvent, meta, images, assistant) => {
    asks.push({ mode, assistant, model, question });
    if (mode === "package") return `<tracepi-hooks>${exampleSource}</tracepi-hooks>`;
    return "注入助手离线回复";
  };
  const model = "custom:openai";
  const id = randomUUID();
  flow.current = {
    id,
    created: new Date().toISOString(),
    example: false,
    phase: "static",
    sample: makeSample("x64"),
    chat: [{ q: "分析依赖", a: "分析回答", source: "Pi", phase: "static", time: 1 }],
    injections: { scripts: [makeInjectScript()], events: [] },
  };

  const injectTurn = await send("ask", { id, question: "写一个 Sleep 钩子", model, assistant: "inject" });
  assert.equal(injectTurn.answer, "注入助手离线回复");
  assert.equal(asks.at(-1).assistant, "inject");
  assert.equal(asks.at(-1).mode, "chat");
  assert.equal(injectTurn.record.chat.at(-1).assistant, "inject");
  assert.equal(injectTurn.record.chat.length, 2);
  const clearedInject = await send("clear", { id, assistant: "inject" });
  assert.equal(clearedInject.chat.length, 1);
  assert.equal(clearedInject.chat[0].q, "分析依赖");
  const clearedAnalysis = await send("clear", { id, assistant: "analysis" });
  assert.equal(clearedAnalysis.chat.length, 0);

  // 没有模型或未选择脚本时不会启动打包
  await assert.rejects(send("package-start", { id, scripts: ["f1"], port: 18081, model: "openai/gpt-4o" }), /需要先连接模型|模型/);
  await assert.rejects(send("package-start", { id, scripts: [], port: 18081, model }), /至少一个/);
  const port = await freePort();
  const started = await send("package-start", { id, scripts: ["f1"], port, model });
  assert.ok(started.record.packaging);
  assert.equal(started.record.packaging.port, port);
  assert.match(started.record.chat.at(-1).a, /打包会话已开始/);
  assert.equal(started.record.chat.at(-1).assistant, "inject");
  assert.equal(started.record.chat.at(-1).source, "打包会话");
  let current;
  for (let i = 0; i < 400; i++) {
    const state = await send("state", { id });
    current = state.record;
    if (current.packaging && ["ready", "failed"].includes(current.packaging.status)) break;
    await sleep(100);
  }
  assert.equal(current.packaging.status, "ready", current.packaging.error);
  assert.equal(asks.find((a) => a.mode === "package").model, model);
  assert.ok(asks.find((a) => a.mode === "package").question.includes("<tracepi-hooks>"));

  const denied = await fetch(origin + "/package/" + id + ".dll");
  assert.equal(denied.status, 403);
  const download = await fetch(origin + "/package/" + id + ".dll", { headers: { "Sec-Fetch-Site": "same-origin" } });
  assert.equal(download.status, 200);
  assert.match(download.headers.get("content-type"), /portable-executable/);
  const bytes = Buffer.from(await download.arrayBuffer());
  assert.equal(bytes.length, current.packaging.dllBytes);
  assert.equal(bytes.subarray(0, 2).toString("ascii"), "MZ");

  const rebuilt = await send("package-build", { id });
  assert.equal(rebuilt.record.packaging.status, "ready");

  const eventsAbort = new AbortController();
  const live = await fetch(origin + "/events?case=" + id + "&token=" + encodeURIComponent(token), {
    signal: eventsAbort.signal,
  });
  assert.equal(live.status, 200);
  const reader = live.body.getReader();
  const first = await reader.read();
  const frame = new TextDecoder().decode(first.value);
  eventsAbort.abort();
  assert.ok(frame.includes('"packaging"') || frame.startsWith("retry:"), frame.slice(0, 200));
});
