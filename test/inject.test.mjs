import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import { root, demo, Workflow, evidence } from "../.pi/extensions/reverse.ts";
import { promptFor, localReply } from "../conversation.mjs";
import { createAssistantMessageEventStream } from "@earendil-works/pi-ai/compat";
import { ModelSettings } from "../models.mjs";

mkdirSync(join(root, ".local"), { recursive: true });
const temp = mkdtempSync(join(root, ".local", "inject-"));
process.env.PI_CODING_AGENT_DIR = join(temp, "pi");
process.env.OPENAI_API_KEY = "offline-test";
const { start, createPi } = await import("../start.mjs");
const sleep = (ms) => new Promise((ok) => setTimeout(ok, ms));

const shot = (modules, arch = "x64", image = 0x10000) => ({ arch, main: "Demo.exe", image, modules });

function makeSample(imports = ["USER32.dll", "ExampleRender.dll"]) {
  return {
    name: "Demo.exe",
    path: "C:\\demo\\Demo.exe",
    sha: "abc123",
    bytes: 1024,
    arch: "x64",
    format: "PE32+",
    entry: 0x1000,
    image: 0x10000,
    subsystem: "Windows GUI",
    pefile: "test",
    importTotal: imports.length,
    importCount: imports.length * 2,
    sections: [{ name: ".text", rva: 0x1000, size: 512, virtual: 512, flags: "R-X", entropy: 5.1 }],
    imports: imports.map((name) => ({ name, count: 2, symbols: ["SymA", "SymB"] })),
  };
}

function makeCase(id, sample, modules = ["Demo.exe", "ntdll.dll", "KERNEL32.dll"]) {
  return {
    id,
    created: new Date().toISOString(),
    example: false,
    phase: "observing",
    sample,
    observedAt: new Date().toISOString(),
    dynamic: {
      mode: "spawn",
      interactive: true,
      status: "running",
      samples: 10,
      sha: sample.sha,
      pid: 4321,
      frida: "17.32.3",
      elapsed: 10,
      first: shot(["Demo.exe", "ntdll.dll", "KERNEL32.dll"]),
      last: shot(modules),
      modulesSeen: [...new Set(["Demo.exe", "ntdll.dll", "KERNEL32.dll", ...modules])],
    },
    watches: [],
    idle: { changes: [], gaps: [], truncated: false },
    chat: [],
  };
}

// Fake observation pipe that accepts probe commands and returns wire-shaped replies.
function attachProbeObserver(flow) {
  let tick = 0;
  let latest = "p1";
  flow.observer = {
    async request(command) {
      const base = flow.current.dynamic;
      const next = (extra) => ({ ...base, samples: base.samples + 1, last: base.last, ...extra });
      if (command && typeof command === "object") {
        if (command.cmd === "inject") {
          if (command.source.includes("BAD_SYNTAX"))
            return next({
              inject: { cmd: "inject", id: command.id, ok: false, error: "SyntaxError: bad token" },
              events: [],
            });
          latest = command.id;
          return next({
            inject: { cmd: "inject", id: command.id, ok: true },
            events: [{ script: command.id, type: "send", at: 12, data: JSON.stringify({ probe: "ready", purpose: command.purpose }) }],
          });
        }
        if (command.cmd === "unload")
          return next({ inject: { cmd: "unload", id: command.id, ok: true }, events: [] });
      }
      const stopped = command === "stop" || command === "stop-close";
      if (stopped)
        return {
          ...base,
          status: command === "stop-close" ? "terminated" : "detached",
          inject: undefined,
          events: [],
        };
      tick++;
      return next({
        events: [{ script: latest, type: "send", at: 100 + tick, data: JSON.stringify({ call: "Sum", args: [2, 3], ret: 5 }) }],
      });
    },
    close() {},
  };
}

test("Frida injection lifecycle: chat hint, events, limits, evidence and report", async () => {
  const dir = join(temp, "fake");
  const flow = new Workflow(dir);
  const id = randomUUID();
  const sample = makeSample();
  flow.current = makeCase(id, sample);
  attachProbeObserver(flow);

  // 主聊天证据明确告知可以编写程序注入 Frida（带工具名和说明）
  const initial = evidence(flow.current);
  assert.equal(initial.injection.available, true);
  assert.equal(initial.injection.tool, "frida_inject");
  assert.match(initial.injection.note, /注入/);
  const prompt = promptFor(flow.current, "来动态获取数据");
  assert.ok(prompt.includes("frida_inject"));
  assert.ok(prompt.includes("注入"));
  assert.match(localReply(flow.current, "来动态获取数据"), /编写 Frida 注入脚本/);

  // 参数校验
  await assert.rejects(flow.injectScript(id, { source: "" }), /脚本内容不能为空/);
  await assert.rejects(flow.injectScript(id, { source: "x".repeat(20001) }), /超过 20000/);

  // 语法错误：返回失败原因，不算活动脚本，观测继续
  const bad = await flow.injectScript(id, { source: "BAD_SYNTAX", purpose: "错误脚本", waitMs: 0 });
  assert.equal(bad.ok, false);
  assert.match(bad.error, /SyntaxError/);
  assert.equal(flow.current.phase, "observing");
  assert.equal(flow.current.injections.scripts.find((s) => s.error).removedAt !== undefined, true);
  assert.equal(evidence(flow.current).injection.scripts.filter((s) => s.active).length, 0);

  // 成功注入：加载期间回传的 send() 立即可见，随后采样继续累积事件
  const first = await flow.injectScript(id, { source: "send({ probe: 'ready' });", purpose: "捕获求和", waitMs: 0 });
  assert.equal(first.ok, true, first.error);
  assert.equal(first.id, "p2");
  assert.ok(first.events.some((e) => e.data.includes('"ready"')));
  const stored = flow.current.injections.scripts.find((s) => s.id === first.id);
  assert.equal(stored.purpose, "捕获求和");
  assert.equal(stored.source, "send({ probe: 'ready' });");
  const collected = await flow.readInjections(id);
  assert.equal(collected.available, true);
  assert.ok(collected.events.some((e) => e.data.includes('"ret":5')));
  assert.ok(collected.scripts.find((s) => s.id === first.id).events >= 2);
  assert.ok(evidence(flow.current).injection.events.some((e) => e.data.includes("Sum")));

  // 最多 4 个活动脚本；卸载后可以再注入
  for (let i = 3; i <= 5; i++) {
    const r = await flow.injectScript(id, { source: `send({ probe: "p${i}" });`, purpose: "脚本 " + i, waitMs: 0 });
    assert.equal(r.ok, true, r.error);
    assert.equal(r.id, "p" + i);
  }
  await assert.rejects(flow.injectScript(id, { source: "send(1);" }), /最多运行 4 个注入脚本/);
  const unloaded = await flow.unloadScript(id, first.id);
  assert.equal(unloaded.ok, true);
  assert.equal(unloaded.scripts.find((s) => s.id === first.id).active, false);
  const fifth = await flow.injectScript(id, { source: "send({ probe: 'p6' });", purpose: "第五个", waitMs: 0 });
  assert.equal(fifth.ok, true, fifth.error);
  assert.equal(fifth.id, "p6");
  await assert.rejects(flow.unloadScript(id, "p99"), /没有找到注入脚本/);

  // 手动停止后脚本随会话结束，报告与证据包含注入采集
  const done = await flow.finish(id, true);
  assert.equal(done.phase, "complete");
  assert.equal(done.injections.scripts.every((s) => !!s.removedAt), true);
  const ended = evidence(done);
  assert.equal(ended.injection.available, false);
  assert.match(done.report, /## Frida 注入采集/);
  assert.match(done.report, /捕获求和/);
  assert.match(done.report, /"call":"Sum"/);
  assert.match(done.report, /注入/);
});

test(
  "real Frida session accepts AI-written probe scripts and returns send() events",
  { skip: !existsSync(demo) },
  async () => {
    const flow = new Workflow(join(temp, "real"));
    try {
      const c = await flow.analyze(demo);
      const started = await flow.observe(c.id, c.sample.sha);
      assert.equal(started.phase, "observing", started.error);
      assert.match(started.chat.at(-1).a, /编写 Frida 注入脚本/);
      const script = `send({ probe: "ready", main: Process.mainModule.name, modules: Process.enumerateModules().length });
setInterval(function () { send({ probe: "tick" }); }, 80);`;
      const injected = await flow.injectScript(c.id, { source: script, purpose: "自检回传", waitMs: 400 });
      assert.equal(injected.ok, true, injected.error);
      assert.ok(injected.events.some((e) => e.data.includes('"ready"')), JSON.stringify(injected.events));
      assert.ok(injected.events.some((e) => e.data.includes('"tick"')), JSON.stringify(injected.events));

      const got = await flow.readInjections(c.id, injected.id);
      assert.equal(got.available, true);
      assert.ok(got.events.every((e) => e.script === injected.id));
      assert.ok(got.events.some((e) => e.data.includes('"tick"')));

      const bad = await flow.injectScript(c.id, { source: "this is not valid {{{", purpose: "错误脚本", waitMs: 0 });
      assert.equal(bad.ok, false);
      assert.match(bad.error, /Syntax|Error/i);
      assert.equal(flow.current.phase, "observing");

      const unloaded = await flow.unloadScript(c.id, injected.id);
      assert.equal(unloaded.ok, true);
      await flow.refresh(c.id);
      const before = flow.current.injections.events.filter((e) => e.script === injected.id).length;
      await sleep(260);
      await flow.refresh(c.id);
      const after = flow.current.injections.events.filter((e) => e.script === injected.id).length;
      assert.equal(after, before, "卸载后不应再收到该脚本的事件");

      const done = await flow.finish(c.id, true);
      assert.equal(done.phase, "complete");
      assert.match(done.report, /## Frida 注入采集/);
      assert.match(done.report, /自检回传/);
      assert.match(done.report, /"probe": "ready"/);
      assert.equal(evidence(done).injection.available, false);
    } finally {
      flow.disconnect();
    }
  },
);

test(
  "main chat prompt advertises Frida injection and the Pi tool round trip injects a script",
  { skip: !existsSync(demo) },
  async () => {
    const flow = new Workflow(join(temp, "ai"));
    const pi = await createPi(flow, new ModelSettings(join(temp, "ai-settings")));
    try {
      assert.deepEqual(pi.session.getActiveToolNames(), ["reverse_evidence", "frida_inject"]);
      const c = await flow.analyze(demo);
      // 静态阶段：证据不提供注入能力
      assert.equal(evidence(c).injection, undefined);
      const started = await flow.observe(c.id, c.sample.sha);
      assert.equal(started.phase, "observing", started.error);
      assert.match(started.chat.at(-1).a, /编写 Frida 注入脚本/);
      const model = pi.models.find((n) => n.startsWith("openai/"));
      assert.ok(model);
      let turns = 0,
        sawHint = false,
        sawResult = false;
      pi.session.modelRuntime.streamSimple = (m, context) => {
        const stream = createAssistantMessageEventStream();
        turns++;
        if (turns === 1) {
          const promptText = JSON.stringify(context.messages);
          sawHint = promptText.includes("frida_inject") && promptText.includes("注入");
        }
        if (turns === 2) {
          sawResult = context.messages.some(
            (i) => i.role === "toolResult" && JSON.stringify(i).includes("offline-probe"),
          );
        }
        const tool = turns === 1;
        const message = {
          role: "assistant",
          api: m.api,
          provider: m.provider,
          model: m.id,
          timestamp: Date.now(),
          stopReason: tool ? "toolUse" : "stop",
          usage: {
            input: 1,
            output: 1,
            cacheRead: 0,
            cacheWrite: 0,
            totalTokens: 2,
            cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 },
          },
          content: tool
            ? [
                {
                  type: "toolCall",
                  id: "inject_probe",
                  name: "frida_inject",
                  arguments: {
                    action: "inject",
                    purpose: "离线探测",
                    script: "send({ probe: 'offline-probe', main: Process.mainModule.name });",
                    waitMs: 0,
                  },
                },
              ]
            : [{ type: "text", text: "offline-inject-ok" }],
        };
        stream.push({ type: "start", partial: message });
        stream.push({ type: "done", reason: message.stopReason, message });
        stream.end();
        return stream;
      };
      const answer = await pi.ask(flow.read(c.id), "来动态获取数据", model);
      assert.equal(answer, "offline-inject-ok");
      assert.ok(sawHint && sawResult && turns === 2, JSON.stringify({ sawHint, sawResult, turns }));
      assert.equal(flow.current.injections.scripts.length, 1);
      assert.equal(flow.current.injections.scripts[0].purpose, "离线探测");
      assert.ok(flow.current.injections.events.some((e) => e.data.includes("offline-probe")));
      await flow.finish(c.id, true);
    } finally {
      pi.session.dispose();
      flow.disconnect();
    }
  },
);

test("thinking level API stores the preference and passes it to the provider", async (t) => {
  const { createServer } = await import("node:http");
  const calls = [];
  const server = createServer(async (req, res) => {
    let raw = "";
    for await (const b of req) raw += b;
    const body = JSON.parse(raw);
    calls.push({ path: req.url, body });
    res.writeHead(200, { "Content-Type": "text/event-stream" });
    for (const event of [
      {
        type: "message_start",
        message: {
          id: "msg_1",
          type: "message",
          role: "assistant",
          model: body.model,
          content: [],
          stop_reason: null,
          usage: { input_tokens: 1, output_tokens: 0 },
        },
      },
      { type: "content_block_start", index: 0, content_block: { type: "text", text: "" } },
      { type: "content_block_delta", index: 0, delta: { type: "text_delta", text: "思考测试完成" } },
      { type: "content_block_stop", index: 0 },
      { type: "message_delta", delta: { stop_reason: "end_turn", stop_sequence: null }, usage: { output_tokens: 3 } },
      { type: "message_stop" },
    ])
      res.write("event: " + event.type + "\ndata: " + JSON.stringify(event) + "\n\n");
    res.end();
  });
  await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
  t.after(() => server.close());
  const baseUrl = "http://127.0.0.1:" + server.address().port;

  const dir = join(temp, "thinking");
  const instance = await start({ dir, sampleInterval: 0 });
  const { origin, pi, server: http } = instance;
  t.after(() => {
    http.close();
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

  const initial = await send("state");
  assert.deepEqual(initial.thinking, { level: "off", effective: "off", levels: [] });
  await assert.rejects(send("thinking", { level: "extreme" }), /无效的思考强度/);

  const { record } = await send("demo");
  const saved = await send("settings", {
    config: { kind: "anthropic", name: "fixture", baseUrl },
  });
  assert.equal(saved.active, "custom:anthropic");
  assert.equal(saved.thinking, "off");
  assert.ok(saved.thinkingInfo.levels.includes("high"));
  assert.equal(saved.thinkingInfo.effective, "off");

  const set = await send("thinking", { level: "high" });
  assert.equal(set.settings.thinking, "high");
  assert.equal(set.thinking.level, "high");
  assert.equal(set.thinking.effective, "high");
  assert.equal(new ModelSettings(join(dir, ".settings")).publicInfo().thinking, "high");
  assert.equal(JSON.parse(readFileSync(join(dir, ".settings", "models.json"), "utf8")).thinking, "high");

  await send("ask", { id: record.id, model: saved.active, question: "检查思考强度" });
  const withThinking = calls.at(-1).body;
  assert.equal(withThinking.thinking?.type, "enabled");
  assert.ok(withThinking.thinking?.budget_tokens > 0);

  const off = await send("thinking", { level: "off" });
  assert.equal(off.thinking.effective, "off");
  await send("ask", { id: record.id, model: saved.active, question: "再次检查" });
  assert.equal(calls.at(-1).body.thinking, undefined);

  // 修改模型配置不会丢失已保存的思考强度
  await send("thinking", { level: "low" });
  const updated = await send("settings", { config: { kind: "anthropic", name: "fixture", baseUrl } });
  assert.equal(updated.thinking, "low");
  const state = await send("state", { id: record.id });
  assert.equal(state.thinking.level, "low");
  assert.equal(state.thinking.effective, "low");

  const removed = await send("settings", { config: { remove: "anthropic" } });
  assert.equal(removed.active, "");
  assert.deepEqual(removed.thinkingInfo, { level: "low", effective: "off", levels: [] });
});
