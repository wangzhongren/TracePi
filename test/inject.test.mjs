import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import { root, demo, Workflow, evidence, injectionBrief, injectionEventPage, AGENT_TOOLS } from "../.pi/extensions/reverse.ts";
import { promptFor, localReply } from "../conversation.mjs";
import { createAssistantMessageEventStream } from "@earendil-works/pi-ai/compat";
import { ModelSettings } from "../models.mjs";
import { panelHubUrl } from "../windows.mjs";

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
          const events = [
            { script: command.id, type: "send", at: 12, data: JSON.stringify({ probe: "ready", purpose: command.purpose }) },
          ];
          if (command.source.includes("LARGE_PAYLOAD"))
            events.push({ script: command.id, type: "send", at: 13, data: "L".repeat(6000) });
          return next({ inject: { cmd: "inject", id: command.id, ok: true }, events });
        }
        if (command.cmd === "trigger") {
          flow.lastTrigger = command;
          if (command.action === "broken")
            return next({ inject: { cmd: "trigger", id: command.id, ok: false, error: "脚本未在运行。" }, events: [] });
          return next({
            inject: { cmd: "trigger", id: command.id, ok: true },
            events: [
              {
                script: command.id,
                type: "send",
                at: 20,
                data: JSON.stringify({
                  tracePi: "panel",
                  action: command.action,
                  ...(command.input !== undefined ? { input: command.input } : {}),
                  ok: true,
                  result: command.input !== undefined ? "echo:" + command.input : "ok",
                }),
              },
            ],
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
  const bad = await flow.injectScript(id, { source: "BAD_SYNTAX", purpose: "错误脚本" });
  assert.equal(bad.ok, false);
  assert.match(bad.error, /SyntaxError/);
  assert.equal(flow.current.phase, "observing");
  assert.equal(flow.current.injections.scripts.find((s) => s.error).removedAt !== undefined, true);
  assert.equal(evidence(flow.current).injection.scripts.filter((s) => s.active).length, 0);

  // 成功注入：加载期间回传的 send() 立即可见，随后采样继续累积事件
  const first = await flow.injectScript(id, { source: "send({ probe: 'ready' });", purpose: "捕获求和" });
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

  // 不限制同时运行的脚本槽位：超过 4 个仍可继续注入，卸载也不受影响
  for (let i = 3; i <= 6; i++) {
    const r = await flow.injectScript(id, { source: `send({ probe: "p${i}" });`, purpose: "脚本 " + i });
    assert.equal(r.ok, true, r.error);
    assert.equal(r.id, "p" + i);
  }
  const unloaded = await flow.unloadScript(id, first.id);
  assert.equal(unloaded.ok, true);
  assert.equal(unloaded.scripts.find((s) => s.id === first.id).active, false);
  const seventh = await flow.injectScript(id, { source: "send({ probe: 'p7' });", purpose: "第七个" });
  assert.equal(seventh.ok, true, seventh.error);
  assert.equal(seventh.id, "p7");
  await assert.rejects(flow.unloadScript(id, "p99"), /没有找到注入脚本/);

  // 注入能力随 Frida 观测自动开放：无需开关，证据中仍为 available
  assert.equal(evidence(flow.current).injection.available, true);
  assert.equal(flow.current.injectionEnabled, undefined);

  // 手动停止后脚本随会话结束，报告与证据包含注入采集
  const done = await flow.finish(id, true);
  assert.equal(done.phase, "complete");
  assert.equal(done.injections.scripts.every((s) => !!s.removedAt), true);
  const ended = evidence(done);
  assert.equal(ended.injection.available, false);
  assert.match(ended.injection.note, /观测已结束/);
  assert.match(done.report, /## Frida 注入采集/);
  assert.match(done.report, /捕获求和/);
  assert.match(done.report, /"call":"Sum"/);
  assert.match(done.report, /注入/);
});

test("prompt evidence summarizes injection events while full events stay available on demand", () => {
  const flow = new Workflow(join(temp, "brief"));
  const id = randomUUID();
  flow.current = makeCase(id, makeSample());
  flow.current.injections = {
    scripts: [{ id: "p1", purpose: "探测", source: "send(1)", sample: 1, injectedAt: new Date().toISOString(), events: 30 }],
    events: Array.from({ length: 60 }, (_, i) => ({
      script: i % 2 ? "p1" : "p2",
      type: "send",
      sample: i + 1,
      at: i,
      data: i === 0 ? "HEAD_" + "A".repeat(600) + "TAIL_MARKER" : `event-${i}-` + "x".repeat(600),
    })),
  };
  const full = evidence(flow.current).injection;
  assert.ok(JSON.stringify(full).length > 30000);
  const prompt = promptFor(flow.current, "看看事件");
  assert.ok(prompt.length < 40000, "prompt length=" + prompt.length);
  assert.match(prompt, /eventsHint/);
  assert.match(prompt, /"eventTotal":60/);
  assert.match(prompt, /"eventCounts":\{"p2":30,"p1":30\}/);
  assert.ok(!prompt.includes("TAIL_MARKER"), "完整事件内容不应塞进提示证据摘要");
  assert.match(prompt, /injectionEvents/);

  const page = injectionEventPage(full.events, { script: "p2", offset: 1, limit: 2 });
  assert.equal(page.total, 30);
  assert.equal(page.offset, 1);
  assert.equal(page.limit, 2);
  assert.equal(page.hasMore, true);
  assert.equal(page.events.length, 2);
  assert.equal(page.events[0].script, "p2");
  const capped = injectionEventPage(
    Array.from({ length: 500 }, (_, i) => ({ script: "p1", type: "send", sample: i, at: i, data: "d" })),
    { limit: 9999 },
  );
  assert.equal(capped.limit, 200);
  assert.equal(capped.events.length, 200);
  assert.equal(capped.hasMore, true);
  const brief = injectionBrief(full);
  assert.equal(brief.events, undefined);
  assert.equal(brief.eventTotal, 60);
  assert.equal(brief.eventCounts.p1, 30);
  assert.equal(brief.recentEvents.length, 8);
  assert.ok(brief.recentEvents.at(-1).data.length <= 530);
});

test("injection responses have no event cap and panels register, persist and trigger", async () => {
  const dir = join(temp, "panel");
  const flow = new Workflow(dir);
  const id = randomUUID();
  flow.current = makeCase(id, makeSample());
  attachProbeObserver(flow);

  // 注入返回不截断事件内容
  const injected = await flow.injectScript(id, { source: "/* LARGE_PAYLOAD */", purpose: "大负载" });
  assert.equal(injected.ok, true, injected.error);
  assert.equal(injected.id, "p1");
  assert.ok(injected.events.some((e) => e.data.length === 6000), "注入返回不应截断事件内容");
  assert.equal(injected.eventsTruncated, undefined);

  // 超过 40 条事件也全部返回，不丢最早的事件
  for (let i = 0; i < 45; i++) await flow.refresh(id);
  const many = await flow.readInjections(id, injected.id);
  assert.ok(many.events.length > 40, "超过 40 条事件也应全部返回：" + many.events.length);
  assert.ok(many.events.some((e) => e.data.includes('"ready"')), "最早的事件不应被丢弃");
  assert.equal(many.eventsTruncated, undefined);
  const ev = evidence(flow.current).injection.events;
  assert.ok(ev.length > 40, "证据同样不截断条数");
  assert.ok(ev.some((e) => e.data.length === 6000), "证据保留完整内容");

  // 注册控制面板的参数校验
  await assert.rejects(flow.registerPanel(id, { scriptId: "p1", title: "  " }), /标题不能为空/);
  await assert.rejects(flow.registerPanel(id, { scriptId: "p9", title: "面板" }), /正在运行的注入脚本/);
  await assert.rejects(
    flow.registerPanel(id, { scriptId: "p1", title: "面板", buttons: [{ id: "1bad", label: "x" }] }),
    /按钮 id/,
  );
  await assert.rejects(
    flow.registerPanel(id, { scriptId: "p1", title: "面板", buttons: [{ id: "a", label: "A" }, { id: "a", label: "B" }] }),
    /重复/,
  );
  await assert.rejects(
    flow.registerPanel(id, { scriptId: "p1", title: "面板", buttons: [{ id: "a", label: "A", input: 123 }] }),
    /input 格式无效/,
  );
  const registered = await flow.registerPanel(id, {
    scriptId: "p1",
    title: "求和面板",
    description: "触发与日志测试",
    buttons: [
      { id: "status", label: "查看状态", description: "返回当前状态" },
      {
        id: "echo",
        label: "回显",
        description: "原样返回输入文本",
        input: { label: "文本内容", placeholder: "输入要回显的文本", default: "默认值", required: true, multiline: true },
      },
      { id: "note", label: "备注", input: "备注内容" },
      { id: "optional", label: "可选输入", input: { label: "可选内容", required: false } },
    ],
  });
  assert.equal(registered.ok, true);
  assert.equal(registered.panel.title, "求和面板");
  assert.equal(registered.scripts.find((s) => s.id === "p1").panel.buttons[0].id, "status");
  const echoButton = registered.panel.buttons.find((b) => b.id === "echo");
  assert.equal(echoButton.description, "原样返回输入文本");
  assert.deepEqual(echoButton.input, {
    label: "文本内容",
    placeholder: "输入要回显的文本",
    default: "默认值",
    required: true,
    multiline: true,
  });
  assert.deepEqual(registered.panel.buttons.find((b) => b.id === "note").input, {
    label: "备注内容",
    required: true,
    multiline: false,
  });
  assert.equal(registered.panel.buttons.find((b) => b.id === "optional").input.required, false);
  const saved = JSON.parse(readFileSync(join(dir, id, "case.json"), "utf8"));
  assert.equal(saved.injections.scripts.find((s) => s.id === "p1").panel.title, "求和面板");
  assert.equal(saved.injections.scripts.find((s) => s.id === "p1").panel.buttons[1].input.label, "文本内容");
  assert.match(evidence(flow.current).injection.note, /register/);
  assert.deepEqual(evidence(flow.current).injection.scripts[0].panel.buttons, [
    { id: "status", label: "查看状态", description: "返回当前状态" },
    { id: "echo", label: "回显", description: "原样返回输入文本", input: "文本内容", required: true },
    { id: "note", label: "备注", input: "备注内容", required: true },
    { id: "optional", label: "可选输入", input: "可选内容", required: false },
  ]);

  // 触发按钮：动作消息下发，结果作为事件回传；观测回复可直接携带事件
  const before = flow.current.injections.events.length;
  const triggered = await flow.triggerScript(id, "p1", "status");
  assert.equal(triggered.ok, true);
  assert.equal(triggered.action, "status");
  assert.equal(flow.lastTrigger.input, undefined);
  const events = flow.current.injections.events;
  assert.equal(events.length, before + 1);
  assert.match(events.at(-1).data, /"action":"status"/);
  await assert.rejects(flow.triggerScript(id, "p1", "nope"), /面板按钮不存在/);

  // 带输入的操作：必填/类型/长度校验通过后，输入文本随触发命令下发并在处理函数结果中回传
  await assert.rejects(flow.triggerScript(id, "p1", "echo"), /请输入「文本内容」后再执行/);
  await assert.rejects(flow.triggerScript(id, "p1", "echo", "   \n "), /请输入「文本内容」后再执行/);
  await assert.rejects(flow.triggerScript(id, "p1", "echo", 123), /输入内容必须是文本/);
  await assert.rejects(flow.triggerScript(id, "p1", "echo", "x".repeat(4001)), /不能超过 4000/);
  const echoed = await flow.triggerScript(id, "p1", "echo", "你好\nworld");
  assert.equal(echoed.ok, true);
  assert.equal(flow.lastTrigger.input, "你好\nworld");
  assert.equal(flow.lastTrigger.action, "echo");
  const echoEvent = flow.current.injections.events.at(-1);
  assert.match(echoEvent.data, /"action":"echo"/);
  assert.match(echoEvent.data, /"input":"你好\\nworld"/);
  assert.match(echoEvent.data, /"result":"echo:你好\\nworld"/);
  // 可选输入允许留空，空字符串同样随命令下发
  const optional = await flow.triggerScript(id, "p1", "optional", "");
  assert.equal(optional.ok, true);
  assert.equal(flow.lastTrigger.input, "");

  // 底层命令失败时把错误带回给调用方
  const second = await flow.registerPanel(id, {
    scriptId: "p1",
    title: "求和面板",
    buttons: [{ id: "broken", label: "失败动作" }],
  });
  assert.equal(second.ok, true);
  await assert.rejects(flow.triggerScript(id, "p1", "broken"), /脚本未在运行/);

  // 脚本卸载后按钮不可触发，也不能再注册
  await flow.unloadScript(id, "p1");
  await assert.rejects(flow.triggerScript(id, "p1", "status"), /脚本未在运行/);
  await assert.rejects(flow.registerPanel(id, { scriptId: "p1", title: "面板" }), /正在运行的注入脚本/);
  const done = await flow.finish(id, true);
  assert.match(done.report, /"action":"status"/);

  // 删除控制面板：只移除面板注册，保留脚本记录、源码与已回传事件，结束观测后也可清理
  const cleaned = await flow.removePanel(id, "p1");
  assert.equal(cleaned.injections.scripts.find((s) => s.id === "p1").panel, undefined);
  assert.equal(cleaned.injections.scripts.find((s) => s.id === "p1").source, "/* LARGE_PAYLOAD */");
  assert.ok(cleaned.injections.events.some((e) => e.script === "p1"));
  const savedClean = JSON.parse(readFileSync(join(dir, id, "case.json"), "utf8"));
  assert.equal(savedClean.injections.scripts.find((s) => s.id === "p1").panel, undefined);
  assert.equal(savedClean.injections.scripts.find((s) => s.id === "p1").purpose, "大负载");
  await assert.rejects(flow.removePanel(id, "p1"), /没有找到控制面板/);
  await assert.rejects(flow.removePanel(id, "p99"), /没有找到控制面板/);
});

test("panel scripts survive script history pruning and injections are saved immediately", async () => {
  const dir = join(temp, "history");
  const flow = new Workflow(dir);
  const id = randomUUID();
  flow.current = makeCase(id, makeSample());
  attachProbeObserver(flow);

  const panelScript = await flow.injectScript(id, { source: "send({ panel: true });", purpose: "带面板脚本" });
  assert.equal(panelScript.ok, true, panelScript.error);
  const panelId = panelScript.id;
  // 注入后无需等待采样或刷新，case.json 立即包含新脚本
  const afterInject = JSON.parse(readFileSync(join(dir, id, "case.json"), "utf8"));
  assert.equal(afterInject.injections.scripts.some((s) => s.id === panelId), true);
  await flow.registerPanel(id, {
    scriptId: panelId,
    title: "保留面板",
    buttons: [{ id: "status", label: "状态" }],
  });
  await flow.unloadScript(id, panelId);

  // 再注入并卸载 14 个不带面板的脚本：普通脚本历史只保留最近 12 个，带面板的脚本不被裁剪
  const removedPlain = [];
  for (let i = 0; i < 14; i++) {
    const plain = await flow.injectScript(id, { source: "send({ probe: " + i + " });", purpose: "普通探针" });
    assert.equal(plain.ok, true, plain.error);
    await flow.unloadScript(id, plain.id);
    removedPlain.push(plain.id);
  }
  const scripts = flow.current.injections.scripts;
  assert.equal(scripts.some((s) => s.id === panelId && s.panel?.title === "保留面板"), true, "带面板的脚本不应被历史裁剪");
  assert.equal(scripts.some((s) => s.id === removedPlain[0]), false, "最早的无面板脚本应被裁剪");
  assert.equal(scripts.filter((s) => s.removedAt && !s.panel).length, 12);
  assert.equal(scripts.filter((s) => s.removedAt && s.panel).length, 1);
  const saved = JSON.parse(readFileSync(join(dir, id, "case.json"), "utf8"));
  assert.equal(saved.injections.scripts.some((s) => s.id === panelId && s.panel && s.removedAt), true);
  assert.equal(saved.injections.scripts.filter((s) => s.removedAt && !s.panel).length, 12);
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
      // Frida 开关打开后注入自动开放，不需要单独的注入开关
      assert.equal(started.injectionEnabled, undefined);
      assert.equal(evidence(started).injection.available, true);
      assert.match(evidence(started).injection.note, /注入已自动开启/);
      assert.match(localReply(started, "来动态获取数据"), /注入已自动开启/);
      const script = `send({ probe: "ready", main: Process.mainModule.name, modules: Process.enumerateModules().length });
setInterval(function () { send({ probe: "tick" }); }, 80);`;
      // 注入立即返回；事件通过流式通道持续到达，不需要等待参数
      const injected = await flow.injectScript(c.id, { source: script, purpose: "自检回传" });
      assert.equal(injected.ok, true, injected.error);
      assert.ok(injected.events.some((e) => e.data.includes('"ready"')), JSON.stringify(injected.events));
      // 不调用 refresh/readInjections：稍等后事件应已通过流式通道写入当前任务
      await sleep(420);
      const streamed = flow.current.injections.events.filter((e) => e.script === injected.id);
      assert.ok(streamed.some((e) => e.data.includes('"tick"')), "事件应流式到达任务记录，无需等待或轮询");

      const got = await flow.readInjections(c.id, injected.id);
      assert.equal(got.available, true);
      assert.ok(got.events.every((e) => e.script === injected.id));
      assert.ok(got.events.some((e) => e.data.includes('"tick"')));

      // 返回不设条数与长度上限：421 条事件（含 6000 字符数据）全部保留
      const bulk = `send("L".repeat(6000)); for (let i = 0; i < 420; i++) send("bulk-" + i);`;
      const big = await flow.injectScript(c.id, { source: bulk, purpose: "无上限测试" });
      assert.equal(big.ok, true, big.error);
      assert.ok(big.events.length >= 421, "应返回全部事件：" + big.events.length);
      assert.ok(big.events.some((e) => e.data.length === 6000), "6000 字符事件不应被截断");
      assert.ok(big.events.some((e) => e.data === "bulk-0"), "最早的事件不应被丢弃");
      const bigRead = await flow.readInjections(c.id, big.id);
      assert.equal(bigRead.events.length, big.events.length);
      assert.ok(evidence(flow.current).injection.events.some((e) => e.data.length === 6000));
      assert.ok(evidence(flow.current).injection.events.length >= 421);

      // 控制面板：直接注入仓库模板，注册后触发按钮，处理函数结果作为日志流式回传
      const template = readFileSync(join(root, "templates", "frida-panel.js"), "utf8");
      const panelScript = await flow.injectScript(c.id, { source: template, purpose: "面板模板" });
      assert.equal(panelScript.ok, true, panelScript.error);
      const panelId = panelScript.id;
      const registered = await flow.registerPanel(c.id, {
        scriptId: panelId,
        title: "演示面板",
        description: "模板自检",
        buttons: [
          { id: "status", label: "读取状态", description: "返回进程与模块概况" },
          {
            id: "echo",
            label: "回显文本",
            description: "把输入内容原样返回",
            input: { label: "文本内容", placeholder: "输入要回显的文本", required: true, multiline: false },
          },
        ],
      });
      assert.equal(registered.ok, true);
      assert.equal(registered.panel.title, "演示面板");
      const fired = await flow.triggerScript(c.id, panelId, "status");
      assert.equal(fired.ok, true);
      let panelLog;
      for (let i = 0; i < 60 && !panelLog; i++) {
        await sleep(50);
        panelLog = flow.current.injections.events.find(
          (e) => e.script === panelId && e.data.includes('"tracePi": "panel"') && e.data.includes('"result"'),
        );
      }
      assert.ok(panelLog, "按钮触发结果应作为日志事件流式回传");
      assert.match(panelLog.data, /"action": "status"/);
      assert.match(panelLog.data, /"modules":/);
      // 带输入的操作：输入文本经 worker 的 args 传给模板处理函数，并随结果回传
      const echoFired = await flow.triggerScript(c.id, panelId, "echo", "模板输入-123");
      assert.equal(echoFired.ok, true);
      let echoLog;
      for (let i = 0; i < 60 && !echoLog; i++) {
        await sleep(50);
        echoLog = flow.current.injections.events.find(
          (e) => e.script === panelId && /"action": "echo"/.test(e.data) && e.data.includes("模板输入-123"),
        );
      }
      assert.ok(echoLog, "带输入的操作应把输入文本传给处理函数并回传结果");
      assert.match(echoLog.data, /"input": "模板输入-123"/);
      assert.match(echoLog.data, /"echo": "模板输入-123"/);
      await assert.rejects(flow.triggerScript(c.id, panelId, "missing"), /面板按钮不存在/);

      const bad = await flow.injectScript(c.id, { source: "this is not valid {{{", purpose: "错误脚本" });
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

      // 仍在运行的脚本在手动停止时随会话结束
      const extra = await flow.injectScript(c.id, { source: "send({ probe: 'extra' });", purpose: "停止时卸载" });
      assert.equal(extra.ok, true, extra.error);
      const done = await flow.finish(c.id, true);
      assert.equal(done.phase, "complete");
      assert.ok(done.injections.scripts.every((s) => !!s.removedAt));
      assert.match(done.report, /## Frida 注入采集/);
      assert.match(done.report, /自检回传/);
      assert.match(done.report, /"probe": "ready"/);
      assert.equal(evidence(done).injection.available, false);
      assert.match(evidence(done).injection.note, /观测已结束/);

      // 任务不会锁定：生成报告后可重新打开 Frida 在同一任务里继续观测，采样编号接着之前的累计值
      const previousSamples = done.dynamic.samples;
      const again = await flow.observe(c.id, c.sample.sha);
      assert.equal(again.phase, "observing", again.error);
      assert.ok(again.dynamic.samples > previousSamples, `${again.dynamic.samples} 应大于 ${previousSamples}`);
      assert.equal(again.report, undefined, "重新观测期间旧报告应清空，停止后按最新记录重新生成");
      assert.ok(again.observedAt >= done.observedAt);
      assert.equal(again.dynamic.first.main, c.sample.name);
      assert.ok(again.injections?.scripts?.length, "之前的注入脚本记录保留");
      assert.equal(evidence(again).injection.available, true);
      const second = await flow.injectScript(c.id, { source: "send({ probe: 'second-round' });", purpose: "第二轮注入" });
      assert.equal(second.ok, true, second.error);
      assert.ok(Number(second.id.slice(1)) > Number(extra.id.slice(1)), "脚本编号继续递增");
      const doneAgain = await flow.finish(c.id, true);
      assert.equal(doneAgain.phase, "complete");
      assert.match(doneAgain.report, /第二轮注入/);
      assert.match(doneAgain.report, /"probe": "second-round"/);
      assert.match(doneAgain.report, /自检回传/);
      assert.equal(readFileSync(join(flow.dir, c.id, "report.md"), "utf8"), doneAgain.report);
      assert.equal(evidence(doneAgain).injection.available, false);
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
      // 模型可用的工具：任务证据、Frida 注入、文件读写与 shell 命令执行
      assert.deepEqual(pi.session.getActiveToolNames().slice().sort(), [...AGENT_TOOLS].sort());
      for (const name of ["bash", "powershell", "read", "write", "edit", "grep", "find", "ls", "frida_inject", "frida_observe", "package_injector", "reverse_evidence"])
        assert.ok(AGENT_TOOLS.includes(name), name);
      const c = await flow.analyze(demo);
      // 静态阶段：证据不提供注入能力
      assert.equal(evidence(c).injection, undefined);
      const started = await flow.observe(c.id, c.sample.sha);
      assert.equal(started.phase, "observing", started.error);
      assert.match(started.chat.at(-1).a, /编写 Frida 注入脚本/);
      const info = evidence(started).injection;
      assert.equal(info.available, true);
      assert.match(info.note, /frida_inject/);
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
      const done = await flow.finish(c.id, true);
      assert.equal(evidence(done).injection.available, false);
    } finally {
      pi.session.dispose();
      flow.disconnect();
    }
  },
);

test("HTTP state and poll expose automatic injection once Frida is observing", async (t) => {
  const dir = join(temp, "api-inject");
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
  const id = randomUUID();
  flow.current = makeCase(id, makeSample());
  attachProbeObserver(flow);

  const initial = await send("state", { id });
  assert.equal(initial.record.injectionEnabled, undefined);
  const info = evidence(initial.record).injection;
  assert.equal(info.available, true);
  assert.equal(info.tool, "frida_inject");
  assert.ok(promptFor(initial.record, "来动态获取数据").includes("frida_inject"));
  assert.match(localReply(initial.record, "来动态获取数据"), /注入已自动开启/);

  const polled = await send("poll", { id });
  assert.equal(polled.phase, "observing");
  assert.equal(polled.injectionEnabled, undefined);
  // 独立的注入开关接口已移除：Frida 开关打开即自动开放注入
  await assert.rejects(send("injection", { id, enabled: true }), /未知操作/);
  const injected = await flow.injectScript(id, { source: "send({ probe: 'api' });", purpose: "接口测试" });
  assert.equal(injected.ok, true, injected.error);
  const after = await send("poll", { id });
  assert.ok(after.injections.scripts.some((s) => s.id === injected.id));
});

test("SSE streams live injection events and panel-trigger calls the script action", async (t) => {
  const dir = join(temp, "api-stream");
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
  const id = randomUUID();
  flow.current = makeCase(id, makeSample());
  attachProbeObserver(flow);
  const injected = await flow.injectScript(id, { source: "send({ probe: 'panel' });", purpose: "面板" });
  assert.equal(injected.ok, true, injected.error);
  await flow.registerPanel(id, {
    scriptId: injected.id,
    title: "接口面板",
    buttons: [{ id: "status", label: "状态" }],
  });

  // 无令牌 / 错误令牌不能订阅
  const denied = await fetch(origin + "/events?case=" + id + "&token=bad");
  assert.equal(denied.status, 403);

  const controller = new AbortController();
  const response = await fetch(origin + "/events?case=" + id + "&token=" + encodeURIComponent(token), {
    signal: controller.signal,
  });
  assert.equal(response.status, 200);
  assert.match(response.headers.get("content-type"), /text\/event-stream/);
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  const nextFrame = async (predicate) => {
    for (;;) {
      const match = buffer.match(/data: (\{.*\})\n\n/);
      if (match) {
        buffer = buffer.slice(match.index + match[0].length);
        const payload = JSON.parse(match[1]);
        if (predicate(payload)) return payload;
        continue;
      }
      const chunk = await reader.read();
      if (chunk.done) throw Error("SSE 流提前结束");
      buffer += decoder.decode(chunk.value, { stream: true });
    }
  };
  const guard = setTimeout(() => controller.abort(), 5000);
  try {
    // 连接后立即收到当前任务的实时快照（含已注册面板）
    const initial = await nextFrame((p) => p.id === id && p.phase === "observing");
    assert.equal(initial.injections.scripts.find((s) => s.id === injected.id).panel.title, "接口面板");

    // 点击面板按钮：HTTP 调用立即返回，事件通过 SSE 推送
    const triggered = await send("panel-trigger", { id, script: injected.id, action: "status" });
    assert.equal(triggered.ok, true);
    assert.equal(triggered.action, "status");
    const live = await nextFrame(
      (p) => Array.isArray(p.injections?.events) && p.injections.events.some((e) => e.data.includes('"action":"status"')),
    );
    assert.equal(live.phase, "observing");
    const rejected = await fetch(origin + "/api", {
      method: "POST",
      headers,
      body: JSON.stringify({ op: "panel-trigger", id, script: injected.id, action: "missing" }),
    });
    assert.equal(rejected.ok, false);
    assert.match((await rejected.json()).error, /面板按钮不存在/);
    // 删除控制面板：API 返回更新后的任务状态，脚本记录与事件保留
    const deleted = await send("panel-delete", { id, script: injected.id });
    const keptScript = deleted.record.injections.scripts.find((s) => s.id === injected.id);
    assert.equal(keptScript.panel, undefined);
    assert.equal(keptScript.purpose, "面板");
    assert.ok(deleted.record.injections.events.some((e) => e.script === injected.id));
  } finally {
    clearTimeout(guard);
    controller.abort();
    reader.cancel().catch(() => {});
  }
});

test("standalone control panel page: script info, operation, result and live logs", async (t) => {
  const dir = join(temp, "api-panel-page");
  const launched = [];
  let canOpenWindow = true;
  const instance = await start({
    dir,
    sampleInterval: 0,
    openPanelWindow: (url) => {
      if (!canOpenWindow) return { opened: false, reason: "未找到 Electron" };
      launched.push(url);
      return { opened: true, mode: "electron" };
    },
  });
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
  const id = randomUUID();
  flow.current = makeCase(id, makeSample());
  attachProbeObserver(flow);
  const injected = await flow.injectScript(id, { source: "send({ probe: 'panel-page' });", purpose: "独立面板脚本" });
  assert.equal(injected.ok, true, injected.error);
  await flow.registerPanel(id, {
    scriptId: injected.id,
    title: "独立面板",
    description: "独立页面测试",
    buttons: [
      { id: "status", label: "状态", description: "返回状态信息" },
      {
        id: "echo",
        label: "回显",
        description: "原样返回输入文本",
        input: { label: "文本内容", placeholder: "输入要回显的文本", required: true, multiline: false },
      },
    ],
  });

  const page = await send("panel-page", { id, script: injected.id });
  assert.match(page.url, new RegExp("^" + origin + "/panel/" + id + "/" + injected.id + "\\?key="));
  // 点击控制面板用 Electron 独立窗口打开：服务端把带凭据的页面地址交给窗口启动器
  const panelWindow = await send("panel-window", { id, script: injected.id });
  assert.equal(panelWindow.opened, true);
  assert.equal(panelWindow.mode, "electron");
  assert.match(panelWindow.url, new RegExp("^" + origin + "/panel/" + id + "/" + injected.id + "\\?key="));
  assert.equal(launched.at(-1), panelWindow.url);
  assert.equal((await fetch(panelWindow.url)).status, 200);
  // 控制台窗口把多个控制面板合并为标签页：单个面板地址会被包装成 /panel-hub?open=...，后续面板由单实例窗口新增标签页
  const hubUrl = panelHubUrl(panelWindow.url);
  assert.equal(hubUrl.origin, origin);
  assert.equal(hubUrl.pathname, "/panel-hub");
  const openedPanel = new URL(hubUrl.searchParams.get("open"), origin);
  assert.equal(openedPanel.pathname, "/panel/" + id + "/" + injected.id);
  assert.equal(new URLSearchParams(openedPanel.search).get("key"), panelWindow.key);
  const hubResponse = await fetch(origin + "/panel-hub");
  assert.equal(hubResponse.status, 200);
  assert.match(hubResponse.headers.get("content-security-policy") || "", /frame-src 'self'/);
  assert.match(await hubResponse.text(), /panelhub\.js/);
  assert.equal((await fetch(origin + "/panelhub.js")).status, 200);
  assert.equal((await fetch(origin + "/panelhub.css")).status, 200);
  const panelPageResponse = await fetch(panelWindow.url);
  assert.match(panelPageResponse.headers.get("content-security-policy") || "", /frame-ancestors 'self'/);
  // Electron 不可用时返回 opened:false 和有效地址，由主界面回退到浏览器窗口
  canOpenWindow = false;
  const fallback = await send("panel-window", { id, script: injected.id });
  assert.equal(fallback.opened, false);
  assert.equal(fallback.mode, "browser");
  assert.match(fallback.reason, /Electron/);
  assert.equal((await fetch(fallback.url)).status, 200);
  canOpenWindow = true;
  await assert.rejects(send("panel-window", { id, script: "p999999" }), /控制面板脚本不存在/);
  const pageHtml = await (await fetch(page.url)).text();
  assert.match(pageHtml, /panelpage\.js/);
  assert.match(pageHtml, /panelpage\.css/);
  assert.equal((await fetch(origin + "/panelpage.js")).status, 200);
  assert.equal((await fetch(origin + "/panelpage.css")).status, 200);
  const dataPath = (kind) => origin + "/" + kind + "/" + id + "/" + injected.id + "?key=" + page.key;

  const denied = await fetch(origin + "/panel/" + id + "/" + injected.id + "?key=bad");
  assert.equal(denied.status, 403);
  assert.equal((await fetch(dataPath("panel-data").replace(page.key, "bad"))).status, 403);

  const payload = await (await fetch(dataPath("panel-data"))).json();
  assert.equal(payload.id, id);
  assert.equal(payload.live, true);
  assert.equal(payload.script.purpose, "独立面板脚本");
  assert.equal(payload.script.panel.title, "独立面板");
  assert.equal(payload.script.panel.buttons[0].id, "status");
  assert.equal(payload.script.panel.buttons[0].description, "返回状态信息");
  assert.equal(payload.script.panel.buttons[1].input.label, "文本内容");
  assert.equal(payload.script.panel.buttons[1].input.required, true);
  assert.equal(payload.inputMax, 4000);
  assert.match(payload.script.source, /panel-page/);
  assert.ok(Array.isArray(payload.events));

  const triggered = await fetch(dataPath("panel-action"), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ action: "status" }),
  });
  const triggerJson = await triggered.json();
  assert.equal(triggered.status, 200, triggerJson.error);
  assert.equal(triggerJson.ok, true);
  const after = await (await fetch(dataPath("panel-data"))).json();
  assert.ok(
    after.events.some(
      (e) => e.data.includes('"tracePi":"panel"') && e.data.includes('"action":"status"'),
    ),
  );

  // 带输入的操作：必填输入缺失时拒绝；提交输入文本后随触发命令下发并回传结果
  const missingInput = await fetch(dataPath("panel-action"), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ action: "echo" }),
  });
  assert.equal(missingInput.status, 400);
  assert.match((await missingInput.json()).error, /请输入「文本内容」后再执行/);
  const echoResponse = await fetch(dataPath("panel-action"), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ action: "echo", input: "你好，面板" }),
  });
  const echoJson = await echoResponse.json();
  assert.equal(echoResponse.status, 200, echoJson.error);
  assert.equal(echoJson.ok, true);
  assert.equal(flow.lastTrigger.action, "echo");
  assert.equal(flow.lastTrigger.input, "你好，面板");
  const echoed = await (await fetch(dataPath("panel-data"))).json();
  assert.ok(
    echoed.events.some(
      (e) =>
        e.data.includes('"action":"echo"') &&
        e.data.includes('"input":"你好，面板"') &&
        e.data.includes('"result":"echo:你好，面板"'),
    ),
  );

  const controller = new AbortController();
  const stream = await fetch(dataPath("panel-events"), { signal: controller.signal });
  assert.equal(stream.status, 200);
  assert.match(stream.headers.get("content-type"), /text\/event-stream/);
  const reader = stream.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  const nextFrame = async (predicate) => {
    for (;;) {
      const match = buffer.match(/data: (\{.*\})\n\n/);
      if (match) {
        buffer = buffer.slice(match.index + match[0].length);
        const frame = JSON.parse(match[1]);
        if (predicate(frame)) return frame;
        continue;
      }
      const chunk = await reader.read();
      if (chunk.done) throw Error("控制面板 SSE 提前结束");
      buffer += decoder.decode(chunk.value, { stream: true });
    }
  };
  const guard = setTimeout(() => controller.abort(), 5000);
  try {
    const initial = await nextFrame((f) => f.id === id && f.script?.id === injected.id);
    assert.equal(initial.script.panel.title, "独立面板");
    const again = await fetch(dataPath("panel-action"), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action: "status" }),
    });
    assert.equal(again.status, 200);
    const live = await nextFrame(
      (f) => Array.isArray(f.events) && f.events.some((e) => e.data.includes('"action":"status"')),
    );
    assert.equal(live.live, true);
  } finally {
    clearTimeout(guard);
    controller.abort();
    reader.cancel().catch(() => {});
  }

  const nonPanel = await flow.injectScript(id, { source: "send({ plain: true });", purpose: "普通探针" });
  await assert.rejects(send("panel-page", { id, script: nonPanel.id }), /控制面板/);
  const missing = await fetch(dataPath("panel-action"), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ action: "" }),
  });
  assert.equal(missing.status, 400);

  // AI 回复等长操作占用工作台忙碌锁时，打开看板与在面板中执行操作不应被阻塞
  let releaseFinish, releaseTrigger;
  const originalTrigger = flow.triggerScript.bind(flow);
  flow.finish = () =>
    new Promise((resolve) => {
      releaseFinish = () => resolve(flow.current);
    });
  const heldFinish = send("finish", { id, confirm: true });
  try {
    await sleep(80);
    const windowWhileBusy = await send("panel-window", { id, script: injected.id });
    assert.equal(windowWhileBusy.opened, true);
    flow.triggerScript = async (...args) => {
      await new Promise((resolve) => {
        releaseTrigger = resolve;
      });
      return originalTrigger(...args);
    };
    const firstAction = fetch(dataPath("panel-action"), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action: "status" }),
    });
    for (let i = 0; i < 40 && !releaseTrigger; i++) await sleep(20);
    assert.ok(releaseTrigger, "工作台忙碌时面板操作仍应开始执行");
    const secondAction = await fetch(dataPath("panel-action"), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action: "status" }),
    });
    assert.equal(secondAction.status, 409);
    assert.match((await secondAction.json()).error, /上一个面板操作/);
    releaseTrigger();
    assert.equal((await firstAction).status, 200);
  } finally {
    flow.triggerScript = originalTrigger;
    releaseTrigger?.();
    releaseFinish?.();
    await heldFinish.catch(() => {});
  }
});

test("main workbench window launches through the desktop launcher at startup", async (t) => {
  const dir = join(temp, "api-main-window");
  const opened = [];
  const instance = await start({
    dir,
    sampleInterval: 0,
    open: true,
    openMainWindow: (url) => {
      opened.push(url);
      return { opened: true, mode: "electron" };
    },
  });
  t.after(() => {
    instance.server.close();
    instance.pi.session.dispose();
  });
  assert.deepEqual(opened, [instance.origin]);
  assert.match(opened[0], /^http:\/\/127\.0\.0\.1:\d+$/);
  assert.equal((await fetch(opened[0])).status, 200);
});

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
  assert.deepEqual(initial.thinking, { level: "max", effective: "off", levels: [] });
  await assert.rejects(send("thinking", { level: "extreme" }), /无效的思考强度/);

  const { record } = await send("demo");
  const saved = await send("settings", {
    config: { kind: "anthropic", name: "fixture", baseUrl },
  });
  assert.equal(saved.active, "custom:anthropic");
  // 默认思考强度为最高档；模型不支持的档位会被钳制到该模型支持的最高级别
  assert.equal(saved.thinking, "max");
  assert.ok(saved.thinkingInfo.levels.includes("high"));
  assert.equal(saved.thinkingInfo.levels.includes("max"), false);
  assert.equal(saved.thinkingInfo.effective, "high");

  // 未手动选择前即按默认最高强度发送请求
  await send("ask", { id: record.id, model: saved.active, question: "默认思考强度检查" });
  const byDefault = calls.at(-1).body;
  assert.equal(byDefault.thinking?.type, "enabled");
  assert.ok(byDefault.thinking?.budget_tokens > 0);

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
