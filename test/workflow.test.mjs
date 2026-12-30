import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, copyFileSync, appendFileSync, readFileSync, existsSync, statSync, unlinkSync } from "node:fs";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { setTimeout as delay } from "node:timers/promises";
import { join } from "node:path";
import { Workflow, root, demo, compare, evidence, renderReport, spawnFailure, register } from "../.pi/extensions/reverse.ts";
import { createAssistantMessageEventStream } from "@earendil-works/pi-ai/compat";
import { ModelSettings } from "../models.mjs";

mkdirSync(join(root, ".local"), { recursive: true });
const temp = mkdtempSync(join(root, ".local", "test-"));
process.env.PI_CODING_AGENT_DIR = join(temp, "pi");
process.env.OPENAI_API_KEY = "offline-test";
const { start, createPi, elevateCommand } = await import("../start.mjs");

test("static analysis, phase gate, mismatched ID and consent hash", async () => {
  const flow = new Workflow(join(temp, "static"));
  await assert.rejects(flow.observe("missing", "hash"));
  const c = await flow.analyze(demo);
  assert.equal(c.phase, "static");
  assert.equal(c.sample.arch, "x64");
  assert.ok(c.sample.sections.some((v) => v.flags.includes("X")));
  assert.ok(c.sample.imports.some((i) => i.symbols.includes("GetSystemMetrics")));
  assert.throws(() => renderReport(c));
  await assert.rejects(flow.observe("other", c.sample.sha));
  await assert.rejects(flow.observe(c.id, "wrong"));
  assert.equal(flow.current.report, undefined);
  await assert.rejects(flow.analyze(join(root, "worker.py")));
});

test("samples larger than 128 MiB are analyzed without a size limit", async (t) => {
  const flow = new Workflow(join(temp, "large"));
  const path = join(temp, "大样本.exe");
  copyFileSync(demo, path);
  const pad = Buffer.alloc(129 * 1024 * 1024);
  appendFileSync(path, pad);
  t.after(() => unlinkSync(path));
  const c = await flow.analyze(path);
  assert.equal(c.phase, "static");
  assert.equal(c.sample.bytes, statSync(path).size);
  assert.ok(c.sample.bytes > 128 * 1024 * 1024);
  const sha = createHash("sha256").update(readFileSync(demo)).update(pad).digest("hex");
  assert.equal(c.sample.sha, sha);
  assert.ok(c.sample.sections.length > 0);
  assert.ok(c.sample.imports.length > 0);
});

test("static analysis reports manifest execution level and explains elevation spawn errors", async () => {
  const flow = new Workflow(join(temp, "elevation"));
  const c = await flow.analyze(demo);
  assert.equal(c.sample.elevation, null);
  assert.equal(c.sample.kind, "exe");
  assert.ok(Array.isArray(c.sample.resources));
  assert.ok(Array.isArray(c.sample.exports) && c.sample.exports.length === 0);
  assert.equal(typeof c.sample.overlay, "number");
  // 同目录伴随文件：列出 demo 目录的其他文件（排除样本自身）
  assert.ok(c.sample.files.some((f) => f.name === "TraceSample.pdb" && f.kind === "file"));
  assert.ok(!c.sample.files.some((f) => f.name.toLowerCase() === "tracesample.exe"));
  const script = `
import sys, types
sys.path.insert(0, sys.argv[1])
import worker

def leaf(data):
    return types.SimpleNamespace(data=types.SimpleNamespace(struct=types.SimpleNamespace(OffsetToData=0, Size=len(data))))

class FakePE:
    def __init__(self, manifest):
        self.blob = manifest or b""
        if manifest is None:
            self.DIRECTORY_ENTRY_RESOURCE = None
            return
        named = types.SimpleNamespace(directory=types.SimpleNamespace(entries=[leaf(manifest)]))
        kind = types.SimpleNamespace(struct=types.SimpleNamespace(Name=0, Id=24), directory=types.SimpleNamespace(entries=[named]))
        other = types.SimpleNamespace(struct=types.SimpleNamespace(Name=0, Id=3), directory=types.SimpleNamespace(entries=[]))
        self.DIRECTORY_ENTRY_RESOURCE = types.SimpleNamespace(entries=[other, kind])
    def parse_data_directories(self, directories=None): pass
    def get_data(self, rva, size): return self.blob[:size]

cases = {
    b'<requestedExecutionLevel level="requireAdministrator" uiAccess="false">': "requireAdministrator",
    b"<requestedExecutionLevel level='highestAvailable'/>": "highestAvailable",
    b'<requestedExecutionLevel level="asInvoker"/>': "asInvoker",
    b"<assembly/>": "asInvoker",
}
for manifest, expected in cases.items():
    got = worker.execution_level(FakePE(manifest))
    assert got == expected, (manifest, got, expected)
assert worker.execution_level(FakePE(None)) is None
assert worker.manifest_level(None) is None

buf = bytearray(128)
buf[0:2] = b"MZ"
buf[0x3c:0x40] = (0x40).to_bytes(4, "little")
buf[0x40:0x44] = b"PE\\x00\\x00"
buf[0x44:0x46] = (0x8664).to_bytes(2, "little")
buf[0x40 + 24:0x40 + 26] = (0x20b).to_bytes(2, "little")
manifest = b'<requestedExecutionLevel level="requireAdministrator"/>'

class Entry:
    def __init__(self, ident, name=None, children=None, data=None, rva=0):
        self.struct = types.SimpleNamespace(Name=(0x80000010 if name else ident), Id=ident)
        if name:
            self.name = name
        if children is not None:
            self.directory = types.SimpleNamespace(entries=children)
        if data is not None:
            self.data = types.SimpleNamespace(struct=types.SimpleNamespace(OffsetToData=rva, Size=len(data)))

class FakeTree:
    def __init__(self, entries, blob):
        self.DIRECTORY_ENTRY_RESOURCE = types.SimpleNamespace(entries=entries)
        self.blob = blob
    def parse_data_directories(self, directories=None): pass
    def get_data(self, rva, size): return self.blob[rva:rva + size]

rcd = Entry(10, children=[Entry(1, name="PAYLOAD", children=[Entry(1033, data=buf, rva=0)])])
man = Entry(24, children=[Entry(1, children=[Entry(1033, data=manifest, rva=128)])])
res, total, raw_manifest = worker.scan_resources(FakeTree([rcd, man], bytes(buf) + manifest))
assert total == 2 and len(res) == 2, (res, total)
assert (res[0]["type"], res[0]["name"], res[0]["lang"], res[0]["size"]) == ("RCDATA", "PAYLOAD", 1033, 128), res[0]
assert res[0]["pe"] == {"arch": "x64", "format": "PE32+"}, res[0]
assert res[1]["type"] == "MANIFEST" and "pe" not in res[1], res[1]
assert worker.manifest_level(raw_manifest) == "requireAdministrator"
print("ok")
`;
  const checked = spawnSync(join(root, ".venv", "Scripts", "python.exe"), ["-I", "-c", script, root], {
    encoding: "utf8",
  });
  assert.equal(checked.status, 0, checked.stderr);
  assert.match(checked.stdout, /ok/);
  const denied = "NotSupportedError · unable to spawn executable at 'C:\\x.exe': 0x000002e4";
  const explained = spawnFailure(denied, { elevation: "requireAdministrator" });
  assert.match(explained, /管理员权限（requireAdministrator）/);
  assert.match(explained, /0x2e4/);
  assert.match(explained, /启动工作台\.cmd/);
  assert.match(explained, /frida_observe/);
  assert.match(spawnFailure(denied, { elevation: null }), /管理员权限/);
  assert.equal(spawnFailure("观测会话已断开。", { elevation: null }), "观测会话已断开。");
  const command = elevateCommand(51234);
  assert.match(command, /Start-Process/);
  assert.match(command, /-Verb RunAs/);
  assert.ok(command.includes('"' + join(root, "start.mjs") + '" --port 51234 --no-open'));
});

test("companion EXE/DLL files open as new samples and DLL samples stay static-only", async (t) => {
  const folder = join(temp, "siblings");
  mkdirSync(folder, { recursive: true });
  copyFileSync(demo, join(folder, "Entry.exe"));
  copyFileSync(demo, join(folder, "Other.exe"));
  const app = await start({ dir: join(temp, "siblings-server"), sampleInterval: 0 });
  t.after(() => {
    app.server.close();
    app.pi.session.dispose();
  });
  const html = await (await fetch(app.origin)).text();
  const token = html.match(/name="local" content="([^"]+)"/)[1];
  const post = async (body) => {
    const r = await fetch(app.origin + "/api", {
      method: "POST",
      headers: { "Content-Type": "application/json", Origin: app.origin, "X-TracePi": token },
      body: JSON.stringify(body),
    });
    return { status: r.status, body: await r.json() };
  };
  const entry = await app.flow.analyze(join(folder, "Entry.exe"));
  const companion = entry.sample.files.find((f) => f.name === "Other.exe");
  assert.ok(companion && companion.kind === "exe" && companion.arch === "x64" && companion.format === "PE32+");
  assert.equal(companion.exports, 0);
  const opened = await post({ op: "sibling", id: entry.id, name: "Other.exe" });
  assert.equal(opened.status, 200);
  assert.equal(opened.body.record.sample.name, "Other.exe");
  assert.equal(opened.body.record.sample.path, join(folder, "Other.exe"));
  assert.equal(opened.body.record.phase, "static");
  const denied = await post({ op: "sibling", id: entry.id, name: "..\\Entry.exe" });
  assert.equal(denied.status, 400);
  const systemDll = join(process.env.SystemRoot || "C:\\Windows", "System32", "version.dll");
  if (existsSync(systemDll)) {
    const dll = await app.flow.analyze(systemDll);
    assert.equal(dll.sample.kind, "dll");
    assert.ok(dll.sample.exports.length > 0);
    assert.ok(dll.sample.exports.some((e) => e.name === "GetFileVersionInfoW"));
    assert.ok(dll.sample.exportTotal >= dll.sample.exports.length);
    await assert.rejects(app.flow.observe(dll.id, dll.sample.sha), /DLL 不能直接运行/);
  }
});

test("modified EXE is refused without emitting an automatic report", async () => {
  const flow = new Workflow(join(temp, "stale"));
  const path = join(temp, "带 空格.exe");
  copyFileSync(demo, path);
  const c = await flow.analyze(path);
  appendFileSync(path, "changed");
  const result = await flow.observe(c.id, c.sample.sha);
  assert.equal(result.phase, "failed");
  assert.match(result.error, /样本已更改/);
  assert.equal(result.report, undefined);
  assert.equal(existsSync(join(flow.dir, c.id, "report.md")), false);
  const restored = new Workflow(flow.dir);
  assert.equal(restored.read(c.id).report, result.report);
  // 存档任务可直接再次尝试启动 Frida；文件已更改时 worker 仍会拒绝并保留失败原因
  const retried = await restored.observe(c.id, c.sample.sha);
  assert.equal(retried.phase, "failed");
  assert.match(retried.error, /样本已更改/);
  assert.equal(retried.report, undefined);
});

test("real Frida stays active across multiple samples and only manual stop writes the report", async (t) => {
  const flow = new Workflow(join(temp, "real"));
  t.after(() => flow.disconnect());
  const c = await flow.analyze(demo);
  const stages = [];
  const pending = flow.observe(c.id, c.sample.sha, {
    goal: "核对导入",
    model: "offline",
    ask: async (record) => {
      stages.push(record.phase);
      return record.dynamic ? "[S2] 与 [D1] 同名模块匹配" : "[S2] 直接导入的模块是否出现？";
    },
  });
  await assert.rejects(flow.observe(c.id, c.sample.sha));
  const running = await pending;
  assert.equal(running.phase, "observing", running.error);
  assert.deepEqual(stages, ["static"]);
  assert.throws(() => renderReport(running));
  await delay(1800);
  assert.doesNotThrow(() => process.kill(running.dynamic.pid, 0));
  const [one, two] = await Promise.all([flow.refresh(c.id), flow.refresh(c.id)]);
  assert.equal(one.phase, "observing");
  assert.ok(one.dynamic.samples > running.dynamic.samples);
  assert.equal(one.dynamic.samples, two.dynamic.samples);
  assert.equal(existsSync(join(flow.dir, c.id, "report.md")), false);
  await assert.rejects(flow.analyze(demo));
  await assert.rejects(flow.finish("other"));
  const r = await flow.finish(c.id, true);
  assert.equal(r.dynamic.status, "terminated");
  assert.equal(r.phase, "complete", r.error);
  assert.deepEqual(stages, ["static", "complete"]);
  assert.ok(r.review.conclusion);
  assert.match(r.report, /Pi 研判/);
  assert.equal(r.dynamic.mode, "spawn");
  assert.match(r.report, /Spawn/);
  assert.match(r.report, /\[D1\] 恢复运行前/);
  assert.match(r.report, /\[D2\] 最后一次有效快照/);
  assert.match(evidence(r).observation, /Spawn/);
  assert.throws(() => process.kill(r.dynamic.pid, 0), { code: "ESRCH" });
  const legacy = { ...r, dynamic: { ...r.dynamic, mode: undefined, interactive: undefined } };
  assert.doesNotMatch(renderReport(legacy), /Spawn|恢复运行前/);
  assert.equal(r.dynamic.first.main, c.sample.name);
  assert.ok(r.dynamic.last);
  assert.ok(compare(r).matched.length > 0);
  assert.equal(compare(r).archMatch, true);
  // 模块加载路径与来源分类：主模块来自同目录，系统库归类为系统
  const origins = compare(r).origins;
  const self = origins.find((o) => o.name.toLowerCase() === "tracesample.exe");
  assert.equal(self?.origin, "same");
  assert.equal(self?.path.toLowerCase(), demo.toLowerCase());
  const ntdll = origins.find((o) => o.name.toLowerCase() === "ntdll.dll");
  assert.equal(ntdll?.origin, "system");
  assert.equal(r.dynamic.first.paths?.length, r.dynamic.first.modules.length);
  assert.match(r.report, /非系统模块的加载路径/);
  const ev = evidence(r);
  assert.ok(ev.moduleOrigins?.items.some((i) => i.module.toLowerCase() === "tracesample.exe"));
  assert.ok(!JSON.stringify(ev).includes(demo.toLowerCase()));
  assert.equal(readFileSync(join(flow.dir, c.id, "report.md"), "utf8"), r.report);
  assert.match(r.report, /\[D2\]/);
  assert.ok(!JSON.stringify(evidence(r)).includes(r.sample.sha));
  await assert.rejects(flow.finish(c.id), /没有等待结束的观测/);
  // 任务不会锁定：生成报告后可重新打开 Frida 在同一任务里继续观测
  const again = await flow.observe(c.id, c.sample.sha);
  assert.equal(again.phase, "observing", again.error);
  assert.ok(again.dynamic.samples > r.dynamic.samples);
  assert.equal(again.report, undefined);
  const r2 = await flow.finish(c.id, true);
  assert.equal(r2.phase, "complete");
  assert.match(r2.report, /\[D2\]/);
  assert.equal(r2.dynamic.mode, "spawn");
});

test("frida_observe tool starts/stops observation and requests elevation for admin samples", async (t) => {
  const flow = new Workflow(join(temp, "observe-tool"));
  t.after(() => flow.disconnect());
  const c = await flow.analyze(demo);
  const tools = {};
  const fakePi = {
    on() {},
    setActiveTools() {},
    registerTool(def) {
      tools[def.name] = def;
    },
    registerCommand() {},
  };
  const requests = [];
  register(fakePi, flow, () => flow.current, undefined, {
    isElevated: () => false,
    requestElevation: (request) => requests.push(request),
  });
  const tool = tools.frida_observe;
  assert.ok(tool, "应注册 frida_observe 工具");
  const call = async (params) => JSON.parse((await tool.execute("call", params)).content[0].text);

  const unconfirmed = await call({ action: "start" });
  assert.equal(unconfirmed.ok, false);
  assert.equal(unconfirmed.needConfirm, true);
  assert.equal(flow.current.phase, "static");

  // 非提权状态下，要求管理员权限的样本不直接 spawn，而是安排提权重启并自动继续启动观测
  c.sample.elevation = "requireAdministrator";
  const need = await call({ action: "start", confirm: true });
  assert.equal(need.ok, false);
  assert.equal(need.needElevation, true);
  assert.match(need.message, /UAC/);
  assert.equal(requests.length, 1);
  assert.equal(requests[0].id, c.id);
  assert.equal(flow.current.phase, "static");
  c.sample.elevation = null;

  const started = await call({ action: "start", confirm: true });
  assert.equal(started.ok, true, started.error);
  assert.equal(started.phase, "observing");
  assert.ok(started.pid > 0);
  assert.ok(started.samples >= 0);
  const again = await call({ action: "start", confirm: true });
  assert.equal(again.ok, true);
  assert.equal(again.alreadyObserving, true);
  const stopped = await call({ action: "stop", confirm: true, closeTarget: true });
  assert.equal(stopped.ok, true, stopped.error);
  assert.equal(stopped.phase, "complete");
  assert.equal(stopped.closedTarget, true);
  assert.equal(stopped.report, true);
  assert.equal(stopped.status, "terminated");
  assert.throws(() => process.kill(started.pid, 0), { code: "ESRCH" });
});

test("frida_observe elevation request reaches the page through the ask result", async (t) => {
  const { origin, server, pi, flow } = await start({ dir: join(temp, "elev-ask") });
  t.after(() => {
    server.close();
    pi.session.dispose();
  });
  const html = await (await fetch(origin)).text();
  const token = html.match(/name="local" content="([^"]+)"/)[1];
  const headers = { "Content-Type": "application/json", Origin: origin, "X-TracePi": token };
  const post = async (op, fields = {}) => {
    const r = await fetch(origin + "/api", { method: "POST", headers, body: JSON.stringify({ op, ...fields }) });
    const result = await r.json();
    assert.ok(r.ok, result.error);
    return result;
  };
  const initial = await post("state");
  if (initial.elevated !== false) return t.skip("需要非管理员环境验证提权请求");
  const model = pi.models.find((n) => n.startsWith("openai/"));
  assert.ok(model);
  await post("settings", { config: { active: model } });
  const { record: c } = await post("demo");
  flow.current.sample.elevation = "requireAdministrator";
  t.after(() => {
    if (flow.current) flow.current.sample.elevation = null;
  });
  let turns = 0;
  pi.session.modelRuntime.streamSimple = (m, context) => {
    const stream = createAssistantMessageEventStream();
    turns++;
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
        ? [{ type: "toolCall", id: "observe_elevate", name: "frida_observe", arguments: { action: "start", confirm: true } }]
        : [{ type: "text", text: "已请求管理员权限，请在 UAC 弹窗中点击「是」。" }],
    };
    stream.push({ type: "start", partial: message });
    stream.push({ type: "done", reason: message.stopReason, message });
    stream.end();
    return stream;
  };
  const reply = await post("ask", { id: c.id, question: "帮我启动 Frida 运行程序", model, assistant: "analysis" });
  assert.equal(reply.elevate?.id, c.id);
  assert.match(reply.answer, /管理员权限/);
  assert.equal(flow.current.phase, "static");
});

test("observe and finish notify live subscribers of phase changes", async (t) => {
  const flow = new Workflow(join(temp, "notify"));
  t.after(() => flow.disconnect());
  const c = await flow.analyze(demo);
  const phases = [];
  const off = flow.subscribe((x) => phases.push(x.phase));
  const started = await flow.observe(c.id, c.sample.sha);
  assert.equal(started.phase, "observing", started.error);
  assert.equal(phases.at(-1), "observing");
  const done = await flow.finish(c.id, true);
  assert.equal(done.phase, "complete", done.error);
  assert.equal(phases.at(-1), "complete");
  off();
});

test("observation reattaches after session loss and service restart until manually stopped", async (t) => {
  const dir = join(temp, "reattach");
  const flow = new Workflow(dir);
  t.after(() => flow.disconnect());
  const c = await flow.analyze(demo);
  const started = await flow.observe(c.id, c.sample.sha);
  assert.equal(started.phase, "observing", started.error);
  const pid = started.dynamic.pid;
  // 1) 会话意外丢失（worker 断开）后，下一次采样自动重新连接到同一进程继续观测
  flow.disconnect();
  await delay(200);
  const again = await flow.refresh(c.id);
  assert.equal(again.phase, "observing", again.chat?.at(-1)?.a);
  assert.equal(again.dynamic.status, "running");
  assert.equal(again.dynamic.pid, pid);
  assert.ok(again.dynamic.samples > started.dynamic.samples);
  assert.ok(again.dynamic.elapsed >= started.dynamic.elapsed);
  assert.match(again.chat.at(-1).a, /重新连接到同一进程/);
  // 2) 模拟服务重启：旧实例断开的存档仍为 observing，新实例自动重新连接
  const beforeRestart = again.dynamic.samples;
  flow.disconnect();
  await delay(200);
  const restored = new Workflow(dir);
  t.after(() => restored.disconnect());
  await restored.recover();
  assert.equal(restored.current?.id, c.id);
  assert.equal(restored.current.phase, "observing");
  assert.equal(restored.current.dynamic.pid, pid);
  assert.match(restored.current.chat.at(-1).a, /TracePi 重新启动后/);
  const before = restored.current.dynamic.samples;
  await delay(200);
  const more = await restored.refresh(c.id);
  assert.equal(more.phase, "observing", more.chat?.at(-1)?.a);
  assert.ok(more.dynamic.samples > before && before > beforeRestart);
  const done = await restored.finish(c.id, true);
  assert.equal(done.phase, "complete", done.error);
  assert.throws(() => process.kill(pid, 0), { code: "ESRCH" });
});

test("target exit leaves an unfinished session until the user requests a report", async (t) => {
  const flow = new Workflow(join(temp, "early-exit"));
  t.after(() => flow.disconnect());
  const c = await flow.analyze(demo);
  const started = await flow.observe(c.id, c.sample.sha);
  assert.equal(started.phase, "observing", started.error);
  const archived = new Workflow(flow.dir).read(c.id);
  assert.equal(archived.phase, "ended");
  assert.equal(archived.dynamic.status, "disconnected");
  await delay(6400);
  const ended = await flow.refresh(c.id);
  assert.equal(ended.phase, "ended");
  assert.equal(ended.dynamic.status, "exited");
  assert.equal(existsSync(join(flow.dir, c.id, "report.md")), false);
  assert.throws(() => renderReport(ended));
  const final = await flow.finish(c.id);
  assert.match(final.report, /程序已退出/);
});

test("function docs link to local calls, cumulative modules survive, and raw fields stay out of model prompts", async (t) => {
  const { promptFor } = await import("../conversation.mjs");
  const flow = new Workflow(join(temp, "docs"));
  t.after(() => flow.disconnect());
  const c = await flow.analyze(demo);
  assert.throws(() => flow.addCalls(c.id, [{ feature: "求和" }], false));
  flow.saveFeature(c.id, { name: "求和", description: "local-doc-only", expected: "5" });
  const running = await flow.observe(c.id, c.sample.sha);
  assert.equal(running.phase, "observing");
  assert.throws(() => flow.addCalls(c.id, [{ feature: "求和" }, {}], true));
  assert.equal(flow.current.calls, undefined);
  flow.addCalls(
    c.id,
    [{ feature: "求和", inputs: [2, 3], returnValue: 5, stack: ["local-frame-only", "Sum"] }],
    true,
  );
  flow.addCalls(
    c.id,
    [{ feature: "求和", functionName: "Sum", returnValue: 0, outputs: "local-output-only" }],
    false,
  );
  flow.saveFeature(c.id, { name: "求和", description: "local-doc-only", actual: "两条记录" });
  const updated = await flow.refresh(c.id);
  assert.equal(updated.features.length, 1);
  assert.equal(updated.calls[1].returnValue, "0");
  assert.equal(updated.calls[0].stack, "local-frame-only\nSum");
  assert.ok(updated.dynamic.modulesSeen.includes("TraceSample.exe"));
  assert.match(readFileSync(join(flow.dir, c.id, "features.md"), "utf8"), /#1、#2/);
  assert.doesNotMatch(
    promptFor(updated, "查看状态") + JSON.stringify(evidence(updated)),
    /local-(frame|output|doc)-only/,
  );
  assert.equal(existsSync(join(flow.dir, c.id, "report.md")), false);
  const done = await flow.finish(c.id, true);
  assert.match(done.report, /功能文档 · 求和/);
  assert.match(done.report, /local-frame-only/);
  assert.match(done.report, /\[D3\] 按名称去重/);
  const stored = new Workflow(flow.dir).read(c.id);
  assert.equal(stored.calls.length, 2);
  assert.equal(stored.features[0].actual, "两条记录");
  assert.throws(() => flow.addCalls(c.id, [{ feature: "求和" }], false));
});

test("real Pi session, skill expansion and tool round trip with an offline model stub", async () => {
  const flow = new Workflow(join(temp, "ai"));
  const c = await flow.analyze(demo);
  const pi = await createPi(flow);
  try {
    assert.deepEqual(
      pi.session.getActiveToolNames().slice().sort(),
      ["bash", "edit", "find", "frida_inject", "frida_observe", "grep", "ls", "package_injector", "powershell", "read", "reverse_evidence", "write"],
    );
    const model = pi.models.find((n) => n.startsWith("openai/"));
    assert.ok(model);
    let turns = 0,
      skill = false,
      staticSkill = false,
      received = false;
    pi.session.modelRuntime.streamSimple = (m, context) => {
      const stream = createAssistantMessageEventStream();
      turns++;
      skill ||= context.messages.some(
        (i) =>
          i.role === "user" &&
          JSON.stringify(i).includes("高熵不能单独证明加壳") &&
          JSON.stringify(i).includes("reverse_evidence"),
      );
      staticSkill ||= context.messages.some(
        (i) =>
          i.role === "user" &&
          JSON.stringify(i).includes("先静态研究") &&
          JSON.stringify(i).includes("Frida 是调试和验证工具") &&
          JSON.stringify(i).includes("worker.py"),
      );
      received ||= context.messages.some(
        (i) => i.role === "toolResult" && JSON.stringify(i).includes("GetSystemMetrics"),
      );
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
          ? [{ type: "toolCall", id: "evidence_test", name: "reverse_evidence", arguments: {} }]
          : [{ type: "text", text: "offline-ok" }],
      };
      stream.push({ type: "start", partial: message });
      stream.push({ type: "done", reason: message.stopReason, message });
      stream.end();
      return stream;
    };
    const answer = await pi.ask(c, "分析入口", model);
    assert.equal(answer, "offline-ok");
    assert.ok(skill && received && turns === 2, JSON.stringify({ skill, received, turns }));
    assert.ok(staticSkill, "skill should teach static-first analysis and Frida debugging");
  } finally {
    pi.session.dispose();
  }
});

test("localhost checks, direct download, confirmation and saved bytes", async (t) => {
  const { origin, server, pi, flow } = await start({ dir: join(temp, "http") });
  t.after(() => {
    server.close();
    pi.session.dispose();
  });
  const html = await (await fetch(origin)).text();
  const token = html.match(/name="local" content="([^"]+)"/)[1];
  const headers = { "Content-Type": "application/json", Origin: origin, "X-TracePi": token };
  const post = (body, h = headers) =>
    fetch(origin + "/api", { method: "POST", headers: h, body: JSON.stringify(body) });
  assert.equal((await post({ op: "state" }, { ...headers, Origin: "https://example.org" })).status, 403);
  const initial = await (await post({ op: "state" })).json();
  assert.deepEqual(initial.history, []);
  assert.equal(initial.record, undefined);
  if (process.platform === "win32") assert.equal(typeof initial.elevated, "boolean");
  assert.equal(flow.current, undefined);
  const { record: c } = await (await post({ op: "demo" })).json();
  assert.equal(c.example, true);
  assert.equal((await post({ op: "observe", id: c.id, sha: c.sample.sha })).status, 400);
  const url = origin + "/report/" + c.id + ".md";
  const download = () => fetch(url, { headers: { "sec-fetch-site": "same-origin" } });
  assert.equal((await download()).status, 409);
  const res = await (await post({ op: "observe", id: c.id, sha: c.sample.sha, confirm: true })).json();
  assert.equal(res.record.phase, "observing", res.record.error);
  assert.equal((await download()).status, 409);
  assert.equal((await post({ op: "finish", id: c.id })).status, 400);
  assert.equal((await post({ op: "demo" })).status, 400);
  const status = await (await post({ op: "poll", id: c.id })).json();
  assert.equal(status.dynamic.status, "running");
  const reply = await (await post({ op: "ask", id: c.id, question: "查询当前观测状态" })).json();
  assert.match(reply.answer, /正在观测/);
  const stop = await (await post({ op: "finish", id: c.id, confirm: true })).json();
  assert.equal(stop.record.dynamic.status, "detached");
  assert.doesNotThrow(() => process.kill(res.record.dynamic.pid, 0));
  const file = await download();
  assert.equal(file.status, 200);
  assert.match(file.headers.get("Content-Disposition"), /^attachment;/);
  assert.equal(await file.text(), readFileSync(join(flow.dir, c.id, "report.md"), "utf8"));
});

test("archived case reopens Frida directly without reselecting the file", async (t) => {
  const flow = new Workflow(join(temp, "archived-reopen"));
  t.after(() => flow.disconnect());
  const c = await flow.analyze(demo);
  const started = await flow.observe(c.id, c.sample.sha);
  assert.equal(started.phase, "observing", started.error);
  const done = await flow.finish(c.id, true);
  assert.equal(done.phase, "complete");
  // 模拟服务重启：新实例没有当前任务，只能从存档读取记录；无需“恢复任务”即可直接再开 Frida
  const restarted = new Workflow(flow.dir);
  t.after(() => restarted.disconnect());
  const archived = restarted.read(c.id);
  assert.equal(archived.phase, "complete");
  assert.equal(restarted.current, undefined);
  const again = await restarted.observe(c.id, archived.sample.sha);
  assert.equal(again.phase, "observing", again.error);
  assert.equal(restarted.current.id, c.id);
  assert.ok(again.dynamic.samples > archived.dynamic.samples);
  assert.equal(again.report, undefined);
  const final = await restarted.finish(c.id, true);
  assert.equal(final.phase, "complete");
  assert.match(final.report, /\[D2\]/);
});

test("Pi agent exposes shell and file tools: write, read and powershell round trip", async () => {
  const flow = new Workflow(join(temp, "tools"));
  const pi = await createPi(flow);
  try {
    const c = await flow.analyze(demo);
    const model = pi.models.find((n) => n.startsWith("openai/"));
    assert.ok(model);
    const file = join(temp, "tools-probe.txt");
    const calls = [
      { name: "write", arguments: { path: file, content: "alpha\nbeta\n" } },
      { name: "read", arguments: { path: file } },
      { name: "powershell", arguments: { command: "Write-Output 'shell-ok'" } },
    ];
    let turns = 0;
    const seen = [];
    pi.session.modelRuntime.streamSimple = (m, context) => {
      const stream = createAssistantMessageEventStream();
      turns++;
      const results = context.messages.filter((i) => i.role === "toolResult");
      if (results.length) seen.push(JSON.stringify(results.at(-1)));
      const next = calls[turns - 1];
      const message = {
        role: "assistant",
        api: m.api,
        provider: m.provider,
        model: m.id,
        timestamp: Date.now(),
        stopReason: next ? "toolUse" : "stop",
        usage: {
          input: 1,
          output: 1,
          cacheRead: 0,
          cacheWrite: 0,
          totalTokens: 2,
          cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 },
        },
        content: next
          ? [{ type: "toolCall", id: "call_" + turns, name: next.name, arguments: next.arguments }]
          : [{ type: "text", text: "tools-ok" }],
      };
      stream.push({ type: "start", partial: message });
      stream.push({ type: "done", reason: message.stopReason, message });
      stream.end();
      return stream;
    };
    const answer = await pi.ask(c, "写文件并执行 shell", model);
    assert.equal(answer, "tools-ok");
    assert.equal(turns, 4, "write → read → powershell → 最终回答");
    assert.equal(readFileSync(file, "utf8"), "alpha\nbeta\n");
    assert.ok(seen.some((t) => t.includes("alpha")), "read 工具结果应回传给模型");
    assert.ok(seen.some((t) => t.includes("shell-ok")), "powershell 工具结果应回传给模型");
  } finally {
    pi.session.dispose();
  }
});

test("Pi context keeps only the current evidence brief and reads full injection events on demand", async () => {
  const flow = new Workflow(join(temp, "brief-ai"));
  const pi = await createPi(flow, new ModelSettings(join(temp, "brief-ai-settings")));
  try {
    const base = await flow.analyze(demo);
    const c = {
      ...base,
      phase: "observing",
      dynamic: {
        mode: "spawn",
        interactive: true,
        status: "running",
        samples: 1,
        sha: base.sample.sha,
        first: { arch: base.sample.arch, image: base.sample.image, modules: ["Demo.exe"] },
        last: { arch: base.sample.arch, image: base.sample.image, modules: ["Demo.exe"] },
        modulesSeen: ["Demo.exe"],
      },
      injections: {
        scripts: [
          { id: "p1", purpose: "长事件测试", source: "send(1);", sample: 1, injectedAt: new Date().toISOString(), events: 2 },
        ],
        events: [
          { script: "p1", type: "send", sample: 1, at: 1, data: "HEAD_" + "Z".repeat(600) + "HIDDEN_TAIL_MARKER" },
          { script: "p1", type: "send", sample: 2, at: 2, data: "second-event" },
        ],
      },
    };
    flow.current = c;
    const model = pi.models.find((n) => n.startsWith("openai/"));
    assert.ok(model);
    const requests = [];
    let turns = 0;
    pi.session.modelRuntime.streamSimple = (m, context) => {
      const stream = createAssistantMessageEventStream();
      turns++;
      requests.push(context.messages);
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
                id: "evidence_page_1",
                name: "reverse_evidence",
                arguments: { injectionEvents: { script: "p1", offset: 0, limit: 1 } },
              },
            ]
          : [{ type: "text", text: turns === 2 ? "第一轮回答" : "第二轮回答" }],
      };
      stream.push({ type: "start", partial: message });
      stream.push({ type: "done", reason: message.stopReason, message });
      stream.end();
      return stream;
    };
    assert.equal(await pi.ask(c, "第一轮问题", model), "第一轮回答");
    assert.equal(await pi.ask(c, "第二轮问题", model), "第二轮回答");
    assert.equal(turns, 3);
    const firstText = JSON.stringify(requests[0]);
    assert.ok(firstText.length < 120000, "first request length=" + firstText.length);
    assert.match(firstText, /eventsHint/);
    assert.ok(!firstText.includes("HIDDEN_TAIL_MARKER"), "预览不应包含被截断的长事件尾部");
    const toolResult = requests[1].find((m) => m.role === "toolResult");
    assert.ok(toolResult, "应把 reverse_evidence 的分页结果回传给模型");
    const page = JSON.parse(toolResult.content[0].text);
    assert.equal(page.injection.total, 2);
    assert.equal(page.injection.offset, 0);
    assert.equal(page.injection.limit, 1);
    assert.equal(page.injection.hasMore, true);
    assert.equal(page.injection.events.length, 1);
    assert.match(page.injection.events[0].data, /HIDDEN_TAIL_MARKER/, "按需分页读取应返回完整事件内容");
    const secondUsers = requests[2].filter((m) => m.role === "user");
    const oldUser = secondUsers.find((m) => JSON.stringify(m).includes("第一轮问题"));
    const newUser = secondUsers.find((m) => JSON.stringify(m).includes("第二轮问题"));
    assert.ok(oldUser && newUser, "历史用户消息和当前用户消息都应存在");
    const oldText = JSON.stringify(oldUser);
    const newText = JSON.stringify(newUser);
    assert.match(oldText, /历史证据摘要已省略/);
    assert.ok(!oldText.includes("eventsHint"), "历史用户消息不应再次携带证据摘要");
    assert.match(newText, /eventsHint/);
    assert.ok(!newText.includes("HIDDEN_TAIL_MARKER"));
  } finally {
    pi.session.dispose();
  }
});
