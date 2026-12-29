import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, copyFileSync, appendFileSync, readFileSync, existsSync, statSync, unlinkSync } from "node:fs";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { setTimeout as delay } from "node:timers/promises";
import { join } from "node:path";
import { Workflow, root, demo, compare, evidence, renderReport, spawnFailure } from "../.pi/extensions/reverse.ts";
import { createAssistantMessageEventStream } from "@earendil-works/pi-ai/compat";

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
  assert.match(spawnFailure(denied, { elevation: null }), /管理员权限/);
  assert.equal(spawnFailure("观测会话已断开。", { elevation: null }), "观测会话已断开。");
  const command = elevateCommand(51234);
  assert.match(command, /Start-Process/);
  assert.match(command, /-Verb RunAs/);
  assert.ok(command.includes('"' + join(root, "start.mjs") + '" --port 51234 --no-open'));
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
      ["bash", "edit", "find", "frida_inject", "grep", "ls", "powershell", "read", "reverse_evidence", "write"],
    );
    const model = pi.models.find((n) => n.startsWith("openai/"));
    assert.ok(model);
    let turns = 0,
      skill = false,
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
