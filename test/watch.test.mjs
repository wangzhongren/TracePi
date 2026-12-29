import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import { root, Workflow, renderReport } from "../.pi/extensions/reverse.ts";
import {
  validateRule,
  parseRuleAnswer,
  ingestSnapshot,
  diffModules,
  ruleView,
  watchSummary,
  assessmentBrief,
  parseAssessment,
  activatePending,
  newWatch,
  DEFAULT_RULE,
} from "../watch.ts";
import { watchIntent, localReply, rulePrompt, instruction } from "../conversation.mjs";

mkdirSync(join(root, ".local"), { recursive: true });
const temp = mkdtempSync(join(root, ".local", "watch-test-"));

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

// Fake observation pipe: each request consumes the next snapshot from the queue.
function attachObserver(flow, queue) {
  let samples = flow.current.dynamic.samples;
  flow.observer = {
    async request(command) {
      const stopped = command === "stop" || command === "stop-close";
      const modules = queue.shift();
      if (!modules) {
        if (stopped)
          return {
            ...flow.current.dynamic,
            status: command === "stop-close" ? "terminated" : "detached",
            samples,
            last: flow.current.dynamic.last,
          };
        throw Error("测试快照队列为空");
      }
      samples += 1;
      const last = shot(modules);
      const status = stopped ? (command === "stop-close" ? "terminated" : "detached") : "running";
      return { ...flow.current.dynamic, status, samples, last };
    },
    close() {},
  };
}

test("rule validation accepts only version 1 JSON rules with plain substrings", () => {
  const good = { version: 1, steps: [{ op: "changes" }, { op: "select", contains: ["pdf", "print"] }, { op: "imports" }] };
  assert.deepEqual(validateRule(good), { ok: true, rule: good });
  const bad = [
    { version: 2, steps: [{ op: "changes" }] },
    { version: 1, steps: [{ op: "imports" }] },
    { version: 1, steps: [{ op: "changes" }, { op: "changes" }] },
    { version: 1, steps: [{ op: "changes" }, { op: "select", contains: [] }] },
    { version: 1, steps: [{ op: "changes" }, { op: "select", contains: Array.from({ length: 13 }, (_, i) => "t" + i) }] },
    { version: 1, steps: [{ op: "changes" }, { op: "select", contains: ["x".repeat(65)] }] },
    { version: 1, steps: [{ op: "changes" }], extra: true },
    { version: 1, steps: [{ op: "changes", module: "USER32.dll" }] },
    { version: 1, steps: [{ op: "exec", cmd: "whoami" }] },
    { version: 1, steps: [{ op: "changes" }, { op: "select", contains: ["print"] }, { op: "imports" }, { op: "imports" }] },
    { version: 1, steps: [{ op: "changes" }, { op: "select", contains: "print" }] },
    null,
    [],
  ];
  for (const item of bad) assert.equal(validateRule(item).ok, false, JSON.stringify(item));
  for (const term of ["a.*", "C:\\Windows", "user/32", "a;b", "x|y", "`id`", "$(calc)", "(a|b)", "[a-z]+", "..", "~1"]) {
    assert.equal(
      validateRule({ version: 1, steps: [{ op: "changes" }, { op: "select", contains: [term] }] }).ok,
      false,
      term,
    );
  }
  assert.equal(
    validateRule({ version: 1, steps: [{ op: "changes" }, { op: "select", contains: ["user32.dll"] }] }).ok,
    true,
  );
  const answer =
    '说明文字\n<tracepi-rule>{"version":1,"steps":[{"op":"changes"},{"op":"select","contains":["pdf"]}]}</tracepi-rule>';
  const parsed = parseRuleAnswer(answer);
  assert.equal(parsed.ok, true);
  assert.deepEqual(parsed.rule.steps[1], { op: "select", contains: ["pdf"] });
  assert.equal(parseRuleAnswer("没有规则").ok, false);
  assert.equal(parseRuleAnswer("<tracepi-rule>{bad json}</tracepi-rule>").ok, false);
  assert.equal(parseRuleAnswer("```json\n{\"version\":1,\"steps\":[{\"op\":\"changes\"}]}\n```").ok, true);
});

test("sample sequence A, A+B, A keeps appear and disappear facts, marks baseline hits and never counts calls", () => {
  const sample = makeSample();
  const c = makeCase(randomUUID(), sample, ["Demo.exe", "ntdll.dll", "KERNEL32.dll", "stable.dll"]);
  const A = ["Demo.exe", "ntdll.dll", "KERNEL32.dll", "stable.dll"];
  const AB = ["Demo.exe", "ntdll.dll", "KERNEL32.dll", "ExampleRender.dll", "bho.dll"];
  assert.deepEqual(diffModules(A, AB), { appeared: ["ExampleRender.dll", "bho.dll"], disappeared: ["stable.dll"] });

  let rec = { ...c, idle: { changes: [], gaps: [], truncated: false } };
  const watch = newWatch({
    watchId: "w1",
    featureId: "f1",
    name: "导出 PDF",
    round: 1,
    at: "2026-01-01T00:00:00Z",
    status: "active",
    startSample: 10,
    baseline: A,
  });
  rec = { ...rec, watches: [watch] };
  const step = (modules, samples, status = "running") => {
    const res = ingestSnapshot(rec, { status, samples, last: shot(modules) }, { at: "2026-01-01T00:00:0" + samples + "Z" });
    rec = { ...rec, watches: res.watches, idle: res.idle, dynamic: { ...rec.dynamic, status, samples, last: shot(modules) } };
    return res;
  };
  const r1 = step(AB, 11);
  assert.equal(r1.changed, true);
  let facts = rec.watches[0].changes;
  assert.equal(facts.length, 3);
  const appeared = facts.find((f) => f.module === "ExampleRender.dll" && f.direction === "appeared");
  assert.deepEqual(
    { ...appeared },
    { module: "ExampleRender.dll", direction: "appeared", firstSample: 10, lastSample: 11, count: 1, directImport: true },
  );
  assert.equal(facts.find((f) => f.module === "bho.dll").directImport, false);
  assert.equal(facts.find((f) => f.direction === "disappeared").module, "stable.dll");

  step(A, 12);
  facts = rec.watches[0].changes;
  assert.equal(facts.length, 6);
  const again = facts.find((f) => f.module === "stable.dll" && f.direction === "appeared");
  assert.equal(again.firstSample, 11);
  assert.equal(again.lastSample, 12);
  const gone = facts.find((f) => f.module === "ExampleRender.dll" && f.direction === "disappeared");
  assert.equal(gone.firstSample, 11);
  assert.equal(gone.lastSample, 12);
  assert.equal(gone.directImport, true);
  assert.equal(rec.calls, undefined, "观察事实不能改写调用记录");
  assert.equal(rec.features, undefined);

  // 视图：结论、基线已存在、筛选与静态同名导入
  const base = { ...c, watches: rec.watches, dynamic: rec.dynamic };
  const view = ruleView(base, rec.watches[0]);
  assert.equal(view.revision, 1);
  assert.equal(view.source, "内置比较");
  assert.equal(view.total, 6);
  assert.equal(view.matchedCount, 6);
  const stableRow = view.rows.find((r) => r.module === "stable.dll" && r.direction === "appeared");
  assert.equal(stableRow.baselineExisted, true);
  assert.equal(stableRow.conclusion, "同期变化，待验证");
  const goneRow = view.rows.find((r) => r.module === "ExampleRender.dll" && r.direction === "disappeared");
  assert.equal(goneRow.conclusion, "仅说明快照差异");
  assert.equal(goneRow.evidence, "W1");
  // 筛选词只做不区分大小写的普通子串高亮；未命中仍保留原始变化
  rec.watches[0].rules.push({
    revision: 2,
    source: "本地规则",
    steps: [{ op: "changes" }, { op: "select", contains: ["RENDER"] }],
    effectiveSample: 12,
    appliedAt: "2026-01-01T00:00:03Z",
    recomputeFrom: 10,
    recomputeTo: 12,
  });
  const filtered = ruleView(base, rec.watches[0]);
  assert.equal(filtered.total, 6);
  assert.equal(filtered.matchedCount, 2);
  assert.ok(filtered.rows.filter((r) => r.selected).every((r) => r.module === "ExampleRender.dll"));
  rec.watches[0].rules.push({
    revision: 3,
    source: "本地规则",
    steps: [{ op: "changes" }, { op: "select", contains: ["zzz-no-hit"] }],
    effectiveSample: 12,
    appliedAt: "2026-01-01T00:00:04Z",
  });
  const missed = ruleView(base, rec.watches[0]);
  assert.equal(missed.total, 6);
  assert.equal(missed.matchedCount, 0);
});

test("failed, truncated, exited and stopped observations produce explicit gaps or end reasons", () => {
  const sample = makeSample();
  const A = ["Demo.exe", "ntdll.dll", "KERNEL32.dll"];
  const make = () => {
    const c = makeCase(randomUUID(), sample, A);
    const watch = newWatch({
      watchId: "w1",
      featureId: "f1",
      name: "导出",
      round: 1,
      at: "t0",
      status: "active",
      startSample: 10,
      baseline: A,
    });
    return { ...c, watches: [watch] };
  };
  // 失败快照不能当作空列表：只记录缺口并结束为连接中断
  const failed = ingestSnapshot(make(), { status: "disconnected", samples: 10, last: shot(A) }, { at: "t1", failed: true });
  assert.equal(failed.endReason, "disconnected");
  assert.equal(failed.watches[0].status, "ended");
  assert.equal(failed.watches[0].endReason, "disconnected");
  assert.equal(failed.watches[0].endSample, 10);
  assert.equal(failed.watches[0].changes.length, 0);
  assert.equal(failed.watches[0].gaps.length, 1);

  const exited = ingestSnapshot(make(), { status: "exited", samples: 10, last: shot(A) }, { at: "t1" });
  assert.equal(exited.watches[0].endReason, "exited");
  assert.equal(exited.watches[0].gaps.length, 0);

  const stopped = ingestSnapshot(
    make(),
    { status: "detached", samples: 11, last: shot([...A, "ExampleRender.dll"]) },
    { at: "t1" },
  );
  assert.equal(stopped.watches[0].endReason, "stopped");
  assert.equal(stopped.watches[0].endSample, 11);
  assert.equal(stopped.watches[0].changes.length, 1);
  assert.equal(stopped.watches[0].changes[0].module, "ExampleRender.dll");

  // 达到 512 项上限：明示数据缺口，不产生大批误报
  const big = Array.from({ length: 512 }, (_, i) => "mod" + i + ".dll");
  const bigRec = make();
  bigRec.dynamic.last = shot(big);
  bigRec.watches[0].baseline = [...big];
  const changed = big.map((n, i) => (i === 0 ? "other0.dll" : n));
  const trunc = ingestSnapshot(bigRec, { status: "running", samples: 11, last: shot(changed) }, { at: "t1" });
  assert.equal(trunc.watches[0].truncated, true);
  assert.equal(trunc.watches[0].changes.length, 0);
  assert.equal(trunc.watches[0].gaps.length, 1);
  const cum = ingestSnapshot(
    make(),
    { status: "running", samples: 11, last: shot([...A, "ExampleRender.dll"]), modulesTruncated: true },
    { at: "t1" },
  );
  assert.equal(cum.watches[0].truncated, true);
  assert.equal(cum.watches[0].changes.length, 0);
});

test("pending targets wait for a valid snapshot; archived cases mark active watches as interrupted", () => {
  const sample = makeSample();
  const c = makeCase(randomUUID(), sample);
  const staticCase = { ...c, phase: "static", dynamic: undefined, observedAt: undefined };
  const flow = new Workflow(join(temp, "pending"));
  flow.current = staticCase;
  const queued = flow.queueWatch(c.id, "导出 PDF");
  assert.equal(queued.watch.status, "pending");
  assert.equal(queued.record.features.length, 1);
  assert.equal(queued.record.features[0].name, "导出 PDF");
  assert.equal(queued.record.features[0].featureId, queued.watch.featureId);
  // 普通追问不会改变或创建目标
  assert.equal(watchIntent("继续验证", flow.current), null);
  assert.equal(watchIntent("查看报告", flow.current), null);
  // 取得有效快照后才开始观察
  assert.equal(activatePending({ watches: flow.current.watches }, { samples: 2, last: null }, "t1").started.length, 0);
  const started = activatePending({ watches: flow.current.watches }, { samples: 2, last: shot(["Demo.exe", "ntdll.dll"]) }, "t1");
  assert.equal(started.started.length, 1);
  assert.equal(started.watches[0].status, "active");
  assert.equal(started.watches[0].startSample, 2);
  assert.deepEqual(started.watches[0].baseline, ["Demo.exe", "ntdll.dll"]);
  assert.deepEqual(started.watches[0].rules[0].steps, DEFAULT_RULE.steps);
  assert.equal(started.watches[0].rules[0].effectiveSample, 2);

  // 存档中断：读取 observing 状态的任务时，活动观察标记为“服务重启中断”，pending 保持不变
  const id = randomUUID();
  const dir = join(temp, "archive");
  mkdirSync(join(dir, id), { recursive: true });
  const active = newWatch({
    watchId: "w1",
    featureId: "f1",
    name: "导出",
    round: 1,
    at: "t0",
    status: "active",
    startSample: 5,
    baseline: ["A"],
  });
  const pending = newWatch({ watchId: "w2", featureId: "f2", name: "打印", round: 1, at: "t0", status: "pending" });
  const record = { ...makeCase(id, sample), phase: "observing", watches: [active, pending] };
  writeFileSync(join(dir, id, "case.json"), JSON.stringify(record));
  const restored = new Workflow(dir).read(id);
  assert.equal(restored.phase, "ended");
  assert.equal(restored.dynamic.status, "disconnected");
  assert.equal(restored.watches[0].status, "ended");
  assert.equal(restored.watches[0].endReason, "interrupted");
  assert.equal(restored.watches[0].endSample, 10);
  assert.equal(restored.watches[1].status, "pending");
});

test("watch lifecycle: baseline, revisions, retest rounds, target switch, complete and report", async () => {
  const sample = makeSample();
  const c = makeCase(randomUUID(), sample);
  const flow = new Workflow(join(temp, "flow"));
  flow.current = c;
  const A = ["Demo.exe", "ntdll.dll", "KERNEL32.dll"];
  const A2 = [...A, "ExampleRender.dll"];
  // 队列与测试顺序一一对应：每个会取样的操作消费一项
  attachObserver(flow, [
    A, // startWatch -> sample 11 基线
    A2, // refresh -> 12 ExampleRender 新出现
    A, // refresh -> 13 ExampleRender 不再出现
    A, // retest baseline -> 14
    A2, // refresh -> 15 第二轮 ExampleRender 新出现
    A, // startWatch(打印) 边界 -> 16 第二轮记录不再出现并封存
    A2, // refresh -> 17 打印轮次记录新出现
    A, // refresh -> 18 空闲期间不再出现
  ]);
  assert.deepEqual(watchIntent("我要分析导出 PDF 功能", c), { type: "start", name: "导出 PDF" });
  const r1 = await flow.startWatch(c.id, "导出 PDF");
  assert.equal(r1.created, true);
  assert.equal(r1.watch.status, "active");
  assert.equal(r1.watch.startSample, 11);
  assert.equal(r1.watch.round, 1);
  assert.equal(r1.watch.rules.length, 1);
  assert.equal(r1.watch.rules[0].source, "内置比较");
  assert.deepEqual(r1.watch.baseline, A);
  assert.equal(r1.record.features.length, 1);
  assert.equal(r1.record.features[0].source, "功能观察");
  // 同一目标重复开始不会新建轮次
  const same = await flow.startWatch(c.id, "导出 PDF");
  assert.equal(same.created, false);
  assert.equal(same.watch.watchId, r1.watch.watchId);

  await flow.refresh(c.id);
  await flow.refresh(c.id);
  let s = watchSummary(flow.current);
  assert.equal(s.active.changeCount, 2);
  assert.equal(s.active.validSamples, 3); // 11,12,13
  const applied = flow.applyWatchRule(c.id, {
    watchId: r1.watch.watchId,
    rule: { version: 1, steps: [{ op: "changes" }, { op: "select", contains: ["render"] }] },
    source: "本地规则",
    boundRevision: 1,
  });
  assert.equal(applied.ok, true);
  assert.equal(applied.revision.revision, 2);
  assert.equal(applied.revision.effectiveSample, 13);
  assert.equal(applied.revision.recomputeFrom, 11);
  assert.equal(applied.revision.recomputeTo, 13);
  assert.equal(applied.matched, 2);
  assert.equal(applied.total, 2);
  // 旧版本的迟到响应被丢弃
  const stale = flow.applyWatchRule(c.id, {
    watchId: r1.watch.watchId,
    rule: { version: 1, steps: [{ op: "changes" }] },
    source: "AI 规则",
    boundRevision: 1,
  });
  assert.equal(stale.ok, false);
  assert.match(stale.reason, /过期/);

  // 第二轮：归档本轮并以新基线开始，仍关联同一份功能文档
  const r2 = await flow.startWatch(c.id, "导出 PDF", "retest");
  assert.equal(r2.created, true);
  assert.equal(r2.watch.round, 2);
  assert.equal(r2.watch.featureId, r1.watch.featureId);
  assert.equal(r2.watch.startSample, 14);
  assert.equal(r2.ended.endReason, "restarted");
  assert.equal(r2.ended.endSample, 14);
  assert.equal(r2.watch.rules.length, 1, "新一轮从内置比较规则开始");
  assert.equal(r2.record.features.length, 1);
  await flow.refresh(c.id);

  // 切换目标：用一次采样划分前后两个时段
  const r3 = await flow.startWatch(c.id, "打印", "start");
  assert.equal(r3.watch.name, "打印");
  assert.equal(r3.watch.round, 1);
  assert.notEqual(r3.watch.featureId, r1.watch.featureId);
  assert.equal(r3.watch.startSample, 16);
  assert.equal(r3.ended.name, "导出 PDF");
  assert.equal(r3.ended.round, 2);
  assert.equal(r3.ended.endReason, "switched");
  assert.equal(r3.ended.endSample, 16);
  assert.equal(r3.record.features.length, 2);
  assert.equal(r3.record.calls, undefined);
  await flow.refresh(c.id);

  // “这项操作完成了”：结束当前时段，保留 Frida 会话
  assert.deepEqual(watchIntent("这项操作完成了", flow.current), { type: "complete" });
  const ended = flow.endWatch(c.id, "completed");
  assert.equal(ended.watch.endReason, "completed");
  assert.equal(ended.watch.endSample, 17);
  assert.equal(ended.record.phase, "observing");

  // 空闲期间仍保留会话快照
  await flow.refresh(c.id);
  const final = watchSummary(flow.current);
  assert.equal(final.active, null);
  assert.equal(final.rounds.length, 3);
  assert.equal(final.idle.changes.length, 1);
  assert.equal(final.idle.changes[0].module, "ExampleRender.dll");
  assert.equal(final.idle.changes[0].direction, "disappeared");
  assert.ok(final.repeat.repeated.some((e) => e.module === "ExampleRender.dll" && e.direction === "appeared" && e.rounds.join() === "1,2"));
  assert.ok(final.repeat.idle.some((e) => e.module === "ExampleRender.dll" && e.direction === "disappeared"));
  assert.equal(final.repeat.once.filter((e) => e.feature === "打印" && e.module === "ExampleRender.dll").length, 1);

  // 停止并生成报告：采集最后一份可用快照，封存所有时段，写出报告与功能文档
  const done = await flow.finish(c.id, true);
  assert.equal(done.phase, "complete");
  assert.equal(done.calls, undefined);
  assert.equal(flow.current.watches.every((w) => w.status === "ended"), true);
  assert.match(done.report, /## 持续功能观察/);
  assert.match(done.report, /功能观察 · 导出 PDF · 第 1 轮/);
  assert.match(done.report, /功能观察 · 导出 PDF · 第 2 轮/);
  assert.match(done.report, /重新测试归档/);
  assert.match(done.report, /切换目标/);
  assert.match(done.report, /操作完成/);
  assert.match(done.report, /同期变化，待验证/);
  assert.match(done.report, /仅说明快照差异/);
  assert.match(done.report, /重复性汇总/);
  assert.match(done.report, /空闲采样变化/);
  assert.match(done.report, /不能证明某函数已执行/);
  assert.doesNotMatch(done.report, /未录入调用记录[\s\S]*入参.*Sum/);
  assert.equal(readFileSync(join(flow.dir, c.id, "report.md"), "utf8"), done.report);
  const featuresMd = readFileSync(join(flow.dir, c.id, "features.md"), "utf8");
  assert.match(featuresMd, /功能文档 · 导出 PDF/);
  assert.match(featuresMd, /功能观察 · 导出 PDF · 第 1 轮/);
  assert.match(featuresMd, /\[W1\]/);
  assert.doesNotMatch(featuresMd, /## 持续功能观察/);
  // 结束后不能再开始观察
  await assert.rejects(flow.startWatch(c.id, "其他"), /正在运行时/);
});

test("archived tasks can queue a watch target without a resume step", () => {
  const sample = makeSample();
  const id = randomUUID();
  const base = makeCase(id, sample);
  const c = { ...base, phase: "complete", dynamic: { ...base.dynamic, status: "terminated" } };
  const dir = join(temp, "archived-queue");
  mkdirSync(join(dir, id), { recursive: true });
  writeFileSync(join(dir, id, "case.json"), JSON.stringify(c));
  const flow = new Workflow(dir);
  assert.equal(flow.current, undefined);
  const queued = flow.queueWatch(id, "导出 PDF");
  assert.equal(queued.watch.status, "pending");
  assert.equal(queued.record.phase, "complete");
  assert.equal(flow.current.id, id);
  assert.equal(JSON.parse(readFileSync(join(dir, id, "case.json"), "utf8")).watches[0].name, "导出 PDF");
});

test("auto assessment is bound to task, watch, revision and model; briefs exclude paths, PIDs, digests, manual docs and calls", async () => {
  const sample = makeSample();
  const c = makeCase(randomUUID(), sample);
  c.chat = [{ q: "秘密聊天内容", a: "回答", phase: "observing", source: "本地问答", time: 1 }];
  c.features = [
    {
      name: "导出 PDF",
      description: "local-doc-only",
      protectedFields: ["description"],
      prerequisites: "",
      steps: "",
      inputs: "",
      outputs: "",
      expected: "",
      actual: "",
      notes: "",
      updatedAt: "t0",
    },
  ];
  c.calls = [
    {
      feature: "导出 PDF",
      functionName: "SecretFunc",
      purpose: "",
      address: "0x1234",
      inputs: "2,3",
      outputs: "local-output-only",
      returnValue: "5",
      stack: "local-frame-only\nSecretFunc",
      observedAt: "",
      source: "对话记录",
      recordedAt: "t0",
    },
  ];
  const flow = new Workflow(join(temp, "assess"));
  flow.current = c;
  const A = ["Demo.exe", "ntdll.dll", "KERNEL32.dll"];
  attachObserver(flow, [A, [...A, "ExampleRender.dll"]]);
  const started = await flow.startWatch(c.id, "导出 PDF");
  await flow.refresh(c.id);
  const watch = flow.current.watches[0];
  assert.equal(watch.changes.length, 1);

  // 外发数据仅含目标、采样范围、必要变化与同名导入结果
  const brief = assessmentBrief(flow.current, watch);
  const text = JSON.stringify(brief);
  assert.match(text, /导出 PDF/);
  assert.match(text, /ExampleRender\.dll/);
  assert.ok(brief.importMatches.includes("ExampleRender.dll"));
  for (const secret of ["C:\\\\demo", "abc123", "4321", "local-doc-only", "local-frame-only", "local-output-only", "SecretFunc", "秘密聊天内容", "0x1234"])
    assert.equal(text.includes(secret), false, secret);
  assert.match(rulePrompt(flow.current, watch, "重点看打印相关的变化"), /导出 PDF/);
  assert.doesNotMatch(rulePrompt(flow.current, watch, "重点看打印相关的变化"), /C:\\\\demo|4321|abc123/);

  // 变化时自动研判：需显式开启，请求计数与过期响应校验
  flow.setAutoReview(c.id, true, "fixture-model", "custom:openai");
  assert.equal(flow.current.autoReview.enabled, true);
  assert.equal(flow.noteAssessmentRequest(c.id, "custom:openai"), true);
  assert.equal(flow.current.autoReview.requests, 1);
  const parsed = parseAssessment(
    '<tracepi-review>{"hypothesis":"ExampleRender.dll 的出现与导出操作时间相关，待验证。","evidenceRefs":["D1","D2","D9","W1"],"limitations":["仅时间相关，不能证明函数被调用"]}</tracepi-review>',
  );
  assert.ok(parsed);
  const binding = { watchId: started.watch.watchId, revision: 1, cutoffSample: 12, model: "fixture-model", modelKey: "custom:openai" };
  assert.equal(flow.applyAssessment(c.id, { ...binding, revision: 2 }, parsed), false, "规则版本已变化，丢弃");
  assert.equal(flow.applyAssessment(c.id, { ...binding, modelKey: "custom:anthropic" }, parsed), false, "模型已切换，丢弃");
  assert.equal(flow.applyAssessment(c.id, binding, parsed), true);
  const assessment = flow.current.watches[0].assessments[0];
  assert.deepEqual(assessment.evidenceRefs, ["D1", "D2", "W1"], "不存在的证据编号被本地忽略");
  assert.ok(assessment.limitations.some((l) => l.includes("D9")));
  assert.equal(flow.current.autoReview.lastAt, assessment.at);

  // 关闭或修改模型配置后取消自动研判
  flow.disableAutoReview();
  assert.equal(flow.current.autoReview.enabled, false);
  assert.match(flow.current.autoReview.lastError, /取消/);
  assert.equal(flow.applyAssessment(c.id, binding, parsed), false, "关闭后不再接受研判");
  assert.equal(parseAssessment("没有 JSON"), null);
});

test("conversation intents cover start, focus, retest and complete without hijacking ordinary questions", () => {
  const sample = makeSample();
  const base = { phase: "static", watches: [] };
  assert.deepEqual(watchIntent("我要分析导出 PDF 功能", base), { type: "start", name: "导出 PDF" });
  assert.deepEqual(watchIntent("现在分析打印功能", base), { type: "start", name: "打印" });
  for (const q of [
    "分析这个样本的直接依赖，重点看 USER32.dll。",
    "继续验证",
    "我操作了一下，最新的观测状态是什么？",
    "生成报告",
    "刚才说的是哪个模块？",
    "分析这个样本",
  ])
    assert.equal(watchIntent(q, base), null, q);
  assert.equal(instruction(base, "继续验证", true).action, "run");

  const c = makeCase("id1", sample);
  const active = newWatch({
    watchId: "w1",
    featureId: "f1",
    name: "导出 PDF",
    round: 1,
    at: "t0",
    status: "active",
    startSample: 2,
    baseline: ["Demo.exe"],
  });
  c.watches = [active];
  c.dynamic.samples = 4;
  assert.deepEqual(watchIntent("重点看打印相关的变化", c), { type: "focus", terms: ["打印"] });
  assert.deepEqual(watchIntent("只看 print 和 pdf", c), { type: "focus", terms: ["print", "pdf"] });
  assert.deepEqual(watchIntent("关注 USER32.dll 相关的变化", c), { type: "focus", terms: ["USER32.dll"] });
  assert.deepEqual(watchIntent("再测一次导出 PDF", c), { type: "retest", name: "导出 PDF" });
  assert.deepEqual(watchIntent("再测一次", c), { type: "retest", name: "导出 PDF" });
  assert.deepEqual(watchIntent("这项操作完成了", c), { type: "complete" });
  assert.deepEqual(watchIntent("操作完成了", c), { type: "complete" });
  for (const q of ["刚才提到的库实际加载了吗？", "关注这个模块，标记 sample-111", "查看报告", "下载报告", "查询当前观测状态"])
    assert.equal(watchIntent(q, c), null, q);

  // 本地模式也能回答当前目标与变化，并明确证据边界
  const reply = localReply(c, "现在观察的是什么功能？有什么变化？");
  assert.match(reply, /正在观察「导出 PDF」/);
  assert.match(reply, /待验证/);
  assert.match(reply, /不能证明函数被调用/);
  assert.match(localReply(c, "查看依赖摘要"), /USER32\.dll/);
});
