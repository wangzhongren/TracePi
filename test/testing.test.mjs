import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { connect } from "node:net";
import { randomUUID } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { root, Workflow } from "../.pi/extensions/reverse.ts";
import {
  testReadiness,
  testEvidenceIds,
  validateCandidates,
  parseCandidateAnswer,
  localCandidates,
  evaluateCandidates,
  runCheck,
  reviewFeatures,
  structuredRecord,
  testPagePayload,
  snapshotLabels,
} from "../testing.ts";
import { buildDll, runRunner, sameEngineResults, mergeDllResults, dllCandidates, findCompiler } from "../dllgen.ts";

mkdirSync(join(root, ".local"), { recursive: true });
const temp = mkdtempSync(join(root, ".local", "testing-"));
process.env.PI_CODING_AGENT_DIR = join(temp, "pi");
process.env.OPENAI_API_KEY = "offline-test";
const { start } = await import("../start.mjs");

const imports = [
  { name: "USER32.dll", count: 2, symbols: ["MessageBoxW", "GetSystemMetrics"] },
  { name: "ExampleRender.dll", count: 2, symbols: ["Render", "Draw"] },
  { name: "Missing.dll", count: 1, symbols: ["Nope"] },
];
function makeSample(extra = {}) {
  return {
    name: "Demo.exe",
    path: "C:\\demo\\Demo.exe",
    sha: "sha-1",
    bytes: 2048,
    arch: "x64",
    format: "PE32+",
    entry: 0x1000,
    image: 40960,
    subsystem: "Windows GUI",
    pefile: "test",
    importTotal: imports.length,
    importCount: 5,
    sections: [{ name: ".text", rva: 0x1000, size: 512, virtual: 512, flags: "R-X", entropy: 5.1 }],
    imports,
    ...extra,
  };
}
const shot = (modules, arch = "x64", image = 40960) => ({ arch, main: "Demo.exe", image, modules });
function makeCompleteCase(sample = makeSample()) {
  return {
    id: randomUUID(),
    created: new Date().toISOString(),
    example: false,
    phase: "complete",
    sample,
    observedAt: new Date().toISOString(),
    report: "占位",
    dynamic: {
      mode: "spawn",
      interactive: true,
      status: "terminated",
      samples: 5,
      sha: sample.sha,
      pid: 4321,
      frida: "17.32.3",
      elapsed: 20,
      first: shot(["Demo.exe", "ntdll.dll", "USER32.dll"]),
      last: shot(["Demo.exe", "ntdll.dll", "USER32.dll", "ExampleRender.dll"]),
      modulesSeen: ["Demo.exe", "ntdll.dll", "USER32.dll", "ExampleRender.dll"],
    },
    chat: [],
  };
}

// Complete a case through the real Workflow.finish path using a fake observation pipe.
async function saveCompleteCase(dir, caseObj) {
  const flow = new Workflow(dir);
  flow.current = { ...caseObj, phase: "observing" };
  const samples = caseObj.dynamic.samples;
  flow.observer = {
    async request(command) {
      return {
        ...flow.current.dynamic,
        status: command === "stop-close" ? "terminated" : "detached",
        samples,
        last: flow.current.dynamic.last,
      };
    },
    close() {},
  };
  const done = await flow.finish(caseObj.id, true);
  return { flow, done };
}

test("stage three gates: incomplete, failed, digest mismatch, missing D1 and damaged records never pass", () => {
  const complete = makeCompleteCase();
  assert.equal(testReadiness(complete).ok, true);
  assert.deepEqual(testEvidenceIds(complete), ["S1", "S2", "D1", "D2", "D3"]);

  const observing = { ...complete, phase: "observing" };
  assert.equal(testReadiness(observing).ok, false);
  assert.match(testReadiness(observing).reason, /尚未完成/);

  const failed = { ...complete, phase: "failed", dynamic: undefined, error: "样本已更改，请重新进行静态分析。" };
  const failedCheck = testReadiness(failed);
  assert.equal(failedCheck.ok, false);
  assert.match(failedCheck.reason, /样本已更改/);

  const mismatch = { ...complete, dynamic: { ...complete.dynamic, sha: "other" } };
  assert.equal(testReadiness(mismatch).ok, false);
  assert.match(testReadiness(mismatch).reason, /摘要不一致/);

  const noFirst = { ...complete, dynamic: { ...complete.dynamic, first: undefined } };
  assert.equal(testReadiness(noFirst).ok, false);
  assert.match(testReadiness(noFirst).reason, /D1/);

  assert.equal(testReadiness(null).ok, false);
  assert.equal(testReadiness({ ...complete, sample: { name: "x" } }).ok, false);
  assert.equal(testReadiness({ ...complete, dynamic: { ...complete.dynamic, last: null } }).ok, true);
  assert.deepEqual(testEvidenceIds({ ...complete, dynamic: { ...complete.dynamic, last: null } }), ["S1", "S2", "D1", "D3"]);
});

test("four fixed check kinds compute pass, diff and insufficient locally (mirrored by DLL)", () => {
  const c = makeCompleteCase();
  const run = (candidate, cc = c) => runCheck({ evidence: ["S1", "D1"], ...candidate }, cc);
  // architecture_match
  const arch = run({ kind: "architecture_match" });
  assert.equal(arch.status, "pass");
  assert.equal(arch.expected, "静态架构 x64");
  assert.equal(arch.actual, "运行架构 x64");
  assert.deepEqual(arch.evidence, ["S1", "D1"]);
  const archDiff = runCheck({ kind: "architecture_match", evidence: ["S1", "D1"] }, { ...c, sample: { ...c.sample, arch: "x86" } });
  assert.equal(archDiff.status, "diff");
  assert.equal(archDiff.expected, "静态架构 x86");
  // image_match
  const image = run({ kind: "image_match" });
  assert.equal(image.status, "pass");
  assert.equal(image.expected, "静态映像 40960 字节");
  const imageDiff = runCheck({ kind: "image_match", evidence: ["S1", "D1"] }, { ...c, sample: { ...c.sample, image: 40000 } });
  assert.equal(imageDiff.status, "diff");
  assert.equal(imageDiff.actual, "运行映像 40960 字节");
  assert.match(imageDiff.limitations, /仅为观察结果/);
  // module_presence: all imports
  const presence = run({ kind: "module_presence", evidence: ["S2", "D1", "D2"] });
  assert.equal(presence.status, "diff");
  assert.equal(presence.actual, "共 3 个导入库：恢复前命中 1 个，恢复后命中 2 个；未出现：Missing.dll");
  assert.deepEqual(presence.evidence, ["S2", "D1", "D2"]);
  // single module (case-insensitive canonical name)
  const single = run({ kind: "module_presence", evidence: ["S2"], module: "USER32.dll" });
  assert.equal(single.status, "pass");
  assert.equal(single.actual, "USER32.dll：恢复前出现，恢复后出现");
  assert.deepEqual(single.evidence, ["S2", "D1", "D2"]);
  const missing = run({ kind: "module_presence", evidence: ["S2"], module: "Missing.dll" });
  assert.equal(missing.status, "diff");
  assert.equal(missing.actual, "Missing.dll：恢复前未出现，恢复后未出现");
  // module_diff
  const diff = run({ kind: "module_diff", evidence: ["D1", "D2"] });
  assert.equal(diff.status, "diff");
  assert.equal(diff.actual, "仅恢复前出现：无；仅恢复后出现：ExampleRender.dll");
  const same = runCheck(
    { kind: "module_diff", evidence: ["D1", "D2"] },
    { ...c, dynamic: { ...c.dynamic, last: shot(["Demo.exe", "ntdll.dll", "USER32.dll"]) } },
  );
  assert.equal(same.status, "pass");
  assert.equal(same.actual, "两次快照的模块集合一致");

  // legacy tasks without mode use 第一次 / 第二次 labels
  const legacy = { ...c, dynamic: { ...c.dynamic, mode: undefined } };
  assert.deepEqual(snapshotLabels(legacy), { first: "第一次", second: "第二次" });
  const legacyDiff = runCheck({ kind: "module_diff", evidence: ["D1", "D2"] }, legacy);
  assert.equal(legacyDiff.actual, "仅第一次出现：无；仅第二次出现：ExampleRender.dll");

  // D2 missing: architecture and image still checkable; module_diff is insufficient, never an empty set
  const noD2 = { ...c, dynamic: { ...c.dynamic, last: null } };
  assert.equal(runCheck({ kind: "architecture_match", evidence: ["S1", "D1"] }, noD2).status, "pass");
  assert.equal(runCheck({ kind: "image_match", evidence: ["S1", "D1"] }, noD2).status, "pass");
  const noD2Diff = runCheck({ kind: "module_diff", evidence: ["D1"] }, noD2);
  assert.equal(noD2Diff.status, "insufficient");
  assert.match(noD2Diff.actual, /不把缺失当作空集合/);
  assert.deepEqual(noD2Diff.evidence, ["D1"]);
  const noD2Presence = runCheck({ kind: "module_presence", evidence: ["S2"], module: "USER32.dll" }, noD2);
  assert.equal(noD2Presence.status, "pass");
  assert.equal(noD2Presence.actual, "USER32.dll：恢复前出现；缺少恢复后");
  // missing fields are insufficient, not a failed claim
  const noArch = { ...c, dynamic: { ...c.dynamic, first: { arch: undefined, image: undefined, modules: [] } } };
  assert.equal(runCheck({ kind: "architecture_match", evidence: ["S1", "D1"] }, noArch).status, "insufficient");
  assert.equal(runCheck({ kind: "image_match", evidence: ["S1", "D1"] }, noArch).status, "insufficient");
});

test("candidates are restricted to predefined kinds and existing evidence; invalid suggestions stay separate", () => {
  const c = makeCompleteCase();
  const raw = [
    { title: "静态架构与运行架构一致", kind: "architecture_match", evidence: ["S1", "D1"] },
    { title: "编造证据", kind: "image_match", evidence: ["D9"] },
    { title: "直接标记通过", kind: "architecture_match", evidence: ["S1", "D1"], status: "pass" },
    { title: "命令字段", kind: "module_diff", evidence: ["D1"], command: "calc.exe" },
    { title: "外部地址字段", kind: "image_match", evidence: ["S1"], url: "https://evil.example/a" },
    { title: "未知类型", kind: "execute_shell", evidence: ["D1"] },
    { title: "检查模块", kind: "module_presence", evidence: ["S2", "D1"], module: "user32.dll" },
    { title: "非导入模块", kind: "module_presence", evidence: ["S2"], module: "ntdll.dll" },
    { title: "访问 https://evil.example", kind: "image_match", evidence: ["S1", "D1"] },
    { title: "路径 C:\\Windows\\system32", kind: "module_diff", evidence: ["D1"] },
    { title: "模块变化", kind: "module_diff", evidence: ["D1", "D2"] },
    { title: "", kind: "module_diff", evidence: ["D1"] },
    { title: "重复证据", kind: "module_diff", evidence: ["d1", "D1"] },
    "not an object",
  ];
  const { valid, invalid } = validateCandidates(raw, c, "AI 提案");
  assert.deepEqual(
    valid.map((v) => [v.id, v.kind, v.module]),
    [
      ["T1", "architecture_match", undefined],
      ["T2", "module_presence", "USER32.dll"],
      ["T3", "module_diff", undefined],
      ["T4", "module_diff", undefined],
    ],
  );
  assert.deepEqual(valid[3].evidence, ["D1"]);
  assert.equal(valid.every((v) => v.origin === "AI 提案"), true);
  assert.equal(invalid.length, raw.length - valid.length);
  const byTitle = (t) => invalid.find((i) => i.title === t);
  assert.match(byTitle("编造证据").reason, /不存在的证据编号/);
  assert.match(byTitle("直接标记通过").reason, /不允许的字段：status/);
  assert.match(byTitle("命令字段").reason, /不允许的字段：command/);
  assert.match(byTitle("外部地址字段").reason, /不允许的字段：url/);
  assert.match(byTitle("未知类型").reason, /未知的检查类型/);
  assert.match(byTitle("非导入模块").reason, /静态导入库/);
  assert.match(byTitle("访问 https://evil.example").reason, /外部地址|命令|代码/);
  assert.match(byTitle("路径 C:\\Windows\\system32").reason, /外部地址|命令|代码/);
  // invalid suggestions are listed separately; all valid cases keep their computed results
  const results = evaluateCandidates(valid, c);
  assert.equal(results.length, 4);
  assert.deepEqual(
    results.map((r) => r.status),
    ["pass", "pass", "diff", "diff"],
  );
  assert.equal(results[0].origin, "AI 提案");
  assert.equal(results[0].statusText, "通过");
  assert.equal(results[2].statusText, "有差异");

  const answer =
    '候选如下：\n<tracepi-tests>[{"title":"架构一致","kind":"architecture_match","evidence":["S1","D1"]},{"title":"坏证据","kind":"module_diff","evidence":["D7"]}]</tracepi-tests>';
  const parsed = parseCandidateAnswer(answer);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.list.length, 2);
  assert.equal(parseCandidateAnswer("没有内容").ok, false);
  assert.equal(parseCandidateAnswer("<tracepi-tests>{bad}</tracepi-tests>").ok, false);
  assert.equal(parseCandidateAnswer("```json\n[{\"title\":\"x\",\"kind\":\"module_diff\",\"evidence\":[\"D1\"]}]\n```").ok, true);
});

test("local review links feature docs with recorded calls and flags single observations", () => {
  const c = makeCompleteCase();
  c.features = [
    { name: "求和", expected: "5" },
    { name: "保存" },
  ];
  c.calls = [
    { feature: "求和", functionName: "Sum", inputs: "2,3", returnValue: "5", outputs: "", source: "对话日志" },
    { feature: "孤儿", functionName: "Ghost", inputs: "1", returnValue: "9", outputs: "", source: "手动记录" },
  ];
  const reviews = reviewFeatures(c);
  const sum = reviews.find((r) => r.feature === "求和");
  assert.equal(sum.status, "pass");
  assert.match(sum.note, /仅有 1 次观察/);
  const save = reviews.find((r) => r.feature === "保存");
  assert.equal(save.status, "insufficient");
  assert.match(save.note, /缺少调用记录/);
  const orphan = reviews.find((r) => r.feature === "孤儿");
  assert.equal(orphan.status, "insufficient");
  assert.match(orphan.note, /缺少功能文档/);
  c.calls.push({ feature: "求和", functionName: "Sum", inputs: "2,4", returnValue: "6", outputs: "", source: "对话日志" });
  const diff = reviewFeatures(c).find((r) => r.feature === "求和");
  assert.equal(diff.status, "diff");
  assert.match(diff.note, /存在差异/);
  assert.equal(diff.calls, 2);
});

test("structured record omits paths, digests and PIDs; local generation, re-test stability and report attach", async () => {
  const sample = makeSample();
  const c = makeCompleteCase(sample);
  c.chat = [{ q: "秘密聊天内容", a: "回答", phase: "observing", source: "本地问答", time: 1 }];
  const { flow, done } = await saveCompleteCase(join(temp, "local"), c);
  assert.equal(done.phase, "complete");
  const record = structuredRecord(done);
  const recordText = JSON.stringify(record);
  for (const secret of ["C:\\\\demo", "sha-1", "4321", "秘密聊天内容"]) assert.equal(recordText.includes(secret), false, secret);
  assert.match(recordText, /ExampleRender\.dll/);
  assert.equal(Object.keys(record).sort().join(), "arch,first,image,imports,last,mode");

  const generated = await flow.generateTests(done.id, { origin: "local" });
  const run = generated.run;
  assert.equal(run.generator, "本地默认");
  assert.equal(run.checker, "js");
  assert.equal(run.candidates.length, localCandidates(done).length);
  assert.equal(run.results.length, run.candidates.length);
  assert.equal(run.results.every((r) => r.origin === "本地默认"), true);
  assert.deepEqual(
    run.results.map((r) => r.kind),
    ["architecture_match", "image_match", "module_presence", "module_diff"],
  );
  assert.deepEqual(
    run.results.map((r) => r.status),
    ["pass", "pass", "diff", "diff"],
  );

  // 重新测试只读取同一份记录：判断一致，原始观测记录不变
  const before = JSON.stringify(flow.current.dynamic);
  const firstRun = flow.runTests(done.id);
  const secondRun = flow.runTests(done.id);
  assert.equal(JSON.stringify(flow.current.dynamic), before);
  const stable = (t) => t.results.map((r) => [r.id, r.status, r.expected, r.actual, r.limitations, r.evidence]);
  assert.deepEqual(stable(firstRun.run), stable(secondRun.run));
  assert.deepEqual(stable(firstRun.run), stable(run));

  // 报告附上每项测试的预期值、实际值、证据编号和限制
  const report = readFileSync(join(flow.dir, done.id, "report.md"), "utf8");
  assert.match(report, /## 测试用例与结果/);
  assert.match(report, /尚未生成|静态架构与运行架构一致/);
  assert.match(report, /静态架构 x64/);
  assert.match(report, /运行架构 x64/);
  assert.match(report, /\[S1\]\[D1\]/);
  assert.match(report, /仅比较架构字段/);
  assert.match(report, /本地核对器/);
  const stored = JSON.parse(readFileSync(join(flow.dir, done.id, "case.json"), "utf8"));
  assert.deepEqual(stored.dynamic, JSON.parse(before));
  assert.equal(stored.tests.results.length, 4);
});

test("re-observing a reported task recalculates existing tests and regenerates the report from the latest record", async () => {
  const c = makeCompleteCase(makeSample());
  const { flow, done } = await saveCompleteCase(join(temp, "reobserve"), c);
  const generated = await flow.generateTests(done.id, { origin: "local" });
  assert.deepEqual(
    generated.run.results.map((r) => r.status),
    ["pass", "pass", "diff", "diff"],
  );
  // 再次观测结束：新快照的映像大小不同、两次快照的模块集合变为一致
  const latest = {
    ...flow.current,
    phase: "ended",
    dynamic: {
      ...flow.current.dynamic,
      samples: flow.current.dynamic.samples + 3,
      status: "exited",
      first: shot(["Demo.exe", "ntdll.dll", "USER32.dll"], "x64", 131072),
      last: shot(["Demo.exe", "ntdll.dll", "USER32.dll"]),
    },
  };
  flow.current = latest;
  const again = await flow.finish(latest.id);
  assert.equal(again.phase, "complete");
  // 已有测试用例按最新记录自动重新核对：image_match 与 module_diff 的结果随之变化
  assert.deepEqual(
    again.tests.results.map((r) => r.status),
    ["pass", "diff", "diff", "pass"],
  );
  assert.match(again.tests.results[1].actual, /131072/);
  assert.match(again.report, /131072/);
  assert.match(again.report, /两次快照的模块集合一致/);
  assert.equal(readFileSync(join(flow.dir, c.id, "report.md"), "utf8"), again.report);
  const stored = JSON.parse(readFileSync(join(flow.dir, c.id, "case.json"), "utf8"));
  assert.deepEqual(
    stored.tests.results.map((r) => r.status),
    ["pass", "diff", "diff", "pass"],
  );
});

test("stale AI candidate responses are discarded when a newer request supersedes them", async () => {
  const { flow, done } = await saveCompleteCase(join(temp, "stale"), makeCompleteCase());
  const proposals = [{ title: "架构一致", kind: "architecture_match", evidence: ["S1", "D1"] }];
  let release;
  const slow = new Promise((res) => (release = res));
  const first = flow.generateTests(done.id, {
    origin: "AI",
    model: "fixture",
    ask: () => slow.then(() => "<tracepi-tests>" + JSON.stringify(proposals) + "</tracepi-tests>"),
  });
  const second = await flow.generateTests(done.id, { origin: "local" });
  assert.equal(second.run.generator, "本地默认");
  release();
  await assert.rejects(first, /丢弃过期的候选测试用例/);
  assert.equal(flow.current.tests.generator, "本地默认");
  await assert.rejects(flow.generateTests(done.id, { origin: "AI", model: "fixture" }), /先连接模型/);
});

test("managed DLL and independent runner reproduce the local results exactly", { skip: !findCompiler() }, async () => {
  const c = makeCompleteCase();
  const raw = [
    ...localCandidates(c),
    { title: "单模块 USER32", kind: "module_presence", evidence: ["S2", "D1", "D2"], module: "user32.dll" },
    { title: "缺失模块 Missing", kind: "module_presence", evidence: ["S2", "D1", "D2"], module: "Missing.dll" },
    { title: "全部模块存在情况", kind: "module_presence", evidence: ["S2", "D1", "D2"] },
    { title: "模块差异", kind: "module_diff", evidence: ["D1", "D2"] },
  ];
  const { valid } = validateCandidates(raw, c, "AI 提案");
  const js = evaluateCandidates(valid, c);
  const dir = join(temp, "dll");
  const built = buildDll(dir, structuredRecord(c), dllCandidates(valid));
  assert.equal(built.ok, true, built.error + " " + built.output);
  assert.equal(sameEngineResults(js, built.results), true, JSON.stringify({ js, dll: built.results }, null, 1));
  const merged = mergeDllResults(js, built.results);
  assert.deepEqual(
    merged.map((r) => [r.id, r.status, r.expected, r.actual, r.limitations, r.evidence]),
    js.map((r) => [r.id, r.status, r.expected, r.actual, r.limitations, r.evidence]),
  );
  for (const name of ["TracePiChecks.dll", "TracePiTestRunner.exe", "TracePiChecks.cs", "TracePiTestRunner.cs", "record.json", "cases.json"])
    assert.equal(existsSync(join(dir, name)), true, name);
  assert.equal(built.dllBytes > 0 && built.runnerBytes > 0, true);
  // Stored runner re-executes deterministically
  assert.equal(sameEngineResults(js, runRunner(dir)), true);

  // Legacy dataset (no mode, no D2): labels, missing D2 and long lists stay byte-identical across engines
  const c2 = {
    ...c,
    sample: {
      ...c.sample,
      image: 40000,
      imports: Array.from({ length: 24 }, (_, i) => ({ name: i === 0 ? "USER32.dll" : "Lib" + i + ".dll", count: 1, symbols: ["S"] })),
    },
    dynamic: {
      ...c.dynamic,
      mode: undefined,
      first: shot(["Demo.exe", "ntdll.dll", "USER32.dll"])
        ? { arch: "x64", image: 40000, main: "Demo.exe", modules: ["Demo.exe", "ntdll.dll", "USER32.dll"] }
        : null,
      last: null,
    },
  };
  const raw2 = [
    ...localCandidates(c2),
    { title: "单模块", kind: "module_presence", evidence: ["S2", "D1"], module: "user32.dll" },
    { title: "缺模块", kind: "module_presence", evidence: ["S2", "D1"], module: "Lib5.dll" },
  ];
  const v2 = validateCandidates(raw2, c2, "本地默认").valid;
  const js2 = evaluateCandidates(v2, c2);
  assert.equal(js2.find((r) => r.kind === "module_diff").status, "insufficient");
  writeFileSync(join(dir, "record.json"), JSON.stringify(structuredRecord(c2), null, 2));
  writeFileSync(join(dir, "cases.json"), JSON.stringify(dllCandidates(v2), null, 2));
  const dll2 = runRunner(dir);
  assert.equal(sameEngineResults(js2, dll2), true, JSON.stringify({ js2, dll2 }, null, 1));
});

function wsFirstMessage(origin, caseId, key, originHeader = origin) {
  return new Promise((resolve, reject) => {
    const url = new URL(origin);
    const wsKey = Buffer.from(randomUUID()).toString("base64");
    const socket = connect(Number(url.port), url.hostname);
    let buffer = Buffer.alloc(0);
    let upgraded = false;
    const timer = setTimeout(() => {
      socket.destroy();
      reject(Error("WS 超时"));
    }, 5000);
    socket.on("connect", () => {
      socket.write(
        "GET /ws/test?case=" +
          caseId +
          "&key=" +
          encodeURIComponent(key) +
          " HTTP/1.1\r\nHost: " +
          url.host +
          "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " +
          wsKey +
          "\r\nSec-WebSocket-Version: 13\r\nOrigin: " +
          originHeader +
          "\r\n\r\n",
      );
    });
    let ended = false;
    const done = (fn, value) => {
      if (ended) return;
      ended = true;
      clearTimeout(timer);
      socket.destroy();
      fn(value);
    };
    socket.on("data", (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      if (!upgraded) {
        const idx = buffer.indexOf("\r\n\r\n");
        if (idx < 0) return;
        const head = buffer.subarray(0, idx).toString("utf8");
        if (!/^HTTP\/1\.1 101/.test(head)) return done(reject, Error("WS 拒绝：" + head.split("\r\n")[0]));
        upgraded = true;
        buffer = buffer.subarray(idx + 4);
      }
      if (buffer.length < 2) return;
      const opcode = buffer[0] & 0x0f;
      let length = buffer[1] & 0x7f;
      let offset = 2;
      if (length === 126) {
        if (buffer.length < 4) return;
        length = buffer.readUInt16BE(2);
        offset = 4;
      } else if (length === 127) {
        if (buffer.length < 10) return;
        length = Number(buffer.readBigUInt64BE(2));
        offset = 10;
      }
      if (buffer.length < offset + length) return;
      const payload = buffer.subarray(offset, offset + length).toString("utf8");
      done(resolve, { opcode, message: JSON.parse(payload) });
    });
    socket.on("error", (err) => done(reject, err));
  });
}

async function mockModel(t, reply) {
  const calls = [];
  const server = createServer(async (req, res) => {
    let raw = "";
    for await (const b of req) raw += b;
    const body = JSON.parse(raw);
    calls.push(body);
    const text = typeof reply === "function" ? reply(body) : reply;
    res.writeHead(200, { "Content-Type": "text/event-stream" });
    for (const part of [
      { delta: { role: "assistant", content: text }, finish_reason: null },
      { delta: {}, finish_reason: "stop" },
    ])
      res.write(
        "data: " +
          JSON.stringify({
            id: "res1",
            object: "chat.completion.chunk",
            model: body.model,
            created: 1,
            choices: [{ index: 0, ...part }],
          }) +
          "\n\n",
      );
    res.end("data: [DONE]\n\n");
  });
  await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
  t.after(() => server.close());
  return { baseUrl: "http://127.0.0.1:" + server.address().port + "/v1", calls };
}

test("tests API and independent test page: AI proposals, re-test, report download, read-only stream and DLL", async (t) => {
  const dir = join(temp, "api");
  const sample = makeSample();
  const c = makeCompleteCase(sample);
  c.chat = [{ q: "秘密聊天内容", a: "回答", phase: "observing", source: "本地问答", time: 1 }];
  const { done } = await saveCompleteCase(dir, c);
  const id = done.id;
  const before = JSON.stringify(done.dynamic);

  // A second, incomplete task in the same folder must not leak into the test page.
  const otherId = randomUUID();
  mkdirSync(join(dir, otherId), { recursive: true });
  writeFileSync(join(dir, otherId, "case.json"), JSON.stringify({ ...makeCompleteCase(sample), id: otherId, phase: "static", dynamic: undefined, report: undefined }));

  const proposals = [
    { title: "静态架构与运行架构一致", kind: "architecture_match", evidence: ["S1", "D1"] },
    { title: "静态映像大小核对", kind: "image_match", evidence: ["S1", "D1"] },
    { title: "USER32.dll 是否出现", kind: "module_presence", evidence: ["S2", "D1", "D2"], module: "USER32.dll" },
    { title: "两次快照差异", kind: "module_diff", evidence: ["D1", "D2"] },
    { title: "引用了不存在的证据", kind: "module_diff", evidence: ["D9"] },
    { title: "模型想直接标记通过", kind: "architecture_match", evidence: ["S1", "D1"], status: "pass" },
  ];
  const model = await mockModel(t, "以下为候选测试用例：\n<tracepi-tests>" + JSON.stringify(proposals) + "</tracepi-tests>");

  const instance = await start({ dir, sampleInterval: 0 });
  const { origin, pi, server } = instance;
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

  // Gates through the API: incomplete or failed tasks refuse to generate
  await assert.rejects(send("tests-generate", { id: otherId, origin: "local" }), /尚未完成/);
  const failedId = randomUUID();
  mkdirSync(join(dir, failedId), { recursive: true });
  writeFileSync(join(dir, failedId, "case.json"), JSON.stringify({ ...makeCompleteCase(sample), id: failedId, phase: "failed", dynamic: undefined, error: "观测连接中断，进程状态未知", report: undefined }));
  await assert.rejects(send("tests-generate", { id: failedId, origin: "local" }), /观测连接中断/);

  const saved = await send("settings", { config: { kind: "openai", baseUrl: model.baseUrl, name: "fixture", key: "" } });
  const active = saved.active;
  assert.equal(active, "custom:openai");
  const generated = await send("tests-generate", { id, origin: "AI", model: active });
  const run = generated.record.tests;
  assert.equal(run.candidates.length, 4);
  assert.equal(run.invalid.length, 2, JSON.stringify(run.invalid));
  assert.match(run.invalid[0].reason, /不存在的证据编号/);
  assert.match(run.invalid[1].reason, /status/);
  assert.deepEqual(
    run.results.map((r) => [r.id, r.kind, r.status]),
    [
      ["T1", "architecture_match", "pass"],
      ["T2", "image_match", "pass"],
      ["T3", "module_presence", "pass"],
      ["T4", "module_diff", "diff"],
    ],
  );
  assert.match(run.generator, /AI 提案/);
  // 发给模型的内容不含路径、摘要、PID 或聊天原文，只含结构化观测数据
  const asked = JSON.stringify(model.calls[0]);
  for (const secret of ["C:\\\\demo", "sha-1", "4321", "秘密聊天内容"]) assert.equal(asked.includes(secret), false, secret);
  assert.match(asked, /ExampleRender\.dll/);
  assert.match(asked, /architecture_match/);

  // 相同记录重复测试：判断一致，原始观测记录不变
  const r1 = await send("tests-run", { id });
  const r2 = await send("tests-run", { id });
  const stable = (rec) => rec.tests.results.map((r) => [r.id, r.status, r.expected, r.actual, r.limitations, r.evidence]);
  assert.deepEqual(stable(r1.record), stable(r2.record));
  assert.deepEqual(stable(r2.record), stable(generated.record));
  assert.equal(JSON.stringify(r2.record.dynamic), before);
  assert.equal(JSON.stringify(JSON.parse(readFileSync(join(dir, id, "case.json"), "utf8")).dynamic), before);

  // 下载报告附上测试的实际值、预期值、证据编号和限制
  const download = await fetch(origin + "/report/" + id + ".md", { headers: { "sec-fetch-site": "same-origin" } });
  assert.equal(download.status, 200);
  const reportText = await download.text();
  assert.match(reportText, /## 测试用例与结果/);
  assert.match(reportText, /静态架构 x64/);
  assert.match(reportText, /运行架构 x64/);
  assert.match(reportText, /\[S2\]\[D1\]\[D2\]/);
  assert.match(reportText, /仅说明该模块在采样时刻/);
  assert.match(reportText, /无效建议/);
  assert.equal(reportText, readFileSync(join(dir, id, "report.md"), "utf8"));

  // 独立测试页：需要任务访问凭据，只包含该任务结果，不含路径 / PID / 摘要 / 密钥
  const page = await send("test-page", { id });
  assert.match(page.url, /\/test\/[a-f0-9-]{36}\?key=/);
  const pageHtml = await fetch(page.url);
  assert.equal(pageHtml.status, 200);
  assert.match(await pageHtml.text(), /独立测试页/);
  assert.equal((await fetch(origin + "/test/" + id + "?key=wrong")).status, 403);
  assert.equal((await fetch(origin + "/test-data/" + otherId + "?key=" + page.key)).status, 403);
  assert.equal((await fetch(origin + "/test-data/" + id + "?key=wrong")).status, 403);
  const dataResponse = await fetch(origin + "/test-data/" + id + "?key=" + page.key);
  assert.equal(dataResponse.status, 200);
  const data = await dataResponse.json();
  assert.equal(data.case.id, id);
  assert.equal(data.tests.total, 4);
  assert.equal(data.tests.invalid.length, 2);
  assert.deepEqual(
    data.tests.results.map((r) => r.status),
    ["pass", "pass", "pass", "diff"],
  );
  const dataText = JSON.stringify(data);
  for (const secret of ["C:\\\\demo", "sha-1", "4321", "秘密聊天内容", "offline-test"]) assert.equal(dataText.includes(secret), false, secret);
  assert.ok(data.modules.first.includes("USER32.dll"));
  assert.ok(data.modules.last.includes("ExampleRender.dll"));
  assert.deepEqual(testPagePayload(r2.record).case.name, "Demo.exe");
  assert.equal((await fetch(origin + "/testpage.js")).status, 200);

  // 只读结果流（WebSocket）：校验 Origin 与任务凭据，只推送该任务结果
  const live = await wsFirstMessage(origin, id, page.key);
  assert.equal(live.opcode, 1);
  assert.equal(live.message.type, "results");
  assert.equal(live.message.data.case.id, id);
  assert.equal(live.message.data.tests.total, 4);
  await assert.rejects(wsFirstMessage(origin, id, page.key, "https://evil.example"), /拒绝/);
  await assert.rejects(wsFirstMessage(origin, id, "wrong-key"), /拒绝/);
  await assert.rejects(wsFirstMessage(origin, otherId, page.key), /拒绝/);

  // DLL 生成：独立测试程序核对并与本地一致，重新测试改由 DLL 核对
  if (findCompiler()) {
    const built = await send("dll-build", { id });
    assert.equal(built.record.dll.ok, true);
    assert.equal(built.record.tests.checker, "dll");
    assert.equal(built.record.tests.consistentWithJs, true);
    assert.equal(existsSync(join(dir, id, "tests", "TracePiChecks.dll")), true);
    assert.equal(existsSync(join(dir, id, "tests", "TracePiTestRunner.exe")), true);
    const again = await send("tests-run", { id });
    assert.equal(again.record.tests.checker, "dll");
    assert.deepEqual(stable(again.record), stable(r2.record));
    const dllReport = readFileSync(join(dir, id, "report.md"), "utf8");
    assert.match(dllReport, /TracePiChecks\.dll/);
    // 测试页重新连接后能读到更新后的结果
    const live2 = await wsFirstMessage(origin, id, page.key);
    assert.equal(live2.message.data.tests.checker, "dll");
  }
});
