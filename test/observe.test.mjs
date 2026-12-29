import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { existsSync, mkdirSync, mkdtempSync, readFileSync } from "node:fs";
import { setTimeout as delay } from "node:timers/promises";
import { join } from "node:path";
import { root, demo } from "../.pi/extensions/reverse.ts";

mkdirSync(join(root, ".local"), { recursive: true });
const temp = mkdtempSync(join(root, ".local", "observe-"));
process.env.PI_CODING_AGENT_DIR = join(temp, "pi");
process.env.OPENAI_API_KEY = "offline-test";
const { start } = await import("../start.mjs");

async function mockModel(t, reply) {
  const calls = [];
  const server = createServer(async (req, res) => {
    let raw = "";
    for await (const b of req) raw += b;
    const body = JSON.parse(raw);
    calls.push(body);
    const text = reply(body);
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

test(
  "second stage over the HTTP API: pending target, background sampling, AI rules, invalid rule, retest, switch and report",
  { skip: !existsSync(demo) },
  async (t) => {
    const dir = join(temp, "api-watch");
    const instance = await start({ dir, sampleInterval: 40 });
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

    const { record } = await send("demo");
    const id = record.id;

    // 静态阶段先说出目标：标记为“等待启动”，不会启动程序
    const queued = await send("ask", { id, question: "我要分析导出 PDF 功能" });
    assert.match(queued.answer, /已记录观察目标「导出 PDF」，等待启动/);
    assert.equal(queued.action, "watch");
    assert.equal(queued.record.phase, "static");
    assert.equal(queued.record.watches.length, 1);
    assert.equal(queued.record.watches[0].status, "pending");
    assert.equal(queued.record.features[0].name, "导出 PDF");
    assert.equal(queued.record.features[0].source, "功能观察");

    // 手动确认启动后取得有效快照，等待中的目标才开始观察
    const observed = await send("observe", { id, sha: record.sample.sha, confirm: true });
    assert.equal(observed.record.phase, "observing", observed.record.error ?? "");
    const started = observed.record.watches[0];
    assert.equal(started.status, "active");
    assert.equal(started.startSample, observed.record.dynamic.samples);
    assert.equal(started.rules.length, 1);
    assert.equal(started.rules[0].source, "内置比较");
    assert.equal(started.round, 1);
    assert.match(observed.record.chat.at(-1).a, /已开始观察「导出 PDF」/);

    // 采样独立于页面：不调用 poll，后台循环仍持续推进采样编号；报告不会自动生成
    const before = flow.current.dynamic.samples;
    await delay(300);
    assert.ok(
      flow.current.dynamic.samples >= before + 2,
      `后台采样应继续推进：${before} → ${flow.current.dynamic.samples}`,
    );
    assert.equal(existsSync(join(dir, id, "report.md")), false);
    assert.equal(flow.current.report, undefined);

    // 配置模型，请求同一观察中的新版筛选规则
    let reply = () =>
      '好的\n<tracepi-rule>{"version":1,"steps":[{"op":"changes"},{"op":"select","contains":["user32"]},{"op":"imports"}]}</tracepi-rule>';
    const model = await mockModel(t, () => reply());
    const saved = await send("settings", { config: { kind: "openai", baseUrl: model.baseUrl, name: "fixture", key: "" } });
    const active = saved.active;
    assert.equal(active, "custom:openai");

    const focused = await send("ask", { id, model: active, question: "重点看 USER32 相关的变化" });
    assert.equal(focused.action, "watch");
    assert.match(focused.answer, /已在「导出 PDF」中更新新版筛选规则（第 2 版/);
    assert.match(focused.answer, /AI 规则 · openai\/fixture/);
    assert.match(focused.answer, /生效采样 #/);
    assert.match(focused.answer, /回算 #/);
    assert.equal(focused.chat.at(-1).source, "openai/fixture");
    assert.equal(focused.record.watches[0].rules.length, 2);
    assert.match(focused.record.watches[0].rules[1].source, /^AI 规则/);
    assert.equal(focused.record.watches[0].rules[1].recomputeFrom, started.startSample);
    // 规则请求只发送目标、采样范围、必要变化与同名导入结果，不含路径、摘要或 PID
    const asked = JSON.stringify(model.calls.at(-1));
    assert.equal(asked.includes(record.sample.path.replaceAll("\\", "\\\\")), false);
    assert.equal(asked.includes(record.sample.path), false);
    assert.equal(asked.includes(record.sample.sha), false);
    assert.equal(asked.includes(String(observed.record.dynamic.pid)), false);

    // 模型给出无效规则（正则/命令字符）：保留上一版并提示原因，采样继续
    reply = () => '规则：<tracepi-rule>{"version":1,"steps":[{"op":"changes"},{"op":"select","contains":[".*"]}]}</tracepi-rule>';
    const samplesBefore = flow.current.dynamic.samples;
    const rejected = await send("ask", { id, model: active, question: "只看 print 和 pdf" });
    assert.match(rejected.answer, /模型规则无效/);
    assert.match(rejected.answer, /已保留上一版规则（第 2 版）/);
    assert.equal(rejected.record.watches[0].rules.length, 2);
    assert.match(rejected.record.watches[0].rules[1].source, /^AI 规则/);
    assert.ok(rejected.record.watches[0].ruleError);
    assert.equal(rejected.phase, "observing");
    assert.ok(flow.current.dynamic.samples > samplesBefore, "规则失败不影响后台采样");

    // 再测一次：归档第 1 轮，以新基线开始第 2 轮，仍关联同一份功能文档
    reply = () => '<tracepi-rule>{"version":1,"steps":[{"op":"changes"},{"op":"imports"}]}</tracepi-rule>';
    const retested = await send("ask", { id, model: active, question: "再测一次导出 PDF" });
    assert.match(retested.answer, /已归档「导出 PDF」第 1 轮/);
    assert.match(retested.answer, /开始第 2 轮/);
    assert.match(retested.answer, /仍关联同一份功能文档/);
    assert.equal(retested.record.watches.length, 2);
    assert.equal(retested.record.watches[0].endReason, "restarted");
    assert.equal(retested.record.watches[0].endSample, retested.record.watches[1].startSample);
    assert.equal(retested.record.watches[1].round, 2);
    assert.equal(retested.record.watches[1].featureId, retested.record.watches[0].featureId);
    assert.equal(retested.record.watches[1].status, "active");
    assert.equal(retested.record.features.length, 1);
    assert.equal(retested.record.calls, undefined);

    // 切换目标：用一次采样划分前后两个时段，程序继续运行
    const switched = await send("ask", { id, question: "现在分析打印功能" });
    assert.match(switched.answer, /正在观察「打印」/);
    assert.equal(switched.record.phase, "observing");
    assert.equal(switched.record.watches.length, 3);
    assert.equal(switched.record.watches[1].endReason, "switched");
    assert.equal(switched.record.watches[1].endSample, switched.record.watches[2].startSample);
    assert.equal(switched.record.watches[2].status, "active");
    assert.equal(switched.record.watches[2].round, 1);
    assert.notEqual(switched.record.watches[2].featureId, retested.record.watches[0].featureId);
    assert.equal(switched.record.features.length, 2);
    assert.equal(switched.record.calls, undefined);

    // 变化时自动研判：需要模型才能开启；修改模型配置会取消，避免把数据发给另一服务
    await assert.rejects(send("auto-review", { id, enabled: true, model: "" }), /连接模型/);
    const enabled = await send("auto-review", { id, enabled: true, model: active });
    assert.equal(enabled.record.autoReview.enabled, true);
    assert.equal(enabled.record.autoReview.modelKey, active);
    await delay(120);
    assert.equal(enabled.record.phase, "observing", "开启研判不应影响观测流程");

    // “这项操作完成了”：结束当前功能时段，保留 Frida 会话
    const completed = await send("ask", { id, question: "这项操作完成了" });
    assert.match(completed.answer, /已结束「打印」第 1 轮的观察时段/);
    assert.match(completed.answer, /等待下一个功能/);
    assert.equal(completed.record.watches[2].endReason, "completed");
    assert.equal(flow.current.phase, "observing");

    await send("settings", { config: { kind: "openai", baseUrl: model.baseUrl, name: "fixture", key: "" } });
    assert.equal(flow.current.autoReview.enabled, false);
    assert.match(flow.current.autoReview.lastError, /取消/);

    // 手动停止并生成报告：封存观察、写出报告与功能文档，不产生调用记录
    const stopped = await send("finish", { id, confirm: true });
    assert.equal(stopped.record.phase, "complete");
    assert.equal(stopped.record.calls, undefined);
    assert.match(stopped.record.report, /## 持续功能观察/);
    assert.match(stopped.record.report, /功能观察 · 导出 PDF · 第 1 轮/);
    assert.match(stopped.record.report, /功能观察 · 导出 PDF · 第 2 轮/);
    assert.match(stopped.record.report, /功能观察 · 打印 · 第 1 轮/);
    assert.match(stopped.record.report, /不能证明某函数已执行/);
    assert.equal(
      readFileSync(join(dir, id, "report.md"), "utf8").includes("功能观察 · 打印 · 第 1 轮"),
      true,
    );
    const featuresMd = readFileSync(join(dir, id, "features.md"), "utf8");
    assert.match(featuresMd, /功能观察 · 导出 PDF · 第 2 轮/);
    assert.match(featuresMd, /功能观察 · 打印 · 第 1 轮/);
  },
);
