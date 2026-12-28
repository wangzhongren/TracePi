import { test } from "node:test";
import assert from "node:assert/strict";
import { recordingPrompt, recordTurn } from "../recorder.mjs";
import { records } from "../ui/records.js";

const stage = { phase: "observing", dynamic: { interactive: true }, chat: [] };
const reply = (notes) => "回答正文\n<tracepi-notes>" + JSON.stringify(notes) + "</tracepi-notes>";
test("legacy manual fields stay protected over multiple automatic updates", () => {
  const initial = { ...stage, features: [{ name: "合计", description: "原有说明" }] };
  const one = ask(initial, "点击合计", [
    { name: "合计", evidence: "点击合计", steps: "点击合计", description: "合计金额" },
  ]);
  const two = ask(one, "显示 0", [
    { name: "合计", evidence: "显示 0", actual: "显示 0", description: "统计数量" },
  ]);
  assert.equal(two.features[0].description, "原有说明");
  assert.equal(two.features[0].steps, "点击合计");
  assert.equal(two.features[0].actual, "显示 0");
});
function ask(c, q, notes) {
  const turn = recordTurn(c, q, notes ? reply(notes) : "本地问答", !!notes, Date.now());
  return { ...c, ...turn.patch, chat: [...c.chat, { q, a: turn.answer, recording: turn.recording }] };
}

test("recording is gated to stage two and can continue after the program exits", () => {
  for (const c of [
    { phase: "static" },
    { ...stage, phase: "complete", report: "done" },
    { ...stage, phase: "failed" },
    { ...stage, dynamic: {} },
  ]) {
    assert.equal(recordingPrompt(c), "");
    assert.equal(recordTurn(c, "我点击了下载", "回答", false, 1).patch, undefined);
  }
  const c = ask({ ...stage, phase: "ended" }, "我点击了下载，界面提示完成");
  assert.equal(c.features[0].name, "下载");
  assert.match(c.features[0].actual, /完成/);
  assert.match(records(c, false), /1 项待验证/);
  assert.equal(c.calls.length, 0);
  assert.equal(c.report, undefined);
});

test("module status, hypothetical calls, invalid quotes and fabricated values are not call evidence", () => {
  const c = ask(stage, "我点击了导出", [
    {
      name: "导出",
      steps: "点击了导出",
      evidence: "点击了导出",
      actual: "成功",
      calls: [{ functionName: "Invented", quote: "Invented(5) 返回 42", address: "0x123" }],
    },
  ]);
  assert.equal(c.features[0].actual, "");
  assert.equal(c.calls.length, 0);
  assert.match(records(c, true), /1 项待验证/);
  for (const q of [
    "加载了 abc.dll",
    "如果日志显示 Sum(2,3) 返回 5 呢？",
    "日志中未见 Sum(2,3) 返回 5",
    "日志里有 Sum(2,3) 返回 5 吗？",
  ]) {
    const next = ask(c, q, [{ evidence: "没有出现在问题里的引文", name: "无关功能" }]);
    assert.deepEqual(next.calls, []);
    assert.deepEqual(next.features, c.features);
  }
});

test("a truncated model appendix stays hidden, local fallback extracts confirmed actions only", () => {
  const t = recordTurn(stage, "我点击了「预览」，窗口显示成功", "可见文字\n<tracepi-notes>[{", true, 2);
  assert.equal(t.answer, "可见文字");
  assert.equal(t.patch.features[0].name, "预览");
  assert.equal(t.patch.features[0].source, "本地整理");
  assert.equal(recordTurn(stage, "刚才加载了哪些模块？", reply([]), true, 2).patch, undefined);
});

test("repeat observations enrich the same call, preserving distinct outcomes and source fields", () => {
  const first = ask(stage, "我点击了「计算合计」，显示 5");
  const line = "调试日志显示 Sum(2,3) 返回 5";
  const a = ask(first, line);
  const b = ask(a, line);
  assert.equal(b.calls.length, 1);
  assert.equal(b.chat.at(-1).recording, undefined);
  assert.doesNotMatch(records(b, false), /1 项待验证/);
  const more = ask(b, line + "，出参=ok，地址=0x100，调用栈=Main > Sum");
  assert.equal(more.calls.length, 1);
  assert.equal(more.chat.at(-1).recording.updated, 1);
  assert.equal(more.calls[0].stack, "Main > Sum");
  assert.equal(more.calls[0].outputs, "ok");
  assert.equal(more.calls[0].address, "0x100");
  assert.equal(more.calls[0].feature, "计算合计");
  const different = ask(more, "调试日志：\nSum(2,3) 返回 0\nSum(1,3) -> 4");
  assert.equal(different.calls.length, 3);
  assert.equal(different.calls[1].returnValue, "0");
  assert.equal(different.calls[2].returnValue, "4");
  assert.equal(different.features.length, 1);
  assert.equal(a.calls[0].stack, "");
});

test("AI groups separate events in the same turn, strips untrusted markup and respects limits", () => {
  const q = "日志：Save(1) 返回 0。日志：Sum(2,3) 返回 5";
  const notes = [
    { name: "合计", evidence: "Sum(2,3) 返回 5", calls: [{ quote: "Sum(2,3) 返回 5", purpose: "求和" }] },
    { name: "<保存>", evidence: "Save(1) 返回 0", calls: [{ quote: "Save(1) 返回 0", purpose: "保存内容" }] },
  ];
  const c = ask(stage, q, notes);
  assert.deepEqual(
    c.calls.map((r) => r.feature),
    ["<保存>", "合计"],
  );
  assert.match(c.calls[0].purpose, /保存内容/);
  assert.doesNotMatch(records(c, true), /<保存>/);
  assert.match(records(c, true), /&lt;保存&gt;/);
  const full = ask(
    {
      ...stage,
      features: Array(100).fill({ name: "other" }),
      calls: Array(500).fill({ source: "手动记录" }),
    },
    q,
    notes,
  );
  assert.equal(full.features.length, 100);
  assert.equal(full.calls.length, 500);
  assert.equal(full.chat.at(-1).recording.limit, true);
});
