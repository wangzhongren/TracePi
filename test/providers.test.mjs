import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { join } from "node:path";
import { mkdirSync, mkdtempSync, readFileSync } from "node:fs";
import { ModelSettings, endpoint } from "../models.mjs";
import { root, demo } from "../.pi/extensions/reverse.ts";
mkdirSync(join(root, ".local"), { recursive: true });
const dir = mkdtempSync(join(root, ".local", "providers-"));
process.env.PI_CODING_AGENT_DIR = join(dir, "pi");
const { start } = await import("../start.mjs");
const fake = "test-key-synthetic-only";

async function mock(t, reply) {
  const calls = [];
  const server = createServer(async (req, res) => {
    let raw = "";
    for await (const b of req) raw += b;
    const body = JSON.parse(raw);
    const kind = req.url.startsWith("/v1/messages") ? "anthropic" : "openai";
    calls.push({
      kind,
      body,
      path: req.url,
      auth: kind === "openai" ? req.headers.authorization : req.headers["x-api-key"],
    });
    if (body.model === "fail") {
      res.writeHead(401);
      res.end(JSON.stringify({ error: { message: fake } }));
      return;
    }
    if (body.model === "single") {
      res.writeHead(200, { "Content-Type": "application/json" });
      return res.end(
        JSON.stringify(
          kind === "openai"
            ? {
                id: "single",
                model: body.model,
                choices: [{ message: { role: "assistant", content: "OK" }, finish_reason: "stop" }],
              }
            : {
                id: "single",
                model: body.model,
                role: "assistant",
                type: "message",
                content: [{ type: "text", text: "OK" }],
                stop_reason: "end_turn",
                usage: { input_tokens: 1, output_tokens: 1 },
              },
        ),
      );
    }
    res.writeHead(200, { "Content-Type": "text/event-stream" });
    const text = reply?.(body) ?? "观测结果 [S1] [D1] " + kind;
    if (kind === "openai") {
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
    } else {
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
        { type: "content_block_delta", index: 0, delta: { type: "text_delta", text } },
        { type: "content_block_stop", index: 0 },
        {
          type: "message_delta",
          delta: { stop_reason: "end_turn", stop_sequence: null },
          usage: { output_tokens: 3 },
        },
        { type: "message_stop" },
      ])
        res.write("event: " + event.type + "\ndata: " + JSON.stringify(event) + "\n\n");
      res.end();
    }
  });
  await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
  t.after(() => server.close());
  return { baseUrl: "http://127.0.0.1:" + server.address().port + "/v1", calls };
}
test("normalize endpoints and reject embedded credentials", () => {
  assert.equal(
    endpoint("openai", "https://example.org/compat/v1/chat/completions/").target,
    "https://example.org/compat/v1/chat/completions",
  );
  assert.equal(
    endpoint("anthropic", "https://example.org/prefix/v1/messages").target,
    "https://example.org/prefix/v1/messages",
  );
  assert.throws(() => endpoint("openai", "https://example.org?key=demo"));
  assert.throws(() => endpoint("anthropic", "https://demo@example.org"));
});
test("compatible gateways returning non-streaming JSON work without a local API key", async (t) => {
  const { baseUrl, calls } = await mock(t);
  const settings = new ModelSettings(join(dir, "plain"));
  for (const kind of ["openai", "anthropic"]) {
    await settings.probe({ kind, name: "single", baseUrl });
    assert.equal(calls.at(-1).auth, undefined);
  }
});
test("DPAPI and connection probes use the expected endpoint and authentication", async (t) => {
  const { baseUrl, calls } = await mock(t);
  const settings = new ModelSettings(join(dir, "secure"));
  for (const kind of ["openai", "anthropic"]) {
    await settings.update({ kind, baseUrl, key: fake, name: "fixture" }, []);
    assert.ok(!JSON.stringify(settings.publicInfo()).includes(fake));
    assert.ok(!readFileSync(settings.path, "utf8").includes(fake));
    const next = new ModelSettings(join(dir, "secure"));
    await next.probe({ kind, baseUrl, name: "fixture" });
    const call = calls.at(-1);
    assert.equal(call.auth, kind === "openai" ? "Bearer " + fake : fake);
    assert.equal(call.path.split("?")[0], kind === "openai" ? "/v1/chat/completions" : "/v1/messages");
    assert.ok(!JSON.stringify(call.body).includes("TraceSample"));
    await assert.rejects(next.resolve({ kind, baseUrl: baseUrl + "/other", name: "fixture" }), /地址已更改/);
  }
  await assert.rejects(settings.probe({ kind: "openai", baseUrl, key: fake, name: "fail" }), /认证失败/);
});

async function client(t, folder) {
  const instance = await start({ dir: folder });
  const { origin, pi, server } = instance;
  const html = await (await fetch(origin)).text();
  const token = html.match(/name="local" content="([^"]+)"/)[1];
  const headers = { "Content-Type": "application/json", Origin: origin, "X-TracePi": token };
  const stop = () => {
    server.close();
    pi.session.dispose();
  };
  t.after(stop);
  return async (op, fields = {}) => {
    const r = await fetch(origin + "/api", {
      method: "POST",
      headers,
      body: JSON.stringify({ op, ...fields }),
    });
    const result = await r.json();
    assert.ok(r.ok, result.error);
    assert.ok(!JSON.stringify(result).includes(fake));
    return result;
  };
}

test("custom providers run through Pi, preserve conversations across cases, restarts and Frida", async (t) => {
  const { baseUrl, calls } = await mock(t);
  const folder = join(dir, "tasks");
  const launch = () => client(t, folder);
  const send = await launch();
  const { record } = await send("demo"),
    id = record.id;
  const config = { kind: "openai", key: fake, name: "custom/model-a", baseUrl };
  const save = await send("settings", { config });
  assert.equal(save.active, "custom:openai");
  const ask = (question, caseId = id) => send("ask", { id: caseId, model: save.active, question });
  const response = await ask("关注这个模块，标记 sample-111");
  assert.match(response.answer, /openai/);
  assert.equal(calls.at(-1).auth, "Bearer " + fake);
  assert.equal(calls.at(-1).body.model, "custom/model-a");
  assert.equal(JSON.stringify(calls.at(-1).body.messages).includes("<cwd>"), false);
  assert.equal((await ask("继续验证")).action, "run");
  assert.equal((await send("state")).record.phase, "static");
  const next = await send("observe", { id, sha: record.sample.sha, confirm: true });
  assert.equal(next.record.phase, "observing", next.record.error);
  assert.match(next.record.chat.at(-1).a, /Frida 已启动/);
  await ask("我操作了一下，最新的观测状态是什么？");
  const during = JSON.stringify(calls.at(-1).body.messages);
  assert.match(during, /observing/);
  assert.match(during, /观测中/);
  assert.match(during, /sample-111/);
  assert.equal((await ask("生成报告")).action, "dynamic");
  assert.equal((await send("state")).record.report, undefined);
  const stopped = await send("finish", { id, confirm: true, closeTarget: true });
  assert.equal(stopped.record.phase, "complete");
  await ask("刚才说的是哪个模块？");
  const messages = calls.at(-1).body.messages;
  assert.ok(messages.some((m) => m.role === "assistant" && JSON.stringify(m).includes("观测结果")));
  assert.match(JSON.stringify(messages), /sample-111/);
  assert.match(JSON.stringify(messages), /complete/);
  const other = await send("demo");
  await ask("sample-222", other.record.id);
  assert.doesNotMatch(JSON.stringify(calls.at(-1).body.messages), /sample-111/);
  const again = await launch();
  assert.equal((await again("state")).record, undefined);
  assert.equal((await again("state", { id })).record.chat.length, 7);
  await again("settings", { config: { ...config, kind: "anthropic", name: "fixture" } });
  await again("ask", { id, model: "custom:anthropic", question: "再核对一次" });
  assert.equal(calls.at(-1).auth, fake);
  assert.match(JSON.stringify(calls.at(-1).body.messages), /sample-111/);
  assert.doesNotMatch(JSON.stringify(calls.at(-1).body.messages), /sample-222/);
  assert.equal((await again("ask", { id, question: "下载报告" })).action, "export");
  await again("clear", { id });
  assert.equal((await again("state", { id })).record.chat.length, 0);
  const removed = await again("settings", { config: { remove: "anthropic" } });
  assert.equal(removed.active, "");
  assert.ok(!removed.profiles.anthropic);
});

test("Pi automatically maintains one feature and its calls during observation across both providers", async (t) => {
  const folder = join(dir, "auto-record");
  const send = await client(t, folder);
  const { record } = await send("demo");
  const id = record.id;
  const first = "我选中两项后点击了合计，弹窗显示 5";
  const second = "自有调试日志显示 Sum(2,3) 返回 5";
  let note;
  const { baseUrl, calls } = await mock(
    t,
    () => "分析完成。\n<tracepi-notes>" + JSON.stringify([note]) + "</tracepi-notes>",
  );
  const configure = async (kind) =>
    (await send("settings", { config: { kind, name: "fixture", baseUrl } })).active;
  const openai = await configure("openai");
  await send("observe", { id, sha: record.sample.sha, confirm: true });
  note = {
    name: "合计",
    evidence: first,
    steps: "点击了合计",
    description: "计算选中项的总和",
    actual: "弹窗显示 5",
  };
  const a = await send("ask", { id, question: first, model: openai });
  assert.equal(a.answer, "分析完成。");
  assert.equal(a.features[0].source, "AI 整理");
  assert.equal(a.features[0].steps, "点击了合计");
  assert.deepEqual(a.calls, []);
  assert.equal(a.chat.at(-1).recording.docs, 1);
  assert.match(JSON.stringify(calls.at(-1).body.messages), /tracepi-notes/);
  await send("feature", { id, doc: { ...a.features[0], description: "private-manual-correction" } });
  const anthropic = await configure("anthropic");
  note = {
    name: "合计",
    evidence: second,
    description: "模型改写",
    actual: "返回 5",
    calls: [{ quote: "Sum(2,3) 返回 5", purpose: "计算合计" }],
  };
  const b = await send("ask", { id, question: second, model: anthropic });
  assert.equal(b.features.length, 1);
  assert.equal(b.features[0].description, "private-manual-correction");
  assert.equal(b.features[0].actual, "弹窗显示 5\n返回 5");
  assert.equal(b.calls.length, 1);
  assert.equal(b.calls[0].functionName, "Sum");
  assert.equal(b.calls[0].source, "对话日志");
  assert.match(b.calls[0].purpose, /计算合计/);
  assert.equal(b.chat.at(-1).recording.added, 1);
  assert.doesNotMatch(JSON.stringify(b.chat), /tracepi-notes/);
  assert.doesNotMatch(JSON.stringify(calls.at(-1).body), /private-manual-correction|计算选中项的总和/);
  assert.equal(calls.length, 2);
  const md = readFileSync(join(folder, id, "features.md"), "utf8");
  assert.match(md, /关联调用　#1/);
  assert.match(md, /AI 整理/);
  const stopped = await send("finish", { id, confirm: true, closeTarget: true });
  assert.match(stopped.record.report, /功能文档 · 合计/);
  assert.match(stopped.record.report, /对话日志/);
  assert.match(stopped.record.report, /private-manual-correction/);
  assert.doesNotMatch(stopped.record.report, /tracepi-notes/);
  await send("clear", { id });
  const again = await client(t, folder);
  const restored = (await again("state", { id })).record;
  assert.deepEqual(restored.features, b.features);
  assert.deepEqual(restored.calls, b.calls);
  assert.deepEqual(restored.chat, []);
});
