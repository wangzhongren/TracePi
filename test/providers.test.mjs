import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { join } from "node:path";
import { existsSync, mkdirSync, mkdtempSync, readFileSync } from "node:fs";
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

test("model requests automatically retry upstream 429 wrapped in 500 responses", async (t) => {
  let calls = 0;
  let failAlways = false;
  const gateway = createServer(async (req, res) => {
    let raw = "";
    for await (const b of req) raw += b;
    calls++;
    if (failAlways || calls <= 2) {
      res.writeHead(500, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ type: "error", error: { type: "api_error", message: "方舟请求失败，HTTP 429" } }));
      return;
    }
    const body = JSON.parse(raw);
    res.writeHead(200, { "Content-Type": "text/event-stream" });
    const send = (event) => res.write("event: " + event.type + "\ndata: " + JSON.stringify(event) + "\n\n");
    send({
      type: "message_start",
      message: { id: "msg_retry", type: "message", role: "assistant", model: body.model, content: [], stop_reason: null, usage: { input_tokens: 1, output_tokens: 0 } },
    });
    send({ type: "content_block_start", index: 0, content_block: { type: "thinking", thinking: "" } });
    send({ type: "content_block_delta", index: 0, delta: { type: "thinking_delta", thinking: "重试后思考" } });
    send({ type: "content_block_stop", index: 0 });
    send({ type: "content_block_start", index: 1, content_block: { type: "text", text: "" } });
    send({ type: "content_block_delta", index: 1, delta: { type: "text_delta", text: "重试后回答" } });
    send({ type: "content_block_stop", index: 1 });
    send({ type: "message_delta", delta: { stop_reason: "end_turn", stop_sequence: null }, usage: { output_tokens: 3 } });
    send({ type: "message_stop" });
    res.end();
  });
  await new Promise((ok) => gateway.listen(0, "127.0.0.1", ok));
  t.after(() => {
    gateway.closeAllConnections?.();
    gateway.close();
  });
  const baseUrl = "http://127.0.0.1:" + gateway.address().port + "/v1";
  const folder = join(dir, "retry");
  const instance = await start({ dir: folder });
  const { origin, pi, server } = instance;
  t.after(() => {
    server.close();
    pi.session.dispose();
  });
  const retry = pi.session.settingsManager.settings.retry;
  assert.equal(retry.enabled, true);
  retry.baseDelayMs = 10;
  retry.maxAgentDelayMs = 40;
  retry.maxRetries = 3;
  const html = await (await fetch(origin)).text();
  const token = html.match(/name="local" content="([^"]+)"/)[1];
  const headers = { "Content-Type": "application/json", Origin: origin, "X-TracePi": token };
  const post = async (op, fields = {}) => {
    const r = await fetch(origin + "/api", { method: "POST", headers, body: JSON.stringify({ op, ...fields }) });
    const result = await r.json();
    assert.ok(r.ok, result.error);
    return result;
  };
  const askStream = async (fields) => {
    const r = await fetch(origin + "/api", {
      method: "POST",
      headers,
      body: JSON.stringify({ op: "ask", stream: true, model: saved.active, ...fields }),
    });
    assert.ok(r.ok);
    const reader = r.body.getReader();
    const decoder = new TextDecoder();
    const events = [];
    let buffer = "";
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      let i;
      while ((i = buffer.indexOf("\n")) >= 0) {
        const line = buffer.slice(0, i).trim();
        buffer = buffer.slice(i + 1);
        if (line) events.push(JSON.parse(line));
      }
    }
    return events;
  };
  const { record } = await post("demo");
  const saved = await post("settings", { config: { kind: "anthropic", key: fake, name: "retry-model", baseUrl } });
  const events = await askStream({ id: record.id, question: "自动重试测试" });
  const retries = events.filter((e) => e.type === "retry" && e.active);
  assert.equal(retries.length, 2);
  assert.equal(retries[0].attempt, 1);
  assert.equal(retries[1].attempt, 2);
  assert.equal(retries[0].maxAttempts, 3);
  assert.equal(events.at(-1).type, "result");
  assert.equal(events.at(-1).result.answer, "重试后回答");
  assert.equal(events.at(-1).result.chat.at(-1).thinking, "重试后思考");
  assert.equal(calls, 3);
  // 超过重试次数后给出上游限流的明确提示，而不是笼统的 HTTP 500。
  failAlways = true;
  retry.maxRetries = 1;
  const before = calls;
  const failed = await askStream({ id: record.id, question: "持续限流测试" });
  assert.equal(failed.at(-1).type, "error");
  assert.match(failed.at(-1).error, /上游模型服务限流/);
  assert.equal(calls - before, 2);
});

test("pausing an in-flight chat reply keeps partial output and allows the next turn", async (t) => {
  const bodies = [];
  const gateway = createServer(async (req, res) => {
    let raw = "";
    for await (const b of req) raw += b;
    const body = JSON.parse(raw);
    bodies.push(body);
    const last = JSON.stringify(body.messages?.at(-1) ?? "");
    const hold = last.includes("请暂停");
    res.writeHead(200, { "Content-Type": "text/event-stream" });
    const send = (event) => res.write("event: " + event.type + "\ndata: " + JSON.stringify(event) + "\n\n");
    send({
      type: "message_start",
      message: {
        id: "msg_pause",
        type: "message",
        role: "assistant",
        model: body.model,
        content: [],
        stop_reason: null,
        usage: { input_tokens: 1, output_tokens: 0 },
      },
    });
    send({ type: "content_block_start", index: 0, content_block: { type: "thinking", thinking: "" } });
    send({ type: "content_block_delta", index: 0, delta: { type: "thinking_delta", thinking: "暂停前思考" } });
    send({ type: "content_block_stop", index: 0 });
    send({ type: "content_block_start", index: 1, content_block: { type: "text", text: "" } });
    send({ type: "content_block_delta", index: 1, delta: { type: "text_delta", text: "已生成的部分" } });
    if (hold) return; // 保持连接直到客户端中止本次模型请求
    send({ type: "content_block_delta", index: 1, delta: { type: "text_delta", text: "，随后完成" } });
    send({ type: "content_block_stop", index: 1 });
    send({ type: "message_delta", delta: { stop_reason: "end_turn", stop_sequence: null }, usage: { output_tokens: 3 } });
    send({ type: "message_stop" });
    res.end();
  });
  await new Promise((ok) => gateway.listen(0, "127.0.0.1", ok));
  t.after(() => {
    gateway.closeAllConnections?.();
    gateway.close();
  });
  const baseUrl = "http://127.0.0.1:" + gateway.address().port + "/v1";
  const folder = join(dir, "pause");
  const instance = await start({ dir: folder });
  const { origin, pi, server } = instance;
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
  const { record } = await post("demo");
  const saved = await post("settings", { config: { kind: "anthropic", key: fake, name: "pause-model", baseUrl } });
  assert.deepEqual(await post("ask-stop"), { stopped: false });
  const r = await fetch(origin + "/api", {
    method: "POST",
    headers,
    body: JSON.stringify({ op: "ask", stream: true, id: record.id, model: saved.active, question: "请暂停这段分析" }),
  });
  assert.equal(r.status, 200);
  const reader = r.body.getReader();
  const decoder = new TextDecoder();
  const events = [];
  let buffer = "";
  let stopPromise = null;
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    let i;
    while ((i = buffer.indexOf("\n")) >= 0) {
      const line = buffer.slice(0, i).trim();
      buffer = buffer.slice(i + 1);
      if (!line) continue;
      const event = JSON.parse(line);
      events.push(event);
      if (event.type === "text" && !stopPromise) stopPromise = post("ask-stop");
    }
  }
  assert.deepEqual(await stopPromise, { stopped: true });
  assert.equal(events.at(-1).type, "result");
  const paused = events.at(-1).result;
  assert.equal(paused.answer, "已生成的部分");
  assert.equal(paused.chat.at(-1).a, "已生成的部分");
  assert.equal(paused.chat.at(-1).thinking, "暂停前思考");
  assert.equal(paused.chat.at(-1).paused, true);
  assert.notEqual(paused.chat.at(-1).error, true);
  const restored = await post("state", { id: record.id });
  assert.equal(restored.record.chat.at(-1).paused, true);
  assert.equal(restored.record.chat.at(-1).a, "已生成的部分");
  // 暂停后会话仍可继续下一轮，且不会再次被当成暂停。
  const next = await post("ask", { id: record.id, model: saved.active, question: "再核对一次" });
  assert.equal(next.answer, "已生成的部分，随后完成");
  assert.equal(next.chat.at(-1).paused, undefined);
  assert.equal(bodies.length, 2);
});

test("chat asks stream tokens incrementally and remove the output token cap", async (t) => {
  const bodies = [];
  const gateway = createServer(async (req, res) => {
    let raw = "";
    for await (const b of req) raw += b;
    const body = JSON.parse(raw);
    bodies.push(body);
    if (body.model === "fail") {
      res.writeHead(401);
      res.end(JSON.stringify({ error: { message: fake } }));
      return;
    }
    res.writeHead(200, { "Content-Type": "text/event-stream" });
    const send = (event) => res.write("event: " + event.type + "\ndata: " + JSON.stringify(event) + "\n\n");
    send({
      type: "message_start",
      message: {
        id: "msg_stream",
        type: "message",
        role: "assistant",
        model: body.model,
        content: [],
        stop_reason: null,
        usage: { input_tokens: 1, output_tokens: 0 },
      },
    });
    send({ type: "content_block_start", index: 0, content_block: { type: "thinking", thinking: "" } });
    send({ type: "content_block_delta", index: 0, delta: { type: "thinking_delta", thinking: "先核对静态证据。" } });
    send({ type: "content_block_stop", index: 0 });
    send({ type: "content_block_start", index: 1, content_block: { type: "text", text: "" } });
    for (const part of ["第一段", "增量", "输出"]) {
      send({ type: "content_block_delta", index: 1, delta: { type: "text_delta", text: part } });
      await new Promise((ok) => setTimeout(ok, 40));
    }
    send({ type: "content_block_stop", index: 1 });
    send({ type: "message_delta", delta: { stop_reason: "end_turn", stop_sequence: null }, usage: { output_tokens: 3 } });
    send({ type: "message_stop" });
    res.end();
  });
  await new Promise((ok) => gateway.listen(0, "127.0.0.1", ok));
  t.after(() => gateway.close());
  const baseUrl = "http://127.0.0.1:" + gateway.address().port + "/v1";
  const folder = join(dir, "stream");
  const instance = await start({ dir: folder });
  const { origin, pi, server: app } = instance;
  t.after(() => {
    app.close();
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
  const { record } = await post("demo");
  const saved = await post("settings", {
    config: { kind: "anthropic", key: fake, name: "stream-model", baseUrl },
  });
  const askStream = async (fields) => {
    const r = await fetch(origin + "/api", {
      method: "POST",
      headers,
      body: JSON.stringify({ op: "ask", stream: true, id: record.id, model: saved.active, question: "流式输出测试", ...fields }),
    });
    assert.ok(r.ok);
    assert.match(r.headers.get("content-type"), /application\/x-ndjson/);
    const reader = r.body.getReader();
    const decoder = new TextDecoder();
    const events = [];
    let buffer = "";
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      let i;
      while ((i = buffer.indexOf("\n")) >= 0) {
        const line = buffer.slice(0, i).trim();
        buffer = buffer.slice(i + 1);
        if (line) events.push(JSON.parse(line));
      }
    }
    return events;
  };
  const events = await askStream();
  assert.deepEqual(
    events.filter((e) => e.type === "text").map((e) => e.delta),
    ["第一段", "增量", "输出"],
  );
  assert.equal(
    events
      .filter((e) => e.type === "thinking")
      .map((e) => e.delta)
      .join(""),
    "先核对静态证据。",
  );
  const final = events.at(-1);
  assert.equal(final.type, "result");
  assert.equal(final.result.answer, "第一段增量输出");
  assert.equal(final.result.chat.at(-1).a, "第一段增量输出");
  assert.equal(final.result.chat.at(-1).thinking, "先核对静态证据。");
  assert.ok(!JSON.stringify(events).includes(fake));
  // 请求中不再出现 4096 的输出上限，思考预算也不再被 4096 挤压。
  assert.ok(bodies.at(-1).max_tokens > 500000, "max_tokens=" + bodies.at(-1).max_tokens);
  assert.ok(bodies.at(-1).thinking.budget_tokens > 4096, JSON.stringify(bodies.at(-1).thinking));
  const restored = await post("state", { id: record.id });
  assert.equal(restored.record.chat.at(-1).a, "第一段增量输出");
  assert.equal(restored.record.chat.at(-1).thinking, "先核对静态证据。");
  const plain = await post("ask", { id: record.id, question: "非流式请求也保存思考内容", model: saved.active });
  assert.equal(plain.chat.at(-1).thinking, "先核对静态证据。");

  // 发送图片：请求里带 image 内容块，图片保存到任务目录并可经本地令牌读取。
  const png =
    "iVBORw0KGgoAAAANSUhEUgAAAAIAAAACCAIAAAD91JpzAAAAEUlEQVR4nGP4z/D/PwMYAgkAN9YH+VOs9EoAAAAASUVORK5CYII=";
  const withImage = await askStream({
    question: "这张图片里是什么？",
    images: [{ data: png, mimeType: "image/png", name: "dot.png" }],
  });
  const imageResult = withImage.at(-1);
  assert.equal(imageResult.type, "result");
  const savedTurn = imageResult.result.chat.at(-1);
  assert.equal(savedTurn.q, "这张图片里是什么？");
  assert.equal(savedTurn.images?.length, 1);
  assert.match(savedTurn.images[0].file, /^[a-f0-9-]{36}\.png$/);
  assert.equal(savedTurn.images[0].name, "dot.png");
  assert.equal(savedTurn.images[0].mime, "image/png");
  const sentBodies = JSON.stringify(bodies.at(-1).messages);
  assert.match(sentBodies, /"type":"image"/);
  assert.match(sentBodies, /"media_type":"image\/png"/);
  const imageRoute = "/image/" + record.id + "/" + savedTurn.images[0].file;
  const noToken = await fetch(origin + imageRoute);
  assert.equal(noToken.status, 403);
  const img = await fetch(origin + imageRoute + "?token=" + token);
  assert.equal(img.status, 200);
  assert.equal(img.headers.get("content-type"), "image/png");
  assert.equal(Buffer.from(await img.arrayBuffer()).length, Buffer.from(png, "base64").length);
  const afterImage = await post("state", { id: record.id });
  assert.equal(afterImage.record.chat.at(-1).images[0].file, savedTurn.images[0].file);
  // 仅发图片不写文字也可以；不支持的图片类型返回明确错误。
  const onlyImage = await askStream({ question: "", images: [{ data: png, mimeType: "image/jpeg", name: "a.jpg" }] });
  assert.equal(onlyImage.at(-1).type, "result");
  assert.equal(onlyImage.at(-1).result.chat.at(-1).q, "请查看图片");
  assert.match(onlyImage.at(-1).result.chat.at(-1).images[0].file, /\.jpg$/);
  const rejected = await askStream({ images: [{ data: png, mimeType: "image/svg+xml", name: "x.svg" }] });
  assert.equal(rejected.at(-1).type, "error");
  assert.match(rejected.at(-1).error, /仅支持/);

  await post("settings", { config: { kind: "anthropic", key: fake, name: "fail", baseUrl } });
  const errors = await askStream();
  assert.equal(errors.at(-1).type, "error");
  assert.match(errors.at(-1).error, /认证失败/);
  assert.ok(!JSON.stringify(errors).includes(fake));
});

test("Pi auto-compacts the native session context and persists the summary", async (t) => {
  const bodies = [];
  const normalReplies = ["第一轮回答" + "x".repeat(100000), "第二轮回答", "第四轮回答", "第三轮回答"];
  let normalCount = 0;
  const gateway = createServer(async (req, res) => {
    let raw = "";
    for await (const b of req) raw += b;
    const body = JSON.parse(raw);
    bodies.push(body);
    const serialized = JSON.stringify(body.messages ?? []);
    const summaryRequest = serialized.includes("# Conversation");
    const normalIndex = summaryRequest ? -1 : normalCount++;
    const text = summaryRequest ? "压缩摘要-COMPACT-OK" : normalReplies[normalIndex] ?? "后续回答";
    // 第一轮上报超大上下文占用以触发 Pi 的阈值自动压缩；其余请求保持正常占用。
    const inputTokens = !summaryRequest && normalIndex === 0 ? 150000 : 100;
    res.writeHead(200, { "Content-Type": "text/event-stream" });
    const send = (event) => res.write("event: " + event.type + "\ndata: " + JSON.stringify(event) + "\n\n");
    send({
      type: "message_start",
      message: {
        id: "msg_" + bodies.length,
        type: "message",
        role: "assistant",
        model: body.model,
        content: [],
        stop_reason: null,
        usage: { input_tokens: inputTokens, output_tokens: 0 },
      },
    });
    send({ type: "content_block_start", index: 0, content_block: { type: "text", text: "" } });
    send({ type: "content_block_delta", index: 0, delta: { type: "text_delta", text } });
    send({ type: "content_block_stop", index: 0 });
    send({ type: "message_delta", delta: { stop_reason: "end_turn", stop_sequence: null }, usage: { output_tokens: 1 } });
    send({ type: "message_stop" });
    res.end();
  });
  await new Promise((ok) => gateway.listen(0, "127.0.0.1", ok));
  t.after(() => gateway.close());
  const baseUrl = "http://127.0.0.1:" + gateway.address().port + "/v1";
  const folder = join(dir, "compact");
  const instance = await start({ dir: folder });
  let firstClosed = false;
  t.after(() => {
    if (!firstClosed) {
      instance.server.close();
      instance.pi.session.dispose();
    }
  });
  assert.equal(instance.pi.session.autoCompactionEnabled, true);
  const { origin, pi } = instance;
  const html = await (await fetch(origin)).text();
  const token = html.match(/name="local" content="([^"]+)"/)[1];
  const headers = { "Content-Type": "application/json", Origin: origin, "X-TracePi": token };
  const post = async (op, fields = {}) => {
    const r = await fetch(origin + "/api", { method: "POST", headers, body: JSON.stringify({ op, ...fields }) });
    const result = await r.json();
    assert.ok(r.ok, result.error);
    return result;
  };
  const { record } = await post("demo");
  const saved = await post("settings", { config: { kind: "anthropic", key: fake, name: "compact-model", baseUrl } });
  const first = await post("ask", { id: record.id, model: saved.active, question: "第一轮问题" });
  assert.match(first.answer, /^第一轮回答/);
  assert.ok(
    bodies.some((b) => JSON.stringify(b.messages).includes("# Conversation")),
    "阈值到达后应发起摘要请求",
  );
  const summaryBody = JSON.stringify(bodies.at(-1).messages);
  assert.doesNotMatch(summaryBody, /skill\.md/i, "摘要请求不应带本地技能文件路径");
  assert.doesNotMatch(summaryBody, /tracepi-notes/);
  await new Promise((ok) => setTimeout(ok, 20));
  const entries = pi.session.sessionManager.getEntries();
  assert.ok(entries.some((e) => e.type === "compaction" && e.summary.includes("压缩摘要-COMPACT-OK")));
  const sessionFile = join(folder, ".settings", "pi-sessions", record.id + "-analysis.jsonl");
  const savedSession = readFileSync(sessionFile, "utf8");
  assert.match(savedSession, /"type":"compaction"/);
  assert.match(savedSession, /压缩摘要-COMPACT-OK/);
  const second = await post("ask", { id: record.id, model: saved.active, question: "第二轮问题" });
  assert.equal(second.answer, "第二轮回答");
  const lastRequest = JSON.stringify(bodies.at(-1).messages);
  assert.match(lastRequest, /压缩摘要-COMPACT-OK/);
  assert.match(lastRequest, /第二轮问题/);
  assert.doesNotMatch(lastRequest, /第一轮问题/);
  // 重启工作台后从持久化的 Pi 会话文件恢复，压缩摘要仍然生效。
  firstClosed = true;
  instance.server.close();
  instance.pi.session.dispose();
  const restarted = await start({ dir: folder });
  t.after(() => {
    restarted.server.close();
    restarted.pi.session.dispose();
  });
  const html2 = await (await fetch(restarted.origin)).text();
  const token2 = html2.match(/name="local" content="([^"]+)"/)[1];
  const call = async (op, fields = {}) => {
    const r = await fetch(restarted.origin + "/api", {
      method: "POST",
      headers: { "Content-Type": "application/json", Origin: restarted.origin, "X-TracePi": token2 },
      body: JSON.stringify({ op, ...fields }),
    });
    const result = await r.json();
    assert.ok(r.ok, result.error);
    return result;
  };
  const fourth = await call("ask", { id: record.id, model: saved.active, question: "重启后问题" });
  assert.equal(fourth.answer, "第四轮回答");
  const restartedRequest = JSON.stringify(bodies.at(-1).messages);
  assert.match(restartedRequest, /压缩摘要-COMPACT-OK/);
  assert.match(restartedRequest, /重启后问题/);
  await call("clear", { id: record.id, assistant: "analysis" });
  assert.equal(existsSync(sessionFile), false);
  const third = await call("ask", { id: record.id, model: saved.active, question: "第三轮问题" });
  assert.equal(third.answer, "第三轮回答");
  assert.doesNotMatch(JSON.stringify(bodies.at(-1).messages), /压缩摘要-COMPACT-OK|第二轮问题|第一轮问题/);
  const cleared = await call("state", { id: record.id });
  assert.equal(cleared.record.chat.length, 1);
});
