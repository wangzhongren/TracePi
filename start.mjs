import { createServer } from "node:http";
import { readFileSync, existsSync } from "node:fs";
import { join, resolve } from "node:path";
import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { pathToFileURL } from "node:url";
import {
  createAgentSession,
  DefaultResourceLoader,
  SessionManager,
  SettingsManager,
  getAgentDir,
} from "@earendil-works/pi-coding-agent";
import {
  root,
  demo,
  Workflow,
  register,
  worker,
  compare,
  featureMarkdown,
} from "./.pi/extensions/reverse.ts";
import { ModelSettings } from "./models.mjs";
import { recordTurn } from "./recorder.mjs";
import { dialogue, promptFor, instruction, localReply, nextStep } from "./conversation.mjs";

export async function createPi(flow, settings = new ModelSettings(join(root, ".local"))) {
  let selected, suggestion;
  let prior = [];
  const settingsManager = SettingsManager.inMemory({
    retry: { enabled: false },
    compaction: { enabled: false },
  });
  const loader = new DefaultResourceLoader({
    cwd: root,
    agentDir: getAgentDir(),
    settingsManager,
    noExtensions: true,
    noSkills: true,
    noContextFiles: true,
    noThemes: true,
    noPromptTemplates: true,
    disabledBuiltinExtensions: ["mcp", "codemode"],
    additionalSkillPaths: [join(root, ".pi", "skills", "reverse")],
    extensionFactories: [
      (pi) => {
        register(
          pi,
          flow,
          () => selected,
          (action) => {
            suggestion = action;
          },
        );
        pi.on("context", ({ messages }) => {
          // The SDK adds a local filesystem path when expanding a skill.
          // Send the skill instructions without workspace details.
          for (const message of messages) {
            if (message.role !== "user" || !Array.isArray(message.content)) continue;
            for (const part of message.content)
              if (part.type === "text")
                part.text = part.text.replace(
                  /^<skill name="reverse" location="[^"]+">\nReferences are relative to [^\n]+\n/,
                  '<skill name="reverse">\n',
                );
          }
          // Pi also rebuilds the transcript from SessionManager. Only the current
          // user turn and its tool results belong after the explicit case history.
          const current = messages.findLastIndex((m) => m.role === "user");
          return { messages: [...prior, ...(current < 0 ? [] : messages.slice(current))] };
        });
        pi.on("context_with_system", ({ messages }) => {
          const clean = (s) => s.replace(/<cwd>[\s\S]*?<\/cwd>/g, "");
          for (const m of messages)
            if (m.role === "system") {
              if (typeof m.content === "string") m.content = clean(m.content);
              else for (const part of m.content) part.text = clean(part.text);
              for (const [name, value] of Object.entries(m.sections ?? {}))
                if (value) m.sections[name] = clean(value);
            }
          return { messages };
        });
      },
    ],
    systemPrompt:
      "你是 TracePi 的 Windows 程序分析助手。仅根据当前任务的只读证据回答。使用中文纯文本，简明解释结论及其限制。",
  });
  await loader.reload();
  if (!loader.getSkills().skills.some((s) => s.name === "reverse")) throw Error("reverse Skill 加载失败");
  const { session, extensionsResult } = await createAgentSession({
    cwd: root,
    settingsManager,
    resourceLoader: loader,
    sessionManager: SessionManager.inMemory(),
    tools: ["reverse_evidence"],
    thinkingLevel: "low",
  });
  if (extensionsResult.errors.length) throw Error(extensionsResult.errors[0].error);
  await session.bindExtensions({});
  if (session.getActiveToolNames().join() !== "reverse_evidence") throw Error("Pi 工具权限检查失败");
  const available = session.modelRuntime.getAvailableSnapshot();
  const key = (m) => m.provider + "/" + m.id;
  const models = available.map(key);
  const preferred = session.model && models.includes(key(session.model)) ? key(session.model) : models[0];
  return {
    models,
    preferred,
    session,
    get suggestion() {
      return suggestion;
    },
    async ask(c, question, model) {
      suggestion = undefined;
      const custom = model.startsWith("custom:")
        ? await settings.install(session.modelRuntime, model.slice(7))
        : null;
      const choice = custom?.choice ?? available.find((m) => key(m) === model);
      if (!choice) throw Error("请在模型设置中配置可用的服务。");
      session.agent.reset();
      prior = dialogue(c, choice);
      await session.setModel(choice);
      selected = c;
      const timeout = setTimeout(() => void session.abort(), 90000);
      try {
        await session.prompt(promptFor(c, question));
        const last = session.messages.at(-1);
        if (last?.role !== "assistant" || last.stopReason === "error" || last.stopReason === "aborted")
          throw Error("模型请求失败或超时，请检查 Pi 的模型连接。");
        const answer = session.getLastAssistantText();
        if (!answer) throw Error("没有收到模型回答。");
        return custom ? custom.redact(answer) : answer;
      } catch {
        throw Error(custom?.failure() ?? "模型请求失败或超时，请检查 Pi 的模型连接。");
      } finally {
        clearTimeout(timeout);
        prior = [];
        selected = undefined;
        session.agent.reset();
        if (custom) session.modelRuntime.unregisterProvider(choice.provider);
      }
    },
  };
}

export async function start({ dir, port = 0, open = false, settingsDir } = {}) {
  const flow = new Workflow(dir);
  const settings = new ModelSettings(settingsDir ?? (dir ? join(dir, ".settings") : join(root, ".local")));
  const pi = await createPi(flow, settings);
  let selectedId = flow.history().find((h) => !h.example && (h.phase === "ended" || h.turns > 0))?.id;
  const validModel = (model) =>
    pi.models.includes(model) ||
    ["custom:openai", "custom:anthropic"].some((k) => k === model && settings.data.profiles[k.slice(7)]);
  const modelLabel = (model) =>
    model?.startsWith("custom:") ? model.slice(7) + "/" + settings.data.profiles[model.slice(7)].name : model;
  const token = randomUUID();
  let origin,
    busy = false;
  const state = (c) => ({
    record: c,
    comparison: c ? compare(c) : null,
    active: flow.current?.id,
    history: flow.history(),
    models: pi.models,
    settings: settings.publicInfo(),
    preferred: pi.preferred,
    demo: existsSync(demo),
  });
  async function action(a) {
    if (a.op === "state") {
      if (flow.pending && a.id && a.id !== flow.current.id) throw Error("请先停止当前观测并生成报告。");
      if (flow.pending) selectedId = flow.current.id;
      const c = a.id || selectedId ? flow.read(a.id || selectedId) : flow.current;
      selectedId = c?.id;
      return state(c);
    }
    if (a.op === "poll") {
      const c = await flow.refresh(a.id);
      return { phase: c.phase, dynamic: c.dynamic, comparison: compare(c) };
    }
    if (busy) throw Error("工作台正忙，请稍后再试。");
    busy = true;
    try {
      switch (a.op) {
        case "settings": {
          const updated = await settings.update(a.config, pi.models);
          flow.cancelReview();
          return updated;
        }
        case "probe":
          return settings.probe(a.config);
        case "demo":
        case "resume":
        case "pick": {
          if (flow.pending) throw Error("请先停止当前观测并生成报告。");
          const resume = a.op === "resume" ? flow.read(a.id) : undefined;
          const path = a.op === "demo" || resume?.example ? demo : await worker("pick");
          if (!path) return { cancelled: true };
          const c = await flow.analyze(path, resume);
          selectedId = c.id;
          return state(c);
        }
        case "observe": {
          if (a.confirm !== true) throw Error("需要明确确认启动程序。");
          if (
            a.model &&
            (settings.data.active !== a.model ||
              !validModel(a.model) ||
              typeof a.goal !== "string" ||
              a.goal.length > 350)
          )
            throw Error("请检查模型设置和分析目标。");
          const review = a.model
            ? {
                model: modelLabel(a.model),
                goal: a.goal.trim() || "核对直接依赖与运行时模块",
                ask: (record, prompt) => pi.ask(record, prompt, a.model),
              }
            : undefined;
          return state(await flow.observe(a.id, a.sha, review));
        }
        case "finish": {
          if (a.confirm !== true) throw Error("请手动确认停止观测并生成报告。");
          const c = await flow.finish(a.id, a.closeTarget === true);
          selectedId = c.id;
          return state(c);
        }
        case "feature":
          return { features: flow.saveFeature(a.id, a.doc) };
        case "feature-markdown": {
          const c = flow.read(a.id);
          if (!Number.isInteger(a.index) || !c.features?.[a.index]) throw Error("功能文档不存在。");
          return { markdown: featureMarkdown(c, a.index) };
        }
        case "calls":
          return { calls: flow.addCalls(a.id, a.rows, a.imported === true) };
        case "clear":
          return { chat: flow.saveChat(flow.read(a.id), []).chat };
        case "ask": {
          const c = await flow.refresh(a.id);
          if (typeof a.question !== "string" || !a.question.trim() || a.question.length > 4000)
            throw Error("问题长度应为 1–4000 个字符。");
          const q = a.question.trim(),
            model = a.model || "",
            active = flow.current?.id === c.id;
          if (model && (!validModel(model) || model !== settings.data.active))
            throw Error("模型已切换，请刷新页面后继续。");
          let reply = instruction(c, q, active),
            source = "工作台";
          let patch;
          if (!reply) {
            source = model ? modelLabel(model) : "本地问答";
            const answer = model ? await pi.ask(c, q, model) : localReply(c, q);
            const turn = recordTurn(flow.read(a.id), q, answer, !!model, Date.now(), c.dynamic);
            patch = turn.patch;
            reply = {
              a: turn.answer,
              recording: turn.recording,
              action: model ? nextStep(c, pi.suggestion, active) : undefined,
            };
          }
          const item = { q, ...reply, source, phase: c.phase, time: Date.now() };
          const latest = flow.read(a.id);
          const record = flow.saveChat({ ...latest, ...patch }, [...(latest.chat ?? []), item]);
          return {
            ...patch,
            chat: record.chat,
            answer: item.a,
            action: item.action,
            phase: record.phase,
            dynamic: record.dynamic,
            comparison: compare(record),
          };
        }
        default:
          throw Error("未知操作");
      }
    } finally {
      busy = false;
    }
  }
  const server = createServer(async (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader(
      "Content-Security-Policy",
      "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
    );
    res.setHeader("Referrer-Policy", "no-referrer");
    const fail = (status, error) => {
      res.writeHead(status, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error }));
    };
    try {
      if ("http://" + req.headers.host !== origin) return fail(403, "无效来源");
      const download = /^\/report\/([a-f0-9-]{36})\.md$/.exec(req.url);
      if (req.method === "GET" && download) {
        if (req.headers["sec-fetch-site"] !== "same-origin") return fail(403, "请从本地工作台下载");
        const c = flow.read(download[1]);
        if (!c.report || !c.observedAt) return fail(409, "报告尚未生成");
        res.writeHead(200, {
          "Content-Type": "text/markdown; charset=utf-8",
          "Content-Disposition": 'attachment; filename="TracePi-' + c.id.slice(0, 8) + '.md"',
        });
        return res.end(c.report);
      }
      if (
        req.method === "GET" &&
        ["/", "/style.css", "/ui.js", "/records.js", "/logo.svg"].includes(req.url)
      ) {
        const path = req.url === "/" ? "index.html" : req.url.slice(1);
        const type = { html: "text/html", css: "text/css", js: "text/javascript", svg: "image/svg+xml" }[
          path.split(".").pop()
        ];
        const content = readFileSync(join(root, "ui", path), "utf8");
        res.writeHead(200, { "Content-Type": type + "; charset=utf-8" });
        res.end(content.replace("__LOCAL_TOKEN__", token));
        return;
      }
      if (req.method !== "POST" || req.url !== "/api") return fail(404, "无效地址");
      if (
        req.headers.origin !== origin ||
        req.headers["x-tracepi"] !== token ||
        req.headers["content-type"] !== "application/json"
      )
        return fail(403, "请从本地工作台操作");
      let raw = "";
      req.setEncoding("utf8");
      for await (const part of req) {
        raw += part;
        if (raw.length > 512 * 1024) return fail(413, "请求过长，请分批导入。");
      }
      let payload;
      try {
        payload = JSON.parse(raw);
      } catch {
        return fail(400, "请求格式错误。");
      }
      const data = await action(payload);
      res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
      res.end(JSON.stringify(data));
    } catch (e) {
      const message = String(e.message);
      fail(
        400,
        message.startsWith("Command failed") ? "操作中断或超时，请检查 Python 环境。" : message.slice(0, 300),
      );
    }
  });
  server.once("close", () => flow.disconnect());
  await new Promise((ok, fail) => server.once("error", fail).listen(port, "127.0.0.1", ok));
  origin = "http://127.0.0.1:" + server.address().port;
  console.log("TracePi  " + origin + "  ·  关闭此窗口或按 Ctrl+C 停止服务");
  if (open) {
    const edge = join(
      process.env["ProgramFiles(x86)"] || "",
      "Microsoft",
      "Edge",
      "Application",
      "msedge.exe",
    );
    if (existsSync(edge))
      spawn(edge, ["--app=" + origin, "--window-size=1440,930"], { detached: true, stdio: "ignore" }).unref();
    else
      spawn("rundll32.exe", ["url.dll,FileProtocolHandler", origin], {
        windowsHide: true,
        stdio: "ignore",
      }).unref();
  }
  return { origin, pi, flow, server };
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  await start({ open: !process.argv.includes("--no-open") });
}
