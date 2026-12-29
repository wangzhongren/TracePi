import { createServer } from "node:http";
import { createServer as createNetServer } from "node:net";
import { readFileSync, existsSync } from "node:fs";
import { join, resolve, dirname } from "node:path";
import { spawn, spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { pathToFileURL } from "node:url";
import {
  createAgentSession,
  DefaultResourceLoader,
  SessionManager,
  SettingsManager,
  getAgentDir,
} from "@earendil-works/pi-coding-agent";
import { getSupportedThinkingLevels, clampThinkingLevel } from "@earendil-works/pi-ai/compat";
import {
  root,
  demo,
  Workflow,
  register,
  worker,
  compare,
  featureMarkdown,
  AGENT_TOOLS,
} from "./.pi/extensions/reverse.ts";
import { ModelSettings, DEFAULT_THINKING } from "./models.mjs";
import { recordTurn } from "./recorder.mjs";
import { dialogue, promptFor, instruction, localReply, nextStep, watchIntent, rulePrompt } from "./conversation.mjs";
import {
  watchSummary,
  parseRuleAnswer,
  assessmentBrief,
  parseAssessment,
  endReasonLabels,
  ruleView,
  activeWatch,
} from "./watch.ts";
import { testReadiness, testPagePayload, assessmentPrompt } from "./testing.ts";
import { attachTestStream } from "./stream.ts";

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
          () => (selected && flow.current?.id === selected.id ? flow.current : selected),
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
          // 不把本机工作目录和技能文件位置发给模型（技能内容仍通过 /skill:reverse 注入）。
          const clean = (s) =>
            s.replace(/<cwd>[\s\S]*?<\/cwd>/g, "").replace(/<skills>[\s\S]*?<\/skills>/g, "");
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
      "你是 TracePi 的 Windows 程序分析助手。你可以使用文件工具（read、grep、find、ls 查询文件，write、edit 创建或修改文件）和命令工具（bash、powershell）执行 shell 命令（包括运行脚本、删除文件等），也可以调用 reverse_evidence 获取当前任务的静态分析、运行快照、功能观察和测试记录，并在 Frida 运行期间通过 frida_inject 注入脚本回传运行时数据。只依据实际观测到的证据回答，推断需标注，证据不足时明确说明。使用中文纯文本，简明解释结论及其限制。",
  });
  await loader.reload();
  if (!loader.getSkills().skills.some((s) => s.name === "reverse")) throw Error("reverse Skill 加载失败");
  const { session, extensionsResult } = await createAgentSession({
    cwd: root,
    settingsManager,
    resourceLoader: loader,
    sessionManager: SessionManager.inMemory(),
    tools: [...AGENT_TOOLS],
    thinkingLevel: DEFAULT_THINKING,
  });
  if (extensionsResult.errors.length) throw Error(extensionsResult.errors[0].error);
  await session.bindExtensions({});
  const activeTools = session.getActiveToolNames().slice().sort().join();
  if (activeTools !== [...AGENT_TOOLS].sort().join()) throw Error("Pi 工具权限检查失败");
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
    // Available thinking levels for a model key; custom profiles are registered with reasoning enabled.
    thinking(modelKey) {
      const active = typeof modelKey === "string" ? modelKey : "";
      const custom = active.startsWith("custom:") ? active.slice(7) : "";
      const model = custom
        ? settings.data.profiles[custom]
          ? { reasoning: true }
          : null
        : available.find((m) => key(m) === active);
      return model ? getSupportedThinkingLevels(model) : [];
    },
    clampThinking(modelKey, level) {
      const active = typeof modelKey === "string" ? modelKey : "";
      const custom = active.startsWith("custom:") ? active.slice(7) : "";
      const model = custom
        ? settings.data.profiles[custom]
          ? { reasoning: true }
          : null
        : available.find((m) => key(m) === active);
      return model ? clampThinkingLevel(model, typeof level === "string" ? level : "off") : "off";
    },
    // mode: "chat" (default) keeps dialogue history and recording instructions;
    // "rule" / "tests" / "assess" are task-directed data requests without history.
    async ask(c, question, model, mode = "chat") {
      suggestion = undefined;
      const custom = model.startsWith("custom:")
        ? await settings.install(session.modelRuntime, model.slice(7), (settings.data.thinking || DEFAULT_THINKING) !== "off")
        : null;
      const choice = custom?.choice ?? available.find((m) => key(m) === model);
      if (!choice) throw Error("请在模型设置中配置可用的服务。");
      session.agent.reset();
      prior = mode === "chat" ? dialogue(c, choice) : [];
      await session.setModel(choice);
      session.setThinkingLevel(settings.data.thinking || DEFAULT_THINKING);
      selected = c;
      // shell 命令与多步工具调用需要更长的整体时限。
      const timeout = setTimeout(() => void session.abort(), 180000);
      try {
        await session.prompt(promptFor(c, question, mode));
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

function freeLocalPort() {
  return new Promise((ok, fail) => {
    const probe = createNetServer();
    probe.once("error", fail);
    probe.listen(0, "127.0.0.1", () => {
      const { port } = probe.address();
      probe.close(() => ok(port));
    });
  });
}

// 通过 PowerShell 的 Start-Process -Verb RunAs 触发 UAC，以管理员身份重新启动 TracePi（新端口、独立控制台窗口）。
// 用户取消或拒绝 UAC 时 PowerShell 以非零退出码结束，不启动任何进程。
export function elevateCommand(port) {
  const quote = (v) => "'" + String(v).replace(/'/g, "''") + "'";
  const args = '"' + join(root, "start.mjs") + '" --port ' + port + " --no-open";
  return (
    "try { Start-Process -FilePath " +
    quote(process.execPath) +
    " -ArgumentList " +
    quote(args) +
    " -Verb RunAs -WorkingDirectory " +
    quote(root) +
    " -ErrorAction Stop; exit 0 } catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }"
  );
}

function launchElevated(port) {
  return new Promise((ok) => {
    const shell = spawn(
      join(process.env.SystemRoot || "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe"),
      ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", elevateCommand(port)],
      { windowsHide: true, stdio: ["ignore", "ignore", "pipe"] },
    );
    let err = "",
      done = false;
    const finish = (result) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      ok(result);
    };
    const timer = setTimeout(() => {
      shell.kill();
      finish({ ok: false, error: "等待管理员权限确认超时，请重试。" });
    }, 120000);
    shell.stderr.on("data", (d) => (err += d));
    shell.once("error", () => finish({ ok: false, error: "无法发起管理员权限请求（PowerShell 不可用）。" }));
    shell.once("close", (code) => {
      if (code === 0) return finish({ ok: true });
      finish({
        ok: false,
        error: "未获得管理员权限：UAC 确认被取消或被拒绝。" + (err.trim() ? "（" + err.trim().slice(0, 160) + "）" : ""),
      });
    });
  });
}

async function waitForServer(origin, ms) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    try {
      const r = await fetch(origin + "/", { signal: AbortSignal.timeout(1500) });
      if (r.ok) return true;
    } catch {}
    await new Promise((ok) => setTimeout(ok, 300));
  }
  return false;
}

export async function start({ dir, port = 0, open = false, settingsDir, sampleInterval = 2000, exitOnHandoff = false } = {}) {
  const flow = new Workflow(dir);
  // 上次服务退出时用户没有手动停止的观测：目标进程仍在运行时自动重新连接继续观测。
  await flow.recover();
  // 样本要求 requireAdministrator 时只有 TracePi 自身提权后才能被 Frida spawn；whoami 的完整性级别 SID 判断当前是否管理员。
  // 必须用 System32 下的绝对路径，避免 PATH 中 Git 等自带的 Unix whoami 抢先。
  const elevated = (() => {
    if (process.platform !== "win32") return undefined;
    try {
      const exe = join(process.env.SystemRoot || "C:\\Windows", "System32", "whoami.exe");
      const out =
        spawnSync(exe, ["/groups"], { encoding: "latin1", windowsHide: true, timeout: 5000 }).stdout || "";
      const sid = /S-1-16-(\d+)/.exec(out);
      return sid ? Number(sid[1]) >= 12288 : undefined;
    } catch {
      return undefined;
    }
  })();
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
  // All model requests share one Pi session: run them strictly one at a time.
  let modelChain = Promise.resolve();
  const askModel = (c, question, model, mode = "chat") => {
    const run = modelChain.then(() => pi.ask(c, question, model, mode));
    modelChain = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  };
  const thinkingInfo = () => {
    const level = settings.data.thinking || DEFAULT_THINKING;
    const active = settings.data.active || "";
    return { level, effective: pi.clampThinking(active, level), levels: pi.thinking(active) };
  };
  const state = (c) => ({
    record: c,
    comparison: c ? compare(c) : null,
    watch: c ? watchSummary(c) : null,
    active: flow.current?.id,
    history: flow.history(),
    models: pi.models,
    settings: settings.publicInfo(),
    thinking: thinkingInfo(),
    preferred: pi.preferred,
    elevated,
    demo: existsSync(demo),
  });

  // 第二阶段：根据对话意图驱动的观察规则请求。每次请求绑定任务、观察编号、规则版本与采样截止编号。
  async function requestRule(caseId, watchId, model, request) {
    const before = flow.read(caseId);
    const watch = (before.watches ?? []).find((w) => w.watchId === watchId);
    if (!watch || watch.status !== "active")
      return { ok: false, message: "观察已切换或结束，已丢弃过期的规则响应。", source: "工作台" };
    const boundRevision = watch.rules.at(-1)?.revision ?? 0;
    const cutoffSample = before.dynamic?.samples ?? 0;
    let text;
    try {
      text = await askModel(before, rulePrompt(before, watch, request), model, "rule");
    } catch {
      flow.noteRuleError(caseId, watchId, boundRevision, "模型请求失败或超时");
      return {
        ok: false,
        message: "模型请求失败或超时，继续使用上一版规则（第 " + boundRevision + " 版）。",
        source: "工作台",
      };
    }
    const parsed = parseRuleAnswer(text);
    if (!parsed.ok) {
      flow.noteRuleError(caseId, watchId, boundRevision, parsed.reason);
      return {
        ok: false,
        message: "模型规则无效（" + parsed.reason + "），已保留上一版规则（第 " + boundRevision + " 版）。",
        source: "工作台",
      };
    }
    const applied = flow.applyWatchRule(caseId, {
      watchId,
      rule: parsed.rule,
      source: "AI 规则 · " + modelLabel(model),
      boundRevision,
      cutoffSample,
    });
    if (!applied.ok) return { ok: false, message: applied.reason, source: "工作台" };
    const rev = applied.revision;
    return {
      ok: true,
      source: modelLabel(model),
      message:
        "AI 规则已生效：第 " +
        rev.revision +
        " 版，生效采样 #" +
        rev.effectiveSample +
        "，回算 #" +
        rev.recomputeFrom +
        "–#" +
        rev.recomputeTo +
        "，匹配 " +
        applied.matched +
        " 项" +
        (applied.total && !applied.matched ? "（筛选未命中，仍保留全部原始变化）" : "") +
        "。",
    };
  }

  async function handleWatchIntent(question, c, intent, model) {
    const id = c.id;
    const latest = flow.read(id);
    if (intent.type === "start" || intent.type === "retest") {
      if (latest.phase === "observing") {
        try {
          const res = await flow.startWatch(id, intent.name, intent.type === "retest" ? "retest" : "start");
          const w = res.watch;
          if (!res.created) {
            return {
              a: `当前已在观察「${w.name}」第 ${w.round} 轮（基线采样 #${w.startSample}），继续采样中。`,
              source: "工作台",
            };
          }
          let text;
          if (intent.type === "retest") {
            text =
              `已归档「${w.name}」第 ${w.round - 1} 轮，以新基线（采样 #${w.startSample}）开始第 ${w.round} 轮，仍关联同一份功能文档。可以开始操作。` +
              (res.ended && res.ended.name !== w.name
                ? ` 已封存「${res.ended.name}」第 ${res.ended.round} 轮（${endReasonLabels[res.ended.endReason] ?? ""}）。`
                : "");
          } else {
            text = `正在观察「${w.name}」，可以开始操作。第 ${w.round} 轮，基线采样 #${w.startSample}，已用内置比较规则开始采样。`;
            if (res.ended)
              text += ` 已封存「${res.ended.name}」第 ${res.ended.round} 轮（${endReasonLabels[res.ended.endReason] ?? "切换目标"}）。`;
          }
          let source = "工作台";
          if (model) {
            const rule = await requestRule(
              id,
              w.watchId,
              model,
              `用户表达了观察目标：“${intent.name}”。请为该功能生成一版分析规则：保留 changes，必要时加入与该功能相关的 select 或 imports 步骤。`,
            );
            text += "\n" + rule.message;
            if (rule.ok) source = rule.source;
          }
          return { a: text, source };
        } catch (e) {
          return { a: "无法开始观察：" + (e instanceof Error ? e.message : String(e)), source: "工作台" };
        }
      }
      if (["static", "failed", "complete", "ended"].includes(latest.phase)) {
        if (intent.type === "retest")
          return { a: "Frida 尚未运行，无法重新测试。确认运行并启动 Frida 后再试。", source: "工作台" };
        try {
          const res = flow.queueWatch(id, intent.name);
          return {
            a: `已记录观察目标「${res.watch.name}」，等待启动。确认运行并启动 Frida 并取得有效快照后才会开始观察。`,
            source: "工作台",
          };
        } catch (e) {
          return { a: "无法记录观察目标：" + (e instanceof Error ? e.message : String(e)), source: "工作台" };
        }
      }
      return { a: "Frida 正在观测中，可直接说出功能目标开始观察。", source: "工作台" };
    }
    if (intent.type === "focus") {
      const watch = activeWatch(latest);
      if (!watch || latest.phase !== "observing")
        return { a: "当前没有正在观察的功能目标。先说出想研究的功能，再调整关注点。", source: "工作台" };
      if (model) {
        const rule = await requestRule(
          id,
          watch.watchId,
          model,
          `用户希望在同一观察中调整关注点，原话：“${question}”。请生成新版规则：保留 changes 步骤，并用 select 的 contains 列出与关注点相关的普通子串（例如模块名片段）。`,
        );
        if (!rule.ok) return { a: rule.message, source: "工作台" };
        const after = flow.read(id);
        const w = (after.watches ?? []).find((x) => x.watchId === watch.watchId);
        const view = w ? ruleView(after, w) : null;
        return {
          a:
            `已在「${watch.name}」中更新新版筛选规则（第 ${view.revision} 版，${view.source}，生效采样 #${view.effectiveSample}，回算 #${view.recomputeFrom}–#${view.recomputeTo}）。` +
            `筛选词：${view.selectTerms.join("、") || "无"}，匹配 ${view.matchedCount} 项。` +
            (view.total && !view.matchedCount ? "筛选未命中，仍保留全部原始变化。" : "已发生的变化全部保留。"),
          source: rule.source,
        };
      }
      const rule = { version: 1, steps: [{ op: "changes" }, { op: "select", contains: intent.terms }] };
      const applied = flow.applyWatchRule(id, { watchId: watch.watchId, rule, source: "本地规则" });
      if (!applied.ok) return { a: applied.reason, source: "工作台" };
      const rev = applied.revision;
      const view = ruleView(applied.record, activeWatch(applied.record) ?? watch);
      return {
        a:
          `已在「${watch.name}」中更新新版筛选规则（第 ${rev.revision} 版，本地规则，生效采样 #${rev.effectiveSample}，回算 #${rev.recomputeFrom}–#${rev.recomputeTo}）。` +
          `筛选词：${view.selectTerms.join("、")}，匹配 ${applied.matched} 项。` +
          (applied.total && !applied.matched ? "筛选未命中，仍保留全部原始变化。" : "已发生的变化全部保留。"),
        source: "工作台",
      };
    }
    if (intent.type === "complete") {
      if (latest.phase !== "observing") return { a: "当前没有正在运行的功能观察时段。", source: "工作台" };
      const res = flow.endWatch(id, "completed");
      if (!res.watch) return { a: "当前没有正在观察的功能目标，等待下一个功能。", source: "工作台" };
      const w = res.watch;
      return {
        a: `已结束「${w.name}」第 ${w.round} 轮的观察时段（采样 #${w.startSample}–#${w.endSample}），保留 Frida 会话，等待下一个功能。`,
        source: "工作台",
      };
    }
    return { a: "未识别的观察指令。", source: "工作台" };
  }

  // 第二阶段：变化时自动研判（可选）。仅在出现新的变化组合时触发，合并并发请求；关闭不影响持续采样。
  let autoBusy = false,
    autoRerun = false,
    autoSig = "";
  async function maybeAutoReview() {
    const c0 = flow.current;
    if (!c0 || c0.phase !== "observing" || !c0.autoReview?.enabled) return;
    if (busy) return;
    const watch = activeWatch(c0);
    if (!watch || !watch.changes.length) return;
    const model = c0.autoReview.modelKey;
    if (!model || model !== settings.data.active || !validModel(model)) return;
    const rev = watch.rules.at(-1)?.revision ?? 0;
    const sig = [
      c0.id,
      watch.watchId,
      rev,
      watch.changes
        .map((ch) => ch.direction + ":" + ch.module.toLowerCase())
        .sort()
        .join(","),
    ].join("|");
    if (sig === autoSig) return;
    if (autoBusy) {
      autoRerun = true;
      return;
    }
    autoBusy = true;
    try {
      if (!flow.noteAssessmentRequest(c0.id, model)) return;
      const label = modelLabel(model);
      const now = flow.read(c0.id);
      const current = activeWatch(now);
      if (!current || current.watchId !== watch.watchId) return;
      const brief = assessmentBrief(now, current);
      const binding = {
        watchId: watch.watchId,
        revision: rev,
        cutoffSample: now.dynamic?.samples ?? 0,
        model: label,
        modelKey: model,
      };
      const text = await askModel(now, assessmentPrompt(brief), model, "assess");
      const parsed = parseAssessment(text);
      if (!parsed) {
        flow.noteAssessmentFailure(c0.id, model, "模型没有返回可解析的研判。");
        return;
      }
      if (flow.applyAssessment(c0.id, binding, parsed)) autoSig = sig;
    } catch {
      flow.noteAssessmentFailure(c0.id, model, "模型请求失败或超时，仅影响研判，采样继续。");
    } finally {
      autoBusy = false;
      if (autoRerun) {
        autoRerun = false;
        setTimeout(() => void maybeAutoReview(), 0);
      }
    }
  }

  // 本地服务唯一的采样循环：不依赖页面，多开页面不会增加采样次数，上一轮未返回时不叠加。
  let sampling = false,
    samplerClosed = false;
  const sampleTimer =
    sampleInterval > 0
      ? setInterval(async () => {
          if (samplerClosed || sampling) return;
          const c = flow.current;
          if (!c || c.phase !== "observing" || flow.busy) return;
          sampling = true;
          try {
            await flow.refresh(c.id);
            void maybeAutoReview();
          } catch {
            /* Transient sampling errors are surfaced by the next capture. */
          } finally {
            sampling = false;
          }
        }, sampleInterval)
      : null;
  sampleTimer?.unref?.();

  // 第四阶段：独立测试页的短期访问凭据（仅内存保存）。
  const testKeys = new Map();
  function issueTestKey(id) {
    const nowMs = Date.now();
    for (const [k, v] of testKeys) if (nowMs - v.created > 24 * 3600 * 1000) testKeys.delete(k);
    while (testKeys.size >= 64) testKeys.delete(testKeys.keys().next().value);
    const key = randomUUID();
    testKeys.set(key, { id, created: nowMs });
    return key;
  }
  function validTestKey(key, id) {
    const entry = testKeys.get(key);
    if (!entry || entry.id !== id) return false;
    if (Date.now() - entry.created > 24 * 3600 * 1000) {
      testKeys.delete(key);
      return false;
    }
    return true;
  }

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
      return {
        phase: c.phase,
        dynamic: c.dynamic,
        comparison: compare(c),
        watches: c.watches,
        idle: c.idle,
        watch: watchSummary(c),
        autoReview: c.autoReview,
        injections: c.injections ?? null,
      };
    }
    if (busy) throw Error("工作台正忙，请稍后再试。");
    busy = true;
    try {
      switch (a.op) {
        case "settings": {
          const updated = await settings.update(a.config, pi.models);
          flow.cancelReview();
          flow.disableAutoReview();
          return { ...updated, thinkingInfo: thinkingInfo() };
        }
        case "thinking": {
          settings.setThinking(a.level);
          return { settings: settings.publicInfo(), thinking: thinkingInfo() };
        }
        case "probe":
          return settings.probe(a.config);
        case "demo":
        case "pick": {
          if (flow.pending) throw Error("请先停止当前观测并生成报告。");
          const path = a.op === "demo" ? demo : await worker("pick");
          if (!path) return { cancelled: true };
          const c = await flow.analyze(path);
          selectedId = c.id;
          return state(c);
        }
        case "sibling": {
          if (flow.pending) throw Error("请先停止当前观测并生成报告。");
          const owner = a.id ? flow.read(a.id) : flow.current;
          const name = typeof a.name === "string" ? a.name : "";
          const entry = owner?.sample.files?.find((f) => f.name === name);
          if (!owner || !entry || !["dll", "exe"].includes(entry.kind))
            throw Error("只能分析同目录列表中的 DLL 或 EXE 文件。");
          const c = await flow.analyze(join(dirname(owner.sample.path), entry.name));
          selectedId = c.id;
          return state(c);
        }
        case "elevate": {
          if (elevated) return { origin };
          if (flow.pending) throw Error("请先停止当前观测并生成报告。");
          const nextPort = await freeLocalPort();
          const started = await launchElevated(nextPort);
          if (!started.ok) throw Error(started.error);
          const nextOrigin = "http://127.0.0.1:" + nextPort;
          if (!(await waitForServer(nextOrigin, 60000)))
            throw Error("以管理员身份启动的 TracePi 未在预期时间内就绪，请查看新的命令窗口或手动右键「启动工作台.cmd」以管理员身份运行。");
          // 页面跳转到新实例后，旧的非提权服务退出，避免同时运行两份。
          if (exitOnHandoff) setTimeout(() => process.exit(0), 5000);
          return { origin: nextOrigin };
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
                ask: (record, prompt) => askModel(record, prompt, a.model, "rule"),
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
        case "auto-review": {
          if (typeof a.enabled !== "boolean") throw Error("参数无效。");
          if (flow.current?.id !== a.id) throw Error("只能为正在观测的活动任务开启自动研判。");
          if (a.enabled) {
            if (!a.model || !validModel(a.model) || a.model !== settings.data.active)
              throw Error("请先连接模型并保持当前模型设置。");
            if (flow.current.phase !== "observing") throw Error("Frida 观测中才能开启变化时自动研判。");
            flow.setAutoReview(a.id, true, modelLabel(a.model), a.model);
            void maybeAutoReview();
          } else flow.setAutoReview(a.id, false);
          return state(flow.read(a.id));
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
            model = a.model || "";
          if (model && (!validModel(model) || model !== settings.data.active))
            throw Error("模型已切换，请刷新页面后继续。");
          let reply = instruction(c, q),
            source = "工作台";
          let patch;
          if (!reply) {
            const intent = watchIntent(q, c);
            if (intent) {
              const out = await handleWatchIntent(q, c, intent, model);
              reply = { a: out.a, action: "watch" };
              source = out.source || "工作台";
            } else {
              source = model ? modelLabel(model) : "本地问答";
              const answer = model ? await askModel(c, q, model, "chat") : localReply(flow.read(a.id), q);
              const answerRecord = flow.read(a.id);
              const turn = recordTurn(answerRecord, q, answer, !!model, Date.now(), answerRecord.dynamic);
              patch = turn.patch;
              reply = {
                a: turn.answer,
                recording: turn.recording,
                action: model ? nextStep(c, pi.suggestion) : undefined,
              };
            }
          }
          const item = { q, ...reply, source, phase: c.phase, time: Date.now() };
          const latest = flow.read(a.id);
          const record = flow.saveChat({ ...latest, ...patch }, [...(latest.chat ?? []), item]);
          const watch = watchSummary(record);
          void maybeAutoReview();
          return {
            ...patch,
            record,
            chat: record.chat,
            answer: item.a,
            action: item.action,
            phase: record.phase,
            dynamic: record.dynamic,
            comparison: compare(record),
            watches: record.watches,
            idle: record.idle,
            watch,
            autoReview: record.autoReview,
            features: record.features,
            calls: record.calls,
            injections: record.injections ?? null,
          };
        }
        case "tests-generate": {
          const c = flow.read(a.id);
          const ready = testReadiness(c);
          if (!ready.ok) throw Error(ready.reason);
          const origin = a.origin === "AI" ? "AI" : "local";
          if (origin === "AI" && (!a.model || !validModel(a.model) || a.model !== settings.data.active))
            throw Error("请先连接模型并保持当前模型设置。");
          const result = await flow.generateTests(a.id, {
            origin,
            ...(origin === "AI"
              ? {
                  model: modelLabel(a.model),
                  ask: (record, prompt) => askModel(record, prompt, a.model, "tests"),
                }
              : {}),
          });
          if (selectedId && selectedId !== a.id) throw Error("任务已切换，已丢弃过期的候选测试用例。");
          pushTest(a.id);
          return state(result.record);
        }
        case "tests-run": {
          const { record } = flow.runTests(a.id);
          pushTest(a.id);
          return state(record);
        }
        case "dll-build": {
          const { record } = flow.buildTestDll(a.id);
          pushTest(a.id);
          return state(record);
        }
        case "test-page": {
          const c = flow.read(a.id);
          const ready = testReadiness(c);
          if (!ready.ok) throw Error(ready.reason);
          const key = issueTestKey(c.id);
          return { url: origin + "/test/" + c.id + "?key=" + key, key };
        }
        default:
          throw Error("未知操作");
      }
    } finally {
      busy = false;
    }
  }

  let stream;
  const pushTest = (caseId) => stream?.publish(caseId);
  const server = createServer(async (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("X-Content-Type-Options", "nosniff");
    const csp =
      "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
    res.setHeader("Content-Security-Policy", csp);
    res.setHeader("Referrer-Policy", "no-referrer");
    const fail = (status, error) => {
      res.writeHead(status, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error }));
    };
    try {
      if ("http://" + req.headers.host !== origin) return fail(403, "无效来源");
      const pathname = (req.url ?? "/").split("?")[0];
      const query = new URL(req.url ?? "/", origin || "http://127.0.0.1").searchParams;
      const download = /^\/report\/([a-f0-9-]{36})\.md$/.exec(pathname);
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
      // 第四阶段：独立测试页与只读结果数据（需任务访问凭据）。
      const page = /^\/test\/([a-f0-9-]{36})$/.exec(pathname);
      if (req.method === "GET" && page) {
        if (!validTestKey(query.get("key") || "", page[1]))
          return fail(403, "测试页访问凭据无效或已过期，请从工作台重新打开测试页。");
        const html = readFileSync(join(root, "ui", "testpage.html"), "utf8");
        res.writeHead(200, {
          "Content-Type": "text/html; charset=utf-8",
          "Content-Security-Policy":
            "default-src 'self'; connect-src 'self' ws://" +
            req.headers.host +
            "; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        });
        return res.end(html);
      }
      const testData = /^\/test-data\/([a-f0-9-]{36})$/.exec(pathname);
      if (req.method === "GET" && testData) {
        if (!validTestKey(query.get("key") || "", testData[1]))
          return fail(403, "测试页访问凭据无效或已过期。");
        const site = req.headers["sec-fetch-site"];
        if (site && !["same-origin", "none"].includes(String(site))) return fail(403, "请从本地测试页读取");
        const c = flow.read(testData[1]);
        res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
        return res.end(JSON.stringify(testPagePayload(c)));
      }
      if (
        req.method === "GET" &&
        ["/", "/style.css", "/ui.js", "/records.js", "/logo.svg", "/testpage.js", "/testpage.css"].includes(pathname)
      ) {
        const path = pathname === "/" ? "index.html" : pathname.slice(1);
        const type = { html: "text/html", css: "text/css", js: "text/javascript", svg: "image/svg+xml" }[
          path.split(".").pop()
        ];
        const content = readFileSync(join(root, "ui", path), "utf8");
        res.writeHead(200, { "Content-Type": type + "; charset=utf-8" });
        res.end(content.replace("__LOCAL_TOKEN__", token));
        return;
      }
      if (req.method !== "POST" || pathname !== "/api") return fail(404, "无效地址");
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
  stream = attachTestStream({
    server,
    path: "/ws/test",
    authorize: (url, req) => {
      if (req.headers.origin !== origin) return { ok: false, reason: "无效来源" };
      const id = url.searchParams.get("case") || "";
      const key = url.searchParams.get("key") || "";
      if (!/^[a-f0-9-]{36}$/.test(id) || !validTestKey(key, id)) return { ok: false, reason: "无效凭据" };
      return { ok: true, caseId: id };
    },
    snapshot: (caseId) => testPagePayload(flow.read(caseId)),
  });
  server.once("close", () => {
    samplerClosed = true;
    if (sampleTimer) clearInterval(sampleTimer);
    stream?.close();
    flow.disconnect();
  });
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
  const at = process.argv.indexOf("--port");
  const port = at > 0 && /^\d+$/.test(process.argv[at + 1] || "") ? Number(process.argv[at + 1]) : 0;
  await start({ port, open: !process.argv.includes("--no-open"), exitOnHandoff: true });
}
