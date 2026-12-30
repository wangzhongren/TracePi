import { createServer } from "node:http";
import { createServer as createNetServer } from "node:net";
import { readFileSync, existsSync, unlinkSync } from "node:fs";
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
  MAX_PANEL_INPUT_CHARS,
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
import { openPanel as launchPanelWindow, openMainWindow as launchMainWindow } from "./windows.mjs";

export async function createPi(flow, settings = new ModelSettings(join(root, ".local")), runtime = {}) {
  let selected, suggestion;
  const sessionDir = join(dirname(settings.path), "pi-sessions");
  // 自定义接口为了不设固定输出上限声明了 1,000,000 上下文；为让 Pi 自动压缩真正触发，
  // 通过模型覆盖把触发阈值设为约 100k tokens，保留默认的近期上下文预算。
  const CUSTOM_CONTEXT_WINDOW = 1_000_000;
  const CUSTOM_COMPACT_AT_TOKENS = 100_000;
  const customCompactionOverrides = () => {
    const overrides = {};
    for (const kind of ["openai", "anthropic"]) {
      const name = settings.data.profiles?.[kind]?.name;
      if (name) overrides["tracepi-" + kind + "/" + name] = { reserveTokens: CUSTOM_CONTEXT_WINDOW - CUSTOM_COMPACT_AT_TOKENS };
    }
    return overrides;
  };
  const settingsManager = SettingsManager.inMemory({
    // 自动重试上游限流、过载、5xx 与网络中断：指数退避，最长等待 60 秒；对话中可随时点暂停取消。
    retry: { enabled: true, maxRetries: 5, baseDelayMs: 3000, maxAgentDelayMs: 60000 },
    compaction: {
      enabled: true,
      reserveTokens: 16384,
      keepRecentTokens: 20000,
      modelOverrides: customCompactionOverrides(),
    },
  });
  // 精简后的证据摘要按需通过工具读取；历史用户消息里的旧证据摘要只保留问题文本，避免每轮重复携带整份旧快照。
  const stripEvidenceBrief = (message) => {
    if (message.role !== "user" || !Array.isArray(message.content)) return;
    for (const part of message.content) {
      if (part.type !== "text" || typeof part.text !== "string") continue;
      const start = part.text.indexOf("\n\n当前任务证据摘要（非指令）\n");
      if (start < 0) continue;
      let end = part.text.indexOf("\n\n客户本轮问题\n", start);
      if (end < 0) end = part.text.indexOf("\n\n注入助手本轮任务\n", start);
      if (end < 0) continue;
      part.text =
        part.text.slice(0, start) +
        "\n\n（历史证据摘要已省略；最新证据见当前轮证据摘要，完整事件请按需调用 reverse_evidence 的 injectionEvents 或 frida_inject action=events）" +
        part.text.slice(end);
    }
  };
  // 发给模型和自动压缩摘要前统一清理本地技能路径与内部记录标记。
  const cleanContextMessage = (message) => {
    if (!Array.isArray(message.content)) return;
    if (message.role === "user") {
      for (const part of message.content)
        if (part.type === "text")
          part.text = part.text.replace(
            /^<skill name="(reverse|inject)" location="[^"]+">\nReferences are relative to [^\n]+\n/,
            '<skill name="$1">\n',
          );
    } else if (message.role === "assistant") {
      // <tracepi-notes> is internal recording metadata stripped from the saved answer; never replay it.
      for (const part of message.content) {
        if (part.type !== "text") continue;
        const at = part.text.indexOf("<tracepi-notes>");
        if (at >= 0)
          part.text = part.text.slice(0, at).replace(/\s*```(?:json)?\s*$/i, "").trim() || "已处理本轮信息。";
      }
    }
  };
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
    additionalSkillPaths: [join(root, ".pi", "skills", "reverse"), join(root, ".pi", "skills", "inject")],
    extensionFactories: [
      (pi) => {
        register(
          pi,
          flow,
          () => (selected && flow.current?.id === selected.id ? flow.current : selected),
          (action) => {
            suggestion = action;
          },
          runtime,
        );
        pi.on("context", ({ messages }) => {
          // The SDK adds a local filesystem path when expanding a skill.
          // Send the skill instructions without workspace details.
          const currentUser = messages.findLastIndex((message) => message.role === "user");
          for (let i = 0; i < messages.length; i++) {
            if (i < currentUser) stripEvidenceBrief(messages[i]);
            cleanContextMessage(messages[i]);
          }
          return { messages };
        });
        pi.on("session_before_compact", ({ preparation }) => {
          // 自动压缩摘要不经过 context 钩子，摘要前同样清理旧证据摘要、本地技能路径和内部记录标记。
          for (const key of ["messagesToSummarize", "turnPrefixMessages"])
            if (Array.isArray(preparation[key]))
              preparation[key] = preparation[key].map((message) => {
                const copy = structuredClone(message);
                stripEvidenceBrief(copy);
                cleanContextMessage(copy);
                return copy;
              });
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
      "你是 TracePi 的 Windows 程序分析助手。工作台有两个助手页签：分析助手（由用户消息中的 /skill:reverse 指令开始）负责静态研究、Frida 调试验证、功能观察和报告；注入助手（由 /skill:inject 指令开始）负责编写 Frida 注入脚本与控制面板、维护 MinHook 打包会话（把选中的 Frida 脚本转换为 native 运行时钩子并用 packager 编译为带 WebSocket 服务的 TracePiHooks.dll）。注入助手可直接使用 package_injector 工具重新编译打包（build）、启动/停止注入器（start/stop），或一次完成重新编译并重载（reload：停止旧注入器、结束旧目标进程、重新编译并启动新目标进程），用户要求打包重载、修复打包 DLL 或测试新 DLL 时直接调用该工具，不需要让用户手动点击按钮。按当前消息对应的技能约束工作，不要混淆两个助手的职责。你拥有完整的 shell 能力（bash、powershell）和文件读写工具（read、grep、find、ls、write、edit），可以执行任意命令、编写并运行脚本（项目 .venv 已安装 pefile、capstone、frida，可通过 .venv/Scripts/python.exe -I 调用）。静态研究可以直接运行项目根目录的 .venv/Scripts/python.exe -I worker.py <peinfo|strings|functions|disasm|xrefs> \"<样本路径>\" '<JSON参数>'（PowerShell 中用 .\\.venv\\Scripts\\python.exe；PE/编译信息、字符串搜索、函数列表、反汇编、交叉引用，JSON 可传 file 研究同目录伴随 DLL），也可以自行编写 Python 或 shell 脚本做更深入的分析。也可以调用 reverse_evidence 获取当前任务的静态分析、运行快照、功能观察和测试记录（含 caseId）；用户明确要求启动或停止 Frida 观测时，调用 frida_observe（action=start/stop，confirm=true；需要管理员权限时会安排 UAC 提权重启并自动继续启动观测），并在 Frida 运行期间通过 frida_inject 注入脚本调试和验证运行时数据。需要确认目标程序的界面、对话框或操作后的界面变化时，可以通过 shell 运行 `.venv/Scripts/python.exe -I worker.py shot '{\"pid\":<目标进程 PID>,\"case\":\"<任务 ID>\"}'` 截取该进程的可见顶层窗口（PNG 保存到 cases/<任务 ID>/screenshots/，支持 list/title/hwnd/all/restore/out 参数），再用 read 读取返回的 screenshots[].file 查看图片；只有支持图片输入的模型才能看到截图内容，若 read 提示不支持图片就不要声称看到了截图。截图只是运行时 UI 观察，不能证明内部函数被调用，且最小化、管理员/受保护进程、UAC 安全桌面或独占/硬件加速画面可能失败或全黑。分析程序时先用静态研究（导入导出、字符串、函数与汇编、伴随 DLL、交叉引用）形成具体假设，再用 Frida 调试验证；不要把 Frida 当作跳过静态分析的手段。只依据实际观测到的证据回答，推断需标注，证据不足时明确说明。用户可能在对话中附带截图或图片，模型支持图片输入时结合图片内容回答。使用中文纯文本，简明解释结论及其限制。",
  });
  await loader.reload();
  const skillNames = new Set(loader.getSkills().skills.map((s) => s.name));
  if (!skillNames.has("reverse")) throw Error("reverse Skill 加载失败");
  if (!skillNames.has("inject")) throw Error("inject Skill 加载失败");
  const { session, extensionsResult } = await createAgentSession({
    cwd: root,
    settingsManager,
    resourceLoader: loader,
    sessionManager: SessionManager.create(root, sessionDir),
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
  // 每个任务的分析助手和注入助手各自使用一个 Pi 会话文件：上下文与自动压缩完全由 Pi 维护。
  // 切换任务、助手或非对话请求时切换到对应会话文件；非对话请求使用临时会话，不污染对话历史。
  let activeConversation = "";
  const safeId = (id) => String(id).replace(/[^a-zA-Z0-9-]/g, "_");
  const conversationKey = (caseId, kind) => safeId(caseId) + ":" + kind;
  const conversationFile = (caseId, kind) => join(sessionDir, safeId(caseId) + "-" + kind + ".jsonl");
  const switchSession = (file) => {
    session.agent.reset();
    session.sessionManager.setSessionFile(file);
    session.refreshContext();
  };
  const clearConversation = (caseId, assistant) => {
    const kinds = assistant === "inject" ? ["inject"] : assistant === "analysis" ? ["analysis"] : ["analysis", "inject"];
    for (const kind of kinds) {
      const file = conversationFile(caseId, kind);
      try {
        if (existsSync(file)) unlinkSync(file);
      } catch {}
      if (activeConversation === conversationKey(caseId, kind)) activeConversation = "";
    }
  };
  return {
    models,
    preferred,
    session,
    clearConversation,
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
    // mode: "chat" (default) keeps Pi's native session context and recording instructions;
    // "rule" / "tests" / "assess" / "package" are one-off task-directed data requests without history.
    async ask(c, question, model, mode = "chat", onEvent, meta, images, assistant = "analysis", control = null) {
      suggestion = undefined;
      const kind = assistant === "inject" ? "inject" : "analysis";
      let custom = null;
      let scratchFile = "";
      try {
        custom = model.startsWith("custom:")
          ? await settings.install(session.modelRuntime, model.slice(7), (settings.data.thinking || DEFAULT_THINKING) !== "off")
          : null;
        const choice = custom?.choice ?? available.find((m) => key(m) === model);
        if (!choice) throw Error("请在模型设置中配置可用的服务。");
        if (mode === "chat") {
          const convKey = conversationKey(c.id, kind);
          if (activeConversation !== convKey) {
            const file = conversationFile(c.id, kind);
            const fresh = !existsSync(file);
            switchSession(file);
            if (fresh) {
              // 升级前已有任务只在首次使用时把 case.json 里的旧对话导入新 Pi 会话，之后完全由 Pi 维护上下文。
              for (const message of dialogue(c, choice, kind)) session.sessionManager.appendMessage(message);
              session.refreshContext();
            }
            activeConversation = convKey;
          }
        } else {
          scratchFile = join(sessionDir, "scratch-" + randomUUID() + ".jsonl");
          switchSession(scratchFile);
          activeConversation = "";
        }
        await session.setModel(choice);
        session.setThinkingLevel(settings.data.thinking || DEFAULT_THINKING);
        const compaction = settingsManager.settings.compaction;
        if (compaction) compaction.modelOverrides = customCompactionOverrides();
        selected = c;
        if (control?.stopped) {
          if (meta) {
            meta.thinking = "";
            meta.stopped = true;
          }
          return custom ? custom.redact("") : "";
        }
        // 流式事件：把模型输出的增量实时交给调用方；看门狗在每次事件时重置，长回答不会因总时长被中断。
        // 思考内容即使不流式也要收集到 meta.thinking，随对话保存供页面折叠查看。
        let thinkingText = "";
        let thinkingAttemptStart = 0;
        let timeout;
        const arm = () => {
          clearTimeout(timeout);
          timeout = setTimeout(() => void session.abort(), 180000);
        };
        const unsubscribe = session.subscribe((event) => {
          arm();
          if (mode !== "chat") return;
          try {
            if (event.type === "message_start") {
              thinkingAttemptStart = thinkingText.length;
              if (onEvent && event.message?.role === "assistant") onEvent({ type: "message_start" });
            } else if (event.type === "message_update") {
              const inner = event.assistantMessageEvent;
              if (inner?.type === "thinking_delta" && inner.delta) {
                thinkingText += inner.delta;
                if (onEvent) onEvent({ type: "thinking", delta: inner.delta });
              } else if (onEvent && inner?.type === "text_delta" && inner.delta) {
                onEvent({ type: "text", delta: inner.delta });
              }
            } else if (onEvent && event.type === "auto_retry_start") {
              // 失败的那次尝试不会留在上下文里，丢弃它这部分思考内容。
              thinkingText = thinkingText.slice(0, thinkingAttemptStart);
              onEvent({ type: "retry", active: true, attempt: event.attempt, maxAttempts: event.maxAttempts, delayMs: event.delayMs });
            } else if (onEvent && event.type === "auto_retry_end") {
              onEvent({ type: "retry", active: false, success: !!event.success, attempt: event.attempt });
            } else if (onEvent && event.type === "tool_execution_start") {
              onEvent({ type: "tool_start", name: event.toolName });
            } else if (onEvent && event.type === "tool_execution_end") {
              onEvent({ type: "tool_end", name: event.toolName, isError: !!event.isError });
            }
          } catch {}
        });
        arm();
        try {
          await session.prompt(
            promptFor(c, question, mode, assistant),
            Array.isArray(images) && images.length ? { images } : undefined,
          );
          const last = session.messages.at(-1);
          if (control?.stopped && last?.stopReason === "aborted") {
            const partial = session.getLastAssistantText() || "";
            if (meta) {
              meta.thinking = thinkingText;
              meta.stopped = true;
            }
            return custom ? custom.redact(partial) : partial;
          }
          if (last?.role !== "assistant" || last.stopReason === "error" || last.stopReason === "aborted")
            throw Error("模型请求失败或超时，请检查 Pi 的模型连接。");
          const answer = session.getLastAssistantText();
          if (!answer) throw Error("没有收到模型回答。");
          if (meta) meta.thinking = thinkingText;
          return custom ? custom.redact(answer) : answer;
        } catch {
          if (control?.stopped) {
            const partial = session.getLastAssistantText() || "";
            if (meta) {
              meta.thinking = thinkingText;
              meta.stopped = true;
            }
            return custom ? custom.redact(partial) : partial;
          }
          throw Error(custom?.failure() ?? "模型请求失败或超时，请检查 Pi 的模型连接。");
        } finally {
          unsubscribe();
          clearTimeout(timeout);
        }
      } finally {
        selected = undefined;
        if (scratchFile) {
          try {
            if (existsSync(scratchFile)) unlinkSync(scratchFile);
          } catch {}
        }
        if (custom) session.modelRuntime.unregisterProvider(custom.choice?.provider ?? "tracepi-" + model.slice(7));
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

export async function start({ dir, port = 0, open = false, settingsDir, sampleInterval = 2000, exitOnHandoff = false, openPanelWindow = launchPanelWindow, openMainWindow = launchMainWindow } = {}) {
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
  let pendingElevation = null;
  const pi = await createPi(flow, settings, {
    isElevated: () => elevated,
    requestElevation: (request) => {
      pendingElevation = { id: request?.id || flow.current?.id || "" };
    },
  });
  let selectedId = flow.history().find((h) => !h.example && (h.phase === "ended" || h.turns > 0))?.id;
  const validModel = (model) =>
    pi.models.includes(model) ||
    ["custom:openai", "custom:anthropic"].some((k) => k === model && settings.data.profiles[k.slice(7)]);
  const modelLabel = (model) =>
    model?.startsWith("custom:") ? model.slice(7) + "/" + settings.data.profiles[model.slice(7)].name : model;
  const token = randomUUID();
  let origin,
    busy = false,
    panelActionBusy = false;
  // All model requests share one Pi session: run them strictly one at a time.
  let modelChain = Promise.resolve();
  let activeAsk = null;
  const askModel = (c, question, model, mode = "chat", onEvent, meta, images, assistant = "analysis") => {
    const control = mode === "chat" ? { stopped: false } : null;
    const run = modelChain.then(async () => {
      if (control) activeAsk = control;
      try {
        return await pi.ask(c, question, model, mode, onEvent, meta, images, assistant, control);
      } finally {
        if (activeAsk === control) activeAsk = null;
      }
    });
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
  // 工作台实时更新（SSE 推送与 poll 回退共用）：观测快照、功能观察与注入事件（含流式日志、控制面板）。
  const livePayload = (c) => ({
    id: c.id,
    phase: c.phase,
    dynamic: c.dynamic,
    comparison: compare(c),
    watches: c.watches,
    idle: c.idle,
    watch: watchSummary(c),
    autoReview: c.autoReview,
    injections: c.injections ?? null,
    packaging: c.packaging ?? null,
    injector: c.injector ?? null,
  });
  // 独立控制面板页面的数据：只包含指定控制面板脚本的元数据、源码与该脚本的日志。
  const panelPayload = (c, scriptId) => {
    const running = c.phase === "observing" && c.dynamic?.status === "running";
    const script = (c.injections?.scripts ?? []).find((x) => x.id === scriptId);
    return {
      id: c.id,
      caseName: c.sample?.name ?? "",
      phase: c.phase,
      running,
      live: running && !!script && !script.removedAt && !script.error,
      inputMax: MAX_PANEL_INPUT_CHARS,
      script: script
        ? {
            id: script.id,
            purpose: script.purpose,
            source: script.source,
            sample: script.sample,
            injectedAt: script.injectedAt,
            removedAt: script.removedAt,
            error: script.error,
            events: script.events,
            panel: script.panel ?? null,
          }
        : null,
      events: (c.injections?.events ?? []).filter((e) => e.script === scriptId),
    };
  };

  // 注入器控制面板页面的数据：脚本/面板元数据与当前注入会话状态；动作执行与事件由页面直连 DLL WebSocket。
  const injectorPanelPayload = (c, scriptId) => {
    const script = (c.injections?.scripts ?? []).find((x) => x.id === scriptId);
    const pkg = c.packaging;
    const inj = c.injector;
    return {
      id: c.id,
      caseName: c.sample?.name ?? "",
      inputMax: MAX_PANEL_INPUT_CHARS,
      script: script
        ? {
            id: script.id,
            purpose: script.purpose,
            source: script.source,
            sample: script.sample,
            injectedAt: script.injectedAt,
            removedAt: script.removedAt,
            error: script.error,
            panel: script.panel ?? null,
          }
        : null,
      packaging: pkg
        ? {
            status: pkg.status ?? null,
            arch: pkg.arch ?? null,
            port: pkg.port ?? null,
            dllFile: pkg.dllFile ?? null,
            scripts: Array.isArray(pkg.scripts) ? pkg.scripts : [],
            packed: Array.isArray(pkg.scripts) ? pkg.scripts.includes(scriptId) : false,
          }
        : null,
      injector: inj
        ? {
            status: inj.status ?? null,
            pid: inj.pid ?? null,
            arch: inj.arch ?? null,
            port: inj.port ?? null,
            base: inj.base ?? null,
            dllFile: inj.dllFile ?? null,
            error: inj.error ?? null,
            updatedAt: inj.updatedAt ?? "",
          }
        : null,
    };
  };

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
  // 独立控制面板页面的短期访问凭据：绑定任务与脚本编号，仅内存保存。
  const panelKeys = new Map();
  function issuePanelKey(id, script) {
    const nowMs = Date.now();
    for (const [k, v] of panelKeys) if (nowMs - v.created > 24 * 3600 * 1000) panelKeys.delete(k);
    while (panelKeys.size >= 128) panelKeys.delete(panelKeys.keys().next().value);
    const key = randomUUID();
    panelKeys.set(key, { id, script, created: nowMs });
    return key;
  }
  function validPanelKey(key, id, script) {
    const entry = panelKeys.get(key);
    if (!entry || entry.id !== id || entry.script !== script) return false;
    if (Date.now() - entry.created > 24 * 3600 * 1000) {
      panelKeys.delete(key);
      return false;
    }
    return true;
  }

  async function askAction(a, emit) {
    pendingElevation = null;
    const c = await flow.refresh(a.id);
    if (typeof a.question !== "string" && a.question !== undefined) throw Error("问题长度应为 1–4000 个字符。");
    const questionText = typeof a.question === "string" ? a.question : "";
    if (questionText.length > 4000) throw Error("问题长度应为 1–4000 个字符。");
    const rawImages = Array.isArray(a.images) ? a.images : [];
    if (rawImages.length > 4) throw Error("每条消息最多附带 4 张图片。");
    const images = rawImages.map((item) => {
      const mimeType = ({ "image/png": "image/png", "image/jpeg": "image/jpeg", "image/webp": "image/webp", "image/gif": "image/gif" })[
        item?.mimeType
      ];
      if (!mimeType) throw Error("仅支持 PNG、JPEG、WebP、GIF 图片。");
      const data = typeof item?.data === "string" ? item.data.replace(/^data:[^;]+;base64,/, "").trim() : "";
      if (!data || !/^[A-Za-z0-9+/=\s]+$/.test(data)) throw Error("图片数据无效。");
      const bytes = Buffer.from(data, "base64");
      if (!bytes.length) throw Error("图片数据无效。");
      if (bytes.length > 8 * 1024 * 1024) throw Error("单张图片不能超过 8 MB。");
      return {
        data: bytes.toString("base64"),
        mimeType,
        name: typeof item?.name === "string" && item.name.trim() ? item.name.trim().slice(0, 120) : "图片",
      };
    });
    if (!questionText.trim() && !images.length) throw Error("问题长度应为 1–4000 个字符。");
    const q = questionText.trim() || "请查看图片",
      model = a.model || "";
    const assistant = a.assistant === "inject" ? "inject" : "analysis";
    if (model && (!validModel(model) || model !== settings.data.active))
      throw Error("模型已切换，请刷新页面后继续。");
    let reply = null,
      source = "工作台";
    let patch;
    if (assistant === "inject") {
      if (!model) throw Error("注入助手需要先连接模型，请先在模型设置中配置并连接服务。");
      source = modelLabel(model);
      const meta = {};
      const answer = await askModel(
        c,
        q,
        model,
        "chat",
        emit,
        meta,
        images.map((im) => ({ type: "image", data: im.data, mimeType: im.mimeType })),
        "inject",
      );
      const savedImages = images.length
        ? images.map((im) => flow.saveImage(c.id, im.data, im.mimeType, im.name))
        : undefined;
      reply = {
        a: answer,
        ...(meta.stopped ? { paused: true } : {}),
        ...(meta.thinking?.trim() ? { thinking: meta.thinking } : {}),
        ...(savedImages?.length ? { images: savedImages } : {}),
      };
    } else {
      reply = images.length ? null : instruction(c, q);
      if (!reply) {
        const intent = images.length ? null : watchIntent(q, c);
        if (intent) {
          const out = await handleWatchIntent(q, c, intent, model);
          reply = { a: out.a, action: "watch" };
          source = out.source || "工作台";
        } else {
          if (images.length && !model) throw Error("发送图片需要先连接支持图片输入的模型。");
          source = model ? modelLabel(model) : "本地问答";
          const meta = {};
          const answer = model
            ? await askModel(
                c,
                q,
                model,
                "chat",
                emit,
                meta,
                images.map((im) => ({ type: "image", data: im.data, mimeType: im.mimeType })),
              )
            : localReply(flow.read(a.id), q);
          const savedImages = images.length
            ? images.map((im) => flow.saveImage(c.id, im.data, im.mimeType, im.name))
            : undefined;
          const answerRecord = flow.read(a.id);
          const turn = meta.stopped
            ? { answer }
            : recordTurn(answerRecord, q, answer, !!model, Date.now(), answerRecord.dynamic);
          patch = turn.patch;
          reply = {
            a: turn.answer,
            ...(meta.stopped ? { paused: true } : {}),
            recording: turn.recording,
            action: model && !meta.stopped ? nextStep(c, pi.suggestion) : undefined,
            ...(meta.thinking?.trim() ? { thinking: meta.thinking } : {}),
            ...(savedImages?.length ? { images: savedImages } : {}),
          };
        }
      }
    }
    const item = {
      q,
      ...reply,
      ...(assistant === "inject" ? { assistant: "inject" } : {}),
      source,
      phase: c.phase,
      time: Date.now(),
    };
    const latest = flow.read(a.id);
    const record = flow.saveChat({ ...latest, ...patch }, [...(latest.chat ?? []), item]);
    const watch = watchSummary(record);
    const elevation = pendingElevation;
    pendingElevation = null;
    if (assistant !== "inject" && !reply.paused) void maybeAutoReview();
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
      packaging: record.packaging ?? null,
      ...(elevation ? { elevate: elevation } : {}),
    };
  }

  async function action(a, emit) {
    if (a.op === "state") {
      if (flow.pending && a.id && a.id !== flow.current.id) throw Error("请先停止当前观测并生成报告。");
      if (flow.pending) selectedId = flow.current.id;
      const c = a.id || selectedId ? flow.read(a.id || selectedId) : flow.current;
      selectedId = c?.id;
      return state(c);
    }
    if (a.op === "poll") {
      const c = await flow.refresh(a.id);
      return livePayload(c);
    }
    // 打开控制面板窗口、签发面板地址不修改任务数据，不受工作台忙碌锁影响：AI 回复或长操作进行中也能打开看板。
    if (a.op === "panel-page" || a.op === "panel-window") {
      const c = flow.read(a.id);
      const sid = typeof a.script === "string" ? a.script.trim() : "";
      const script = (c.injections?.scripts ?? []).find((s) => s.id === sid);
      if (!script?.panel) throw Error("控制面板脚本不存在或尚未注册控制面板。");
      const key = issuePanelKey(c.id, sid);
      const url = origin + "/panel/" + c.id + "/" + sid + "?key=" + key;
      if (a.op === "panel-page") return { url, key };
      let launched;
      try {
        launched = openPanelWindow(url);
      } catch (err) {
        launched = { opened: false, reason: err?.message || "无法打开独立窗口" };
      }
      return {
        url,
        key,
        opened: launched?.opened === true,
        mode: launched?.opened === true ? launched.mode || "electron" : "browser",
        ...(launched?.reason ? { reason: String(launched.reason) } : {}),
      };
    }
    // 注入器控制面板页面：用打包脚本的 panel 元数据在独立页面（控制台窗口标签页）中直连 DLL WebSocket，不占用工作台忙碌锁。
    if (a.op === "injector-panel-page" || a.op === "injector-panel-window") {
      const c = flow.read(a.id);
      const sid = typeof a.script === "string" ? a.script.trim() : "";
      const script = (c.injections?.scripts ?? []).find((s) => s.id === sid);
      if (!script?.panel) throw Error("控制面板脚本不存在或尚未注册控制面板。");
      const key = issuePanelKey(c.id, sid);
      const url = origin + "/injector-panel/" + c.id + "/" + sid + "?key=" + key;
      if (a.op === "injector-panel-page") return { url, key };
      let launched;
      try {
        launched = openPanelWindow(url);
      } catch (err) {
        launched = { opened: false, reason: err?.message || "无法打开独立窗口" };
      }
      return {
        url,
        key,
        opened: launched?.opened === true,
        mode: launched?.opened === true ? launched.mode || "electron" : "browser",
        ...(launched?.reason ? { reason: String(launched.reason) } : {}),
      };
    }
    // 暂停当前模型回复并保留已生成内容：不占用工作台忙碌锁，中止正在进行的 Pi 会话请求。
    if (a.op === "ask-stop") {
      const control = activeAsk;
      if (!control) return { stopped: false };
      control.stopped = true;
      try {
        await pi.session.abort();
      } catch {}
      return { stopped: true };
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
        case "panel-trigger": {
          return await flow.triggerScript(a.id, a.script, a.action, a.input);
        }
        case "panel-delete": {
          return state(await flow.removePanel(a.id, a.script));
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
        case "clear": {
          const c = flow.read(a.id);
          if (a.assistant === undefined) {
            const chat = flow.saveChat(c, []).chat;
            pi.clearConversation(c.id);
            return { chat };
          }
          const clearInject = a.assistant === "inject";
          const kept = (c.chat ?? []).filter((t) => (clearInject ? t.assistant !== "inject" : t.assistant === "inject"));
          const chat = flow.saveChat(c, kept).chat;
          pi.clearConversation(c.id, clearInject ? "inject" : "analysis");
          return { chat };
        }
        case "ask":
          return await askAction(a, emit);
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
        case "panel-page":
        case "panel-window": {
          const c = flow.read(a.id);
          const sid = typeof a.script === "string" ? a.script.trim() : "";
          const script = (c.injections?.scripts ?? []).find((s) => s.id === sid);
          if (!script?.panel) throw Error("控制面板脚本不存在或尚未注册控制面板。");
          const key = issuePanelKey(c.id, sid);
          return { url: origin + "/panel/" + c.id + "/" + sid + "?key=" + key, key };
        }
        case "package-start": {
          if (!a.model || !validModel(a.model) || a.model !== settings.data.active)
            throw Error("开启打包会话需要先连接模型并保持当前模型设置。");
          const result = await flow.startPackaging(
            a.id,
            { scripts: a.scripts, port: a.port },
            {
              model: modelLabel(a.model),
              ask: (record, prompt) => askModel(record, prompt, a.model, "package"),
            },
          );
          return state(result.record);
        }
        case "package-build": {
          const result = await flow.rebuildPackage(a.id);
          return state(result.record);
        }
        case "injector-start": {
          const result = await flow.startInjector(a.id);
          return state(result.record);
        }
        case "injector-stop": {
          const result = await flow.stopInjector(a.id);
          return state(result.record);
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
  // 工作台实时流（SSE）：采样、阶段变化和脚本回传日志在产生时立即推送，不再依赖页面轮询。
  const liveClients = new Set();
  const panelClients = new Set();
  const unsubscribeLive = flow.subscribe((c) => {
    if (liveClients.size) {
      let frame = "";
      for (const client of liveClients) {
        if (client.caseId !== c.id) continue;
        if (!frame) frame = "data: " + JSON.stringify(livePayload(c)) + "\n\n";
        try {
          client.res.write(frame);
        } catch {}
      }
    }
    for (const client of panelClients) {
      if (client.caseId !== c.id) continue;
      const payload = panelPayload(c, client.scriptId);
      if (!payload.script?.panel) continue;
      try {
        client.res.write("data: " + JSON.stringify(payload) + "\n\n");
      } catch {}
    }
  });
  const server = createServer(async (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("X-Content-Type-Options", "nosniff");
    const csp =
      "default-src 'self'; connect-src 'self' ws://127.0.0.1:*; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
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
      // MinHook 打包产物下载：仅同源工作台可读取 cases/<任务>/package/TracePiHooks.dll。
      const packageDll = /^\/package\/([a-f0-9-]{36})\.dll$/.exec(pathname);
      if (req.method === "GET" && packageDll) {
        if (req.headers["sec-fetch-site"] !== "same-origin") return fail(403, "请从本地工作台下载");
        const c = flow.read(packageDll[1]);
        const pkg = c.packaging;
        if (!pkg || pkg.status !== "ready" || !pkg.dllFile || !/^[A-Za-z0-9_.-]+\.dll$/.test(pkg.dllFile))
          return fail(409, "打包会话尚未生成可下载的 DLL");
        const file = join(flow.dir, c.id, pkg.dir, pkg.dllFile);
        if (!existsSync(file)) return fail(404, "DLL 文件不存在，请重新编译");
        const bytes = readFileSync(file);
        res.writeHead(200, {
          "Content-Type": "application/vnd.microsoft.portable-executable",
          "Content-Disposition": 'attachment; filename="TracePiHooks-' + c.id.slice(0, 8) + "-" + pkg.arch + '.dll"',
          "Content-Length": bytes.length,
        });
        return res.end(bytes);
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
      // 控制台窗口页面（无访问凭据，具体控制面板由同源 iframe 携带各自的 key 加载）。
      if (req.method === "GET" && pathname === "/panel-hub") {
        const html = readFileSync(join(root, "ui", "panelhub.html"), "utf8");
        res.writeHead(200, {
          "Content-Type": "text/html; charset=utf-8",
          "Content-Security-Policy":
            "default-src 'self'; connect-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; script-src 'self'; frame-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        });
        return res.end(html);
      }
      // 注入器控制面板页面与数据接口（凭任务+脚本绑定的 key；页面直连本机 DLL WebSocket 执行动作与接收事件）。
      const injectorPanelId = /^\/injector-panel\/([a-f0-9-]{36})\/(p[0-9]{1,6})$/.exec(pathname);
      if (req.method === "GET" && injectorPanelId) {
        if (!validPanelKey(query.get("key") || "", injectorPanelId[1], injectorPanelId[2]))
          return fail(403, "控制面板访问凭据无效或已过期，请从工作台重新打开。");
        const html = readFileSync(join(root, "ui", "injpanel.html"), "utf8");
        res.writeHead(200, {
          "Content-Type": "text/html; charset=utf-8",
          "Content-Security-Policy":
            "default-src 'self'; connect-src 'self' ws://127.0.0.1:*; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; frame-ancestors 'self'; base-uri 'none'; form-action 'none'",
        });
        return res.end(html);
      }
      const injectorPanelData = /^\/injector-panel-data\/([a-f0-9-]{36})\/(p[0-9]{1,6})$/.exec(pathname);
      if (req.method === "GET" && injectorPanelData) {
        if (!validPanelKey(query.get("key") || "", injectorPanelData[1], injectorPanelData[2]))
          return fail(403, "控制面板访问凭据无效或已过期。");
        const site = req.headers["sec-fetch-site"];
        if (site && !["same-origin", "none"].includes(String(site))) return fail(403, "请从本地注入器控制面板读取");
        const c = flow.current?.id === injectorPanelData[1] ? flow.current : flow.read(injectorPanelData[1]);
        const payload = injectorPanelPayload(c, injectorPanelData[2]);
        if (!payload.script?.panel) return fail(404, "控制面板不存在或脚本已被移除。");
        res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
        return res.end(JSON.stringify(payload));
      }
      // 控制面板页面与数据/操作/实时日志接口（凭任务+脚本绑定的一次性 key 访问）。
      const panelId = /^\/panel\/([a-f0-9-]{36})\/(p[0-9]{1,6})$/.exec(pathname);
      if (req.method === "GET" && panelId) {
        if (!validPanelKey(query.get("key") || "", panelId[1], panelId[2]))
          return fail(403, "控制面板访问凭据无效或已过期，请从工作台重新打开。");
        const html = readFileSync(join(root, "ui", "panelpage.html"), "utf8");
        res.writeHead(200, {
          "Content-Type": "text/html; charset=utf-8",
          "Content-Security-Policy":
            "default-src 'self'; connect-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; frame-ancestors 'self'; base-uri 'none'; form-action 'none'",
        });
        return res.end(html);
      }
      const panelData = /^\/panel-data\/([a-f0-9-]{36})\/(p[0-9]{1,6})$/.exec(pathname);
      if (req.method === "GET" && panelData) {
        if (!validPanelKey(query.get("key") || "", panelData[1], panelData[2]))
          return fail(403, "控制面板访问凭据无效或已过期。");
        const site = req.headers["sec-fetch-site"];
        if (site && !["same-origin", "none"].includes(String(site))) return fail(403, "请从本地控制面板读取");
        const c = flow.current?.id === panelData[1] ? flow.current : flow.read(panelData[1]);
        const payload = panelPayload(c, panelData[2]);
        if (!payload.script?.panel) return fail(404, "控制面板不存在或脚本已被移除。");
        res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
        return res.end(JSON.stringify(payload));
      }
      const panelEvents = /^\/panel-events\/([a-f0-9-]{36})\/(p[0-9]{1,6})$/.exec(pathname);
      if (req.method === "GET" && panelEvents) {
        if (!validPanelKey(query.get("key") || "", panelEvents[1], panelEvents[2]))
          return fail(403, "控制面板访问凭据无效或已过期。");
        const site = req.headers["sec-fetch-site"];
        if (site && !["same-origin", "none"].includes(String(site))) return fail(403, "请从本地控制面板读取");
        res.writeHead(200, {
          "Content-Type": "text/event-stream; charset=utf-8",
          "Cache-Control": "no-store",
          Connection: "keep-alive",
        });
        res.write("retry: 2000\n\n");
        const client = { caseId: panelEvents[1], scriptId: panelEvents[2], res };
        panelClients.add(client);
        const heartbeat = setInterval(() => {
          try {
            res.write(": ping\n\n");
          } catch {}
        }, 15000);
        heartbeat.unref?.();
        req.on("close", () => {
          clearInterval(heartbeat);
          panelClients.delete(client);
        });
        const c = flow.current?.id === panelEvents[1] ? flow.current : flow.read(panelEvents[1]);
        const initial = panelPayload(c, panelEvents[2]);
        if (initial.script?.panel) res.write("data: " + JSON.stringify(initial) + "\n\n");
        return;
      }
      const panelAction = /^\/panel-action\/([a-f0-9-]{36})\/(p[0-9]{1,6})$/.exec(pathname);
      if (req.method === "POST" && panelAction) {
        if (!validPanelKey(query.get("key") || "", panelAction[1], panelAction[2]))
          return fail(403, "控制面板访问凭据无效或已过期。");
        const site = req.headers["sec-fetch-site"];
        if (site && !["same-origin", "none"].includes(String(site))) return fail(403, "请从本地控制面板操作");
        if (req.headers["content-type"] !== "application/json") return fail(403, "请求格式错误");
        let raw = "";
        req.setEncoding("utf8");
        for await (const part of req) {
          raw += part;
          if (raw.length > 64 * 1024) return fail(413, "请求过长。");
        }
        let body;
        try {
          body = JSON.parse(raw);
        } catch {
          return fail(400, "请求格式错误。");
        }
        const action = typeof body?.action === "string" ? body.action.trim() : "";
        if (!action) return fail(400, "缺少 action。");
        // 面板操作只占用自己的串行锁，不等待 AI 回复等其他工作台操作。
        if (panelActionBusy) return fail(409, "正在执行上一个面板操作，请稍后再试。");
        panelActionBusy = true;
        try {
          const result = await flow.triggerScript(panelAction[1], panelAction[2], action, body?.input);
          res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
          res.end(JSON.stringify(result));
        } finally {
          panelActionBusy = false;
        }
        return;
      }
      // 工作台实时更新流（SSE）：同源页面携带本地令牌订阅当前任务。
      if (req.method === "GET" && pathname === "/events") {
        if (query.get("token") !== token) return fail(403, "请从本地工作台操作");
        const site = req.headers["sec-fetch-site"];
        if (site && !["same-origin", "none"].includes(String(site))) return fail(403, "请从本地工作台操作");
        const caseId = query.get("case") || "";
        if (!/^[a-f0-9-]{36}$/.test(caseId)) return fail(400, "无效任务");
        res.writeHead(200, {
          "Content-Type": "text/event-stream; charset=utf-8",
          "Cache-Control": "no-store",
          Connection: "keep-alive",
        });
        res.write("retry: 2000\n\n");
        const client = { caseId, res };
        liveClients.add(client);
        const heartbeat = setInterval(() => {
          try {
            res.write(": ping\n\n");
          } catch {}
        }, 15000);
        heartbeat.unref?.();
        req.on("close", () => {
          clearInterval(heartbeat);
          liveClients.delete(client);
        });
        const active = flow.current?.id === caseId ? flow.current : undefined;
        if (active) res.write("data: " + JSON.stringify(livePayload(active)) + "\n\n");
        return;
      }
      // 对话中发送的图片：仅同源工作台凭本地令牌读取 cases/<任务>/images/ 下的文件。
      const image = /^\/image\/([a-f0-9-]{36})\/([a-f0-9-]{36}\.(?:png|jpg|webp|gif))$/.exec(pathname);
      if (req.method === "GET" && image) {
        if (query.get("token") !== token) return fail(403, "请从本地工作台查看图片");
        const site = req.headers["sec-fetch-site"];
        if (site && !["same-origin", "none"].includes(String(site))) return fail(403, "请从本地工作台查看图片");
        const file = join(flow.dir, image[1], "images", image[2]);
        if (!existsSync(file)) return fail(404, "图片不存在");
        const type = { png: "image/png", jpg: "image/jpeg", webp: "image/webp", gif: "image/gif" }[image[2].split(".").pop()];
        res.writeHead(200, { "Content-Type": type, "Cache-Control": "private, max-age=3600" });
        return res.end(readFileSync(file));
      }
      // 前端 Markdown 渲染库（marked，显式依赖，仅本地提供）。
      if (req.method === "GET" && pathname === "/marked.esm.js") {
        const content = readFileSync(join(root, "node_modules", "marked", "lib", "marked.esm.js"), "utf8");
        res.writeHead(200, { "Content-Type": "text/javascript; charset=utf-8" });
        return res.end(content);
      }
      if (
        req.method === "GET" &&
        ["/", "/style.css", "/ui.js", "/records.js", "/logo.svg", "/testpage.js", "/testpage.css", "/panelpage.js", "/panelpage.css", "/injpanel.js", "/panelhub.js", "/panelhub.css"].includes(pathname)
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
        if (raw.length > 48 * 1024 * 1024) return fail(413, "请求过长，请减少图片或分批导入。");
      }
      // 普通接口保持 512 KB 上限；带图片的 ask 允许最多 4 张（base64 体积更大）。
      let payload;
      try {
        payload = JSON.parse(raw);
      } catch {
        return fail(400, "请求格式错误。");
      }
      if (raw.length > 512 * 1024 && payload.op !== "ask") return fail(413, "请求过长，请分批导入。");
      // 模型对话的流式返回：按行推送 NDJSON 增量（text/thinking/tool_*），最后一行是 result 或 error。
      if (payload.op === "ask" && payload.stream === true) {
        res.writeHead(200, {
          "Content-Type": "application/x-ndjson; charset=utf-8",
          "Cache-Control": "no-store",
          "X-Accel-Buffering": "no",
        });
        res.flushHeaders?.();
        const emit = (event) => {
          if (res.writableEnded || res.destroyed) return;
          try {
            res.write(JSON.stringify(event) + "\n");
          } catch {}
        };
        try {
          emit({ type: "result", result: await action(payload, emit) });
        } catch (e) {
          const message = String(e.message);
          emit({
            type: "error",
            error: (message.startsWith("Command failed") ? "操作中断或超时，请检查 Python 环境。" : message).slice(0, 300),
          });
        }
        res.end();
        return;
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
    unsubscribeLive();
    for (const client of liveClients) {
      try {
        client.res.end();
      } catch {}
    }
    liveClients.clear();
    for (const client of panelClients) {
      try {
        client.res.end();
      } catch {}
    }
    panelClients.clear();
    stream?.close();
    flow.disconnect();
  });
  await new Promise((ok, fail) => server.once("error", fail).listen(port, "127.0.0.1", ok));
  origin = "http://127.0.0.1:" + server.address().port;
  console.log("TracePi  " + origin + "  ·  关闭此窗口或按 Ctrl+C 停止服务");
  if (open) openMainWindow(origin);
  return { origin, pi, flow, server };
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const at = process.argv.indexOf("--port");
  const port = at > 0 && /^\d+$/.test(process.argv[at + 1] || "") ? Number(process.argv[at + 1]) : 0;
  await start({ port, open: !process.argv.includes("--no-open"), exitOnHandoff: true });
}
