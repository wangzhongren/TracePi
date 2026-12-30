import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { createInterface } from "node:readline";
import { randomUUID } from "node:crypto";
import { existsSync, mkdirSync, writeFileSync, renameSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { resolve, join, dirname, basename } from "node:path";
import { fileURLToPath } from "node:url";
import {
  activeWatch,
  pendingWatch,
  newWatch,
  activatePending,
  ingestSnapshot,
  interruptActive,
  cloneWatches,
  addRuleRevision,
  validEvidenceRefs,
  watchSummary,
  watchBrief,
  watchReportMarkdown,
  featureWatchMarkdown,
  featureWatches,
  ruleView,
  cleanWatchName,
  endReasonLabels,
  type Watch,
  type WatchEndReason,
  type WatchAssessment,
  type Rule,
  type RuleRevision,
  type IdleLog,
} from "../../watch.ts";
import {
  testReadiness,
  validateCandidates,
  parseCandidateAnswer,
  localCandidates,
  evaluateCandidates,
  reviewFeatures,
  testingPrompt,
  structuredRecord,
  testsMarkdown,
  type TestRun,
  type TestCandidate,
} from "../../testing.ts";
import { buildDll, runRunner, sameEngineResults, mergeDllResults, dllCandidates, findCompiler } from "../../dllgen.ts";
import { buildPackagingPrompt, extractHooksSource } from "../../packaging.mjs";
import { compilePackage, PACKAGE_TARGETS } from "../../packager.mjs";
import { compileInjector } from "../../injector.mjs";

export const root = fileURLToPath(new URL("../../", import.meta.url));
export const demo = join(root, "demo", "TraceSample.exe");
const python = join(root, ".venv", "Scripts", "python.exe");

// Frida helpers on Windows can keep inherited pipe handles open after Python exits.
// The worker emits one JSON line only after cleanup. Do not wait for pipe EOF.
export function worker(action: string, ...args: string[]): Promise<any> {
  return new Promise((ok, fail) => {
    const proc = spawn(python, ["-I", join(root, "worker.py"), action, ...args], {
      windowsHide: true,
      stdio: ["ignore", "pipe", "ignore"],
      cwd: root,
    });
    let raw = "",
      done = false;
    const timer = setTimeout(
      () => {
        proc.kill();
        finish(new Error("操作超时，请重试。"));
      },
      action === "pick"
        ? 300000
        : ["static", "peinfo", "strings", "functions", "disasm", "xrefs"].includes(action)
          ? 180000
          : 30000,
    );
    function finish(error?: Error) {
      if (done) return;
      done = true;
      clearTimeout(timer);
      proc.stdout.destroy();
      if (error) return fail(error);
      try {
        const data = JSON.parse(raw);
        if (data.error) return fail(new Error(data.error));
        ok(data.result);
      } catch {
        fail(new Error("分析进程未返回有效数据，请检查 Python 环境。"));
      }
    }
    proc.once("error", finish);
    proc.stdout
      .setEncoding("utf8")
      .on("data", (chunk: string) => {
        raw += chunk;
        if (raw.length > 16 * 1024 * 1024) return finish(new Error("采集内容过长。"));
        if (raw.includes("\n")) finish();
      })
      .on("end", () => finish())
      .on("error", finish);
  });
}

// Frida spawn 通过 CreateProcess 启动样本；样本清单声明 requireAdministrator / highestAvailable
// 而 TracePi 未以管理员身份运行时，CreateProcess 返回 Win32 错误 740（0x2e4），不会弹出 UAC。
export function spawnFailure(message: string, sample?: { elevation?: string | null }): string {
  if (!/0x0*2e4\b|ERROR_ELEVATION_REQUIRED/i.test(message)) return message;
  const level = sample?.elevation;
  const need = level === "requireAdministrator" || level === "highestAvailable";
  return (
    "该程序要求管理员权限" +
    (need ? `（${level}）` : "") +
    "，TracePi 未以管理员身份运行时 Frida 无法启动它（Win32 错误 740 / 0x2e4）。可让分析助手调用 frida_observe 发起管理员权限请求（Windows 会弹出 UAC 确认），或在界面点击「以管理员身份重新启动」；也可以关闭 TracePi 后，右键「启动工作台.cmd」选择「以管理员身份运行」，或在管理员终端执行 node start.mjs。"
  );
}

export const elevationText: Record<string, string> = {
  requireAdministrator: "（需要管理员权限）",
  highestAvailable: "（以最高可用权限运行）",
  asInvoker: "（普通权限）",
};

type Sample = {
  name: string;
  path: string;
  sha: string;
  bytes: number;
  arch: string;
  format: string;
  entry: number;
  image: number;
  subsystem: string;
  elevation?: string | null;
  kind?: "exe" | "dll";
  exports?: { name: string; ordinal: number; forwarder?: string }[];
  exportTotal?: number;
  resources?: { type: string; name: string; lang: number; size: number; pe?: { arch: string; format: string } }[];
  resourceTotal?: number;
  overlay?: number;
  files?: { name: string; kind: "dll" | "exe" | "file"; size: number; arch?: string; format?: string; exports?: number }[];
  fileTotal?: number;
  pefile: string;
  importTotal: number;
  importCount: number;
  sections: { name: string; rva: number; size: number; virtual: number; flags: string; entropy: number }[];
  imports: { name: string; count: number; symbols: string[] }[];
};
type Shot = { arch: string; main: string; modules: string[]; paths?: string[]; image: number };
type Observation = {
  mode?: "spawn";
  interactive?: boolean;
  status?: "running" | "exited" | "detached" | "terminated" | "disconnected";
  samples?: number;
  modulesSeen?: string[];
  modulesTruncated?: boolean;
  // 模块名（小写）到加载路径的映射，用于区分同目录伴随文件、嵌入资源与系统库。
  modulePaths?: Record<string, string>;
  sha: string;
  pid: number;
  frida: string;
  elapsed: number;
  first: Shot;
  last: Shot | null;
};
export type ScriptButtonInput = {
  label: string;
  placeholder?: string;
  default?: string;
  required: boolean;
  multiline: boolean;
};
export type ScriptButton = { id: string; label: string; description?: string; input?: ScriptButtonInput };
export type ScriptPanel = { title: string; description?: string; buttons: ScriptButton[]; registeredAt: string };
export type InjectedScript = {
  id: string;
  purpose: string;
  source: string;
  sample: number;
  injectedAt: string;
  removedAt?: string;
  error?: string;
  events: number;
  panel?: ScriptPanel;
};
export type InjectionEvent = {
  script: string;
  type: "send" | "error";
  at: number;
  sample: number;
  data: string;
};
export type Injections = { scripts: InjectedScript[]; events: InjectionEvent[] };
export type PackageStatus = "preparing" | "converting" | "building" | "ready" | "failed";
export type PackageLog = { at: number; text: string };
export type PackageSession = {
  id: string;
  createdAt: string;
  updatedAt: string;
  scripts: string[];
  scriptSummaries: { id: string; purpose: string; sourceBytes: number }[];
  arch: string;
  port: number;
  status: PackageStatus;
  stage: string;
  attempts: number;
  model?: string;
  dir: string;
  sourceFile?: string;
  dllFile?: string;
  dllBytes?: number;
  dllSha?: string;
  buildLog?: string;
  error?: string;
  logs: PackageLog[];
};
type PackageAgent = { ask: (record: Case, prompt: string) => Promise<string>; model: string };
export type InjectorStatus = "starting" | "running" | "stopping" | "stopped" | "failed" | "exited";
export type InjectorSession = {
  status: InjectorStatus;
  updatedAt: string;
  startedAt?: string;
  pid?: number;
  base?: string;
  arch?: string;
  port?: number;
  dllFile?: string;
  error?: string;
};
const MAX_PACKAGE_SCRIPTS = 12;
const MAX_PACKAGE_SOURCE_CHARS = 120000;
const MAX_PACKAGE_ATTEMPTS = 3;
type WireEvent = { script: string; type: string; at: number; data: string };
type WireInject = { cmd: string; id: string; ok: boolean; error?: string };
type WireReply = Observation & { events?: WireEvent[]; inject?: WireInject };
export type ObserverCommand =
  | "sample"
  | "stop"
  | "stop-close"
  | { cmd: "inject"; id: string; source: string; purpose: string }
  | { cmd: "unload"; id: string }
  | { cmd: "trigger"; id: string; action: string; input?: string };
export type ScriptInfo = {
  id: string;
  purpose: string;
  active: boolean;
  sample: number;
  injectedAt: string;
  removedAt?: string;
  error?: string;
  events: number;
  panel?: ScriptPanel;
};
const MAX_PANEL_BUTTONS = 12;
export const MAX_PANEL_INPUT_CHARS = 4000;
const MAX_SCRIPT_HISTORY = 12;

type CallNote = {
  feature: string;
  functionName: string;
  purpose: string;
  address: string;
  inputs: string;
  outputs: string;
  returnValue: string;
  stack: string;
  observedAt: string;
  source: "手动记录" | "日志导入" | "对话日志";
  recordedAt: string;
};
type FeatureDoc = {
  source?: "AI 整理" | "本地整理" | "功能观察";
  featureId?: string;
  protectedFields?: string[];
  observation?: { sample: number; modules: number };
  name: string;
  description: string;
  prerequisites: string;
  steps: string;
  inputs: string;
  outputs: string;
  expected: string;
  actual: string;
  notes: string;
  updatedAt: string;
};
type AutoReview = {
  enabled: boolean;
  model?: string;
  modelKey?: string;
  requests: number;
  lastAt?: string;
  lastError?: string;
};
type DllInfo = {
  ok: boolean;
  at: string;
  dir: string;
  dll?: string;
  runner?: string;
  dllSha?: string;
  dllBytes?: number;
  runnerSha?: string;
  runnerBytes?: number;
  compiler?: string;
  output?: string;
  error?: string;
};
type Case = {
  features?: FeatureDoc[];
  calls?: CallNote[];
  id: string;
  created: string;
  sample: Sample;
  example: boolean;
  observedAt?: string;
  phase: "static" | "observing" | "ended" | "complete" | "failed";
  dynamic?: Observation;
  error?: string;
  report?: string;
  review?: { goal: string; model: string; plan?: string; conclusion?: string };
  watches?: Watch[];
  idle?: IdleLog;
  autoReview?: AutoReview;
  tests?: TestRun;
  dll?: DllInfo;
  injections?: Injections;
  packaging?: PackageSession;
  injector?: InjectorSession;
  // 之前观测会话累计的采样数；重新开始观测时新会话的采样编号从这里继续。
  sampleBase?: number;
  // 观测重连前累计的运行时长（毫秒），重连后新的 worker 计时从这里继续。
  elapsedBase?: number;
  chat?: {
    q: string;
    a: string;
    thinking?: string;
    images?: { file: string; name: string; mime: string; bytes: number }[];
    phase: string;
    source: string;
    assistant?: "inject";
    time: number;
    action?: string;
    recording?: {
      names: string[];
      docs: number;
      added: number;
      updated: number;
      source: string;
      limit?: boolean;
    };
  }[];
};
type Review = { goal: string; model: string; ask: (record: Case, prompt: string) => Promise<string> };

// One private pipe per newly spawned child. Only fixed sample/stop commands and
// AI-authored Frida probe scripts (sent over the pipe, never as process ids) are accepted.
// Events stream back on the same pipe as they arrive (lines shaped {"events": [...]}); command
// replies ({"result": ...}) are matched to the single in-flight request.
// attach 模式重新连接到仍在运行的目标进程（不启动新进程），用于观测连接中断或服务重启后继续观测。
function openObserver(
  sample: Sample,
  options: { attach?: { pid: number; base: number }; onEvents?: (events: WireEvent[]) => void } = {},
) {
  const attach = options.attach;
  const args = ["-I", join(root, "worker.py"), attach ? "attach" : "watch", sample.path, sample.sha];
  if (attach) args.push(String(attach.pid), String(Math.max(1, attach.base)));
  const proc = spawn(python, args, {
    windowsHide: true,
    stdio: ["pipe", "pipe", "ignore"],
    cwd: root,
  });
  const lines = createInterface({ input: proc.stdout, crlfDelay: Infinity });
  const replies = lines[Symbol.asyncIterator]();
  let closed = false;
  let chain: Promise<unknown> = Promise.resolve();
  let pending: { resolve: (reply: WireReply) => void; reject: (error: Error) => void } | undefined;
  let timer: NodeJS.Timeout | undefined;
  function close() {
    if (closed) return;
    closed = true;
    proc.stdin.end();
    lines.close();
    proc.stdout.destroy();
    if (timer) clearTimeout(timer);
    const waiting = pending;
    pending = undefined;
    waiting?.reject(Error("观测会话已断开。"));
  }
  function kill() {
    close();
    try {
      proc.kill();
    } catch {}
  }
  proc.on("error", close);
  proc.stdin.on("error", close);
  proc.stdout.on("error", close);
  function settle(value: string) {
    let parsed: any;
    try {
      parsed = JSON.parse(value);
    } catch {
      return;
    }
    if (Array.isArray(parsed?.events)) {
      try {
        options.onEvents?.(parsed.events);
      } catch {}
      return;
    }
    if (!pending) return;
    const waiting = pending;
    pending = undefined;
    if (timer) clearTimeout(timer);
    const { result, error } = parsed ?? {};
    if (error) return waiting.reject(Error(error));
    if (!result?.first?.modules?.length || result.sha !== sample.sha || !result.interactive)
      return waiting.reject(Error("未获取到同一样本的有效快照。"));
    waiting.resolve(result);
  }
  (async () => {
    try {
      for await (const line of replies) {
        if (closed) break;
        settle(line);
      }
    } catch {}
    if (!closed) {
      const waiting = pending;
      pending = undefined;
      if (timer) clearTimeout(timer);
      waiting?.reject(Error("观测器未返回结果，进程状态未知。"));
      close();
    }
  })();
  function send(command?: ObserverCommand): Promise<WireReply> {
    if (closed) return Promise.reject(Error("观测会话已断开。"));
    return new Promise((resolve, reject) => {
      pending = { resolve, reject };
      timer = setTimeout(
        () => {
          pending = undefined;
          close();
          proc.kill();
          reject(Error("观测器未返回结果，进程状态未知。"));
        },
        command ? (typeof command === "object" ? 15000 : 8000) : attach ? 30000 : 60000,
      );
      timer.unref?.();
      try {
        if (command) proc.stdin.write((typeof command === "string" ? command : JSON.stringify(command)) + "\n");
      } catch (err) {
        clearTimeout(timer);
        pending = undefined;
        close();
        reject(err instanceof Error ? err : Error(String(err)));
      }
    });
  }
  // Serialize commands on the single pipe so concurrent sampling and injection replies never interleave.
  function request(command?: ObserverCommand): Promise<WireReply> {
    const run = chain.then(() => send(command));
    chain = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }
  return { request, close, kill };
}
const endLabels = {
  running: "观测中",
  exited: "程序已退出",
  detached: "已停止观测，未主动关闭程序",
  terminated: "已按用户选择结束主进程",
  disconnected: "观测连接中断，进程状态未知",
};

const hex = (n: number) => "0x" + n.toString(16).toUpperCase();
const md = (s: string) =>
  s.replace(/[\x00-\x1f\u202a-\u202e\u2066-\u2069]/g, " ").replace(/[\\`*_{}[\]()<>#+!|~&]/g, "\\$&");

function rememberModules(d: Observation, previous?: Observation) {
  const names = new Map<string, string>();
  const paths: Record<string, string> = { ...(previous?.modulePaths ?? {}) };
  const add = (list: string[], listPaths?: string[]) => {
    list.forEach((name, i) => {
      const key = name.toLowerCase();
      if (!names.has(key)) names.set(key, name);
      const path = listPaths?.[i];
      if (path && !paths[key]) paths[key] = path;
    });
  };
  if (previous?.modulesSeen) add(previous.modulesSeen);
  add(d.first.modules, d.first.paths);
  if (d.last) add(d.last.modules, d.last.paths);
  d.modulesSeen = Array.from(names.values()).slice(0, 2048);
  d.modulesTruncated = previous?.modulesTruncated || names.size > 2048;
  if (Object.keys(paths).length) d.modulePaths = paths;
}

export type ModuleOrigin = {
  name: string;
  path: string;
  origin: "same" | "embedded" | "system" | "other" | "unknown";
};
export const originLabels: Record<ModuleOrigin["origin"], string> = {
  same: "同目录伴随",
  embedded: "嵌入资源",
  system: "系统",
  other: "其他路径",
  unknown: "未知",
};

const SYSTEM_DIR = /[\\/]windows[\\/](?:system32|syswow64|winsxs|systemapps|systemresources|servicing)[\\/]/i;

function sampleDirectory(p: string) {
  const lower = String(p ?? "").toLowerCase();
  const cut = Math.max(lower.lastIndexOf("\\"), lower.lastIndexOf("/"));
  return cut > 0 ? lower.slice(0, cut) : lower;
}

// 按加载路径把运行时模块归类：同目录伴随文件、与嵌入的 PE 资源同名、Windows 系统目录或其他。
export function moduleOrigins(c: Case): ModuleOrigin[] {
  const d = c.dynamic;
  if (!d) return [];
  const modules = d.modulesSeen ?? [...new Set([...d.first.modules, ...(d.last?.modules ?? [])])];
  const paths = d.modulePaths ?? {};
  const folderOfSample = sampleDirectory(c.sample.path);
  const embedded = new Set((c.sample.resources ?? []).filter((r) => r.pe).map((r) => r.name.toLowerCase()));
  return modules.map((name) => {
    const path = paths[name.toLowerCase()] ?? "";
    if (!path) return { name, path, origin: "unknown" as const };
    const lower = path.toLowerCase();
    const cut = Math.max(lower.lastIndexOf("\\"), lower.lastIndexOf("/"));
    const file = lower.slice(cut + 1);
    const folder = lower.slice(0, cut);
    const origin: ModuleOrigin["origin"] =
      folder === folderOfSample
        ? "same"
        : embedded.has(file)
          ? "embedded"
          : SYSTEM_DIR.test(lower)
            ? "system"
            : "other";
    return { name, path, origin };
  });
}

export function compare(c: Case) {
  const s = c.sample,
    d = c.dynamic;
  if (!d) return null;
  const modules = d.modulesSeen ?? [...new Set([...d.first.modules, ...(d.last?.modules ?? [])])];
  const names = new Set(modules.map((n) => n.toLowerCase()));
  const matched = s.imports.filter((i) => names.has(i.name.toLowerCase())).map((i) => i.name);
  const missing = s.imports.filter((i) => !names.has(i.name.toLowerCase())).map((i) => i.name);
  return {
    modules,
    matched,
    missing,
    origins: moduleOrigins(c),
    archMatch: d.first.arch === s.arch,
    imageMatch: d.first.image === s.image,
  };
}

export function featureMarkdown(c: Case, index?: number) {
  const lines: string[] = [];
  for (const [i, f] of (c.features ?? []).entries()) {
    if (index !== undefined && i !== index) continue;
    const refs = (c.calls ?? []).flatMap((r, j) => (r.feature === f.name ? ["#" + (j + 1)] : []));
    lines.push(
      "## 功能文档 · " + md(f.name),
      "",
      "更新时间 " + f.updatedAt,
      "",
      ...(f.source
        ? [
            "来源　" +
              f.source +
              (f.source === "功能观察" ? " · 由对话目标创建的观察文档，待补充字段。" : " · 依据对话归纳，需结合原始记录核对。"),
            "",
          ]
        : []),
      ...(f.observation
        ? [`最近整理时参考第 ${f.observation.sample} 次采样，共 ${f.observation.modules} 个模块。`, ""]
        : []),
      "关联调用　" + (refs.join("、") || (f.source ? "待验证，尚无对应调用日志" : "暂无")),
      "",
    );
    for (const [title, value] of [
      ["功能用途", f.description],
      ["前置条件", f.prerequisites],
      ["操作步骤", f.steps],
      ["输入约定", f.inputs],
      ["输出约定", f.outputs],
      ["预期结果", f.expected],
      ["实测结果与差异", f.actual],
      ["备注与限制", f.notes],
    ]) {
      lines.push(
        "**" + title + "**",
        "",
        ...(value ? value.split(/\r?\n/).map((line) => md(line) + "  ") : ["未记录"]),
        "",
      );
    }
    const watches = featureWatches(c, f, f.featureId);
    if (watches.length) lines.push(...featureWatchMarkdown(c, watches), "");
  }
  return lines.join("\n");
}

function injectionMarkdown(c: Case) {
  const scripts = c.injections?.scripts ?? [];
  const events = c.injections?.events ?? [];
  if (!scripts.length && !events.length) return "";
  const lines = [
    "## Frida 注入采集",
    "",
    "注入脚本由模型在主聊天中编写，经本地观测会话载入目标进程。回传数据只代表脚本记录到的运行时事件。",
    "",
    "| 脚本 | 用途 | 注入采样 | 状态 | 回传条数 |",
    "|---|---|---:|---|---:|",
    ...scripts.map(
      (s) =>
        "| " +
        [
          md(s.id),
          md(s.purpose || "—"),
          String(s.sample),
          s.error ? "失败：" + md(s.error) : s.removedAt ? "已卸载" : "运行中",
          String(s.events),
        ].join(" | ") +
        " |",
    ),
  ];
  if (events.length) {
    lines.push("", "| 脚本 | 类型 | 采样 | 数据 |", "|---|---|---:|---|");
    for (const e of events)
      lines.push(
        "| " +
          [md(e.script), e.type === "error" ? "错误" : "send", String(e.sample), md(e.data)].join(" | ") +
          " |",
      );
  } else lines.push("", "尚未收到脚本回传的数据。");
  lines.push("");
  return lines.join("\n");
}
export function renderReport(c: Case) {
  const s = c.sample,
    d = c.dynamic,
    x = compare(c);
  if (
    !["complete", "failed"].includes(c.phase) ||
    !c.observedAt ||
    (!d && !c.error) ||
    (d && d.sha !== s.sha)
  )
    throw Error("缺少同一样本的动态观测记录。");
  const lines = [
    "# Windows 逆向分析报告 · " + md(s.name),
    "",
    "任务 " + c.id + "　｜　开始时间 " + c.created,
    "",
    "SHA-256　" + s.sha,
    "",
    "## 分析结论",
    "",
    ...(d && x
      ? [
          "主模块运行架构 " +
            d.first.arch +
            "，与 PE 头" +
            (x.archMatch ? "一致" : "不一致") +
            "。映像大小" +
            (x.imageMatch ? "一致" : "存在差异") +
            "。[S1][D1]",
          "",
          "在 " +
            s.imports.length +
            " 个列出的普通导入库中，" +
            x.matched.length +
            " 个同名模块出现在快照中。[S2][D1]" +
            (d.modulesSeen ? "[D3]" : d.last ? "[D2]" : ""),
          "",
          "未观测到同名模块的导入库　" + (x.missing.map(md).join("、") || "无"),
        ]
      : ["动态验证未完成。以下仅有静态证据，无法确认运行行为。"]),
    ...(c.review
      ? [
          "",
          "## Pi 研判（模型推断）",
          "",
          "目标　" + md(c.review.goal) + "　·　" + md(c.review.model),
          "",
          "静态假设　" + md(c.review.plan || "未取得含静态证据引用的假设。"),
          "",
          "验证结果　" + md(c.review.conclusion || "未取得可引用的动态研判，请以原始证据为准。"),
        ]
      : []),
    "",
    "## 静态分析",
    "",
    "[S1] " +
      s.format +
      " · " +
      s.arch +
      " · " +
      s.subsystem +
      " · " +
      s.bytes +
      " 字节 · pefile " +
      s.pefile,
    "",
    "入口 RVA " + hex(s.entry) + "，映像大小 " + s.image + " 字节。",
    ...(s.elevation ? ["", "执行级别 " + s.elevation + (elevationText[s.elevation] ?? "")] : []),
    ...(s.kind === "dll" ? ["", "样本类型　DLL（动态链接库）"] : []),
    ...(s.overlay ? ["", "覆盖层　PE 末尾还有 " + s.overlay + " 字节附加数据（未解析）。"] : []),
    "",
    "| 区段 | RVA | 原始字节 | 虚拟字节 | 权限 | 熵 |",
    "|---|---|---:|---:|---|---:|",
    ...s.sections.map(
      (t) => "| " + [md(t.name), hex(t.rva), t.size, t.virtual, t.flags, t.entropy].join(" | ") + " |",
    ),
    "",
    "[S2] 普通导入表共 " +
      s.importTotal +
      " 个库、" +
      s.importCount +
      " 个符号。最多展示 128 个库，每库 200 个符号。",
    "",
    ...s.imports.map((i) => "- " + md(i.name) + "（" + i.count + "） " + i.symbols.map(md).join("、")),
    "",
    ...(s.exports?.length
      ? [
          "### 导出表（" +
            (s.exportTotal ?? s.exports.length) +
            " 个符号" +
            ((s.exportTotal ?? 0) > s.exports.length ? "，列出前 " + s.exports.length + " 个" : "") +
            "）",
          "",
          s.exports.map((e) => md(e.name) + (e.forwarder ? " → " + md(e.forwarder) : "")).join("、"),
          "",
        ]
      : []),
    ...(s.resources?.length
      ? [
          "### 嵌入资源（共 " +
            (s.resourceTotal ?? s.resources.length) +
            " 项" +
            (s.resources.some((r) => r.pe) ? "，含嵌入 PE" : "") +
            "）",
          "",
          "| 类型 | 名称 | 语言 | 大小 | 嵌入 PE |",
          "|---|---|---:|---:|---|",
          ...s.resources.map(
            (r) =>
              "| " +
              [md(r.type), md(r.name), r.lang, r.size, r.pe ? r.pe.arch + " " + r.pe.format : "—"].join(" | ") +
              " |",
          ),
          "",
        ]
      : []),
    ...(s.files?.length
      ? [
          "### 同目录文件（共 " +
            (s.fileTotal ?? s.files.length) +
            " 个" +
            ((s.fileTotal ?? 0) > s.files.length ? "，列出前 " + s.files.length + " 个" : "") +
            "）",
          "",
          "| 文件 | 类型 | 架构 | 大小 | 导出 |",
          "|---|---|---|---:|---:|",
          ...s.files.map(
            (f) =>
              "| " +
              [
                md(f.name),
                f.kind === "dll" ? "DLL" : f.kind === "exe" ? "EXE" : "文件",
                (f.arch ?? "—") + (f.format ? " " + f.format : ""),
                f.size,
                f.exports === undefined ? "—" : String(f.exports),
              ].join(" | ") +
              " |",
          ),
          "",
        ]
      : []),
    "## Frida 动态观测",
    "",
    "观测时间 " + c.observedAt,
    "",
  ];
  if (d) {
    const spawned = d.mode === "spawn";
    if (d.interactive && d.status)
      lines.push(`手动结束观测 · 共采样 ${d.samples} 次 · ${endLabels[d.status]}`, "");
    lines.push(
      "Frida " +
        d.frida +
        (spawned ? " · Spawn" : "") +
        " · PID " +
        d.pid +
        " · " +
        d.elapsed +
        " ms · 主模块 " +
        md(d.first.main) +
        " · 映像 " +
        d.first.image +
        " 字节",
      "",
      (spawned ? "[D1] 恢复运行前　" : "[D1] 首次快照　") + d.first.modules.map(md).join("、"),
      "",
      d.last
        ? (d.interactive
            ? "[D2] 最后一次有效快照　"
            : spawned
              ? "[D2] 恢复运行约 1.2 秒后　"
              : "[D2] 第二次快照　") + d.last.modules.map(md).join("、")
        : "未取得恢复运行后的快照。",
    );
    if (d.modulesSeen)
      lines.push(
        "",
        "## 观测期间的模块清单",
        "",
        "[D3] 按名称去重，共 " +
          d.modulesSeen.length +
          " 个模块。" +
          (d.modulesTruncated ? "已达 2048 项上限。" : ""),
        "",
        d.modulesSeen.map(md).join("、"),
      );
    const nonSystem = moduleOrigins(c).filter((o) => o.path && o.origin !== "system");
    if (nonSystem.length)
      lines.push(
        "",
        "### 非系统模块的加载路径",
        "",
        ...nonSystem.slice(0, 80).map((o) => "- " + md(o.name) + "（" + originLabels[o.origin] + "）　" + md(o.path)),
        ...(nonSystem.length > 80 ? ["", "仅列出前 80 项。"] : []),
      );
    lines.push("", "## 功能调用记录", "");
    if (!c.calls?.length) lines.push("未录入调用记录。模块快照无法确认具体函数调用。");
    else {
      lines.push(
        "记录来自对话中的日志、手动记录或本机导入。模块快照不能独立验证这些调用。",
        "",
        "| 序号 | 功能 | 函数 | 功能说明 | 地址 | 入参 | 出参 | 返回值 | 调用栈 | 时间 | 来源 |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
        ...c.calls.map(
          (r, i) =>
            "| " +
            [
              String(i + 1),
              r.feature,
              r.functionName,
              r.purpose,
              r.address,
              r.inputs,
              r.outputs,
              r.returnValue,
              r.stack.replace(/\r?\n/g, " ← "),
              r.observedAt || "记录于 " + r.recordedAt,
              r.source,
            ]
              .map((v) => md(v || "—"))
              .join(" | ") +
            " |",
        ),
      );
    }
  } else lines.push("失败原因　" + md(c.error!));
  if (c.injections?.scripts?.length || c.injections?.events?.length) lines.push("", injectionMarkdown(c));
  if (c.watches?.length) lines.push("", watchReportMarkdown(c));
  if (c.features?.length) lines.push("", featureMarkdown(c));
  if (c.tests) lines.push("", testsMarkdown(c));
  lines.push(
    "",
    "## 覆盖范围与限制",
    "",
    "本次分析覆盖 PE 结构、普通导入和模块快照，每次最多记录 512 个模块。报告对照首次和最后一次有效快照，可能漏掉期间短暂加载的模块。观测器与系统依赖均可能引入额外模块。模块已加载不能证明某函数已执行。功能观察只反映相邻采样时刻的模块列表差异，属于时间相关、待验证的线索；测试结果只针对本记录计算，不重新启动目标程序，也不代表目标程序的普遍行为。Frida 注入采集的数据由模型编写的脚本回传，只说明脚本记录到的运行时事件；脚本未记录到调用不能证明函数未执行，关键字段应结合其他证据核对。",
    "",
  );
  return lines.join("\n");
}

// The in-memory selection is the execution authority. Archived JSON never authorizes a launch.
function mergeInjections(
  base: Injections | undefined,
  command: ObserverCommand,
  result: WireInject | undefined,
  sample: number,
  at: string,
  ended: boolean,
): Injections | undefined {
  const scripts = (base?.scripts ?? []).map((s) => ({ ...s }));
  const events = base?.events ?? [];
  let touched = !!base;
  if (typeof command === "object" && command.cmd === "inject" && !scripts.some((s) => s.id === command.id)) {
    const ok = result?.ok === true;
    scripts.push({
      id: command.id,
      purpose: command.purpose,
      source: ok ? command.source : "",
      sample,
      injectedAt: at,
      ...(ok ? {} : { removedAt: at, error: String(result?.error ?? "脚本注入失败。").slice(0, 400) }),
      events: 0,
    });
    touched = true;
  }
  if (typeof command === "object" && command.cmd === "unload") {
    const entry = scripts.find((s) => s.id === command.id && !s.removedAt);
    if (entry && result?.ok) {
      entry.removedAt = at;
      touched = true;
    }
  }
  if (ended) {
    for (const s of scripts)
      if (!s.removedAt) {
        s.removedAt = at;
        touched = true;
      }
  }
  // 已注册控制面板的脚本不参与历史裁剪：面板挂在脚本条目上，删掉脚本等于丢面板。
  while (scripts.filter((s) => s.removedAt && !s.panel).length > MAX_SCRIPT_HISTORY) {
    const index = scripts.findIndex((s) => s.removedAt && !s.panel);
    if (index < 0) break;
    scripts.splice(index, 1);
    touched = true;
  }
  if (!touched) return base;
  return { scripts, events };
}
function toEvent(raw: WireEvent, sample: number): InjectionEvent | undefined {
  if (!raw || typeof raw !== "object") return undefined;
  const id = String(raw.script ?? "").slice(0, 16);
  if (!id) return undefined;
  let data = "";
  if (typeof raw.data === "string") data = raw.data;
  else {
    try {
      data = JSON.stringify(raw.data ?? null);
    } catch {
      data = String(raw.data ?? "");
    }
  }
  return {
    script: id,
    type: raw.type === "error" ? "error" : "send",
    at: Number.isFinite(Number(raw.at)) ? Number(raw.at) : 0,
    sample,
    data,
  };
}
// 追加事件到已有脚本，不设条数或字符上限。
function appendEvents(base: Injections | undefined, events: InjectionEvent[]): Injections | undefined {
  if (!base || !events.length) return base;
  const scripts = base.scripts.map((s) => ({ ...s }));
  const out = base.events.slice();
  let changed = false;
  for (const event of events) {
    const entry = scripts.find((s) => s.id === event.script);
    if (!entry) continue;
    entry.events += 1;
    out.push(event);
    changed = true;
  }
  return changed ? { scripts, events: out } : base;
}
// 新的 Frida 会话不会保留旧进程中载入的脚本；重连或重新启动后把它们标记为已停止。
function stopInjectedScripts(injections: Injections | undefined, at: string, reason: string) {
  if (!injections || !injections.scripts.some((s) => !s.removedAt)) return injections;
  return {
    ...injections,
    scripts: injections.scripts.map((s) => (s.removedAt ? s : { ...s, removedAt: at, error: s.error ?? reason })),
  };
}

export class Workflow {
  dir: string;
  current?: Case;
  busy = false;
  private observer?: ReturnType<typeof openObserver>;
  private refreshing?: Promise<Case>;
  private review?: Review;
  private lastInject?: WireInject;
  private deferredEvents: { caseId: string; event: InjectionEvent }[] = [];
  private packagingJobs = new Set<string>();
  private injectorJobs = new Map<string, { child: ChildProcess; stopping: boolean }>();
  private listeners = new Set<(c: Case) => void>();
  private saveTimer?: NodeJS.Timeout;
  get pending() {
    return this.current?.phase === "observing" || this.current?.phase === "ended";
  }
  // 订阅活动任务的实时变化（采样、流式事件、阶段切换），供 SSE 推送到工作台。
  subscribe(fn: (c: Case) => void) {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }
  private notify(c: Case) {
    for (const fn of this.listeners) {
      try {
        fn(c);
      } catch {}
    }
  }
  private scheduleSave(c: Case) {
    if (this.saveTimer) return;
    this.saveTimer = setTimeout(() => {
      this.saveTimer = undefined;
      const cur = this.current;
      if (cur && cur.id === c.id && cur.phase === "observing") this.save(cur);
    }, 300);
    this.saveTimer.unref?.();
  }
  // worker 实时推送脚本事件：直接追加到当前任务，不设条数或长度上限；脚本尚未登记时先暂存。
  private onObserverEvents = (raw: WireEvent[]) => {
    const c = this.current;
    if (!c || c.phase !== "observing" || !Array.isArray(raw) || !raw.length) return;
    const sample = c.dynamic?.samples ?? 0;
    const scripts = c.injections?.scripts ?? [];
    const fresh: InjectionEvent[] = [];
    for (const item of raw) {
      const event = toEvent(item, sample);
      if (!event) continue;
      if (scripts.some((s) => s.id === event.script)) fresh.push(event);
      else this.deferredEvents.push({ caseId: c.id, event });
    }
    const injections = appendEvents(c.injections, fresh);
    if (!injections || injections === c.injections) return;
    const next = { ...c, injections };
    this.current = next;
    this.scheduleSave(next);
    this.notify(next);
  };
  disconnect() {
    this.observer?.close();
    this.observer = undefined;
    this.review = undefined;
    if (this.saveTimer) {
      clearTimeout(this.saveTimer);
      this.saveTimer = undefined;
    }
  }
  cancelReview() {
    this.review = undefined;
  }
  constructor(dir = join(root, "cases")) {
    this.dir = dir;
    mkdirSync(dir, { recursive: true });
  }
  private save(c: Case, includeReport = false) {
    const folder = join(this.dir, c.id);
    mkdirSync(folder, { recursive: true });
    for (const [name, data] of [
      ["case.json", JSON.stringify(c, null, 2)],
      ["features.md", c.features?.length ? featureMarkdown(c) : undefined],
      ["report.md", includeReport ? c.report : undefined],
    ]) {
      if (!data) continue;
      const dest = join(folder, name!);
      writeFileSync(dest + ".tmp", data, "utf8");
      renameSync(dest + ".tmp", dest);
    }
  }
  // Replace the active in-memory record and persist it atomically.
  private replace(next: Case, includeReport = false) {
    this.current = next;
    this.save(next, includeReport);
    return next;
  }
  read(id: string): Case {
    if (this.current?.id === id) return this.current;
    if (!/^[0-9a-f-]{36}$/.test(id)) throw Error("无效任务");
    const record = JSON.parse(readFileSync(join(this.dir, id, "case.json"), "utf8"));
    if (record.id !== id) throw Error("记录不匹配");
    if (
      record.packaging &&
      ["preparing", "converting", "building"].includes(record.packaging.status) &&
      !this.packagingJobs.has(id)
    ) {
      record.packaging = {
        ...record.packaging,
        status: "failed",
        stage: "已中断",
        error: "服务重启或任务重新读取时打包会话已中断，可重新开启打包会话或点击「重新编译」。",
        updatedAt: new Date().toISOString(),
      };
    }
    if (
      record.injector &&
      ["starting", "running", "stopping"].includes(record.injector.status) &&
      !this.injectorJobs.has(id)
    ) {
      record.injector = {
        ...record.injector,
        status: "stopped",
        error: "服务重启或任务重新读取时注入器会话已结束，需要重新使用「测试」视图的「启动并注入」。",
        updatedAt: new Date().toISOString(),
      };
    }
    // A saved PID is never authority to launch or close an application. Service restart
    // recovery (recover) may only re-attach for observation after verifying the main module name.
    if (record.phase === "observing") {
      record.phase = "ended";
      if (record.dynamic) record.dynamic.status = "disconnected";
      record.watches = interruptActive(record, new Date().toISOString());
      if (record.autoReview?.enabled)
        record.autoReview = { ...record.autoReview, enabled: false, lastError: "服务重启或重新读取，自动研判已停止。" };
    }
    return record;
  }
  saveChat(c: Case, turns: NonNullable<Case["chat"]>) {
    if (this.busy) throw Error("当前正在分析，请稍后重试。");
    const updated = { ...c, chat: turns };
    this.save(updated);
    if (this.current?.id === c.id) this.current = updated;
    return updated;
  }
  // 保存对话附带的图片到 cases/<任务 ID>/images/，聊天记录只保留文件元数据，避免把 base64 写进 case.json。
  saveImage(id: string, data: string, mimeType: string, name = "图片") {
    const ext = ({ "image/png": "png", "image/jpeg": "jpg", "image/webp": "webp", "image/gif": "gif" } as Record<string, string>)[mimeType];
    if (!ext) throw Error("仅支持 PNG、JPEG、WebP、GIF 图片。");
    if (!/^[a-f0-9-]{36}$/.test(id)) throw Error("无效任务");
    const bytes = Buffer.from(data, "base64");
    if (!bytes.length) throw Error("图片数据无效。");
    const folder = join(this.dir, id, "images");
    mkdirSync(folder, { recursive: true });
    const file = randomUUID() + "." + ext;
    writeFileSync(join(folder, file), bytes);
    return { file, name: String(name || "图片").slice(0, 120), mime: mimeType, bytes: bytes.length };
  }
  saveFeature(id: string, input: Partial<FeatureDoc>) {
    const c = this.read(id);
    if (this.busy || c.report || !input || typeof input !== "object") throw Error("该任务不能编辑文档。");
    function field(key: keyof FeatureDoc, limit = 3000) {
      const v = input[key] ?? "";
      if (typeof v !== "string" || v.length > limit) throw Error("文档字段太长或格式无效。");
      return v.trim();
    }
    const doc: FeatureDoc = {
      name: field("name", 120),
      description: field("description"),
      prerequisites: field("prerequisites"),
      steps: field("steps"),
      inputs: field("inputs"),
      outputs: field("outputs"),
      expected: field("expected"),
      actual: field("actual"),
      notes: field("notes"),
      updatedAt: new Date().toISOString(),
    };
    if (!doc.name || /[\r\n]/.test(doc.name)) throw Error("请填写功能名称。");
    const features = [...(c.features ?? [])];
    const i = features.findIndex((f) => f.name === doc.name);
    if (i < 0 && features.length >= 100) throw Error("每个任务最多 100 份文档。");
    const previous = features[i];
    doc.source = previous?.source;
    doc.observation = previous?.observation;
    if (previous?.featureId) doc.featureId = previous.featureId;
    const locked = new Set(previous?.protectedFields);
    for (const field of [
      "description",
      "prerequisites",
      "steps",
      "inputs",
      "outputs",
      "expected",
      "actual",
      "notes",
    ] as const) {
      if (doc[field] !== (previous?.[field] ?? "") || (!previous?.source && doc[field])) locked.add(field);
    }
    doc.protectedFields = [...locked];
    features[i < 0 ? features.length : i] = doc;
    const updated = { ...c, features };
    this.save(updated);
    if (this.current?.id === id) this.current = updated;
    return features;
  }
  addCalls(id: string, input: unknown, imported: boolean) {
    const c = this.read(id);
    if (this.busy || !["observing", "ended"].includes(c.phase) || !c.dynamic)
      throw Error("启动观测后、生成报告前可以添加调用记录。");
    if (
      !Array.isArray(input) ||
      !input.length ||
      input.length > (imported ? 100 : 1) ||
      (c.calls?.length ?? 0) + input.length > 500
    )
      throw Error("每次可导入 1–100 条，每个任务最多 500 条。");
    const newRows = input.map((r): CallNote => {
      if (!r || typeof r !== "object" || Array.isArray(r)) throw Error("每条记录应为 JSON 对象。");
      function field(name: string, limit: number) {
        const value = r[name];
        const text = value == null ? "" : typeof value === "string" ? value.trim() : JSON.stringify(value);
        if (text.length > limit) throw Error(name + " 超过 " + limit + " 个字符。");
        return text;
      }
      const feature = field("feature", 120),
        functionName = field("functionName", 200);
      if (!feature && !functionName) throw Error("请至少填写功能或函数名。");
      const stack = Array.isArray(r.stack)
        ? r.stack.map((v: unknown) => (typeof v === "string" ? v : JSON.stringify(v))).join("\n")
        : field("stack", 4000);
      if (stack.length > 4000) throw Error("调用栈超过 4000 个字符。");
      return {
        feature,
        functionName,
        stack,
        purpose: field("purpose", 600),
        address: field("address", 160),
        inputs: field("inputs", 1600),
        outputs: field("outputs", 1600),
        returnValue: field("returnValue", 1000),
        observedAt: field("observedAt", 64),
        recordedAt: new Date().toISOString(),
        source: imported ? "日志导入" : "手动记录",
      };
    });
    const updated = { ...c, calls: [...(c.calls ?? []), ...newRows] };
    this.save(updated);
    if (this.current?.id === id) this.current = updated;
    return updated.calls;
  }

  // ---------- 第二阶段：持续功能观察 ----------
  private featureSetup(
    c: Case,
    name: string,
    at: string,
  ): { featureId: string; round: number; features: FeatureDoc[] } {
    const watches = c.watches ?? [];
    const existing = watches.find((w) => w.name === name);
    const doc = (c.features ?? []).find((f) => f.name === name);
    const featureId = existing?.featureId ?? doc?.featureId ?? randomUUID();
    const round = watches.filter((w) => w.featureId === featureId).length + 1;
    const features = [...(c.features ?? [])];
    const index = features.findIndex((f) => f.name === name);
    if (index < 0) {
      if (features.length >= 100) throw Error("每个任务最多 100 份文档。");
      features.push({
        name,
        featureId,
        description: "",
        prerequisites: "",
        steps: "",
        inputs: "",
        outputs: "",
        expected: "",
        actual: "",
        notes: "",
        updatedAt: at,
        source: "功能观察",
        protectedFields: [],
      });
    } else if (!features[index].featureId) {
      features[index] = { ...features[index], featureId };
    }
    return { featureId, round, features };
  }
  // 选中任务：当前任务直接返回；存档任务直接载入为当前任务（无需重新选择原文件）。
  // 另一个任务正在观测或等待生成报告时拒绝切换。
  private focus(id: string): Case {
    if (this.current?.id === id) return this.current;
    if (this.pending) throw Error("请先停止当前观测并生成报告。");
    const c = this.read(id);
    this.current = c;
    return c;
  }
  // 尚未观测时先说出目标：标记为“等待启动”，取得有效快照后才开始观察。
  queueWatch(id: string, rawName: string): { record: Case; watch: Watch } {
    if (this.busy) throw Error("工作台正忙，请稍后再试。");
    const c = this.focus(id);
    if (c.phase === "observing") throw Error("Frida 正在观测中，可直接说出功能目标开始观察。");
    const name = cleanWatchName(rawName);
    const at = new Date().toISOString();
    const watches = cloneWatches(c.watches);
    const pending = watches.find((w) => w.status === "pending");
    if (pending) {
      if (pending.name === name) return { record: c, watch: pending };
      watches.splice(watches.indexOf(pending), 1);
    }
    const base = { ...c, watches };
    const setup = this.featureSetup(base, name, at);
    const watch = newWatch({
      watchId: randomUUID(),
      featureId: setup.featureId,
      name,
      round: setup.round,
      at,
      status: "pending",
    });
    const next: Case = { ...base, watches: [...watches, watch], features: setup.features };
    this.replace(next);
    return { record: next, watch };
  }
  // 观察中说出目标：立即取一份新快照作为此次功能基线，创建观察编号。
  async startWatch(
    id: string,
    rawName: string,
    mode: "start" | "retest" = "start",
  ): Promise<{ record: Case; watch: Watch; created: boolean; ended?: Watch }> {
    if (this.busy) throw Error("工作台正忙，请稍后再试。");
    const name = cleanWatchName(rawName);
    const c0 = this.read(id);
    if (this.current?.id !== id) throw Error("只能为当前任务开始观察。");
    if (c0.phase !== "observing") throw Error("Frida 正在运行时才能开始或重新测试功能观察。");
    const current = activeWatch(c0);
    if (current && mode === "start" && current.name === name) {
      return { record: c0, watch: current, created: false };
    }
    const sampled = await this.refresh(id);
    const c = this.current?.id === id ? this.current : sampled;
    if (this.busy) throw Error("工作台正忙，请稍后再试。");
    if (c.phase !== "observing" || !c.dynamic?.last?.modules?.length)
      throw Error("未能取得有效快照，无法建立观察基线。");
    const at = new Date().toISOString();
    const sample = c.dynamic.samples ?? 0;
    const watches = cloneWatches(c.watches);
    const active = watches.find((w) => w.status === "active");
    if (active && mode === "start" && active.name === name) {
      return { record: c, watch: active, created: false };
    }
    if (mode === "retest" && !watches.some((w) => w.name === name))
      throw Error("没有找到功能「" + name + "」的历史观察，无法重新测试。");
    let ended: Watch | undefined;
    if (active) {
      active.status = "ended";
      active.endReason = mode === "retest" && active.name === name ? "restarted" : "switched";
      active.endedAt = at;
      // 用这一次采样划分前后两个时段：新快照同时是旧轮次的最后一个采样。
      active.endSample = sample;
      ended = active;
    }
    const base: Case = { ...c, watches };
    const setup = this.featureSetup(base, name, at);
    const watch = newWatch({
      watchId: randomUUID(),
      featureId: setup.featureId,
      name,
      round: setup.round,
      at,
      status: "active",
      startSample: sample,
      baseline: c.dynamic.last.modules,
    });
    const next: Case = { ...base, watches: [...watches, watch], features: setup.features };
    this.replace(next);
    return { record: next, watch, created: true, ended };
  }
  // 结束当前功能时段，保留 Frida 会话。
  endWatch(id: string, reason: WatchEndReason = "completed"): { record: Case; watch?: Watch } {
    if (this.busy) throw Error("工作台正忙，请稍后再试。");
    const c = this.read(id);
    if (this.current?.id !== id) throw Error("当前不是活动任务。");
    const watches = cloneWatches(c.watches);
    const target = watches.find((w) => w.status === "active");
    if (!target) return { record: c };
    target.status = "ended";
    target.endReason = reason;
    target.endedAt = new Date().toISOString();
    target.endSample = c.dynamic?.samples ?? target.startSample;
    const next: Case = { ...c, watches };
    this.replace(next);
    return { record: next, watch: target };
  }
  // ---------- Frida 注入：AI 编写脚本，经同一观测会话注入目标进程 ----------
  private scriptList(c: Case): ScriptInfo[] {
    return (c.injections?.scripts ?? []).map((s) => ({
      id: s.id,
      purpose: s.purpose,
      active: !s.removedAt,
      sample: s.sample,
      injectedAt: s.injectedAt,
      removedAt: s.removedAt,
      error: s.error,
      events: s.events,
      ...(s.panel ? { panel: s.panel } : {}),
    }));
  }
  async injectScript(
    id: string,
    input: { source?: unknown; purpose?: unknown },
  ): Promise<{
    ok: boolean;
    id: string;
    error?: string;
    sample?: number;
    events?: InjectionEvent[];
    eventCount?: number;
    scripts?: ScriptInfo[];
  }> {
    if (this.busy) throw Error("工作台正忙，请稍后再试。");
    const c = this.read(id);
    if (this.current?.id !== id) throw Error("只能为当前任务注入脚本。");
    if (c.phase !== "observing" || c.dynamic?.status !== "running" || !this.observer)
      throw Error("Frida 正在运行时才能注入脚本。");
    const source = typeof input?.source === "string" ? input.source.replace(/\r\n/g, "\n").trim() : "";
    if (!source) throw Error("脚本内容不能为空。");
    if (source.length > 20000) throw Error("脚本超过 20000 个字符。");
    const purpose =
      typeof input?.purpose === "string"
        ? input.purpose.replace(/[\x00-\x1f\x7f]/g, " ").trim().slice(0, 120)
        : "";
    const scripts = c.injections?.scripts ?? [];
    const nextNum = scripts.reduce((m, s) => Math.max(m, parseInt(s.id.replace(/\D/g, ""), 10) || 0), 0) + 1;
    const scriptId = "p" + nextNum;
    // 注入后立即返回；事件通过流式通道持续回传，不设条数或长度上限。
    const after = await this.capture(c, { cmd: "inject", id: scriptId, source, purpose });
    const entry = after.injections?.scripts.find((s) => s.id === scriptId);
    if (!entry || entry.error) {
      return {
        ok: false,
        id: scriptId,
        error: entry?.error || "脚本注入失败，观测可能已结束。",
        scripts: this.scriptList(after),
      };
    }
    const events = (after.injections?.events ?? []).filter((e) => e.script === scriptId);
    return {
      ok: true,
      id: scriptId,
      sample: entry.sample,
      events,
      eventCount: entry.events,
      scripts: this.scriptList(after),
    };
  }
  async unloadScript(id: string, scriptId: string) {
    if (this.busy) throw Error("工作台正忙，请稍后再试。");
    const c = this.read(id);
    if (this.current?.id !== id) throw Error("只能为当前任务卸载脚本。");
    const sid = String(scriptId ?? "").trim();
    const entry = (c.injections?.scripts ?? []).find((s) => s.id === sid);
    if (!entry) throw Error("没有找到注入脚本 " + sid + "。");
    if (entry.removedAt)
      return { ok: true, id: sid, note: "脚本已卸载或已随会话结束。", scripts: this.scriptList(c) };
    if (c.phase !== "observing" || c.dynamic?.status !== "running" || !this.observer) {
      const at = new Date().toISOString();
      const next: Case = {
        ...c,
        injections: {
          ...c.injections!,
          scripts: c.injections!.scripts.map((s) =>
            s.id === sid && !s.removedAt ? { ...s, removedAt: at } : s,
          ),
        },
      };
      this.replace(next);
      return { ok: true, id: sid, note: "观测已结束，脚本已失效。", scripts: this.scriptList(next) };
    }
    const after = await this.capture(c, { cmd: "unload", id: sid });
    const now = after.injections?.scripts.find((s) => s.id === sid);
    return {
      ok: !!now?.removedAt,
      id: sid,
      ...(now?.removedAt ? {} : { error: "卸载失败，脚本可能仍在运行。" }),
      scripts: this.scriptList(after),
    };
  }
  // 把正在运行的注入脚本注册为「控制面板」视图的控制面板：面板实时显示该脚本的日志，按钮通过 worker 调用脚本。
  async registerPanel(
    id: string,
    input: { scriptId?: unknown; title?: unknown; description?: unknown; buttons?: unknown },
  ) {
    if (this.busy) throw Error("工作台正忙，请稍后再试。");
    const c = this.read(id);
    if (this.current?.id !== id) throw Error("只能为当前任务注册控制面板。");
    if (c.phase !== "observing" || c.dynamic?.status !== "running")
      throw Error("Frida 正在运行时才能注册控制面板。");
    const sid = typeof input?.scriptId === "string" ? input.scriptId.trim() : "";
    const entry = (c.injections?.scripts ?? []).find((s) => s.id === sid);
    if (!entry || entry.removedAt) throw Error("只能把正在运行的注入脚本注册到控制面板。");
    const clean = (value: unknown, limit: number) =>
      typeof value === "string" ? value.replace(/[\x00-\x1f\x7f]/g, " ").trim().slice(0, limit) : "";
    const cleanInputText = (value: unknown) =>
      typeof value === "string"
        ? value.replace(/\r\n?/g, "\n").replace(/\x00/g, "").slice(0, MAX_PANEL_INPUT_CHARS)
        : "";
    const title = clean(input?.title, 60);
    if (!title) throw Error("面板标题不能为空（最多 60 个字符）。");
    const description = clean(input?.description, 300);
    const rawButtons = Array.isArray(input?.buttons) ? input.buttons : [];
    if (rawButtons.length > MAX_PANEL_BUTTONS) throw Error("面板按钮最多 12 个。");
    const buttons: ScriptButton[] = [];
    for (const item of rawButtons) {
      const bid = typeof (item as any)?.id === "string" ? (item as any).id.trim() : "";
      const label = typeof (item as any)?.label === "string" ? (item as any).label.trim() : "";
      if (!/^[A-Za-z_][A-Za-z0-9_-]{0,39}$/.test(bid))
        throw Error("按钮 id 需以字母或下划线开头，只含字母、数字、下划线和连字符（最多 40 个字符）。");
      if (!label || label.length > 30) throw Error("按钮文字应为 1–30 个字符。");
      if (buttons.some((b) => b.id === bid)) throw Error("按钮 id 重复：" + bid);
      const buttonDescription = clean((item as any)?.description, 200);
      const rawInput = (item as any)?.input;
      let inputSpec: ScriptButtonInput | undefined;
      if (rawInput !== undefined && rawInput !== null && rawInput !== false) {
        if (rawInput === true) inputSpec = { label: "输入内容", required: true, multiline: false };
        else if (typeof rawInput === "string")
          inputSpec = { label: clean(rawInput, 30) || "输入内容", required: true, multiline: false };
        else if (typeof rawInput === "object" && !Array.isArray(rawInput)) {
          const inputLabel = clean((rawInput as any).label, 30) || "输入内容";
          const placeholder = clean((rawInput as any).placeholder, 120);
          const defaultValue = cleanInputText((rawInput as any).default);
          inputSpec = {
            label: inputLabel,
            ...(placeholder ? { placeholder } : {}),
            ...(defaultValue ? { default: defaultValue } : {}),
            required: (rawInput as any).required !== false,
            multiline: (rawInput as any).multiline === true,
          };
        } else
          throw Error("按钮 input 格式无效：应为 { label, placeholder, default, required, multiline } 对象。");
      }
      buttons.push({
        id: bid,
        label,
        ...(buttonDescription ? { description: buttonDescription } : {}),
        ...(inputSpec ? { input: inputSpec } : {}),
      });
    }
    const panel: ScriptPanel = {
      title,
      ...(description ? { description } : {}),
      buttons,
      registeredAt: new Date().toISOString(),
    };
    const injections: Injections = {
      ...c.injections!,
      scripts: c.injections!.scripts.map((s) => (s.id === sid ? { ...s, panel } : s)),
    };
    const next: Case = { ...c, injections };
    this.current = next;
    this.save(next);
    this.notify(next);
    return { ok: true, id: sid, panel, scripts: this.scriptList(next) };
  }
  // 删除控制面板：只移除脚本上的面板注册，保留脚本记录、源码与已回传的事件，用于清理不需要或过时的面板。
  async removePanel(id: string, scriptId: string) {
    if (this.busy) throw Error("工作台正忙，请稍后再试。");
    const c = this.read(id);
    const sid = String(scriptId ?? "").trim();
    const entry = (c.injections?.scripts ?? []).find((s) => s.id === sid);
    if (!entry?.panel) throw Error("没有找到控制面板 " + (sid || "（未指定脚本）") + "。");
    const injections: Injections = {
      ...c.injections!,
      scripts: c.injections!.scripts.map((s) => {
        if (s.id !== sid) return s;
        const { panel: _panel, ...rest } = s;
        return rest;
      }),
    };
    const next: Case = { ...c, injections };
    this.save(next);
    if (this.current?.id === id) {
      this.current = next;
      this.notify(next);
    }
    return next;
  }
  // 执行控制面板操作（可选文本输入）：通过 worker 把动作消息 post 给脚本，处理结果作为日志事件流式回传。
  async triggerScript(id: string, scriptId: string, action: string, input?: unknown) {
    if (this.busy) throw Error("工作台正忙，请稍后再试。");
    const c = this.read(id);
    if (this.current?.id !== id) throw Error("只能为当前任务触发面板按钮。");
    if (c.phase !== "observing" || c.dynamic?.status !== "running" || !this.observer)
      throw Error("Frida 正在运行时才能触发面板按钮。");
    const sid = String(scriptId ?? "").trim();
    const entry = (c.injections?.scripts ?? []).find((s) => s.id === sid);
    if (!entry || entry.removedAt) throw Error("脚本未在运行，请重新注入并注册面板。");
    const act = String(action ?? "").trim();
    const button = entry.panel?.buttons?.find((b) => b.id === act);
    if (!button) throw Error("面板按钮不存在。");
    let value: string | undefined;
    if (button.input) {
      if (input !== undefined && input !== null && typeof input !== "string") throw Error("输入内容必须是文本。");
      value = typeof input === "string" ? input.replace(/\x00/g, "") : "";
      if (value.length > MAX_PANEL_INPUT_CHARS) throw Error("输入内容不能超过 " + MAX_PANEL_INPUT_CHARS + " 个字符。");
      if (button.input.required !== false && !value.trim())
        throw Error("请输入「" + (button.input.label || "输入内容") + "」后再执行。");
    }
    const command: ObserverCommand = { cmd: "trigger", id: sid, action: act };
    if (button.input && value !== undefined) command.input = value;
    const after = await this.capture(c, command);
    const wire = this.lastInject;
    if (!wire?.ok)
      throw Error(
        wire?.error ||
          (after.phase === "observing" ? "触发失败，脚本可能已停止。" : "观测已结束，无法触发面板按钮。"),
      );
    return { ok: true, id: sid, action: act, sample: after.dynamic?.samples ?? 0 };
  }
  async readInjections(id: string, scriptId?: string) {
    const c0 = this.read(id);
    if (c0.phase === "observing" && c0.dynamic?.status === "running" && c0.id === this.current?.id)
      await this.refresh(id);
    const c = this.current?.id === id ? this.current : this.read(id);
    const all = c.injections?.events ?? [];
    const sid = typeof scriptId === "string" ? scriptId.trim() : "";
    const filtered = sid ? all.filter((e) => e.script === sid) : all;
    const running = c.phase === "observing" && c.dynamic?.status === "running";
    return {
      ok: true,
      available: running,
      scripts: this.scriptList(c),
      total: filtered.length,
      events: filtered,
      ...(running ? {} : { note: "Frida 观测已结束，不能再注入或读取新事件，只能引用已保存的数据。" }),
    };
  }

  // ---------- MinHook 打包会话：注入助手把选中的 Frida 脚本转换为原生钩子并编译为 DLL ----------
  private updateRecord(id: string, mutate: (c: Case) => Case) {
    const base = this.current?.id === id ? this.current : this.read(id);
    const next = mutate(base);
    if (this.current?.id === id) this.current = next;
    this.save(next);
    this.notify(next);
    return next;
  }
  private writePackageManifest(c: Case) {
    const p = c.packaging;
    if (!p) return;
    const dir = join(this.dir, c.id, p.dir);
    mkdirSync(dir, { recursive: true });
    const manifest = {
      caseId: c.id,
      id: p.id,
      status: p.status,
      stage: p.stage,
      arch: p.arch,
      port: p.port,
      websocket: "ws://127.0.0.1:" + p.port,
      scripts: p.scripts,
      scriptSummaries: p.scriptSummaries,
      dll: p.dllFile ? { file: p.dllFile, bytes: p.dllBytes, sha256: p.dllSha } : null,
      source: p.sourceFile ?? null,
      attempts: p.attempts,
      model: p.model,
      error: p.error,
      updatedAt: p.updatedAt,
    };
    writeFileSync(join(dir, "package.json"), JSON.stringify(manifest, null, 2), "utf8");
  }
  private packageUpdate(id: string, pkgId: string, mutate: (p: PackageSession) => PackageSession) {
    const next = this.updateRecord(id, (c) => {
      if (!c.packaging || c.packaging.id !== pkgId) return c;
      const packaging = { ...mutate(c.packaging), updatedAt: new Date().toISOString() };
      return { ...c, packaging };
    });
    try {
      this.writePackageManifest(next);
    } catch {}
    return next;
  }
  private appendPackageChat(id: string, pkgId: string, text: string) {
    return this.updateRecord(id, (c) => {
      if (!c.packaging || c.packaging.id !== pkgId) return c;
      return {
        ...c,
        chat: [
          ...(c.chat ?? []),
          {
            q: "",
            a: text,
            source: "打包会话",
            assistant: "inject",
            action: "package",
            phase: c.phase,
            time: Date.now(),
          },
        ],
      };
    });
  }
  private appendPackageLog(p: PackageSession, text: string, extra: Partial<PackageSession> = {}): PackageSession {
    const logs = [...p.logs, { at: Date.now(), text: String(text).slice(0, 2000) }].slice(-80);
    return { ...p, ...extra, logs };
  }
  async startPackaging(
    id: string,
    input: { scripts?: unknown; port?: unknown },
    agent: PackageAgent,
  ): Promise<{ record: Case; packaging: PackageSession }> {
    if (!agent || typeof agent.ask !== "function") throw Error("打包会话需要可用的模型。");
    const c = this.read(id);
    if (this.packagingJobs.has(id)) throw Error("当前任务的打包会话仍在进行中，请等待完成。");
    const arch = c.sample.arch;
    if (!(PACKAGE_TARGETS as Record<string, string>)[arch])
      throw Error("MinHook 打包仅支持 x64 与 x86 样本；当前样本为 " + (arch || "未知") + "（ARM64 不支持）。");
    const rawScripts = Array.isArray(input?.scripts) ? input.scripts : [];
    const ids = [...new Set(rawScripts.filter((v): v is string => typeof v === "string").map((v) => v.trim()).filter(Boolean))];
    if (!ids.length) throw Error("请先选择至少一个注入脚本。");
    if (ids.length > MAX_PACKAGE_SCRIPTS) throw Error("一次最多打包 " + MAX_PACKAGE_SCRIPTS + " 个脚本。");
    const allScripts = c.injections?.scripts ?? [];
    const selected: InjectedScript[] = [];
    for (const sid of ids) {
      const script = allScripts.find((s) => s.id === sid);
      if (!script) throw Error("注入脚本不存在：" + sid);
      if (!script.source?.trim()) throw Error("脚本 " + sid + " 没有可打包的源码。");
      if (!script.panel)
        throw Error("只有已注册控制面板且能双向通信的脚本才能转为 MinHook：脚本 " + sid + " 尚未注册控制面板。");
      if (!script.panel.buttons?.length)
        throw Error("只有能双向通信的控制面板脚本才能转为 MinHook：脚本 " + sid + " 的控制面板没有触发按钮。");
      selected.push(script);
    }
    const totalChars = selected.reduce((n, s) => n + s.source.length, 0);
    if (totalChars > MAX_PACKAGE_SOURCE_CHARS)
      throw Error("所选脚本源码总计超过 " + MAX_PACKAGE_SOURCE_CHARS + " 字符，请减少脚本数量。");
    const port = input?.port === undefined || input?.port === null || input?.port === "" ? 17654 : Number(input.port);
    if (!Number.isInteger(port) || port < 1024 || port > 65535)
      throw Error("WebSocket 端口应为 1024–65535 之间的整数。");
    const at = new Date().toISOString();
    const dir = join(this.dir, id, "package");
    mkdirSync(dir, { recursive: true });
    for (const name of ["TracePiHooks.dll", "hooks.gen.cpp", "build.log"]) {
      try {
        rmSync(join(dir, name), { force: true });
      } catch {}
    }
    const sample = c.sample;
    writeFileSync(
      join(dir, "scripts.json"),
      JSON.stringify(
        {
          caseId: id,
          createdAt: at,
          arch,
          port,
          sample: {
            name: sample.name,
            arch,
            format: sample.format,
            kind: sample.kind ?? "exe",
            entry: sample.entry,
            image: sample.image,
            imports: (sample.imports ?? []).map((i) => i.name),
            exports: (sample.exports ?? []).map((e) => e.name),
            companions: (sample.files ?? []).filter((f) => f.kind !== "file").map((f) => ({ name: f.name, kind: f.kind })),
          },
          scripts: selected.map((s) => ({
            id: s.id,
            purpose: s.purpose || "",
            injectedAt: s.injectedAt,
            removedAt: s.removedAt,
            error: s.error,
            panel: s.panel
              ? {
                  title: s.panel.title,
                  description: s.panel.description ?? "",
                  buttons: s.panel.buttons,
                  registeredAt: s.panel.registeredAt,
                }
              : null,
            source: s.source,
          })),
        },
        null,
        2,
      ),
      "utf8",
    );
    const packaging: PackageSession = {
      id: randomUUID(),
      createdAt: at,
      updatedAt: at,
      scripts: ids,
      scriptSummaries: selected.map((s) => ({
        id: s.id,
        purpose: s.purpose || "（未填写用途）",
        sourceBytes: Buffer.byteLength(s.source, "utf8"),
      })),
      arch,
      port,
      status: "preparing",
      stage: "等待注入助手转换脚本",
      attempts: 0,
      model: agent.model,
      dir: "package",
      logs: [{ at: Date.now(), text: "打包会话已创建：将脚本 " + ids.join("、") + " 转换为 MinHook DLL（WebSocket 端口 " + port + "）。" }],
    };
    this.packagingJobs.add(id);
    let next: Case;
    try {
      next = this.updateRecord(id, (cur) => ({ ...cur, packaging }));
      this.writePackageManifest(next);
      next = this.appendPackageChat(
        id,
        packaging.id,
        "打包会话已开始：将脚本 " + ids.join("、") + " 转换为 MinHook 原生钩子并编译 TracePiHooks.dll（WebSocket 端口 " + port + "）。注入助手正在转换脚本，进度实时显示在「打包会话」视图与注入助手对话中。",
      );
    } catch (err) {
      this.packagingJobs.delete(id);
      throw err;
    }
    const snapshot = selected.map((s) => ({ ...s }));
    void Promise.resolve()
      .then(() => this.runPackaging(id, packaging.id, snapshot, agent))
      .catch((err) => {
        const message = (err instanceof Error ? err.message : String(err)).slice(0, 1500);
        try {
          this.packageUpdate(id, packaging.id, (p) => this.appendPackageLog(p, "打包失败：" + message, { status: "failed", stage: "失败", error: message }));
          this.appendPackageChat(id, packaging.id, "打包会话失败：" + message.slice(0, 500));
        } catch {}
      })
      .finally(() => this.packagingJobs.delete(id));
    return { record: next, packaging };
  }
  private async runPackaging(id: string, pkgId: string, scripts: InjectedScript[], agent: PackageAgent) {
    let previous = "";
    let promptError = "";
    for (let attempt = 1; attempt <= MAX_PACKAGE_ATTEMPTS; attempt++) {
      const record = this.read(id);
      const pkg = record.packaging;
      if (!pkg || pkg.id !== pkgId) return;
      const prompt = buildPackagingPrompt({
        sample: record.sample,
        scripts,
        port: pkg.port,
        arch: pkg.arch,
        attempt,
        previousSource: previous.slice(-40000),
        previousError: promptError,
      });
      this.packageUpdate(id, pkgId, (p) =>
        this.appendPackageLog(p, "第 " + attempt + " 次：注入助手正在把脚本转换为 MinHook 原生钩子…", {
          status: "converting",
          stage: "注入助手转换脚本（第 " + attempt + "/" + MAX_PACKAGE_ATTEMPTS + " 次）",
          attempts: attempt,
          error: undefined,
        }),
      );
      let answer: string;
      try {
        answer = String(await agent.ask(record, prompt));
      } catch (err) {
        const message = (err instanceof Error ? err.message : String(err)).slice(0, 1500);
        this.packageUpdate(id, pkgId, (p) =>
          this.appendPackageLog(p, "模型调用失败：" + message, { status: "failed", stage: "模型调用失败", error: message }),
        );
        this.appendPackageChat(
          id,
          pkgId,
          "打包会话失败：第 " + attempt + " 次调用模型出错（" + message.slice(0, 300) + "）。可在注入助手中检查模型配置后重新开启打包会话。",
        );
        return;
      }
      const source = extractHooksSource(answer);
      if (!source) {
        const message = "模型没有返回 <tracepi-hooks> 源码。";
        promptError = message;
        previous = String(answer).slice(-20000);
        this.packageUpdate(id, pkgId, (p) =>
          this.appendPackageLog(p, "第 " + attempt + " 次：" + message, { status: "converting" }),
        );
        if (attempt === MAX_PACKAGE_ATTEMPTS) {
          this.packageUpdate(id, pkgId, (p) => ({ ...p, status: "failed", stage: "生成失败", error: message }));
          this.appendPackageChat(
            id,
            pkgId,
            "打包会话失败：注入助手连续 " + MAX_PACKAGE_ATTEMPTS + " 次没有返回 <tracepi-hooks> 源码。可在注入助手中直接编写或修复 cases/" + id + "/package/hooks.gen.cpp。",
          );
          return;
        }
        continue;
      }
      previous = source;
      this.packageUpdate(id, pkgId, (p) =>
        this.appendPackageLog(p, "第 " + attempt + " 次：已收到 hooks.gen.cpp（" + source.length + " 字符），正在编译 MinHook DLL…", {
          status: "building",
          stage: "编译 MinHook DLL（第 " + attempt + "/" + MAX_PACKAGE_ATTEMPTS + " 次）",
          sourceFile: "hooks.gen.cpp",
        }),
      );
      const dir = join(this.dir, id, "package");
      const result = compilePackage({ dir, arch: pkg.arch, source, port: pkg.port });
      if (result.ok) {
        const logTail = String(result.log || "").slice(-8000);
        this.packageUpdate(id, pkgId, (p) =>
          this.appendPackageLog(
            p,
            "编译成功：TracePiHooks.dll（" + result.dllBytes + " 字节），WebSocket 端口 " + p.port + "。",
            {
              status: "ready",
              stage: "打包完成",
              dllFile: result.dllFile,
              dllBytes: result.dllBytes,
              dllSha: result.dllSha,
              buildLog: logTail,
              error: undefined,
            },
          ),
        );
        this.appendPackageChat(
          id,
          pkgId,
          "打包会话完成：已把脚本 " + pkg.scripts.join("、") + " 编译为 MinHook DLL（cases/" + id + "/package/TracePiHooks.dll）。\n" +
            "默认 WebSocket：ws://127.0.0.1:" + pkg.port + "（DLL 加载后自动启动，仅绑定本机回环地址）。\n" +
            "外部命令：list / enable / disable / action / events / ping；钩子数据会以 event 消息推送。\n" +
            "共尝试 " + attempt + " 次。",
        );
        return;
      }
      const errorText = String(result.error || result.log || "编译失败").slice(0, 1500);
      promptError = errorText;
      this.packageUpdate(id, pkgId, (p) =>
        this.appendPackageLog(p, "第 " + attempt + " 次编译失败：" + errorText.split("\n")[0].slice(0, 400), {
          status: "converting",
          buildLog: String(result.log || "").slice(-8000),
          error: attempt === MAX_PACKAGE_ATTEMPTS ? errorText : undefined,
        }),
      );
      if (attempt === MAX_PACKAGE_ATTEMPTS) {
        this.packageUpdate(id, pkgId, (p) => ({
          ...p,
          status: "failed",
          stage: "编译失败",
          error: errorText,
          buildLog: String(result.log || "").slice(-8000),
        }));
        this.appendPackageChat(
          id,
          pkgId,
          "打包会话失败：" + attempt + " 次尝试后仍未通过编译。错误摘要：" + errorText.slice(0, 500) + "。可在右侧重新编译，或切换到注入助手说明“修复打包编译错误”。",
        );
        return;
      }
    }
  }
  async rebuildPackage(id: string): Promise<{ record: Case; packaging: PackageSession }> {
    if (this.packagingJobs.has(id)) throw Error("当前任务的打包会话仍在进行中，请等待完成。");
    const c = this.read(id);
    const p = c.packaging;
    if (!p) throw Error("当前任务还没有打包会话，请先开启打包会话。");
    const dir = join(this.dir, id, p.dir);
    const sourceFile = join(dir, "hooks.gen.cpp");
    if (!existsSync(sourceFile)) throw Error("找不到 hooks.gen.cpp，请先开启打包会话让注入助手生成源码，或让注入助手在 package 目录中创建并编译。");
    const source = readFileSync(sourceFile, "utf8");
    const result = compilePackage({ dir, arch: p.arch, source, port: p.port });
    const at = Date.now();
    const base = this.packageUpdate(id, p.id, (cur) => ({
      ...cur,
      status: "building",
      stage: "重新编译 MinHook DLL",
      logs: [...cur.logs, { at, text: "重新编译 hooks.gen.cpp…" }].slice(-80),
    }));
    let next: Case;
    if (result.ok) {
      next = this.packageUpdate(id, p.id, (cur) =>
        this.appendPackageLog(cur, "重新编译成功：TracePiHooks.dll（" + result.dllBytes + " 字节）。", {
          status: "ready",
          stage: "打包完成",
          dllFile: result.dllFile,
          dllBytes: result.dllBytes,
          dllSha: result.dllSha,
          buildLog: String(result.log || "").slice(-8000),
          error: undefined,
        }),
      );
      next = this.appendPackageChat(
        id,
        p.id,
        "打包会话重新编译成功：TracePiHooks.dll（" + result.dllBytes + " 字节），WebSocket 端口 " + p.port + "。",
      );
    } else {
      const errorText = String(result.error || result.log || "编译失败").slice(0, 1500);
      next = this.packageUpdate(id, p.id, (cur) =>
        this.appendPackageLog(cur, "重新编译失败：" + errorText.split("\n")[0].slice(0, 400), {
          status: "failed",
          stage: "编译失败",
          error: errorText,
          buildLog: String(result.log || "").slice(-8000),
        }),
      );
      next = this.appendPackageChat(id, p.id, "打包会话重新编译失败：" + errorText.split("\n")[0].slice(0, 400));
    }
    void base;
    return { record: next, packaging: next.packaging! };
  }

  // ---------- 注入器注入：用 TracePiInjector 启动目标程序并注入 TracePiHooks.dll，供「测试」视图验证 ----------
  private finishInjector(
    id: string,
    job: { child: ChildProcess; stopping: boolean },
    status: "stopped" | "exited" | "failed",
    error?: string,
  ) {
    if (this.injectorJobs.get(id) !== job) return;
    try {
      const cur = this.current?.id === id ? this.current : this.read(id);
      if (cur.injector) {
        this.updateRecord(id, (c) => ({
          ...c,
          injector: {
            ...c.injector!,
            status,
            ...(error !== undefined ? { error } : {}),
            updatedAt: new Date().toISOString(),
          },
        }));
      }
    } catch {}
    this.injectorJobs.delete(id);
  }

  async startInjector(id: string): Promise<{ record: Case; injector: InjectorSession }> {
    if (this.injectorJobs.has(id)) throw Error("当前任务的注入器会话正在运行或正在停止，请先停止再重试。");
    const c = this.read(id);
    if (c.injector && ["starting", "running", "stopping"].includes(c.injector.status))
      throw Error("当前任务的注入器会话正在运行，请先停止再重试。");
    const p = c.packaging;
    if (!p || p.status !== "ready" || !p.dllFile)
      throw Error("请先在「打包会话」中完成打包并生成 TracePiHooks.dll，再使用注入器注入。");
    if (c.sample.kind === "dll") throw Error("DLL 样本不能直接运行；请在加载它的 EXE 任务中使用注入器。");
    const arch = c.sample.arch;
    if (!(PACKAGE_TARGETS as Record<string, string>)[arch])
      throw Error("注入器仅支持 x64 与 x86 样本；当前样本为 " + (arch || "未知") + "。");
    const target = c.sample.path;
    const dllPath = join(this.dir, id, p.dir, p.dllFile);
    if (!existsSync(target)) throw Error("目标程序不存在：" + target);
    if (!existsSync(dllPath)) throw Error("找不到 TracePiHooks.dll，请重新开启打包会话或重新编译。");
    const built = compileInjector(arch);
    if (!built.ok) throw Error(built.error);
    const at = new Date().toISOString();
    const port = p.port;
    this.updateRecord(id, (cur) => ({
      ...cur,
      injector: { status: "starting", startedAt: at, updatedAt: at, arch, port, dllFile: p.dllFile },
    }));
    const child = spawn(built.exePath, [target, dllPath, String(port)], {
      cwd: dirname(target),
      windowsHide: true,
      stdio: ["pipe", "pipe", "pipe"],
    });
    const job = { child, stopping: false };
    this.injectorJobs.set(id, job);
    let stderr = "";
    const ready = await new Promise<{ pid: number; base: string }>((resolveReady, rejectReady) => {
      let settled = false;
      let buffer = "";
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        try {
          child.kill();
        } catch {}
        rejectReady(Error("注入器启动超时：目标程序或 TracePiHooks.dll 没有在 20 秒内完成注入。"));
      }, 20000);
      const settle = (err?: Error, value?: { pid: number; base: string }) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (err) rejectReady(err);
        else resolveReady(value!);
      };
      child.stderr?.on("data", (chunk) => {
        stderr = (stderr + String(chunk)).slice(-2000);
      });
      child.stdout?.on("data", (chunk) => {
        buffer += String(chunk);
        let index: number;
        while ((index = buffer.indexOf("\n")) >= 0) {
          const line = buffer.slice(0, index).trim();
          buffer = buffer.slice(index + 1);
          if (!line) continue;
          let msg: any;
          try {
            msg = JSON.parse(line);
          } catch {
            continue;
          }
          if (msg?.event === "injected" && !settled) {
            settle(undefined, { pid: Number(msg.pid) || child.pid || 0, base: String(msg.base || "") });
          } else if (msg?.event === "error" && !settled) {
            settle(Error(String(msg.error || "注入器启动失败")));
          } else if (msg?.event === "stopped") {
            this.finishInjector(id, job, "stopped");
          } else if (msg?.event === "exited") {
            this.finishInjector(id, job, "exited", "目标进程已退出。");
          } else if (msg?.event === "quit") {
            this.finishInjector(id, job, "stopped");
          } else if (msg?.event === "error" && settled) {
            this.finishInjector(id, job, "failed", String(msg.error || "注入器运行失败"));
          }
        }
      });
      child.once("error", (err) => settle(Error("无法启动注入器：" + err.message)));
      child.once("exit", (code) => {
        if (!settled) {
          const detail = stderr.trim().split("\n").slice(-3).join(" ").slice(0, 500);
          settle(Error("注入器启动失败" + (detail ? "：" + detail : code !== null ? "（退出码 " + code + "）" : "")));
        } else {
          this.finishInjector(
            id,
            job,
            job.stopping ? "stopped" : "exited",
            job.stopping ? undefined : "注入器进程已退出。",
          );
        }
      });
    }).catch((err: unknown) => {
      this.injectorJobs.delete(id);
      try {
        child.kill();
      } catch {}
      const message = err instanceof Error ? err.message : String(err);
      try {
        this.updateRecord(id, (cur) => ({
          ...cur,
          injector: {
            status: "failed",
            startedAt: at,
            updatedAt: new Date().toISOString(),
            arch,
            port,
            dllFile: p.dllFile,
            error: message,
          },
        }));
      } catch {}
      throw Error(message);
    });
    const next = this.updateRecord(id, (cur) => ({
      ...cur,
      injector: {
        status: "running",
        startedAt: at,
        updatedAt: new Date().toISOString(),
        arch,
        port,
        dllFile: p.dllFile,
        pid: ready.pid,
        base: ready.base,
      },
    }));
    return { record: next, injector: next.injector! };
  }

  async stopInjector(id: string): Promise<{ record: Case; injector?: InjectorSession }> {
    const c = this.read(id);
    const job = this.injectorJobs.get(id);
    if (!job) {
      if (c.injector && ["starting", "running", "stopping"].includes(c.injector.status)) {
        const next = this.updateRecord(id, (cur) => ({
          ...cur,
          injector: cur.injector ? { ...cur.injector, status: "stopped", updatedAt: new Date().toISOString() } : cur.injector,
        }));
        return { record: next, injector: next.injector };
      }
      return { record: c, injector: c.injector };
    }
    job.stopping = true;
    this.updateRecord(id, (cur) => ({
      ...cur,
      injector: cur.injector ? { ...cur.injector, status: "stopping", updatedAt: new Date().toISOString() } : cur.injector,
    }));
    await new Promise<void>((resolveStop) => {
      let done = false;
      const finish = () => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        resolveStop();
      };
      const timer = setTimeout(() => {
        try {
          job.child.kill();
        } catch {}
        finish();
      }, 12000);
      job.child.once("exit", finish);
      try {
        job.child.stdin?.write("stop\n");
      } catch {
        try {
          job.child.kill();
        } catch {}
        finish();
      }
      if (job.child.exitCode !== null || job.child.killed) finish();
    });
    if (this.injectorJobs.get(id) === job) this.finishInjector(id, job, "stopped");
    const record = this.read(id);
    return { record, injector: record.injector };
  }

  // 判断 PID 是否仍是任务样本进程（停止注入默认保留目标进程，PID 可能已退出或被复用）。
  private probeSampleProcess(pid: number, samplePath: string): { alive: boolean; matches: boolean; image: string } {
    const expected = basename(samplePath).toLowerCase();
    const r = spawnSync("tasklist", ["/FI", `PID eq ${pid}`, "/FO", "CSV", "/NH"], {
      windowsHide: true,
      encoding: "utf8",
      timeout: 5000,
    });
    if (r.status !== 0) return { alive: false, matches: false, image: "" };
    const line =
      (r.stdout || "")
        .split(/\r?\n/)
        .map((s) => s.trim())
        .find((s) => /^"/.test(s)) || "";
    if (!line) return { alive: false, matches: false, image: "" };
    const image = (line.split(",")[0] || "").replace(/^"|"$/g, "");
    if (!/\.exe$/i.test(image)) return { alive: false, matches: false, image: "" };
    return { alive: true, matches: image.toLowerCase() === expected, image };
  }

  injectorTargetState(id: string): { pid?: number; alive: boolean; matchesSample: boolean; image?: string } {
    const c = this.read(id);
    const pid = c.injector?.pid;
    if (!pid) return { alive: false, matchesSample: false };
    const info = this.probeSampleProcess(pid, c.sample.path);
    return { pid, alive: info.alive, matchesSample: info.matches, ...(info.image ? { image: info.image } : {}) };
  }

  // 结束由旧注入器启动、停止注入后仍存活的目标进程（仅当映像名与任务样本一致，避免 PID 复用时误杀）。
  async terminateInjectedTarget(id: string): Promise<{ killed: boolean; pid?: number; reason?: string }> {
    const c = this.read(id);
    const pid = c.injector?.pid;
    if (!pid) return { killed: false, reason: "没有记录到注入器启动的目标进程 PID。" };
    const info = this.probeSampleProcess(pid, c.sample.path);
    if (!info.alive) return { killed: false, pid, reason: "旧目标进程已退出。" };
    if (!info.matches)
      return {
        killed: false,
        pid,
        reason: `PID ${pid} 当前是 ${info.image || "其他进程"}，不是任务样本 ${basename(c.sample.path)}，未结束该进程。`,
      };
    spawnSync("taskkill", ["/PID", String(pid), "/T", "/F"], { windowsHide: true, encoding: "utf8", timeout: 15000 });
    const deadline = Date.now() + 3000;
    while (this.probeSampleProcess(pid, c.sample.path).alive && Date.now() < deadline)
      await new Promise((ok) => setTimeout(ok, 100));
    if (this.probeSampleProcess(pid, c.sample.path).alive) throw Error(`无法结束旧目标进程 ${pid}。`);
    return { killed: true, pid };
  }

  // 打包重载：停止旧注入器 → 结束旧目标进程 → 用当前 hooks.gen.cpp 重新编译 → 启动新目标进程并注入新 DLL。
  async reloadInjector(
    id: string,
  ): Promise<{
    record: Case;
    packaging: PackageSession;
    injector: InjectorSession;
    closedTarget?: { killed: boolean; pid?: number; reason?: string };
  }> {
    const before = this.read(id);
    if (!before.packaging) throw Error("当前任务还没有打包会话，请先在「打包会话」视图开启打包会话。");
    if (before.sample.kind === "dll") throw Error("DLL 样本不能直接运行；请在加载它的 EXE 任务中使用注入器。");
    const sourceFile = join(this.dir, id, before.packaging.dir, "hooks.gen.cpp");
    if (!existsSync(sourceFile)) throw Error("找不到 hooks.gen.cpp，请先生成或编写打包源码。");
    await this.stopInjector(id);
    const closedTarget = before.injector?.pid ? await this.terminateInjectedTarget(id) : undefined;
    const built = await this.rebuildPackage(id);
    if (built.packaging.status !== "ready")
      throw Error("重新编译失败：" + String(built.packaging.error || "未知编译错误").slice(0, 1200));
    const started = await this.startInjector(id);
    return {
      record: started.record,
      packaging: started.record.packaging!,
      injector: started.injector,
      ...(closedTarget ? { closedTarget } : {}),
    };
  }

  applyWatchRule(
    id: string,
    input: {
      watchId: string;
      rule: Rule;
      source: string;
      boundRevision?: number;
      cutoffSample?: number;
      note?: string;
    },
  ):
    | { ok: true; record: Case; revision: RuleRevision; matched: number; total: number }
    | { ok: false; reason: string } {
    if (this.busy) throw Error("工作台正忙，请稍后再试。");
    const c = this.read(id);
    if (this.current?.id !== id) return { ok: false, reason: "任务已切换，已丢弃过期规则。" };
    const watches = cloneWatches(c.watches);
    const sample = c.dynamic?.samples ?? 0;
    const res = addRuleRevision({ watches }, input.watchId, input.rule, input.source, {
      at: new Date().toISOString(),
      sample,
      boundRevision: input.boundRevision,
      cutoffSample: input.cutoffSample,
      note: input.note,
    });
    if (!res.ok) return res;
    delete res.watch.ruleError;
    const next: Case = { ...c, watches };
    this.replace(next);
    const view = ruleView(next, res.watch);
    return { ok: true, record: next, revision: res.revision, matched: view.matchedCount, total: view.total };
  }
  noteRuleError(id: string, watchId: string, boundRevision: number | undefined, reason: string): void {
    const c = this.read(id);
    if (this.current?.id !== id) return;
    const watches = cloneWatches(c.watches);
    const w = watches.find((x) => x.watchId === watchId);
    if (!w || w.status !== "active") return;
    const current = w.rules.at(-1)?.revision ?? 0;
    if (boundRevision !== undefined && boundRevision !== current) return;
    w.ruleError = { at: new Date().toISOString(), reason: reason.slice(0, 200) };
    this.replace({ ...c, watches });
  }
  setAutoReview(id: string, enabled: boolean, model?: string, modelKey?: string): Case {
    if (this.busy) throw Error("工作台正忙，请稍后再试。");
    const c = this.read(id);
    if (this.current?.id !== id) throw Error("当前不是活动任务。");
    if (enabled && c.phase !== "observing") throw Error("Frida 观测中才能开启变化时自动研判。");
    const autoReview: AutoReview = {
      enabled,
      model: enabled ? model : c.autoReview?.model,
      modelKey: enabled ? modelKey : c.autoReview?.modelKey,
      requests: c.autoReview?.requests ?? 0,
      lastAt: c.autoReview?.lastAt,
      lastError: enabled ? undefined : c.autoReview?.lastError,
    };
    return this.replace({ ...c, autoReview });
  }
  // 模型配置变化后取消启动时勾选的自动研判，避免把数据发给另一服务。
  disableAutoReview(): void {
    const c = this.current;
    if (!c) return;
    if (c.autoReview?.enabled) {
      const next: Case = {
        ...c,
        autoReview: { ...c.autoReview, enabled: false, lastError: "模型配置已更改，自动研判已取消。" },
      };
      this.replace(next);
    }
  }
  noteAssessmentRequest(id: string, modelKey: string): boolean {
    const c = this.read(id);
    if (this.current?.id !== id || !c.autoReview?.enabled || c.autoReview.modelKey !== modelKey) return false;
    this.replace({ ...c, autoReview: { ...c.autoReview, requests: (c.autoReview.requests ?? 0) + 1 } });
    return true;
  }
  noteAssessmentFailure(id: string, modelKey: string, message: string): void {
    const c = this.read(id);
    if (this.current?.id !== id || !c.autoReview?.enabled || c.autoReview.modelKey !== modelKey) return;
    this.replace({ ...c, autoReview: { ...c.autoReview, lastError: message.slice(0, 160) } });
  }
  applyAssessment(
    id: string,
    binding: { watchId: string; revision: number; cutoffSample: number; model: string; modelKey: string },
    parsed: { hypothesis: string; evidenceRefs: string[]; limitations: string[] },
  ): boolean {
    const c = this.read(id);
    if (this.current?.id !== id) return false;
    if (!c.autoReview?.enabled || c.autoReview.modelKey !== binding.modelKey) return false;
    if (!["observing", "ended"].includes(c.phase)) return false;
    const watches = cloneWatches(c.watches);
    const w = watches.find((x) => x.watchId === binding.watchId);
    if (!w || w.status !== "active") return false;
    const rev = w.rules.at(-1)?.revision ?? 0;
    if (rev !== binding.revision) return false;
    const valid = validEvidenceRefs(c);
    const refs = parsed.evidenceRefs.filter((r) => valid.includes(r));
    const dropped = parsed.evidenceRefs.filter((r) => !valid.includes(r));
    const limitations = [...parsed.limitations];
    if (dropped.length)
      limitations.push("模型引用了不存在的证据编号（" + dropped.slice(0, 4).join("、") + "），已在本地忽略。");
    const assessment: WatchAssessment = {
      at: new Date().toISOString(),
      sample: c.dynamic?.samples ?? binding.cutoffSample,
      revision: rev,
      model: binding.model,
      hypothesis: parsed.hypothesis,
      evidenceRefs: refs,
      limitations: limitations.slice(0, 4),
    };
    w.assessments = [...w.assessments, assessment].slice(-20);
    const next: Case = {
      ...c,
      watches,
      autoReview: { ...c.autoReview, lastAt: assessment.at, lastError: undefined },
    };
    this.replace(next);
    return true;
  }

  // ---------- 第三 / 第四阶段：测试用例、独立核对与 DLL ----------
  private saveTests(id: string, run: TestRun): Case {
    const c = this.read(id);
    const next: Case = { ...c, tests: run };
    if (c.phase === "complete" && c.observedAt) next.report = renderReport(next);
    this.save(next, !!next.report);
    if (this.current?.id === id) this.current = next;
    return next;
  }
  private independentCheck(
    c: Case,
    candidates: TestCandidate[],
    jsResults: ReturnType<typeof evaluateCandidates>,
  ): {
    results: ReturnType<typeof evaluateCandidates>;
    checker: "js" | "dll";
    consistent?: boolean;
    note?: string;
  } {
    const dir = join(this.dir, c.id, c.dll?.dir ?? "tests");
    if (c.dll?.ok && findCompiler()) {
      try {
        mkdirSync(dir, { recursive: true });
        writeFileSync(join(dir, "record.json"), JSON.stringify(structuredRecord(c), null, 2), "utf8");
        writeFileSync(join(dir, "cases.json"), JSON.stringify(dllCandidates(candidates), null, 2), "utf8");
        const dll = runRunner(dir);
        const consistent = sameEngineResults(jsResults, dll);
        if (consistent) return { results: mergeDllResults(jsResults, dll), checker: "dll", consistent: true };
        return {
          results: jsResults,
          checker: "js",
          consistent: false,
          note: "独立测试程序结果与本地核对器不一致，已采用本地核对器结果并保留提示。",
        };
      } catch (err) {
        return {
          results: jsResults,
          checker: "js",
          note: "独立测试程序未能运行，已使用本地核对器：" + (err instanceof Error ? err.message : String(err)),
        };
      }
    }
    return { results: jsResults, checker: "js" };
  }
  private testTokens = new Map<string, number>();
  async generateTests(
    id: string,
    opts: {
      origin: "AI" | "local";
      model?: string;
      ask?: (record: Case, prompt: string) => Promise<string>;
    },
  ): Promise<{ record: Case; run: TestRun }> {
    if (this.busy) throw Error("工作台正忙，请稍后再试。");
    const c = this.read(id);
    const ready = testReadiness(c);
    if (!ready.ok) throw Error(ready.reason);
    const token = (this.testTokens.get(id) ?? 0) + 1;
    this.testTokens.set(id, token);
    const at = new Date().toISOString();
    let raw: unknown[];
    let generator: string;
    let model: string | undefined;
    if (opts.origin === "AI") {
      if (!opts.ask || !opts.model) throw Error("请先连接模型，再使用 AI 生成测试用例。");
      const answer = await opts.ask(c, testingPrompt(c));
      // 绑定任务：返回时被更新的生成请求取代、任务不再是同一记录则废弃候选。
      if (this.testTokens.get(id) !== token) throw Error("已有新的生成请求，已丢弃过期的候选测试用例。");
      const latest = this.read(id);
      const again = testReadiness(latest);
      if (!again.ok) throw Error(again.reason);
      const parsed = parseCandidateAnswer(answer);
      if (!parsed.ok) throw Error(parsed.reason + " 已保留原有测试结果。");
      raw = parsed.list;
      generator = "AI 提案 · " + opts.model;
      model = opts.model;
    } else {
      raw = localCandidates(c);
      generator = "本地默认";
    }
    if (this.testTokens.get(id) !== token) throw Error("已有新的生成请求，已丢弃过期的候选测试用例。");
    const latest = this.read(id);
    const again = testReadiness(latest);
    if (!again.ok) throw Error(again.reason);
    const { valid, invalid } = validateCandidates(raw, latest, opts.origin === "AI" ? "AI 提案" : "本地默认");
    const jsResults = evaluateCandidates(valid, latest);
    const checked = this.independentCheck(latest, valid, jsResults);
    const run: TestRun = {
      at,
      generator,
      ...(model ? { model } : {}),
      candidates: valid,
      results: checked.results,
      invalid,
      review: reviewFeatures(latest),
      checker: checked.checker,
      ...(checked.consistent !== undefined ? { consistentWithJs: checked.consistent } : {}),
      ...(checked.note ? { note: checked.note } : {}),
    };
    const record = this.saveTests(id, run);
    return { record, run };
  }
  // 按当前记录重新计算已有候选测试用例的结果（本地核对器 + 独立测试程序）。
  private evaluateTests(c: Case): TestRun {
    const candidates = c.tests!.candidates;
    const jsResults = evaluateCandidates(candidates, c);
    const checked = this.independentCheck(c, candidates, jsResults);
    const run: TestRun = {
      ...c.tests!,
      at: new Date().toISOString(),
      results: checked.results,
      review: reviewFeatures(c),
      checker: checked.checker,
      ...(checked.consistent !== undefined ? { consistentWithJs: checked.consistent } : {}),
      ...(checked.note ? { note: checked.note } : {}),
    };
    if (checked.consistent === undefined) delete run.consistentWithJs;
    return run;
  }
  // 重新测试只读取同一份记录，不重新启动 EXE。
  runTests(id: string): { record: Case; run: TestRun } {
    if (this.busy) throw Error("工作台正忙，请稍后再试。");
    const c = this.read(id);
    const ready = testReadiness(c);
    if (!ready.ok) throw Error(ready.reason);
    if (!c.tests?.candidates?.length) throw Error("尚无测试用例，请先生成测试用例。");
    const run = this.evaluateTests(c);
    const record = this.saveTests(id, run);
    return { record, run };
  }
  buildTestDll(id: string): { record: Case; info: DllInfo } {
    if (this.busy) throw Error("工作台正忙，请稍后再试。");
    const c = this.read(id);
    const ready = testReadiness(c);
    if (!ready.ok) throw Error(ready.reason);
    if (!c.tests?.candidates?.length) throw Error("请先生成测试用例，再生成测试 DLL。");
    const dir = join(this.dir, id, "tests");
    const outcome = buildDll(dir, structuredRecord(c), dllCandidates(c.tests.candidates));
    const at = new Date().toISOString();
    if (!outcome.ok) {
      const failed: Case = { ...c, dll: { ok: false, at, dir: "tests", error: outcome.error, output: outcome.output } };
      this.save(failed);
      if (this.current?.id === id) this.current = failed;
      throw Error(outcome.error + (outcome.output ? " " + outcome.output.slice(0, 500) : ""));
    }
    const jsResults = evaluateCandidates(c.tests.candidates, c);
    const consistent = sameEngineResults(jsResults, outcome.results);
    const info: DllInfo = {
      ok: true,
      at,
      dir: "tests",
      dll: outcome.dll,
      runner: outcome.runner,
      dllSha: outcome.dllSha,
      dllBytes: outcome.dllBytes,
      runnerSha: outcome.runnerSha,
      runnerBytes: outcome.runnerBytes,
      compiler: outcome.compiler,
      output: outcome.output,
    };
    const run: TestRun = {
      ...c.tests,
      at,
      results: consistent ? mergeDllResults(jsResults, outcome.results) : jsResults,
      review: reviewFeatures(c),
      checker: consistent ? "dll" : "js",
      consistentWithJs: consistent,
      note: consistent
        ? "已由独立测试程序（TracePiChecks.dll）核对，结果与本地核对器一致。"
        : "独立测试程序结果与本地核对器不一致，已采用本地核对器结果，请检查。",
    };
    const next: Case = { ...c, dll: info, tests: run };
    if (c.phase === "complete" && c.observedAt) next.report = renderReport(next);
    this.save(next, !!next.report);
    if (this.current?.id === id) this.current = next;
    return { record: next, info };
  }

  history() {
    const list = [];
    for (const id of readdirSync(this.dir)) {
      try {
        const c = this.read(id);
        list.push({
          id,
          name: c.sample.name,
          phase: c.phase,
          created: c.created,
          example: c.example,
          turns: c.chat?.length ?? 0,
          last: c.chat?.at(-1)?.time ?? Date.parse(c.created),
        });
      } catch {
        /* Ignore unrelated or incomplete folders. */
      }
    }
    return list.sort((a, b) => b.last - a.last);
  }
  async analyze(path: string) {
    if (this.busy || this.pending) throw Error("请先停止当前观测并生成报告。");
    this.busy = true;
    try {
      const s: Sample = await worker("static", resolve(path));
      if (!s.sections.length || !s.sha || !s.arch) throw Error("静态证据不足。");
      const c: Case = {
        id: randomUUID(),
        created: new Date().toISOString(),
        chat: [],
        sample: s,
        example: s.path.toLowerCase() === demo.toLowerCase(),
        phase: "static",
      };
      this.current = c;
      if (!c.example) this.save(c);
      return c;
    } finally {
      this.busy = false;
    }
  }
  // 启动或重新启动 Frida 观测。任务不会锁定，也不需要“恢复任务”：
  // 任何保存的任务（包括服务重启前留下的存档）都可以随时打开「Frida」开关再次运行，
  // 只要原文件仍在该路径且内容未变（worker 会在启动前重新核对 SHA-256）。
  async observe(id: string, confirmedSha: string, review?: Review) {
    if (this.busy) throw Error("工作台正忙，请稍后再试。");
    let c = this.current?.id === id ? this.current : undefined;
    if (!c) {
      if (this.pending) throw Error("请先停止当前观测并生成报告。");
      c = this.read(id);
    }
    if (!["static", "failed", "complete", "ended"].includes(c.phase) || c.sample.sha !== confirmedSha)
      throw Error("需要当前任务的静态结果和匹配的运行确认。");
    if (c.sample.kind === "dll")
      throw Error("DLL 不能直接运行，只支持静态分析。可以在加载它的 EXE 任务中打开 Frida 观测。");
    this.current = c;
    this.busy = true;
    try {
      const prior: Case = c;
      const stopped = stopInjectedScripts(
        c.injections,
        new Date().toISOString(),
        "重新启动后脚本已停止，需要重新注入。",
      );
      const base: Case = {
        ...c,
        ...(stopped ? { injections: stopped } : {}),
        phase: "static",
        dynamic: undefined,
        error: undefined,
        report: undefined,
        review: undefined,
        // 采样编号跨会话连续递增，watch 与注入事件的采样编号不会重复。
        sampleBase: c.dynamic?.samples ?? c.sampleBase ?? 0,
        elapsedBase: 0,
      };
      if (review) {
        base.review = { goal: review.goal, model: review.model };
        const plan = await review
          .ask(
            { ...base, phase: "static" },
            "分析目标：" +
              review.goal +
              "。调用 reverse_evidence。根据静态证据提出一条可用主模块或加载库快照核对的假设，附 [S1] 或 [S2]，限 150 字。",
          )
          .catch(() => "");
        if (/\[S[12]\]/.test(plan) && !/\[D\d+\]/.test(plan)) base.review.plan = plan.slice(0, 1200);
      }
      base.observedAt = new Date().toISOString();
      this.deferredEvents = [];
      this.observer = openObserver(base.sample, { onEvents: this.onObserverEvents });
      this.review = review;
      let next: Case;
      try {
        const raw = await this.observer.request();
        const { events: _events, inject: _inject, ...snapshot } = raw;
        const d: Observation = {
          ...snapshot,
          samples: (base.sampleBase ?? 0) + (snapshot.samples ?? 0),
        };
        rememberModules(d);
        next = { ...base, dynamic: d, phase: d.status === "running" ? "observing" : "ended" };
        let started: Watch[] = [];
        if (next.phase === "observing" && d.last?.modules?.length) {
          const activation = activatePending({ watches: next.watches }, d, new Date().toISOString());
          next.watches = activation.watches;
          started = activation.started;
        }
        if (next.phase === "ended") this.observer.close();
        next.chat = [
          ...(next.chat ?? []),
          {
            q: "",
            source: "工作台",
            time: Date.now(),
            phase: next.phase,
            action: "dynamic",
            a:
              (next.phase === "observing"
                ? `Frida 已启动。首次快照记录了 ${d.first.modules.length} 个模块。你可以操作程序，随时提问，完成后手动停止并生成报告。Frida 运行期间主聊天可直接编写 Frida 注入脚本并注入当前进程，动态获取函数调用、入参、返回值等数据。`
                : "程序已经退出或观测已断开。已保留最后一次有效快照，等待手动生成报告。") +
              (started.length
                ? `\n已开始观察「${started.map((w) => w.name).join("」「")}」，基线采样 #${d.samples}。`
                : ""),
          },
        ];
      } catch (err) {
        this.disconnect();
        const message = spawnFailure(err instanceof Error ? err.message : "观测启动失败。", base.sample);
        if (prior.phase === "complete" || prior.phase === "ended") {
          // 重新启动失败时保留原有快照、报告和测试，只记录失败原因。
          next = {
            ...prior,
            error: message,
            chat: [
              ...(prior.chat ?? []),
              {
                q: "",
                a: "重新启动 Frida 失败：" + message,
                source: "工作台",
                phase: prior.phase,
                time: Date.now(),
                action: "dynamic",
              },
            ],
          };
        } else {
          next = { ...base, phase: "failed", error: message };
        }
      }
      this.current = next;
      this.save(next);
      this.notify(next);
      return next;
    } finally {
      this.busy = false;
    }
  }

  async refresh(id: string): Promise<Case> {
    const c = this.read(id);
    if (this.busy || c.phase !== "observing" || c.id !== this.current?.id) return c;
    if (this.refreshing) return this.refreshing;
    this.refreshing = this.capture(c, "sample");
    try {
      return await this.refreshing;
    } finally {
      this.refreshing = undefined;
    }
  }

  // 观测会话意外断开（worker 退出、采样超时或 Frida 会话丢失）时，尝试重新连接到仍在运行的同一目标进程。
  // 成功返回 attach worker 的首次快照回复；目标进程已退出返回 "gone"；否则返回 undefined。
  // 只附着并核对主模块名称，不启动新进程，也不会结束目标程序。
  private async reattach(c: Case): Promise<WireReply | "gone" | undefined> {
    const d = c.dynamic;
    this.observer?.kill();
    this.observer = undefined;
    if (!d?.pid) return undefined;
    const base = Math.max(1, (d.samples ?? 1) - (c.sampleBase ?? 0));
    for (let attempt = 0; attempt < 3; attempt++) {
      if (attempt) await new Promise((ok) => setTimeout(ok, 500));
      const obs = openObserver(c.sample, { attach: { pid: d.pid, base }, onEvents: this.onObserverEvents });
      try {
        const raw = await obs.request();
        if (raw.status === "disconnected") {
          obs.kill();
          continue;
        }
        this.observer = obs;
        return raw;
      } catch (err) {
        obs.kill();
        if (err instanceof Error && err.message.includes("目标进程已退出")) return "gone";
      }
    }
    return undefined;
  }

  // 服务重启后恢复观测：磁盘上的任务仍为 observing（用户没有手动停止）且目标进程仍在运行时，
  // 重新连接到同一进程继续采样，直到用户手动停止或目标程序退出。
  async recover() {
    let ids: string[] = [];
    try {
      ids = readdirSync(this.dir);
    } catch {
      return;
    }
    for (const id of ids) {
      if (!/^[0-9a-f-]{36}$/.test(id)) continue;
      let saved: Case;
      try {
        saved = JSON.parse(readFileSync(join(this.dir, id, "case.json"), "utf8"));
      } catch {
        continue;
      }
      if (saved?.id !== id || saved.phase !== "observing" || !saved.dynamic?.pid) continue;
      if (this.pending) return;
      this.current = saved;
      const again = await this.reattach(saved);
      if (!again || again === "gone" || again.status !== "running") {
        this.observer?.kill();
        this.observer = undefined;
        this.current = undefined;
        continue;
      }
      saved.elapsedBase = saved.dynamic.elapsed ?? 0;
      const resumedAt = new Date().toISOString();
      const stopped = stopInjectedScripts(saved.injections, resumedAt, "TracePi 重新启动后脚本已停止，需要重新注入。");
      if (stopped) saved = { ...saved, injections: stopped };
      saved.chat = [
        ...(saved.chat ?? []),
        {
          q: "",
          a: "TracePi 重新启动后检测到上次的观测尚未手动停止，已自动重新连接到同一进程并继续观测。",
          action: "dynamic",
          source: "工作台",
          phase: "observing",
          time: Date.now(),
        },
      ];
      await this.capture(saved, "sample").catch(() => undefined);
      // 落盘「脚本已停止」与重连后的快照，避免下次重启再次尝试恢复已失效的脚本。
      if (this.current?.id === id) this.save(this.current);
      return;
    }
  }

  private async capture(c: Case, command: ObserverCommand) {
    const stopping = command === "stop" || command === "stop-close";
    let reply: WireReply | undefined;
    let failed = false,
      reason = "",
      reconnected = false;
    try {
      if (!this.observer) throw Error("会话已断开。");
      reply = await this.observer.request(command);
      if (reply.status === "disconnected" && !stopping) {
        const again = await this.reattach(c);
        if (again === "gone") reply = { ...c.dynamic!, status: "exited" };
        else if (again) {
          reply = again;
          reconnected = true;
        }
      }
    } catch (err) {
      failed = true;
      reason = (err instanceof Error ? err.message : String(err)).slice(0, 160);
      if (!stopping) {
        const again = await this.reattach(c);
        if (again === "gone") {
          failed = false;
          reason = "";
          reply = { ...c.dynamic!, status: "exited" };
        } else if (again) {
          failed = false;
          reason = "";
          reconnected = true;
          reply = again;
        }
      }
      if (failed) reply = { ...c.dynamic!, status: "disconnected" };
    }
    if (!reply) reply = { ...c.dynamic!, status: "disconnected" };
    const rawEvents = failed || !Array.isArray(reply.events) ? [] : reply.events;
    const wireInject = failed ? undefined : reply.inject;
    this.lastInject = wireInject;
    const { events: _events, inject: _inject, ...snapshot } = reply;
    const base = this.current?.id === c.id ? this.current : c;
    // worker 每次启动从 1 计数；加上 sampleBase 让采样编号跨观测会话连续递增。
    // 重连后的新 worker 从上次的采样编号继续，运行时长也从上次累计值继续。
    const elapsedBase = reconnected ? (base.dynamic?.elapsed ?? 0) : (base.elapsedBase ?? 0);
    const d: Observation = failed
      ? snapshot
      : {
          ...snapshot,
          samples: (base.sampleBase ?? 0) + (snapshot.samples ?? 0),
          elapsed: elapsedBase + (snapshot.elapsed ?? 0),
        };
    rememberModules(d, base.dynamic);
    const at = new Date().toISOString();
    const ingested = ingestSnapshot(base, d, { at, failed });
    const phase = d.status === "running" ? "observing" : "ended";
    let injections = mergeInjections(
      base.injections,
      command,
      wireInject ?? (failed && typeof command === "object" && command.cmd === "inject"
        ? { cmd: "inject", id: command.id, ok: false, error: "观测连接中断，脚本未注入。" }
        : undefined),
      d.samples ?? base.dynamic?.samples ?? 0,
      at,
      phase === "ended",
    );
    // 事件流可能先于注入结果到达：脚本登记后把暂存事件补上；也兼容观测回复中直接携带的事件。
    const sampleNo = d.samples ?? base.dynamic?.samples ?? 0;
    const buffered = rawEvents.map((r) => toEvent(r, sampleNo)).filter(Boolean) as InjectionEvent[];
    if (injections && buffered.length) injections = appendEvents(injections, buffered) ?? injections;
    if (injections && this.deferredEvents.length) {
      const late = this.deferredEvents.filter(
        (item) => item.caseId === base.id && injections!.scripts.some((s) => s.id === item.event.script),
      );
      if (late.length) {
        this.deferredEvents = this.deferredEvents.filter((item) => !late.includes(item));
        injections = appendEvents(injections, late.map((item) => item.event)) ?? injections;
      }
    }
    // 重连后的进程里不再有之前的注入脚本，全部标记为已停止。
    if (reconnected && injections)
      injections = stopInjectedScripts(injections, at, "观测重连后脚本已停止，需要重新注入。") ?? injections;
    const next: Case = {
      ...base,
      dynamic: d,
      phase,
      elapsedBase,
      watches: ingested.watches,
      idle: ingested.idle,
      ...(injections ? { injections } : {}),
    };
    if (next.phase === "ended") {
      this.observer?.close();
      this.observer = undefined;
      if (next.autoReview?.enabled)
        next.autoReview = { ...next.autoReview, enabled: false, lastError: "观测已结束，自动研判已停止。" };
      if (command === "sample")
        next.chat = [
          ...(next.chat ?? []),
          {
            q: "",
            a: endLabels[d.status!] + (reason ? "（" + reason + "）" : "") + "。已保留快照，等待手动生成报告。",
            action: "dynamic",
            source: "工作台",
            phase: "ended",
            time: Date.now(),
          },
        ];
    } else if (reconnected && command === "sample") {
      next.chat = [
        ...(next.chat ?? []),
        {
          q: "",
          a: "观测连接中断，已自动重新连接到同一进程并继续观测。",
          action: "dynamic",
          source: "工作台",
          phase: "observing",
          time: Date.now(),
        },
      ];
    }
    this.current = next;
    if (next.phase === "ended") this.deferredEvents = this.deferredEvents.filter((item) => item.caseId !== base.id);
    if (
      next.phase === "ended" ||
      reconnected ||
      // 注入、卸载、触发都是显式状态变更，必须立即落盘，不能等下一次采样保存。
      typeof command === "object" ||
      ingested.changed ||
      (d.samples ?? 0) % 15 === 0 ||
      JSON.stringify(base.dynamic?.last) !== JSON.stringify(d.last)
    )
      this.save(next);
    this.notify(next);
    return next;
  }

  async finish(id: string, closeTarget = false) {
    if (this.busy) throw Error("工作台正忙。");
    if (this.pending && this.current?.id !== id) throw Error("请先停止当前观测。");
    this.busy = true;
    try {
      await this.refreshing;
      let c = this.read(id);
      if (!["observing", "ended"].includes(c.phase) || !c.dynamic) throw Error("没有等待结束的观测。");
      if (c.phase === "observing") c = await this.capture(c, closeTarget ? "stop-close" : "stop");
      const next: Case = { ...c, phase: "complete", review: c.review && { ...c.review } };
      // 收尾：任何仍未结束的观察时段都在手动停止时封存。
      if ((next.watches ?? []).some((w) => w.status === "active")) {
        const reason: WatchEndReason =
          next.dynamic?.status === "exited"
            ? "exited"
            : next.dynamic?.status === "disconnected"
              ? "disconnected"
              : "stopped";
        const at = new Date().toISOString();
        next.watches = cloneWatches(next.watches).map((w) =>
          w.status === "active"
            ? {
                ...w,
                status: "ended" as const,
                endReason: reason,
                endedAt: at,
                endSample: next.dynamic?.samples ?? w.startSample,
              }
            : w,
        );
      }
      if (next.autoReview?.enabled) next.autoReview = { ...next.autoReview, enabled: false };
      const review = this.review;
      this.disconnect();
      if (review && next.review && next.dynamic) {
        const text = await review
          .ask(
            next,
            "分析目标：" +
              review.goal +
              "。静态假设：" +
              (next.review.plan || "无") +
              "。调用 reverse_evidence，用运行快照核对假设，标注支持、反驳或证据不足。引用 [S1] 或 [S2] 以及实际存在的 [D1] 或 [D2]。限 250 字。",
          )
          .catch(() => "");
        const refs = text.match(/\[[DS]\d+\]/g) ?? [];
        const valid = [
          "[S1]",
          "[S2]",
          "[D1]",
          ...(next.dynamic.last ? ["[D2]"] : []),
          ...(next.dynamic.modulesSeen ? ["[D3]"] : []),
        ];
        if (refs.every((r) => valid.includes(r)) && /\[S[12]\]/.test(text) && /\[D[12]\]/.test(text))
          next.review.conclusion = text.slice(0, 1800);
      }
      // 任务不会锁定：已有测试按最新记录重新核对，报告随最新记录重新生成。
      if (next.tests?.candidates?.length) next.tests = this.evaluateTests(next);
      next.report = renderReport(next);
      const match = compare(next);
      const note = match
        ? `Frida 观测已结束。列出的 ${next.sample.imports.length} 个导入库中，${match.matched.length} 个在运行时出现。报告已生成，可随时重新打开「Frida 注入」开关继续观测。`
        : "本次动态验证未完成。已生成部分报告，可以查看原因或重新验证。";
      next.chat = [
        ...(c.chat ?? []),
        {
          q: "",
          a: note + (next.review?.conclusion ? "\n" + next.review.conclusion : ""),
          phase: next.phase,
          source: "工作台",
          time: Date.now(),
          action: "report",
        },
      ];
      this.save(next, true);
      this.current = next;
      this.notify(next);
      return next;
    } finally {
      this.busy = false;
    }
  }
}

// Keep local paths, hashes, PIDs and raw files out of model evidence.
export function injectionEvidence(c: Case) {
  // Frida 开关打开（观测运行中）时自动开放注入能力，无需单独的注入开关。
  const running = c.phase === "observing" && !!c.dynamic?.interactive && c.dynamic.status === "running";
  const scripts = (c.injections?.scripts ?? []).map((s) => ({
    id: s.id,
    purpose: s.purpose,
    active: !s.removedAt,
    sample: s.sample,
    events: s.events,
    ...(s.panel
      ? {
          panel: {
            title: s.panel.title,
            buttons: s.panel.buttons.map((b) => ({
              id: b.id,
              label: b.label,
              ...(b.description ? { description: b.description } : {}),
              ...(b.input ? { input: b.input.label, required: b.input.required } : {}),
            })),
          },
        }
      : {}),
    ...(s.error ? { error: s.error } : {}),
  }));
  // 事件完整回传，不截断条数或内容长度。
  const events = (c.injections?.events ?? []).map((e) => ({
    script: e.script,
    type: e.type,
    sample: e.sample,
    at: e.at,
    data: e.data,
  }));
  if (running)
    return {
      available: true,
      tool: "frida_inject",
      note:
        "Frida 会话正在运行，注入已自动开启：主聊天可以编写 Frida JavaScript 程序并通过 frida_inject 注入当前进程，动态获取函数调用、入参、返回值等数据。" +
        "脚本在目标进程内运行，用 send(数据) 回传；注入后立即返回脚本编号，事件实时流式推送到工作台并保存在当前任务，保存不设条数或长度上限；" +
        "当前轮证据摘要只带事件统计与最近 8 条预览，完整事件可用 action=events（id/offset/limit）或 reverse_evidence 的 injectionEvents 按脚本分页读取；action=unload 卸载脚本。需要控制面板（分析助手工具栏「控制面板」视图：实时日志与触发按钮）时，参照 templates/frida-panel.js 模板编写脚本，" +
        "测试通过后用 action=register 注册正在运行的脚本（title、可选 description 与 buttons；需要用户输入文本的操作在按钮上声明 input，处理函数第一个参数会收到输入文本）。",
      scripts,
      events,
    };
  if (!scripts.length && !events.length) return undefined;
  return {
    available: false,
    note: "Frida 观测已结束，不能再注入脚本或获取新事件，只能引用已采集的事件。",
    scripts,
    events,
  };
}
// 发给模型的精简注入概览：完整事件保存在任务里，由模型按脚本分页按需读取。
export function injectionBrief(info: ReturnType<typeof injectionEvidence>) {
  if (!info) return undefined;
  const { events: rawEvents, ...rest } = info;
  const events = Array.isArray(rawEvents) ? rawEvents : [];
  const eventCounts: Record<string, number> = {};
  for (const e of events) eventCounts[e.script] = (eventCounts[e.script] ?? 0) + 1;
  const recent = events.slice(-8).map((e) => ({
    script: e.script,
    type: e.type,
    sample: e.sample,
    at: e.at,
    data: typeof e.data === "string" && e.data.length > 500 ? e.data.slice(0, 500) + "…（已截断，完整内容按需读取）" : e.data,
  }));
  return {
    ...rest,
    eventTotal: events.length,
    eventCounts,
    recentEvents: recent,
    eventsHint:
      "事件共 " +
      events.length +
      " 条，这里只展示最近 " +
      recent.length +
      " 条预览（每条最多 500 字符）。完整事件请按需读取：reverse_evidence 传 injectionEvents:{script?,offset?,limit?}（默认 50 条，最多 200），或 frida_inject action=events 并传 id/offset/limit 分页。",
  };
}
export function injectionEventPage(
  events: readonly { script: string; type: string; sample: number; at: number; data: string }[],
  options: { script?: unknown; offset?: unknown; limit?: unknown } = {},
) {
  const script = typeof options.script === "string" ? options.script.trim() : "";
  const filtered = script ? events.filter((e) => e.script === script) : events;
  const rawOffset = typeof options.offset === "number" && Number.isFinite(options.offset) ? Math.floor(options.offset) : 0;
  const offset = Math.max(0, rawOffset);
  const rawLimit = typeof options.limit === "number" && Number.isFinite(options.limit) ? Math.floor(options.limit) : 50;
  const limit = Math.min(200, Math.max(1, rawLimit));
  const page = filtered.slice(offset, offset + limit);
  return {
    script: script || undefined,
    total: filtered.length,
    offset,
    limit,
    hasMore: offset + page.length < filtered.length,
    events: page,
  };
}
export function evidence(c: Case) {
  const s = c.sample,
    d = c.dynamic;
  return {
    caseId: c.id,
    phase: c.phase,
    S1: {
      arch: s.arch,
      format: s.format,
      subsystem: s.subsystem,
      elevation: s.elevation ?? undefined,
      kind: s.kind ?? "exe",
      entry: s.entry,
      image: s.image,
      overlay: s.overlay || undefined,
      exports: s.exports?.length
        ? {
            total: s.exportTotal ?? s.exports.length,
            symbols: s.exports
              .slice(0, 60)
              .map((e) => e.name + (e.forwarder ? " → " + e.forwarder : "")),
          }
        : undefined,
      resources: s.resources?.length
        ? {
            total: s.resourceTotal ?? s.resources.length,
            items: s.resources.slice(0, 24).map((r) => ({
              type: r.type,
              name: r.name,
              size: r.size,
              pe: r.pe ? r.pe.arch + " " + r.pe.format : undefined,
            })),
          }
        : undefined,
      companions: s.files?.some((f) => f.kind !== "file")
        ? {
            total: s.files.filter((f) => f.kind !== "file").length,
            items: s.files
              .filter((f) => f.kind !== "file")
              .slice(0, 24)
              .map((f) => ({ name: f.name, kind: f.kind, arch: f.arch, exports: f.exports })),
          }
        : undefined,
      sections: s.sections,
    },
    S2: {
      total: s.importTotal,
      symbolCount: s.importCount,
      imports: s.imports.slice(0, 32).map((i) => ({ ...i, symbols: i.symbols.slice(0, 20) })),
      limits: "最多 32 个库，每个 20 个符号",
    },
    observation:
      d?.interactive && d.status
        ? `Frida Spawn，${endLabels[d.status]}。D1 为恢复运行前，D2 为最近有效快照。已采样 ${d.samples} 次。${c.report ? "报告已生成。" : "报告尚未生成。"}`
        : d?.mode === "spawn"
          ? "Frida Spawn，D1 为恢复运行前的快照，D2 如有则在恢复约 1.2 秒后采集。"
          : undefined,
    D1: d?.first,
    D2: d?.last ?? undefined,
    D3: d?.modulesSeen
      ? {
          count: d.modulesSeen.length,
          modules: d.modulesSeen.slice(0, 512),
          truncated: d.modulesTruncated || d.modulesSeen.length > 512,
        }
      : undefined,
    // 只给出分类结果，不把本机绝对路径发给模型。
    moduleOrigins: (() => {
      const list = moduleOrigins(c).filter((o) => o.origin !== "system" && o.origin !== "unknown");
      return list.length
        ? {
            count: list.length,
            items: list.slice(0, 60).map((o) => ({ module: o.name, origin: originLabels[o.origin] })),
          }
        : undefined;
    })(),
    callNoteCount: c.calls?.length ?? 0,
    comparison: compare(c),
    watch: (c.watches ?? []).length ? watchBrief(c) : undefined,
    injection: injectionEvidence(c),
    packaging: c.packaging
      ? {
          status: c.packaging.status,
          stage: c.packaging.stage,
          scripts: c.packaging.scriptSummaries,
          arch: c.packaging.arch,
          port: c.packaging.port,
          websocket: "ws://127.0.0.1:" + c.packaging.port,
          attempts: c.packaging.attempts,
          dir: "cases/" + c.id + "/" + c.packaging.dir,
          dll: c.packaging.dllFile
            ? { file: c.packaging.dllFile, bytes: c.packaging.dllBytes, sha256: c.packaging.dllSha }
            : undefined,
          buildLog: c.packaging.status === "failed" ? c.packaging.buildLog?.slice(-1600) : undefined,
          error: c.packaging.error?.slice(0, 900),
        }
      : undefined,
    injector: c.injector
      ? {
          status: c.injector.status,
          pid: c.injector.pid,
          arch: c.injector.arch,
          port: c.injector.port,
          dll: c.injector.dllFile,
          startedAt: c.injector.startedAt,
          updatedAt: c.injector.updatedAt,
          error: c.injector.error?.slice(0, 500),
        }
      : undefined,
    tests: c.tests
      ? {
          total: c.tests.results.length,
          passed: c.tests.results.filter((r) => r.status === "pass").length,
          diff: c.tests.results.filter((r) => r.status === "diff").length,
          insufficient: c.tests.results.filter((r) => r.status === "insufficient").length,
          invalid: c.tests.invalid.length,
          checker: c.tests.checker,
        }
      : undefined,
    error: c.error ? "运行未完成" : undefined,
  };
}

// 对模型开放的全部工具：任务证据、Frida 观测启停、Frida 注入、MinHook 打包与注入器控制，以及文件读写
//（read/write/edit/grep/find/ls）和命令执行（bash/powershell，可用来运行脚本、静态研究或删除文件）。
export const AGENT_TOOLS = [
  "reverse_evidence",
  "frida_observe",
  "frida_inject",
  "package_injector",
  "read",
  "write",
  "edit",
  "grep",
  "find",
  "ls",
  "bash",
  "powershell",
];

export function register(
  pi: ExtensionAPI,
  flow: Workflow,
  selection = () => flow.current,
  suggest?: (action: string) => void,
  runtime: {
    isElevated?: () => boolean | undefined;
    requestElevation?: (request: { id: string }) => void;
  } = {},
) {
  pi.on("session_start", async (_evt, ctx) => {
    pi.setActiveTools([...AGENT_TOOLS]);
    ctx.ui.setStatus("reverse", "TracePi · /reverse");
  });
  pi.on("tool_call", async (e) => {
    if (!AGENT_TOOLS.includes(e.toolName))
      return { block: true, reason: "仅开放任务证据、Frida 观测与注入、打包与注入器、文件读写与命令执行工具。" };
  });
  const toolText = (value: unknown) => ({
    content: [{ type: "text" as const, text: JSON.stringify(value) }],
    details: {},
  });
  pi.registerTool({
    name: "reverse_evidence",
    label: "当前分析证据",
    description:
      "获取当前任务最新证据。静态研究（PE/编译信息、字符串、函数、反汇编、交叉引用、同目录 DLL）通过 shell 调用 worker.py 的 peinfo/strings/functions/disasm/xrefs 命令完成；用户明确要求启动或停止 Frida 观测时可用 frida_observe（action=start/stop，confirm=true）自行启停；injection.available 为 true 时表示 Frida 正在运行，可编写程序通过 frida_inject 注入并调试、验证运行时数据。injection 只带事件统计和最近几条预览；需要完整事件时传 injectionEvents（按脚本与 offset/limit 分页读取，每页默认 50 条、最多 200 条）。可用 next 建议界面操作，只展示给用户选择，不执行操作。",
    parameters: Type.Object({
      next: Type.Optional(
        Type.Union(["static", "run", "dynamic", "report", "export", "pick"].map((v) => Type.Literal(v))),
      ),
      injectionEvents: Type.Optional(
        Type.Object(
          {
            script: Type.Optional(Type.String({ description: "只读取指定脚本编号的注入事件，如 p67。" })),
            offset: Type.Optional(Type.Integer({ minimum: 0, description: "起始事件下标，默认 0。" })),
            limit: Type.Optional(Type.Integer({ minimum: 1, maximum: 200, description: "返回条数，默认 50，最多 200。" })),
          },
          { description: "按需读取完整注入事件；不传时只返回事件统计与最近 8 条预览。" },
        ),
      ),
    }),
    async execute(_id, params) {
      const c = selection();
      if (params.next) suggest?.(params.next);
      if (!c) return toolText({ status: "请先用 /reverse 打开样本。" });
      const result: any = evidence(c);
      if (result.injection) {
        result.injection = injectionBrief(result.injection);
        if (params.injectionEvents) {
          Object.assign(
            result.injection,
            injectionEventPage(c.injections?.events ?? [], params.injectionEvents),
          );
        }
      }
      return toolText(result);
    },
  });
  pi.registerTool({
    name: "frida_inject",
    label: "注入 Frida 脚本",
    description:
      "Frida 观测运行中（可用 frida_observe 启动观测，或在分析助手聊天框下方打开「Frida 注入」开关）时，把 AI 编写的 Frida JavaScript 程序注入当前进程。事件通过流式通道实时推送并保存在当前任务，保存不设返回条数或长度上限。" +
      "action=inject 需要 script（最多 20000 字符，同时运行的脚本数量不限），注入后立即返回脚本编号（如 p1），send() 回传的数据随后实时到达；" +
      "action=events 分页读取事件（可用 id 过滤脚本，offset 指定起点，limit 指定条数，默认 50 条、最多 200 条）；action=unload 需要 id 卸载脚本；action=list 查看脚本；" +
      "action=register 把正在运行的脚本注册为分析助手工具栏「控制面板」视图的控制面板：需要 id（脚本编号）、title（面板标题）、可选 description 与 buttons（[{id, label}]，id 对应模板 handlers 中的函数名，用户点击按钮时执行该函数并把结果作为日志回传）。" +
      "控制面板脚本模板见 templates/frida-panel.js。injection.available 为 false（Frida 未运行或观测已结束）时不能注入：用户明确要求启动观测时先调用 frida_observe action=start（confirm=true）。",
    parameters: Type.Object({
      action: Type.Optional(
        Type.Union(
          ["inject", "events", "unload", "list", "register"].map((v) => Type.Literal(v)),
          { description: "inject 注入（事件流式回传）；events 分页读取事件；unload 卸载；list 查看脚本；register 注册控制面板。" },
        ),
      ),
      script: Type.Optional(
        Type.String({ description: "Frida JavaScript 源码，用 send(数据) 回传日志；可按 templates/frida-panel.js 模板编写；最多 20000 字符。" }),
      ),
      purpose: Type.Optional(Type.String({ description: "脚本用途的简短说明。" })),
      id: Type.Optional(Type.String({ description: "脚本编号（如 p1），用于 events 过滤、unload 或 register。" })),
      offset: Type.Optional(Type.Integer({ minimum: 0, description: "events：起始事件下标，默认 0。" })),
      limit: Type.Optional(Type.Integer({ minimum: 1, maximum: 200, description: "events：返回条数，默认 50，最多 200。" })),
      title: Type.Optional(Type.String({ description: "register：控制面板标题（最多 60 个字符）。" })),
      description: Type.Optional(Type.String({ description: "register：面板说明（最多 300 个字符）。" })),
      buttons: Type.Optional(
        Type.Array(
          Type.Object({
            id: Type.String(),
            label: Type.String(),
            description: Type.Optional(Type.String()),
            input: Type.Optional(
              Type.Union([
                Type.String(),
                Type.Boolean(),
                Type.Object({
                  label: Type.Optional(Type.String()),
                  placeholder: Type.Optional(Type.String()),
                  default: Type.Optional(Type.String()),
                  required: Type.Optional(Type.Boolean()),
                  multiline: Type.Optional(Type.Boolean()),
                }),
              ]),
            ),
          }),
          {
            description:
              "register：菜单操作列表，最多 12 个；id 对应脚本模板 handlers 中的函数名，label 为菜单文字，description 为选中后显示的说明（最多 200 字）；需要用户输入文本的操作加 input（{ label, placeholder, default, required, multiline }），处理函数第一个参数会收到输入文本。",
            maxItems: 12,
          },
        ),
      ),
    }),
    async execute(_id, params) {
      const c = selection();
      if (!c) return toolText({ ok: false, error: "当前没有打开的任务。" });
      try {
        const action: string = params.action || (params.script ? "inject" : "events");
        if (action === "inject") {
          if (typeof params.script !== "string" || !params.script.trim())
            return toolText({ ok: false, error: "注入脚本需要 script 参数（Frida JavaScript 源码）。" });
          return toolText(
            await flow.injectScript(c.id, {
              source: params.script,
              purpose: params.purpose,
            }),
          );
        }
        if (action === "register") {
          if (!params.id)
            return toolText({ ok: false, error: "注册控制面板需要 id 参数（正在运行的脚本编号，如 p1）。" });
          return toolText(
            await flow.registerPanel(c.id, {
              scriptId: params.id,
              title: params.title,
              description: params.description,
              buttons: params.buttons,
            }),
          );
        }
        if (action === "unload") {
          if (!params.id) return toolText({ ok: false, error: "卸载脚本需要 id 参数。" });
          return toolText(await flow.unloadScript(c.id, params.id));
        }
        const read = await flow.readInjections(c.id, params.id);
        const page = injectionEventPage(read.events ?? [], { offset: params.offset, limit: params.limit });
        return toolText({ ...read, ...page });
      } catch (e) {
        return toolText({ ok: false, error: e instanceof Error ? e.message : String(e) });
      }
    },
  });
  const observeSummary = (c: Case) => {
    const d = c.dynamic;
    return {
      phase: c.phase,
      status: d?.status,
      pid: d?.pid,
      mode: d?.mode,
      samples: d?.samples,
      elapsedMs: d?.elapsed,
      modules: d?.first?.modules?.length,
      report: !!c.report,
      ...(c.error ? { error: c.error } : {}),
    };
  };
  pi.registerTool({
    name: "frida_observe",
    label: "启动/停止 Frida 观测",
    description:
      "由分析助手自行启动或停止当前任务的 Frida 观测，不需要用户手动切换「Frida 注入」开关。" +
      "action=start 启动 Frida Spawn 并开始观测（DLL 不能运行；已观测时直接返回当前状态）；" +
      "action=stop 停止观测、结束仍在运行的注入脚本并生成报告（默认保留目标进程，closeTarget=true 时同时结束目标进程）。" +
      "仅在用户明确要求启动或停止 Frida（或已同意启动）后才传 confirm=true；未传时返回提示，请先在对话中征得用户同意。" +
      "如果样本清单要求管理员权限（requireAdministrator/highestAvailable）且 TracePi 当前不是管理员，action=start 会返回 needElevation=true 并安排管理员权限请求：Windows 会弹出 UAC 确认，用户点击「是」后 TracePi 以管理员身份重启并自动继续启动观测；不要因为 needElevation 重复调用本工具。",
    parameters: Type.Object({
      action: Type.Union(["start", "stop"].map((v) => Type.Literal(v)), {
        description: "start 启动 Frida 观测；stop 停止观测并生成报告。",
      }),
      confirm: Type.Boolean({
        description: "必须为 true：仅在用户明确要求启动或停止 Frida 观测后传入。",
      }),
      closeTarget: Type.Optional(
        Type.Boolean({
          description: "stop：同时结束本次启动的主进程，默认 false（保留程序运行）。",
        }),
      ),
    }),
    async execute(_id, params) {
      const c = selection();
      if (!c) return toolText({ ok: false, error: "当前没有打开的任务。" });
      if (params.confirm !== true)
        return toolText({
          ok: false,
          needConfirm: true,
          error:
            "需要用户明确确认：请先在对话中说明将要在本机运行程序并启动 Frida 观测（或停止观测并生成报告），征得用户同意后再调用 frida_observe 并传 confirm=true。",
        });
      if (params.action !== "start" && params.action !== "stop")
        return toolText({ ok: false, error: "未知 action：" + String(params.action) });
      const action = params.action;
      try {
        if (action === "stop") {
          const next = await flow.finish(c.id, params.closeTarget === true);
          return toolText({
            ok: true,
            action: "stop",
            closedTarget: params.closeTarget === true,
            ...observeSummary(next),
            note: "Frida 观测已停止并生成报告，可用 reverse_evidence 读取报告与测试结果。",
          });
        }
        if (c.phase === "observing")
          return toolText({ ok: true, action: "start", alreadyObserving: true, ...observeSummary(c) });
        if (c.sample?.kind === "dll")
          return toolText({
            ok: false,
            action: "start",
            error: "DLL 不能直接运行，只支持静态分析；请在加载它的 EXE 任务中启动 Frida 观测。",
          });
        const canElevate = runtime.isElevated?.() === false && typeof runtime.requestElevation === "function";
        const level = c.sample?.elevation;
        if ((level === "requireAdministrator" || level === "highestAvailable") && canElevate) {
          runtime.requestElevation?.({ id: c.id });
          return toolText({
            ok: false,
            action: "start",
            needElevation: true,
            elevation: level,
            message:
              `该程序要求管理员权限（${level}），当前 TracePi 未以管理员身份运行。已请求管理员权限：Windows 将弹出 UAC 确认，请用户在提示框中点击「是」；确认后 TracePi 会以管理员身份重启并自动回到当前任务继续启动 Frida 观测。用户取消 UAC 时需要重试。不要重复调用本工具。`,
          });
        }
        const next = await flow.observe(c.id, c.sample.sha);
        if (
          next.phase !== "observing" &&
          next.error &&
          /0x0*2e4|ERROR_ELEVATION_REQUIRED|管理员权限/.test(next.error) &&
          canElevate
        ) {
          runtime.requestElevation?.({ id: c.id });
          return toolText({
            ok: false,
            action: "start",
            needElevation: true,
            error: next.error,
            message:
              "启动需要管理员权限（Win32 错误 740 / 0x2e4）。已请求管理员权限：Windows 将弹出 UAC 确认，请用户点击「是」；确认后 TracePi 会以管理员身份重启并自动继续启动 Frida 观测。不要重复调用本工具。",
          });
        }
        const ok = next.phase === "observing" || next.phase === "ended";
        return toolText({
          ok,
          action: "start",
          ...observeSummary(next),
          ...(next.phase === "observing"
            ? { note: "Frida 观测已启动，可继续调用 frida_inject 注入脚本，或用 reverse_evidence 查看动态证据。" }
            : {}),
        });
      } catch (e) {
        return toolText({ ok: false, action, error: e instanceof Error ? e.message : String(e) });
      }
    },
  });
  const packagingSummary = (p: PackageSession) => ({
    status: p.status,
    stage: p.stage,
    arch: p.arch,
    port: p.port,
    scripts: p.scripts,
    dll: p.dllFile ? { file: p.dllFile, bytes: p.dllBytes, sha256: p.dllSha } : undefined,
    error: p.error?.slice(0, 900),
    buildLog: p.status === "failed" ? p.buildLog?.slice(-1600) : undefined,
  });
  const injectorSummary = (inj: InjectorSession | undefined) =>
    inj
      ? {
          status: inj.status,
          pid: inj.pid,
          base: inj.base,
          arch: inj.arch,
          port: inj.port,
          dll: inj.dllFile,
          error: inj.error?.slice(0, 500),
        }
      : undefined;
  pi.registerTool({
    name: "package_injector",
    label: "打包与重载注入器",
    description:
      "管理当前任务的 MinHook 打包与注入器测试会话，让注入助手自行重新编译并重载 DLL。" +
      "action=build 用 cases/<任务 ID>/package/hooks.gen.cpp 重新编译 TracePiHooks.dll 并更新打包记录；" +
      "action=start 启动注入器（用打包好的 DLL 启动目标进程并注入，返回目标 PID、基址与端口）；" +
      "action=stop 停止注入器（调用 TracePiStop 停用钩子与 WebSocket，默认保留目标进程运行）；" +
      "action=reload 一次完成打包重载：停止旧注入器、结束旧目标进程、重新编译 hooks.gen.cpp、启动新目标进程并注入新 DLL（适合修改源码后让新 DLL 生效）。" +
      "修改 hooks.gen.cpp 后优先用本工具（而不是只运行 packager 脚本）以同步打包记录和注入器状态；build 在注入器运行或旧目标进程仍存活时会拒绝，请改用 reload。",
    parameters: Type.Object({
      action: Type.Union(["build", "start", "stop", "reload"].map((v) => Type.Literal(v)), {
        description: "build 重新编译；start 启动注入；stop 停止注入（保留目标进程）；reload 重新编译并重载注入器（结束旧目标并启动新目标）。",
      }),
    }),
    async execute(_id, params) {
      const c = selection();
      if (!c) return toolText({ ok: false, error: "当前没有打开的任务。" });
      const id = c.id;
      try {
        const action: string = params.action || "reload";
        if (action === "build") {
          const live = flow.read(id);
          const active = ["starting", "running", "stopping"].includes(live.injector?.status ?? "");
          const target = flow.injectorTargetState(id);
          if (active || (target.alive && target.matchesSample))
            return toolText({
              ok: false,
              error:
                "注入器正在运行或旧目标进程仍在占用 TracePiHooks.dll；请用 action=reload 重新编译并重载（会结束旧目标进程并启动新进程），或先 action=stop 并关闭旧目标进程。",
            });
          const built = await flow.rebuildPackage(id);
          return toolText({ ok: built.packaging.status === "ready", packaging: packagingSummary(built.packaging) });
        }
        if (action === "stop") {
          const stopped = await flow.stopInjector(id);
          return toolText({ ok: true, injector: injectorSummary(stopped.injector) });
        }
        if (action === "start") {
          const live = flow.read(id);
          const active = ["starting", "running", "stopping"].includes(live.injector?.status ?? "");
          const target = flow.injectorTargetState(id);
          if (!active && target.alive && target.matchesSample)
            return toolText({
              ok: false,
              error: `旧目标进程（PID ${target.pid}）仍在运行；请用 action=reload 重新编译并启动新目标进程，或先关闭旧目标进程。`,
            });
          const started = await flow.startInjector(id);
          return toolText({ ok: true, injector: injectorSummary(started.injector) });
        }
        if (action === "reload") {
          const result = await flow.reloadInjector(id);
          return toolText({
            ok: true,
            packaging: packagingSummary(result.packaging),
            injector: injectorSummary(result.injector),
            ...(result.closedTarget ? { closedTarget: result.closedTarget } : {}),
          });
        }
        return toolText({ ok: false, error: "未知 action：" + action });
      } catch (e) {
        return toolText({ ok: false, error: e instanceof Error ? e.message : String(e) });
      }
    },
  });
  pi.on("session_shutdown", async () => flow.disconnect());
  pi.registerCommand("reverse-stop", {
    description: "停止观测并生成报告，保留程序运行。",
    handler: async (_args, ctx) => {
      if (!flow.pending || !flow.current) return ctx.ui.notify("当前没有观测。", "info");
      const done = await flow.finish(flow.current.id);
      ctx.ui.setStatus("reverse", "报告已生成");
      ctx.ui.notify(join(flow.dir, done.id, "report.md"), "info");
    },
  });
  pi.registerCommand("reverse", {
    description: "分析本地 EXE。无参数时打开文件选择器，demo 使用示例。",
    handler: async (args, ctx) => {
      try {
        const path =
          args.trim() === "demo" ? demo : args.trim().replace(/^"|"$/g, "") || (await worker("pick"));
        if (!path) return;
        ctx.ui.setStatus("reverse", "正在静态分析");
        const c = await flow.analyze(path);
        ctx.ui.notify(
          [
            c.sample.name,
            c.sample.arch,
            c.sample.sections.length + " 个区段",
            c.sample.importTotal + " 个导入库",
          ].join(" · "),
          "info",
        );
        ctx.ui.setStatus("reverse", "静态分析完成");
        if (
          !ctx.hasUI ||
          !(await ctx.ui.confirm(
            "允许在本机启动此 EXE 并用 Frida 采集模块快照？",
            c.sample.path + "\n无沙箱，程序可能产生副作用。仅运行可信且获授权的程序。",
          ))
        )
          return;
        ctx.ui.setStatus("reverse", "Frida 观测中");
        const started = await flow.observe(c.id, c.sample.sha);
        ctx.ui.setStatus("reverse", started.error ? "观测启动失败" : "Frida · /reverse-stop 生成报告");
        ctx.ui.notify(
          started.error || "可继续对话。输入 /reverse-stop 停止观测并生成报告。",
          started.error ? "warning" : "info",
        );
      } catch (e) {
        ctx.ui.setStatus("reverse", "分析失败");
        ctx.ui.notify(String(e), "error");
      }
    },
  });
}
export default function reverse(pi: ExtensionAPI) {
  const flow = new Workflow();
  register(pi, flow);
  pi.on("before_agent_start", async () => {
    if (flow.current?.phase === "observing") await flow.refresh(flow.current.id);
  });
}

export { watchSummary, activeWatch, pendingWatch, testReadiness, endReasonLabels };
