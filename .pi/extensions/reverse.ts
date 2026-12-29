import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { randomUUID } from "node:crypto";
import { mkdirSync, writeFileSync, renameSync, readFileSync, readdirSync } from "node:fs";
import { resolve, join } from "node:path";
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
      action === "pick" ? 300000 : 30000,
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
  pefile: string;
  importTotal: number;
  importCount: number;
  sections: { name: string; rva: number; size: number; virtual: number; flags: string; entropy: number }[];
  imports: { name: string; count: number; symbols: string[] }[];
};
type Shot = { arch: string; main: string; modules: string[]; image: number };
type Observation = {
  mode?: "spawn";
  interactive?: boolean;
  status?: "running" | "exited" | "detached" | "terminated" | "disconnected";
  samples?: number;
  modulesSeen?: string[];
  modulesTruncated?: boolean;
  sha: string;
  pid: number;
  frida: string;
  elapsed: number;
  first: Shot;
  last: Shot | null;
};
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
  chat?: {
    q: string;
    a: string;
    phase: string;
    source: string;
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

// One private pipe per newly spawned child. Only fixed sample and stop commands
// are accepted. Neither a script nor a process identifier comes from the client.
function openObserver(sample: Sample) {
  const proc = spawn(python, ["-I", join(root, "worker.py"), "watch", sample.path, sample.sha], {
    windowsHide: true,
    stdio: ["pipe", "pipe", "ignore"],
    cwd: root,
  });
  const lines = createInterface({ input: proc.stdout, crlfDelay: Infinity });
  const replies = lines[Symbol.asyncIterator]();
  let closed = false;
  function close() {
    if (closed) return;
    closed = true;
    proc.stdin.end();
    lines.close();
    proc.stdout.destroy();
  }
  proc.on("error", close);
  proc.stdin.on("error", close);
  proc.stdout.on("error", close);
  async function request(command?: "sample" | "stop" | "stop-close"): Promise<Observation> {
    if (closed) throw Error("观测会话已断开。");
    const timer = setTimeout(
      () => {
        close();
        proc.kill();
      },
      command ? 8000 : 25000,
    );
    try {
      if (command) proc.stdin.write(command + "\n");
      const line = await replies.next();
      if (line.done) throw Error("观测器未返回结果，进程状态未知。");
      const { result, error } = JSON.parse(line.value);
      if (error) throw Error(error);
      if (!result?.first?.modules?.length || result.sha !== sample.sha || !result.interactive)
        throw Error("未获取到同一样本的有效快照。");
      return result;
    } finally {
      clearTimeout(timer);
    }
  }
  return { request, close };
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
  for (const name of [...(previous?.modulesSeen ?? []), ...d.first.modules, ...(d.last?.modules ?? [])]) {
    const key = name.toLowerCase();
    if (!names.has(key)) names.set(key, name);
  }
  d.modulesSeen = Array.from(names.values()).slice(0, 2048);
  d.modulesTruncated = previous?.modulesTruncated || names.size > 2048;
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
  if (c.watches?.length) lines.push("", watchReportMarkdown(c));
  if (c.features?.length) lines.push("", featureMarkdown(c));
  if (c.tests) lines.push("", testsMarkdown(c));
  lines.push(
    "",
    "## 覆盖范围与限制",
    "",
    "本次分析覆盖 PE 结构、普通导入和模块快照，每次最多记录 512 个模块。报告对照首次和最后一次有效快照，可能漏掉期间短暂加载的模块。观测器与系统依赖均可能引入额外模块。模块已加载不能证明某函数已执行。功能观察只反映相邻采样时刻的模块列表差异，属于时间相关、待验证的线索；测试结果只针对本记录计算，不重新启动目标程序，也不代表目标程序的普遍行为。",
    "",
  );
  return lines.join("\n");
}

// The in-memory selection is the execution authority. Archived JSON never authorizes a launch.
export class Workflow {
  dir: string;
  current?: Case;
  busy = false;
  private observer?: ReturnType<typeof openObserver>;
  private refreshing?: Promise<Case>;
  private review?: Review;
  get pending() {
    return this.current?.phase === "observing" || this.current?.phase === "ended";
  }
  disconnect() {
    this.observer?.close();
    this.observer = undefined;
    this.review = undefined;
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
    // A saved PID is never authority to resume or close an application.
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
  // 静态阶段先说出目标：标记为“等待启动”，取得有效快照后才开始观察。
  queueWatch(id: string, rawName: string): { record: Case; watch: Watch } {
    if (this.busy) throw Error("工作台正忙，请稍后再试。");
    const c = this.read(id);
    if (this.current?.id !== id) throw Error("只能为当前任务预定观察目标。");
    if (!["static", "failed"].includes(c.phase)) throw Error("当前阶段不能预定观察目标。");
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
  // 重新测试只读取同一份记录，不重新启动 EXE。
  runTests(id: string): { record: Case; run: TestRun } {
    if (this.busy) throw Error("工作台正忙，请稍后再试。");
    const c = this.read(id);
    const ready = testReadiness(c);
    if (!ready.ok) throw Error(ready.reason);
    if (!c.tests?.candidates?.length) throw Error("尚无测试用例，请先生成测试用例。");
    const jsResults = evaluateCandidates(c.tests.candidates, c);
    const checked = this.independentCheck(c, c.tests.candidates, jsResults);
    const run: TestRun = {
      ...c.tests,
      at: new Date().toISOString(),
      results: checked.results,
      review: reviewFeatures(c),
      checker: checked.checker,
      ...(checked.consistent !== undefined ? { consistentWithJs: checked.consistent } : {}),
      ...(checked.note ? { note: checked.note } : {}),
    };
    if (checked.consistent === undefined) delete run.consistentWithJs;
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
  async analyze(path: string, resume?: Case) {
    if (this.busy || this.pending) throw Error("请先停止当前观测并生成报告。");
    this.busy = true;
    try {
      const s: Sample = await worker("static", resolve(path));
      if (!s.sections.length || !s.sha || !s.arch) throw Error("静态证据不足。");
      if (resume && (resume.sample.sha !== s.sha || resume.phase === "complete"))
        throw Error("文件与原任务不符。请重新选择原始文件或新建分析。");
      const c: Case = {
        id: resume?.id ?? randomUUID(),
        created: resume?.created ?? new Date().toISOString(),
        chat: resume?.chat ?? [],
        features: resume?.features,
        watches: resume?.watches,
        idle: resume?.idle,
        tests: resume?.tests,
        dll: resume?.dll,
        sample: s,
        example: s.path.toLowerCase() === demo.toLowerCase(),
        phase: resume?.phase === "failed" ? "failed" : "static",
        ...(resume?.phase === "failed"
          ? { observedAt: resume.observedAt, report: resume.report, error: resume.error }
          : {}),
      };
      this.current = c;
      if (!c.example || resume) this.save(c);
      return c;
    } finally {
      this.busy = false;
    }
  }
  async observe(id: string, confirmedSha: string, review?: Review) {
    const c = this.current;
    if (
      this.busy ||
      !c ||
      c.id !== id ||
      !["static", "failed"].includes(c.phase) ||
      c.sample.sha !== confirmedSha
    )
      throw Error("需要当前任务的静态结果和匹配的运行确认。");
    this.busy = true;
    try {
      const next: Case = {
        ...c,
        phase: "static",
        dynamic: undefined,
        error: undefined,
        report: undefined,
        review: undefined,
      };
      if (review) {
        next.review = { goal: review.goal, model: review.model };
        const plan = await review
          .ask(
            { ...next, phase: "static" },
            "分析目标：" +
              review.goal +
              "。调用 reverse_evidence。根据静态证据提出一条可用主模块或加载库快照核对的假设，附 [S1] 或 [S2]，限 150 字。",
          )
          .catch(() => "");
        if (/\[S[12]\]/.test(plan) && !/\[D\d+\]/.test(plan)) next.review.plan = plan.slice(0, 1200);
      }
      next.observedAt = new Date().toISOString();
      this.observer = openObserver(next.sample);
      this.review = review;
      try {
        const d = await this.observer.request();
        rememberModules(d);
        next.dynamic = d;
        next.phase = d.status === "running" ? "observing" : "ended";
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
                ? `Frida 已启动。首次快照记录了 ${d.first.modules.length} 个模块。你可以操作程序，随时提问，完成后手动停止并生成报告。`
                : "程序已经退出或观测已断开。已保留最后一次有效快照，等待手动生成报告。") +
              (started.length
                ? `\n已开始观察「${started.map((w) => w.name).join("」「")}」，基线采样 #${d.samples}。`
                : ""),
          },
        ];
      } catch (err) {
        this.disconnect();
        next.phase = "failed";
        next.error = err instanceof Error ? err.message : "观测启动失败。";
      }
      this.current = next;
      this.save(next);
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

  private async capture(c: Case, command: "sample" | "stop" | "stop-close") {
    let d: Observation;
    let failed = false;
    try {
      if (!this.observer) throw Error("会话已断开。");
      d = await this.observer.request(command);
    } catch {
      failed = true;
      d = { ...c.dynamic!, status: "disconnected" };
    }
    const base = this.current?.id === c.id ? this.current : c;
    rememberModules(d, base.dynamic);
    const at = new Date().toISOString();
    const ingested = ingestSnapshot(base, d, { at, failed });
    const next: Case = {
      ...base,
      dynamic: d,
      phase: d.status === "running" ? "observing" : "ended",
      watches: ingested.watches,
      idle: ingested.idle,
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
            a: endLabels[d.status!] + "。已保留快照，等待手动生成报告。",
            action: "dynamic",
            source: "工作台",
            phase: "ended",
            time: Date.now(),
          },
        ];
    }
    this.current = next;
    if (
      next.phase === "ended" ||
      ingested.changed ||
      (d.samples ?? 0) % 15 === 0 ||
      JSON.stringify(base.dynamic?.last) !== JSON.stringify(d.last)
    )
      this.save(next);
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
      next.report = renderReport(next);
      const match = compare(next);
      const note = match
        ? `已完成 Frida 观测。列出的 ${next.sample.imports.length} 个导入库中，${match.matched.length} 个在运行时出现。报告已生成。`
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
      return next;
    } finally {
      this.busy = false;
    }
  }
}

// Keep local paths, hashes, PIDs and raw files out of model evidence.
export function evidence(c: Case) {
  const s = c.sample,
    d = c.dynamic;
  return {
    phase: c.phase,
    S1: {
      arch: s.arch,
      format: s.format,
      subsystem: s.subsystem,
      entry: s.entry,
      image: s.image,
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
    callNoteCount: c.calls?.length ?? 0,
    comparison: compare(c),
    watch: (c.watches ?? []).length ? watchBrief(c) : undefined,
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

export function register(
  pi: ExtensionAPI,
  flow: Workflow,
  selection = () => flow.current,
  suggest?: (action: string) => void,
) {
  pi.on("session_start", async (_evt, ctx) => {
    pi.setActiveTools(["reverse_evidence"]);
    ctx.ui.setStatus("reverse", "TracePi · /reverse");
  });
  pi.on("tool_call", async (e) => {
    if (e.toolName !== "reverse_evidence") return { block: true, reason: "仅开放当前样本的只读证据。" };
  });
  pi.registerTool({
    name: "reverse_evidence",
    label: "当前分析证据",
    description: "获取当前任务最新证据。可用 next 建议界面操作，只展示给用户选择，不执行操作。",
    parameters: Type.Object({
      next: Type.Optional(
        Type.Union(["static", "run", "dynamic", "report", "export", "pick"].map((v) => Type.Literal(v))),
      ),
    }),
    async execute(_id, params) {
      const c = selection();
      if (params.next) suggest?.(params.next);
      const result = c ? evidence(c) : { status: "请先用 /reverse 打开样本。" };
      return { content: [{ type: "text", text: JSON.stringify(result) }], details: {} };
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
