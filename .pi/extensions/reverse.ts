import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { randomUUID } from "node:crypto";
import { mkdirSync, writeFileSync, renameSync, readFileSync, readdirSync } from "node:fs";
import { resolve, join } from "node:path";
import { fileURLToPath } from "node:url";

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
  source?: "AI 整理" | "本地整理";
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
      ...(f.source ? ["来源　" + f.source + " · 依据对话归纳，需结合原始记录核对。", ""] : []),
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
  if (c.features?.length) lines.push("", featureMarkdown(c));
  lines.push(
    "",
    "## 覆盖范围与限制",
    "",
    "本次分析覆盖 PE 结构、普通导入和模块快照，每次最多记录 512 个模块。报告对照首次和最后一次有效快照，可能漏掉期间短暂加载的模块。观测器与系统依赖均可能引入额外模块。模块已加载不能证明某函数已执行。",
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
  read(id: string): Case {
    if (this.current?.id === id) return this.current;
    if (!/^[0-9a-f-]{36}$/.test(id)) throw Error("无效任务");
    const record = JSON.parse(readFileSync(join(this.dir, id, "case.json"), "utf8"));
    if (record.id !== id) throw Error("记录不匹配");
    // A saved PID is never authority to resume or close an application.
    if (record.phase === "observing") {
      record.phase = "ended";
      if (record.dynamic) record.dynamic.status = "disconnected";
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
              next.phase === "observing"
                ? `Frida 已启动。首次快照记录了 ${d.first.modules.length} 个模块。你可以操作程序，随时提问，完成后手动停止并生成报告。`
                : "程序已经退出或观测已断开。已保留最后一次有效快照，等待手动生成报告。",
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
    try {
      if (!this.observer) throw Error("会话已断开。");
      d = await this.observer.request(command);
      rememberModules(d, c.dynamic);
    } catch {
      d = { ...c.dynamic!, status: "disconnected" };
    }
    const next: Case = {
      ...this.current!,
      dynamic: d,
      phase: d.status === "running" ? "observing" : "ended",
    };
    if (next.phase === "ended") {
      this.observer?.close();
      this.observer = undefined;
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
      (d.samples ?? 0) % 15 === 0 ||
      JSON.stringify(c.dynamic?.last) !== JSON.stringify(d.last)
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
