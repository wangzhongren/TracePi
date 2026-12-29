// 第二阶段 · 对话驱动的持续功能观察（纯函数核心）。
// 模块快照的相邻差异只说明“同期变化，待验证”，永远不能证明某个函数被调用。

export type RuleStep =
  | { op: "changes" }
  | { op: "select"; contains: string[] }
  | { op: "imports" };
export type Rule = { version: 1; steps: RuleStep[] };
export type Direction = "appeared" | "disappeared";
export type ChangeFact = {
  module: string;
  direction: Direction;
  firstSample: number;
  lastSample: number;
  count: number;
  directImport: boolean;
};
export type RuleRevision = {
  revision: number;
  source: string;
  steps: RuleStep[];
  effectiveSample: number;
  appliedAt: string;
  recomputeFrom?: number;
  recomputeTo?: number;
  cutoffSample?: number;
  note?: string;
};
export type WatchAssessment = {
  at: string;
  sample: number;
  revision: number;
  model: string;
  hypothesis: string;
  evidenceRefs: string[];
  limitations: string[];
};
export type WatchEndReason =
  | "completed"
  | "switched"
  | "restarted"
  | "stopped"
  | "exited"
  | "disconnected"
  | "interrupted"
  | "failed";
export type WatchGap = { afterSample: number; at: string; reason: string };
export type Watch = {
  watchId: string;
  featureId: string;
  name: string;
  round: number;
  status: "pending" | "active" | "ended";
  endReason?: WatchEndReason;
  startedAt: string;
  endedAt?: string;
  lastSampleAt?: string;
  startSample: number;
  endSample?: number;
  gaps: WatchGap[];
  truncated: boolean;
  baseline: string[];
  changes: ChangeFact[];
  rules: RuleRevision[];
  assessments: WatchAssessment[];
  ruleError?: { at: string; reason: string };
};
export type IdleLog = { changes: ChangeFact[]; gaps: WatchGap[]; truncated: boolean };

export type ShotLike = { modules: string[] };
export type ObservationLike = {
  first?: { arch?: string; image?: number; modules: string[] } | null;
  samples?: number;
  status?: string;
  mode?: string;
  last?: ShotLike | null;
  modulesTruncated?: boolean;
};
export type CaseLike = {
  sample: { imports?: { name: string }[] };
  dynamic?: ObservationLike | null;
  watches?: Watch[];
  idle?: IdleLog;
};

export const DEFAULT_RULE: Rule = { version: 1, steps: [{ op: "changes" }] };

export function cleanWatchName(raw: unknown): string {
  if (typeof raw !== "string") throw Error("请说明要观察的功能名称。");
  const name = raw
    .trim()
    .replace(/^[「“"']+|[」”"']+$/g, "")
    .replace(/[。！!？?，,]+$/g, "")
    .trim();
  if (!name || name.length > 80 || /[\x00-\x1f\x7f\r\n]/.test(name)) throw Error("功能名称长度应为 1–80 个字符。");
  return name;
}
export const SNAPSHOT_LIMIT = 512;
export const MODULE_SEEN_LIMIT = 2048;
export const RULE_LIMITS = { version: 1, maxSteps: 3, maxTerms: 12, maxTermLength: 64 };

export const endReasonLabels: Record<WatchEndReason, string> = {
  completed: "操作完成",
  switched: "切换目标",
  restarted: "重新测试归档",
  stopped: "手动停止观测",
  exited: "程序自行退出",
  disconnected: "观测连接中断",
  interrupted: "服务重启中断",
  failed: "观测失败",
};
export const directionLabels: Record<Direction, string> = {
  appeared: "新出现",
  disappeared: "不再出现",
};
export const watchStatusLabels: Record<Watch["status"], string> = {
  pending: "等待启动",
  active: "观察中",
  ended: "已结束",
};

const md = (s: unknown) =>
  String(s ?? "")
    .replace(/[\x00-\x1f\u202a-\u202e\u2066-\u2069]/g, " ")
    .replace(/[\\`*_{}[\]()<>#+!|~&]/g, "\\$&");

// Plain substrings only: reject regex metacharacters, path separators and
// shell/command punctuation so a rule can never smuggle an expression.
const BAD_TERM = /[\x00-\x1f\x7f\\/:*?"<>|`$();{}^\[\]+~&%!]/;

export type RuleCheck = { ok: true; rule: Rule } | { ok: false; reason: string };

export function validateRule(input: unknown): RuleCheck {
  if (!input || typeof input !== "object" || Array.isArray(input)) return { ok: false, reason: "规则应为 JSON 对象。" };
  const keys = Object.keys(input);
  if (keys.some((k) => k !== "version" && k !== "steps")) return { ok: false, reason: "规则包含未知字段。" };
  const raw = input as { version?: unknown; steps?: unknown };
  if (raw.version !== RULE_LIMITS.version) return { ok: false, reason: "仅支持规则版本 1。" };
  if (!Array.isArray(raw.steps) || raw.steps.length < 1 || raw.steps.length > RULE_LIMITS.maxSteps)
    return { ok: false, reason: "规则步骤数应为 1–3 个。" };
  const seen = new Set<string>();
  const steps: RuleStep[] = [];
  for (const item of raw.steps) {
    if (!item || typeof item !== "object" || Array.isArray(item)) return { ok: false, reason: "步骤格式无效。" };
    const step = item as Record<string, unknown>;
    const op = step.op;
    if (op !== "changes" && op !== "imports" && op !== "select")
      return { ok: false, reason: "规则包含未知操作。" };
    const allowed = op === "select" ? ["op", "contains"] : ["op"];
    if (Object.keys(step).some((k) => !allowed.includes(k))) return { ok: false, reason: "步骤包含未知字段。" };
    if (seen.has(op)) return { ok: false, reason: "同一操作最多出现一次。" };
    seen.add(op);
    if (op === "select") {
      const contains = step.contains;
      if (!Array.isArray(contains) || contains.length < 1 || contains.length > RULE_LIMITS.maxTerms)
        return { ok: false, reason: "筛选词应为 1–12 个。" };
      if (contains.length > RULE_LIMITS.maxTerms) return { ok: false, reason: "筛选词应为 1–12 个。" };
      const terms: string[] = [];
      for (const value of contains) {
        if (typeof value !== "string") return { ok: false, reason: "筛选词应为文本。" };
        const term = value.trim();
        if (!term || term.length > RULE_LIMITS.maxTermLength)
          return { ok: false, reason: "筛选词长度应为 1–64 个字符。" };
        if (BAD_TERM.test(term) || /^\.\.?$/.test(term))
          return { ok: false, reason: "筛选词只能是普通子串，不能包含正则、路径或命令字符。" };
        if (!terms.some((t) => t.toLowerCase() === term.toLowerCase())) terms.push(term);
      }
      steps.push({ op: "select", contains: terms });
    } else steps.push({ op });
  }
  if (!seen.has("changes")) return { ok: false, reason: "规则必须包含 changes 步骤。" };
  return { ok: true, rule: { version: 1, steps } };
}

// Accept the rule JSON from a tagged block, a fenced block or a bare object.
export function parseRuleAnswer(text: unknown): RuleCheck {
  if (typeof text !== "string") return { ok: false, reason: "没有收到规则文本。" };
  let body: string | undefined;
  const tagged = text.match(/<tracepi-rule>([\s\S]*?)<\/tracepi-rule>/);
  if (tagged) body = tagged[1].trim();
  else {
    const fenced = text.match(/```(?:json)?\s*([\s\S]*?)```/i);
    if (fenced) body = fenced[1].trim();
    else {
      const start = text.indexOf("{");
      const end = text.lastIndexOf("}");
      if (start >= 0 && end > start) body = text.slice(start, end + 1);
    }
  }
  body = body?.replace(/^```(?:json)?\s*|\s*```$/gi, "").trim();
  if (!body || body.length > 8000) return { ok: false, reason: "模型没有返回可解析的规则。" };
  let data: unknown;
  try {
    data = JSON.parse(body);
  } catch {
    return { ok: false, reason: "规则不是有效的 JSON。" };
  }
  return validateRule(data);
}

export function ruleStepsText(steps: RuleStep[]): string {
  return steps
    .map((step) =>
      step.op === "changes"
        ? "changes（相邻快照全部差异）"
        : step.op === "select"
          ? "select（" + step.contains.join("、") + "）"
          : "imports（静态导入同名核对）",
    )
    .join(" → ");
}

// Compare adjacent valid snapshots in both directions, ignoring letter case.
export function diffModules(prev: string[], next: string[]): { appeared: string[]; disappeared: string[] } {
  const before = new Set(prev.map((n) => n.toLowerCase()));
  const after = new Set(next.map((n) => n.toLowerCase()));
  const appeared: string[] = [];
  const disappeared: string[] = [];
  const seen = new Set<string>();
  for (const name of next) {
    const key = name.toLowerCase();
    if (!before.has(key) && !seen.has(key)) {
      seen.add(key);
      appeared.push(name);
    }
  }
  const seenGone = new Set<string>();
  for (const name of prev) {
    const key = name.toLowerCase();
    if (!after.has(key) && !seenGone.has(key)) {
      seenGone.add(key);
      disappeared.push(name);
    }
  }
  return { appeared, disappeared };
}

export function recordChanges(
  facts: ChangeFact[],
  appeared: string[],
  disappeared: string[],
  fromSample: number,
  toSample: number,
  imports: Set<string>,
): boolean {
  let changed = false;
  const touch = (module: string, direction: Direction) => {
    const key = module.toLowerCase();
    const direct = imports.has(key);
    const existing = facts.find((f) => f.direction === direction && f.module.toLowerCase() === key);
    if (existing) {
      existing.count += 1;
      existing.lastSample = toSample;
      existing.directImport = existing.directImport || direct;
    } else {
      facts.push({
        module,
        direction,
        firstSample: fromSample,
        lastSample: toSample,
        count: 1,
        directImport: direct,
      });
    }
    changed = true;
  };
  for (const name of appeared) touch(name, "appeared");
  for (const name of disappeared) touch(name, "disappeared");
  return changed;
}

export function cloneWatches(watches: Watch[] = []): Watch[] {
  return watches.map((w) => ({
    ...w,
    gaps: w.gaps.map((g) => ({ ...g })),
    baseline: [...w.baseline],
    changes: w.changes.map((c) => ({ ...c })),
    rules: w.rules.map((r) => ({ ...r, steps: r.steps.map((s) => (s.op === "select" ? { op: "select", contains: [...s.contains] } : { ...s })) })),
    assessments: (w.assessments ?? []).map((a) => ({ ...a, evidenceRefs: [...a.evidenceRefs], limitations: [...a.limitations] })),
  }));
}

export function cloneIdle(idle?: IdleLog): IdleLog {
  return {
    changes: (idle?.changes ?? []).map((c) => ({ ...c })),
    gaps: (idle?.gaps ?? []).map((g) => ({ ...g })),
    truncated: !!idle?.truncated,
  };
}

export function activeWatch(c: { watches?: Watch[] }): Watch | undefined {
  return (c.watches ?? []).find((w) => w.status === "active");
}
export function pendingWatch(c: { watches?: Watch[] }): Watch | undefined {
  return (c.watches ?? []).find((w) => w.status === "pending");
}

export function newWatch(input: {
  watchId: string;
  featureId: string;
  name: string;
  round: number;
  at: string;
  status: Watch["status"];
  startSample?: number;
  baseline?: string[];
}): Watch {
  const watch: Watch = {
    watchId: input.watchId,
    featureId: input.featureId,
    name: input.name,
    round: input.round,
    status: input.status,
    startedAt: input.at,
    startSample: input.startSample ?? 0,
    gaps: [],
    truncated: false,
    baseline: [...(input.baseline ?? [])],
    changes: [],
    rules: [],
    assessments: [],
  };
  if (input.status === "active") {
    watch.lastSampleAt = input.at;
    watch.rules.push({
      revision: 1,
      source: "内置比较",
      steps: [{ op: "changes" }],
      effectiveSample: watch.startSample,
      appliedAt: input.at,
    });
  }
  return watch;
}

// Pending targets recorded during static analysis start only after Frida has
// produced a valid snapshot.
export function activatePending(
  c: { watches?: Watch[] },
  d: ObservationLike,
  at: string,
): { watches: Watch[]; started: Watch[] } {
  const watches = cloneWatches(c.watches);
  const started: Watch[] = [];
  if (!d.last?.modules?.length) return { watches, started };
  const sample = typeof d.samples === "number" && d.samples > 0 ? d.samples : 1;
  const next = watches.map((w) => {
    if (w.status !== "pending") return w;
    const active: Watch = {
      ...w,
      status: "active",
      startedAt: at,
      lastSampleAt: at,
      startSample: sample,
      baseline: [...d.last!.modules],
      rules: [
        {
          revision: 1,
          source: "内置比较",
          steps: [{ op: "changes" }],
          effectiveSample: sample,
          appliedAt: at,
        },
      ],
    };
    started.push(active);
    return active;
  });
  return { watches: next, started };
}

export type IngestResult = {
  watches: Watch[];
  idle: IdleLog;
  changed: boolean;
  endReason?: WatchEndReason;
};

// Fold one observation reply into the active watch (or the idle log when no
// watch is active). Failed snapshots are never compared as empty lists.
export function ingestSnapshot(
  c: CaseLike,
  d: ObservationLike,
  opts: { at: string; failed?: boolean },
): IngestResult {
  const at = opts.at;
  const watches = cloneWatches(c.watches);
  const idle = cloneIdle(c.idle);
  const prevDyn = c.dynamic ?? {};
  const prevSample = typeof prevDyn.samples === "number" ? prevDyn.samples : 0;
  const newSample = typeof d.samples === "number" ? d.samples : prevSample;
  const prevModules = prevDyn.last?.modules ?? null;
  const imports = new Set((c.sample.imports ?? []).map((i) => i.name.toLowerCase()));
  const failed = !!opts.failed;
  const status = failed ? "disconnected" : (d.status ?? "disconnected");
  const validNew = !failed && !!d.last && Array.isArray(d.last.modules) && newSample > prevSample;
  let changed = false;
  const active = watches.find((w) => w.status === "active");

  if (validNew) {
    const nextModules = d.last!.modules;
    const prevTruncated = !!prevModules && prevModules.length >= SNAPSHOT_LIMIT;
    const nextTruncated = nextModules.length >= SNAPSHOT_LIMIT;
    if (d.modulesTruncated || prevTruncated || nextTruncated) {
      const reason = d.modulesTruncated
        ? "累计模块清单达到 2048 项上限"
        : "模块列表达到 512 项上限，已跳过本次差异对比";
      if (active) {
        active.truncated = true;
        active.gaps.push({ afterSample: prevSample, at, reason });
      } else {
        idle.truncated = true;
        idle.gaps.push({ afterSample: prevSample, at, reason });
      }
      if (active) active.lastSampleAt = at;
      changed = true;
    } else if (prevModules) {
      const { appeared, disappeared } = diffModules(prevModules, nextModules);
      if (active) {
        if (recordChanges(active.changes, appeared, disappeared, prevSample, newSample, imports)) changed = true;
        active.lastSampleAt = at;
        if (appeared.length || disappeared.length) changed = true;
      } else if (recordChanges(idle.changes, appeared, disappeared, prevSample, newSample, imports)) {
        changed = true;
      }
    } else if (active) {
      active.gaps.push({ afterSample: prevSample, at, reason: "缺少前一有效快照，已跳过本次对比" });
      changed = true;
    }
  }

  let endReason: WatchEndReason | undefined;
  if (failed || status !== "running") {
    endReason = failed || status === "disconnected" ? "disconnected" : status === "exited" ? "exited" : "stopped";
    for (const w of watches) {
      if (w.status !== "active") continue;
      w.status = "ended";
      w.endReason = endReason;
      w.endedAt = at;
      w.endSample = validNew ? newSample : prevSample;
      if (endReason === "disconnected")
        w.gaps.push({ afterSample: prevSample, at, reason: failed ? "采样失败，观测连接中断" : "观测连接中断" });
      changed = true;
    }
  }
  return { watches, idle, changed, endReason };
}

// An archived case can never be resumed as running: active watches become
// interrupted, distinct from a live disconnect or a target exit.
export function interruptActive(c: CaseLike & { dynamic?: ObservationLike | null }, at: string): Watch[] {
  const watches = cloneWatches(c.watches);
  const sample = c.dynamic?.samples ?? 0;
  for (const w of watches) {
    if (w.status !== "active") continue;
    w.status = "ended";
    w.endReason = "interrupted";
    w.endedAt = at;
    w.endSample = sample || w.startSample;
  }
  return watches;
}

export function addRuleRevision(
  c: { watches?: Watch[] },
  watchId: string,
  rule: Rule,
  source: string,
  opts: { at: string; sample: number; boundRevision?: number; cutoffSample?: number; note?: string },
): { ok: true; revision: RuleRevision; watch: Watch } | { ok: false; reason: string } {
  const watches = c.watches ?? [];
  const index = watches.findIndex((w) => w.watchId === watchId);
  if (index < 0) return { ok: false, reason: "观察编号不存在，已丢弃过期响应。" };
  const w = watches[index];
  if (w.status !== "active") return { ok: false, reason: "观察已结束或已切换，已丢弃过期响应。" };
  const current = w.rules.at(-1)?.revision ?? 0;
  if (opts.boundRevision !== undefined && opts.boundRevision !== current)
    return { ok: false, reason: "规则版本已变化，已丢弃过期响应。" };
  const revision: RuleRevision = {
    revision: current + 1,
    source,
    steps: rule.steps.map((s) => (s.op === "select" ? { op: "select", contains: [...s.contains] } : { op: s.op })),
    effectiveSample: opts.sample,
    appliedAt: opts.at,
    recomputeFrom: w.startSample || undefined,
    recomputeTo: opts.sample,
    ...(opts.cutoffSample !== undefined ? { cutoffSample: opts.cutoffSample } : {}),
    ...(opts.note ? { note: opts.note } : {}),
  };
  w.rules.push(revision);
  return { ok: true, revision, watch: w };
}

export function validEvidenceRefs(c: CaseLike & { dynamic?: ObservationLike | null }, includeWatch = true): string[] {
  const refs = ["S1", "S2"];
  if (c.dynamic?.first) refs.push("D1");
  if (c.dynamic?.last) refs.push("D2");
  if ((c.dynamic as { modulesSeen?: string[] } | null | undefined)?.modulesSeen) refs.push("D3");
  if (includeWatch) (c.watches ?? []).forEach((_, i) => refs.push("W" + (i + 1)));
  return refs;
}

export type RuleRow = {
  module: string;
  direction: Direction;
  directionText: string;
  firstSample: number;
  lastSample: number;
  count: number;
  directImport: boolean;
  importsChecked: boolean;
  baselineExisted: boolean;
  selected: boolean;
  matched: boolean;
  conclusion: string;
  evidence: string;
};

export function ruleView(c: CaseLike, watch: Watch) {
  const rev: RuleRevision =
    watch.rules.at(-1) ??
    ({
      revision: 0,
      source: "内置比较",
      steps: [{ op: "changes" }],
      effectiveSample: watch.startSample,
      appliedAt: watch.startedAt,
    } as RuleRevision);
  const select = rev.steps.find((s) => s.op === "select");
  const terms = select && select.op === "select" ? select.contains : [];
  const importsChecked = rev.steps.some((s) => s.op === "imports");
  const baseline = new Set((watch.baseline ?? []).map((n) => n.toLowerCase()));
  const index = (c.watches ?? []).findIndex((w) => w.watchId === watch.watchId);
  const evidence = "W" + (index + 1);
  const rows: RuleRow[] = (watch.changes ?? []).map((ch) => {
    const lower = ch.module.toLowerCase();
    const baselineExisted = baseline.has(lower);
    const selected = select ? terms.some((t) => lower.includes(t.toLowerCase())) : false;
    return {
      module: ch.module,
      direction: ch.direction,
      directionText: directionLabels[ch.direction],
      firstSample: ch.firstSample,
      lastSample: ch.lastSample,
      count: ch.count,
      directImport: !!ch.directImport,
      importsChecked,
      baselineExisted,
      selected,
      matched: select ? selected : true,
      conclusion: ch.direction === "appeared" ? "同期变化，待验证" : "仅说明快照差异",
      evidence,
    };
  });
  return {
    revision: rev.revision,
    source: rev.source,
    steps: rev.steps,
    stepsText: ruleStepsText(rev.steps),
    effectiveSample: rev.effectiveSample,
    recomputeFrom: rev.recomputeFrom,
    recomputeTo: rev.recomputeTo,
    cutoffSample: rev.cutoffSample,
    note: rev.note,
    selectTerms: terms,
    importsChecked,
    rows,
    total: rows.length,
    matchedCount: select ? rows.filter((r) => r.selected).length : rows.length,
    evidence,
  };
}

export function watchSummary(c: CaseLike & { dynamic?: ObservationLike | null; autoReview?: any }) {
  const watches = c.watches ?? [];
  const dynamicSamples = c.dynamic?.samples ?? 0;
  const rounds = watches.map((w) => {
    const view = ruleView(c, w);
    const currentSample = w.status === "active" ? dynamicSamples || w.startSample : (w.endSample ?? w.startSample);
    const validSamples =
      w.status === "pending" || !w.startSample ? 0 : Math.max(0, currentSample - w.startSample + 1);
    return {
      watchId: w.watchId,
      featureId: w.featureId,
      name: w.name,
      round: w.round,
      status: w.status,
      statusText: watchStatusLabels[w.status],
      endReason: w.endReason,
      endReasonText: w.endReason ? (endReasonLabels[w.endReason] ?? w.endReason) : undefined,
      startedAt: w.startedAt,
      endedAt: w.endedAt,
      lastSampleAt: w.lastSampleAt,
      startSample: w.startSample,
      endSample: w.endSample,
      currentSample,
      validSamples,
      gaps: w.gaps.map((g) => ({ ...g })),
      truncated: !!w.truncated,
      changeCount: w.changes.length,
      view,
      assessments: (w.assessments ?? []).map((a) => ({ ...a })),
    };
  });
  const active = rounds.find((r) => r.status === "active") ?? null;
  const pending = rounds.find((r) => r.status === "pending") ?? null;
  const idle = cloneIdle(c.idle);
  return {
    active,
    pending,
    rounds,
    idle,
    repeat: repeatability(watches, idle.changes),
    autoReview: c.autoReview ?? { enabled: false, requests: 0 },
    truncated: rounds.some((r) => r.truncated) || idle.truncated,
  };
}
export type WatchSummary = ReturnType<typeof watchSummary>;
export type RoundSummary = WatchSummary["rounds"][number];

export type RepeatEntry = {
  featureId: string;
  feature: string;
  module: string;
  direction: Direction;
  directionText: string;
  rounds: number[];
  count: number;
  idleToo: boolean;
};

export function repeatability(watches: Watch[], idleChanges: ChangeFact[] = []) {
  const byFeature = new Map<
    string,
    { featureId: string; feature: string; keys: Map<string, { module: string; direction: Direction; rounds: number[]; count: number }> }
  >();
  for (const w of watches) {
    if (w.status === "pending") continue;
    let f = byFeature.get(w.featureId);
    if (!f) {
      f = { featureId: w.featureId, feature: w.name, keys: new Map() };
      byFeature.set(w.featureId, f);
    }
    for (const ch of w.changes) {
      const key = ch.direction + "|" + ch.module.toLowerCase();
      let entry = f.keys.get(key);
      if (!entry) {
        entry = { module: ch.module, direction: ch.direction, rounds: [], count: 0 };
        f.keys.set(key, entry);
      }
      if (!entry.rounds.includes(w.round)) entry.rounds.push(w.round);
      entry.count += ch.count;
    }
  }
  const idleSet = new Set(idleChanges.map((ch) => ch.direction + "|" + ch.module.toLowerCase()));
  const repeated: RepeatEntry[] = [];
  const once: RepeatEntry[] = [];
  const idle: RepeatEntry[] = [];
  for (const f of byFeature.values()) {
    for (const [key, e] of f.keys) {
      const entry: RepeatEntry = {
        featureId: f.featureId,
        feature: f.feature,
        module: e.module,
        direction: e.direction,
        directionText: directionLabels[e.direction],
        rounds: [...e.rounds].sort((a, b) => a - b),
        count: e.count,
        idleToo: idleSet.has(key),
      };
      (e.rounds.length >= 2 ? repeated : once).push(entry);
      if (entry.idleToo) idle.push(entry);
    }
  }
  return { repeated, once, idle };
}

// Automatic assessment receives only the feature target, sampling range,
// necessary module changes and same-name import results. No paths, PIDs,
// digests, manuals, chat text or raw call rows ever enter this brief.
export function assessmentBrief(c: CaseLike & { dynamic?: ObservationLike | null; autoReview?: any }, watch: Watch) {
  const view = ruleView(c, watch);
  const refs = validEvidenceRefs(c);
  return {
    feature: watch.name,
    round: watch.round,
    sampleRange: {
      from: watch.startSample,
      to: c.dynamic?.samples ?? watch.startSample,
      validSamples: Math.max(1, (c.dynamic?.samples ?? watch.startSample) - watch.startSample + 1),
    },
    rule: { revision: view.revision, steps: view.steps },
    changes: view.rows.slice(0, 64).map((r) => ({
      module: r.module,
      direction: r.direction,
      firstSample: r.firstSample,
      lastSample: r.lastSample,
      count: r.count,
      directImport: r.directImport,
      baselineExisted: r.baselineExisted,
    })),
    importMatches: [...new Set(view.rows.filter((r) => r.directImport && r.direction === "appeared").map((r) => r.module))],
    evidenceRefs: refs,
  };
}

export function parseAssessment(text: unknown): { hypothesis: string; evidenceRefs: string[]; limitations: string[] } | null {
  if (typeof text !== "string") return null;
  const tagged = text.match(/<tracepi-review>([\s\S]*?)<\/tracepi-review>/);
  let body = tagged?.[1]?.trim();
  if (!body) {
    const fenced = text.match(/```(?:json)?\s*([\s\S]*?)```/i);
    const start = text.indexOf("{");
    const end = text.lastIndexOf("}");
    body = fenced?.[1]?.trim() ?? (start >= 0 && end > start ? text.slice(start, end + 1) : undefined);
  }
  if (!body || body.length > 6000) return null;
  let data: any;
  try {
    data = JSON.parse(body.replace(/^```(?:json)?\s*|\s*```$/gi, ""));
  } catch {
    return null;
  }
  const clean = (v: unknown, max: number) =>
    typeof v === "string" && v.length <= max * 2 && !/[\x00-\x08\x0b\x0c\x0e-\x1f]/.test(v) ? v.trim().slice(0, max) : "";
  const hypothesis = clean(data?.hypothesis, 600);
  if (hypothesis.length < 2) return null;
  const refsRaw = Array.isArray(data?.evidenceRefs) ? data.evidenceRefs : [];
  const evidenceRefs = [...new Set(refsRaw.filter((r: unknown) => typeof r === "string").map((r: string) => r.trim().replace(/^\[|\]$/g, "").toUpperCase()))].slice(0, 12) as string[];
  let limitationsRaw: unknown = data?.limitations;
  if (typeof limitationsRaw === "string") limitationsRaw = limitationsRaw.split(/[\r\n]+/);
  const limitations = (Array.isArray(limitationsRaw) ? limitationsRaw : [])
    .map((v: unknown) => clean(v, 300))
    .filter(Boolean)
    .slice(0, 4);
  return { hypothesis, evidenceRefs, limitations };
}

export function watchBrief(c: CaseLike & { dynamic?: ObservationLike | null; autoReview?: any }) {
  const s = watchSummary(c);
  const pick = (r: RoundSummary) => ({
    name: r.name,
    round: r.round,
    status: r.status,
    endReason: r.endReasonText,
    range: r.status === "pending" ? null : [r.startSample, r.currentSample],
    validSamples: r.validSamples,
    rule: {
      revision: r.view.revision,
      source: r.view.source,
      steps: r.view.stepsText,
      effectiveSample: r.view.effectiveSample,
      recompute:
        r.view.recomputeFrom !== undefined && r.view.recomputeTo !== undefined
          ? [r.view.recomputeFrom, r.view.recomputeTo]
          : null,
      matched: r.view.matchedCount,
      note: r.view.note,
    },
    changes: r.view.rows.slice(0, 48).map((x) => ({
      module: x.module,
      direction: x.direction,
      firstSample: x.firstSample,
      lastSample: x.lastSample,
      count: x.count,
      directImport: x.directImport,
      baselineExisted: x.baselineExisted,
      selected: x.selected,
      conclusion: x.conclusion,
    })),
    gaps: r.gaps.length,
    truncated: r.truncated,
    assessments: r.assessments.slice(-2).map((a) => ({
      model: a.model,
      hypothesis: a.hypothesis,
      evidenceRefs: a.evidenceRefs,
      limitations: a.limitations,
    })),
  });
  return {
    active: s.active ? pick(s.active) : null,
    pending: s.pending ? pick(s.pending) : null,
    recent: s.rounds.slice(-6).map(pick),
    idleChangeCount: s.idle.changes.length,
    repeat: {
      repeated: s.repeat.repeated.slice(0, 24),
      once: s.repeat.once.slice(0, 24),
      idle: s.repeat.idle.slice(0, 24),
    },
    autoReview: s.autoReview?.enabled
      ? { enabled: true, model: s.autoReview.model, requests: s.autoReview.requests }
      : undefined,
  };
}

function changeRowsMd(rows: RuleRow[], feature: string, round: number): string[] {
  if (!rows.length) return ["| 功能 | 轮次 | 采样 | 模块 | 变化 | 次数 | 静态同名导入 | 结论 |", "|---|---|---|---|---|---:|---|---|", `| ${md(feature)} | 第 ${round} 轮 | — | — | 未见变化 | 0 | — | 无法据此判断是否执行 |`];
  return [
    "| 功能 | 轮次 | 采样 | 模块 | 变化 | 次数 | 静态同名导入 | 基线已存在 | 结论 |",
    "|---|---|---|---|---|---:|---|---|---|",
    ...rows.map(
      (r) =>
        "| " +
        [
          md(feature),
          "第 " + round + " 轮",
          r.firstSample + " → " + r.lastSample,
          md(r.module),
          r.directionText,
          r.count,
          !r.importsChecked && !r.directImport ? "—" : r.directImport ? "是" : "否",
          r.baselineExisted ? "是" : "否",
          r.conclusion,
        ].join(" | ") +
        " |",
    ),
  ];
}

// Markdown for one watch round, shared by features.md and report.md.
export function watchRoundMd(c: CaseLike & { dynamic?: ObservationLike | null }, watch: Watch): string[] {
  const view = ruleView(c, watch);
  const ring = "**功能观察 · " + md(watch.name) + " · 第 " + watch.round + " 轮**（" + watchStatusLabels[watch.status] + (watch.endReason ? " · " + (endReasonLabels[watch.endReason] ?? watch.endReason) : "") + "）";
  const lines = [ring, ""];
  if (watch.status === "pending") {
    lines.push("等待启动：确认运行并取得有效快照后才开始观察。", "");
    return lines;
  }
  lines.push(
    "观察编号 " +
      watch.watchId +
      "　·　观察时段 " +
      watch.startedAt +
      (watch.endedAt ? " 至 " + watch.endedAt : " 起") +
      "　·　采样 #" +
      watch.startSample +
      "–#" +
      (watch.endSample ?? "进行中") +
      "　·　证据 [" +
      view.evidence +
      "]",
    "",
    "规则　第 " +
      view.revision +
      " 版 · " +
      md(view.source) +
      " · " +
      md(view.stepsText) +
      " · 生效采样 #" +
      view.effectiveSample +
      (view.recomputeFrom !== undefined && view.recomputeTo !== undefined
        ? " · 回算 #" + view.recomputeFrom + "–#" + view.recomputeTo
        : "") +
      (view.note ? " · " + md(view.note) : ""),
    "",
  );
  if (watch.rules.length > 1) {
    lines.push("规则历史：");
    for (const r of watch.rules)
      lines.push(
        "- 第 " +
          r.revision +
          " 版 · " +
          md(r.source) +
          " · " +
          md(ruleStepsText(r.steps)) +
          " · 生效采样 #" +
          r.effectiveSample +
          (r.recomputeFrom !== undefined && r.recomputeTo !== undefined
            ? " · 回算 #" + r.recomputeFrom + "–#" + r.recomputeTo
            : "") +
          (r.note ? " · " + md(r.note) : ""),
      );
    lines.push("");
  }
  const rows = view.rows;
  const select = view.selectTerms.length
    ? "筛选词 " + view.selectTerms.map(md).join("、") + "：" + (view.matchedCount ? "匹配 " + view.matchedCount + " 项" : "未命中，仍保留全部原始变化") + "。"
    : "";
  if (select) lines.push(select, "");
  if (view.importsChecked) {
    const hits = rows.filter((r) => r.directImport && r.direction === "appeared").map((r) => r.module);
    lines.push("静态同名导入核对：" + (hits.length ? hits.map(md).join("、") : "新出现的模块中没有与静态导入库同名的项") + "。", "");
  }
  lines.push(...changeRowsMd(rows.map((r) => (view.selectTerms.length ? { ...r } : r)), watch.name, watch.round), "");
  if (watch.truncated) lines.push("限制：模块列表达到上限，部分采样已跳过差异对比，未产生变化条目的采样不代表没有变化。", "");
  if (watch.gaps.length) lines.push("数据缺口 " + watch.gaps.length + " 处：" + watch.gaps.slice(0, 6).map((g) => "采样 #" + g.afterSample + " 后（" + md(g.reason) + "）").join("；"), "");
  for (const a of watch.assessments ?? []) {
    lines.push(
      "模型研判（" + md(a.model) + "，采样 #" + a.sample + "，模型推断，需核对）：" + md(a.hypothesis),
      "",
      "证据引用 " + (a.evidenceRefs.length ? a.evidenceRefs.map((r) => "[" + r + "]").join("") : "无有效引用") + (a.limitations.length ? "　·　限制 " + a.limitations.map(md).join("；") : ""),
      "",
    );
  }
  return lines;
}

export function watchReportMarkdown(c: CaseLike & { dynamic?: ObservationLike | null; idle?: IdleLog }): string {
  const s = watchSummary(c);
  const lines = [
    "## 持续功能观察",
    "",
    "观察由对话目标驱动，后台按采样编号持续对比相邻有效快照。模块变化只表示采样时刻的列表差异（时间相关，待验证），不能证明某函数已执行，也不能把列表缺失直接解释为卸载。",
    "",
  ];
  for (const round of s.rounds) {
    const watch = c.watches!.find((w) => w.watchId === round.watchId)!;
    lines.push(...watchRoundMd(c, watch), "");
  }
  const { repeated, once, idle } = s.repeat;
  if (repeated.length || once.length || idle.length) {
    lines.push("### 重复性汇总", "");
    lines.push(
      "- 重复出现（同一功能多轮均出现）：" +
        (repeated.length ? repeated.map((e) => md(e.feature) + " · " + md(e.module) + "（" + e.directionText + "，第 " + e.rounds.join("、") + " 轮）").join("；") : "无"),
      "- 只出现一次：" +
        (once.length ? once.map((e) => md(e.feature) + " · " + md(e.module) + "（" + e.directionText + "）").join("；") : "无"),
      "- 空闲时也出现（无功能目标期间的空闲采样也记录到相同变化）：" +
        (idle.length ? idle.map((e) => md(e.module) + "（" + e.directionText + "）").join("；") : "无"),
      "",
    );
  }
  if (s.idle.changes.length) {
    lines.push(
      "空闲采样变化（无功能目标期间，证据 [W0] 不计入任何功能轮次）：" +
        s.idle.changes
          .slice(0, 32)
          .map((ch) => md(ch.module) + "（" + directionLabels[ch.direction] + "，" + ch.firstSample + " → " + ch.lastSample + " ×" + ch.count + "）")
          .join("；"),
      "",
    );
  }
  if (s.truncated) lines.push("部分采样因模块列表上限被截断，已明示数据缺口，未生成推测性的变化条目。", "");
  lines.push("功能观察与函数调用分开记录：观察条目不改变调用表计数，调用表也不作为模块变化的证据。", "");
  return lines.join("\n");
}

export function featureWatches(c: CaseLike & { watches?: Watch[]; features?: any[] }, doc: any, featureId?: string): Watch[] {
  return (c.watches ?? []).filter(
    (w) => (featureId && w.featureId === featureId) || w.name === doc?.name,
  );
}

// Markdown appended to each feature document in features.md.
export function featureWatchMarkdown(c: CaseLike & { dynamic?: ObservationLike | null }, watches: Watch[]): string[] {
  if (!watches.length) return [];
  const lines = ["**功能观察**", ""];
  for (const w of watches) lines.push(...watchRoundMd(c, w), "");
  const s = watchSummary(c);
  const relevant = [
    ...s.repeat.repeated.filter((e) => watches.some((w) => w.featureId === e.featureId)),
  ];
  const idle = s.repeat.idle.filter((e) => watches.some((w) => w.featureId === e.featureId));
  if (relevant.length) lines.push("重复出现：" + relevant.map((e) => md(e.module) + "（" + e.directionText + "，第 " + e.rounds.join("、") + " 轮）").join("；"), "");
  if (idle.length) lines.push("空闲时也出现：" + idle.map((e) => md(e.module) + "（" + e.directionText + "）").join("；"), "");
  return lines;
}
