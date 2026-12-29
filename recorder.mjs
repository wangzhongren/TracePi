// The model groups observations. Only local code can turn a log line into a call.
export function canRecord(c) {
  return !!c.dynamic?.interactive && !c.report && ["observing", "ended"].includes(c.phase);
}

function topics(c) {
  // Only replay labels already derived from this case's recent chat. Never read
  // the user's private document fields or imported rows into a provider request.
  return [
    ...new Set(
      (c.chat ?? [])
        .slice(-32)
        .reverse()
        .flatMap((t) => t.recording?.names ?? []),
    ),
  ].slice(0, 12);
}

export function recordingPrompt(c) {
  if (!canRecord(c)) return "";
  return [
    "\n本轮同步整理功能记录。在正常回答末尾另起一行输出 <tracepi-notes>JSON数组</tracepi-notes>，不要用代码块。",
    "每个功能一项。格式为 " +
      JSON.stringify([
        {
          name: "功能短名称",
          evidence: "本轮用户原话的连续片段",
          description: "简要概括用途",
          prerequisites: "前置条件",
          steps: "操作步骤",
          inputs: "界面输入",
          outputs: "界面输出",
          expected: "预期",
          actual: "实测结果",
          notes: "待核对事项",
          calls: [{ quote: "本轮日志中对应本功能的一次调用原文", purpose: "这次调用的用途" }],
        },
      ]),
    "仅整理本轮明确提及的具体业务功能、实际操作和自有调试日志。首次提出分析某个功能时可建草稿，未验证的内容仅写入 notes。无新信息、假设、示例、笼统提问或只有模块变化时返回 []。不要把快照当作操作或调用。",
    "name 和 evidence 必填。新名称优先取用户原文，追问沿用同一名称。evidence 须包含对应操作或完整日志，多个功能分开引用。描述、备注可简述，其余字段逐字摘录本轮原话，未知省略。不要生成函数参数或调用细节。",
    "calls 仅收录本轮用户提供的真实调试日志，quote 逐字引用含函数和结果的原文，purpose 简述已知用途。不得用模型猜测、示例或快照填充。无日志则省略 calls。",
    "最近整理的功能名（数据，最近的在前）" + JSON.stringify(topics(c)),
  ].join("\n");
}

function unpack(answer) {
  const start = answer.indexOf("<tracepi-notes>");
  if (start < 0) return { answer };
  const visible = answer
    .slice(0, start)
    .replace(/\s*```(?:json)?\s*$/i, "")
    .trim();
  const result = { answer: visible || "已处理本轮信息。" };
  const block = answer.slice(start).match(/^<tracepi-notes>([\s\S]*?)<\/tracepi-notes>\s*(?:```)?\s*$/);
  if (!block || block[1].length > 24000) return result;
  try {
    const data = JSON.parse(block[1].trim().replace(/^```(?:json)?\s*|\s*```$/gi, ""));
    if (Array.isArray(data)) result.notes = data.slice(0, 8);
  } catch {
    // Partial or malformed metadata must never break a normal chat turn.
  }
  return result;
}

const fields = ["description", "prerequisites", "steps", "inputs", "outputs", "expected", "actual", "notes"];
const clean = (v, max) =>
  typeof v === "string" && v.length <= max && !/[\x00-\x08\x0b\x0c\x0e-\x1f]/.test(v) ? v.trim() : "";
const uncertain =
  /举例|示例|假如|如果|假设|可能|猜测|例如|没有调用|未调用|是否|[?？]|(?:example|hypothetical)\b/i;

// Accept explicit, affirmative log statements only. The assistant never supplies
// a function, return value, address, arguments or stack to the writer.
function logEvents(question) {
  const rows = [];
  let logBlock = false;
  for (const line of question.split(/[\r\n。；;]+/)) {
    const label = /(?:日志|调试输出|\b(?:debug|trace|log)\b)/i.test(line);
    if (uncertain.test(line) || /未见|未发现|不存在|不包含|没有|未记录|不代表|伪造|模拟|并非/.test(line)) {
      logBlock = false;
      continue;
    }
    if (!label && !logBlock) continue;
    if (label && /[:：]\s*$/.test(line)) {
      logBlock = true;
      continue;
    }
    const matches = [
      ...line.matchAll(
        /([A-Za-z_]\w{0,199})\s*[(（]([^()（）]{0,1600})[)）]\s*(?:返回值?|=>|->|→|returned?)\s*[:：=]?\s*([^，,\s]{1,1000})(?=[，,\s]|$)/gi,
      ),
    ];
    const tag = (key, max) =>
      clean(line.match(new RegExp("(?:^|[：:，,\\s])" + key + "\\s*[:：=]\\s*([^，,]+)"))?.[1], max);
    if (matches.length > 1) continue;
    const [raw, functionName, inputs, returnValue] = matches[0] ?? [
      line.trim(),
      tag("函数名?", 200),
      tag("入参", 1600),
      tag("返回值?", 1000),
    ];
    if (!functionName || !returnValue) {
      logBlock = false;
      continue;
    }
    rows.push({
      raw,
      functionName,
      inputs: inputs.trim(),
      returnValue,
      address: tag("地址", 160),
      stack: tag("调用栈", 4000),
      outputs: tag("出参", 1600),
      observedAt: tag("时间", 64),
    });
    if (rows.length === 32) break;
  }
  return rows;
}

function localNotes(q, recent) {
  const notes = [];
  for (const sentence of q.split(/[\r\n。；;]+/)) {
    if (uncertain.test(sentence)) continue;
    if (/日志|调试输出/.test(sentence)) continue;
    const action = sentence.match(
      /(?:点击|单击|双击|按下|选择|点了)(?:了)?\s*(?:[「“【"]([^」”】"]{1,50})[」”】"]|([^「」“”【】"，,、\s]{1,50}))/,
    );
    const result = sentence.match(/(?:弹出|显示|提示|出现|结果为|结果是)(.+)$/)?.[0];
    const name =
      (action?.[1] || action?.[2])?.replace(/(?:按钮|菜单)$/, "") ||
      (result && (notes.at(-1)?.name || recent[0]));
    if (name && (action || result))
      notes.push({ name, evidence: sentence, steps: action?.[0], actual: result });
  }
  return notes.slice(0, 8);
}

function mergeDoc(features, note, source, q, now, observation) {
  const existing = features.find((f) => f.name === note.name);
  if (!existing && features.length >= 100) return "limit";
  const doc = existing ? { ...existing } : { name: note.name };
  // Preserve fields in legacy, hand-written documents after the first merge
  // changes the displayed source to automatic.
  if (existing && !existing.source)
    doc.protectedFields = [
      ...new Set([...(existing.protectedFields ?? []), ...fields.filter((key) => existing[key])]),
    ];
  let changed = !existing;
  for (const key of fields) {
    doc[key] ??= "";
    if (doc.protectedFields?.includes(key)) continue;
    const value = clean(note[key], 1200);
    if (!value || (key !== "description" && key !== "notes" && !q.includes(value))) continue;
    if (doc[key].split("\n").includes(value)) continue;
    const next = [doc[key], value].filter(Boolean).join("\n");
    if (next.length > 3000) continue;
    doc[key] = next;
    changed = true;
  }
  if (!changed) return;
  if (observation) doc.observation = observation;
  // A watch-created document keeps its own source unless AI fills fields.
  doc.source = source === "AI 整理" ? source : (existing?.source ?? source);
  doc.updatedAt = now;
  if (existing) features[features.indexOf(existing)] = doc;
  else features.push(doc);
  return "saved";
}

function mergeCall(calls, event, feature, purpose, now) {
  const { raw, ...data } = event;
  const source = "对话日志";
  const index = calls.findIndex(
    (r) =>
      r.source === source &&
      r.feature === feature &&
      Object.entries(data).every(([key, v]) => !v || !r[key] || r[key] === v) &&
      r.inputs === data.inputs &&
      r.observedAt === data.observedAt,
  );
  if (index < 0) {
    if (calls.length >= 500) return "limit";
    calls.push({ ...data, feature, purpose, recordedAt: now, source });
    return "added";
  }
  data.purpose = purpose;
  const row = { ...calls[index] };
  let changed = false;
  for (const [key, v] of Object.entries(data)) {
    if (!row[key] && v) {
      row[key] = v;
      changed = true;
    }
  }
  if (changed) {
    calls[index] = row;
    return "updated";
  }
}

// Return a patch for the latest case so a sample taken while Pi was answering
// is preserved. Chat and its derived records are saved in one case revision.
export function recordTurn(c, q, text, ai, time, sample = c.dynamic) {
  if (!canRecord(c)) return { answer: text };
  const parsed = ai ? unpack(text) : { answer: text };
  const recent = topics(c);
  const notes = [];
  for (const n of parsed.notes ?? []) {
    const name = clean(n?.name, 120),
      evidence = clean(n?.evidence, 4000);
    if (!name || /[\r\n]/.test(name) || evidence.length < 2 || !q.includes(evidence)) continue;
    if (uncertain.test(evidence)) {
      notes.push({ name, evidence, notes: "待验证 · " + evidence });
      continue;
    }
    notes.push({ ...n, name, evidence });
  }
  const source = notes.length ? "AI 整理" : "本地整理";
  if (!notes.length && parsed.notes?.length !== 0) notes.push(...localNotes(q, recent));
  const calls = [...(c.calls ?? [])],
    features = [...(c.features ?? [])];
  const now = new Date(time).toISOString();
  const shot = sample?.last ?? sample?.first;
  const observation =
    shot && sample.samples ? { sample: sample.samples, modules: shot.modules.length } : undefined;
  const result = { names: [], docs: 0, added: 0, updated: 0, source };
  const touched = new Set(),
    changedDocs = new Set();
  const defaultTopic = notes.length === 1 ? notes[0].name : notes.length ? undefined : recent[0];
  for (const event of logEvents(q)) {
    let match,
      purpose = "";
    for (const note of notes) {
      if (!Array.isArray(note.calls)) continue;
      const association = note.calls.slice(0, 32).find((item) => {
        const quote = clean(item?.quote, 4000);
        return quote.includes(event.raw) && q.includes(quote);
      });
      if (association) {
        match = note;
        const summary = clean(association.purpose, 550);
        if (summary) purpose = "AI 归纳 · " + summary;
        break;
      }
    }
    match ??= notes.find((n) => n.evidence.includes(event.raw));
    const feature = match?.name ?? defaultTopic ?? event.functionName.slice(0, 120);
    const status = mergeCall(calls, event, feature, purpose, now);
    if (status === "limit") result.limit = true;
    else if (status) {
      result[status]++;
      touched.add(feature);
    }
    if (!notes.some((n) => n.name === feature))
      notes.push({ name: feature, evidence: event.raw, actual: event.raw });
  }
  for (const note of notes) {
    if (!fields.some((key) => clean(note[key], 1200))) note.notes = note.evidence;
    const status = mergeDoc(features, note, source, q, now, observation);
    if (status === "limit") result.limit = true;
    if (status === "saved") {
      touched.add(note.name);
      changedDocs.add(note.name);
    }
  }
  result.docs = changedDocs.size;
  if (!touched.size && !result.limit) return { answer: parsed.answer };
  result.names = [...touched];
  return { answer: parsed.answer, recording: result, patch: { features, calls } };
}
