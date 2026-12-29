// User-entered documentation and external logs stay local. Neither becomes an agent instruction.
const esc = (value) =>
  String(value ?? "").replace(
    /[&<>"']/g,
    (ch) =>
      ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;",
      })[ch],
  );
const docFields = {
  name: "功能名称",
  description: "功能用途",
  prerequisites: "前置条件",
  steps: "操作步骤",
  inputs: "输入约定",
  outputs: "输出约定",
  expected: "预期结果",
  actual: "实测结果与差异",
  notes: "备注与限制",
};
const callFields = {
  feature: "功能",
  functionName: "函数名",
  purpose: "功能说明",
  address: "地址",
  inputs: "入参",
  outputs: "出参",
  returnValue: "返回值",
  stack: "调用栈",
  observedAt: "调用时间",
};
const callColumns = { ...callFields, source: "来源", recordedAt: "记录时间" };
const bounds = {
  feature: 120,
  functionName: 200,
  purpose: 600,
  address: 160,
  inputs: 1600,
  outputs: 1600,
  returnValue: 1000,
  stack: 4000,
  observedAt: 64,
};
const button = (op, label, i = "") =>
  `<button class="outline" data-record="${op}" data-index="${i}">${label}</button>`;
const documents = (c) => [
  ...new Set([
    ...(c.features || []).map((f) => f.name),
    ...(c.calls || []).map((r) => r.feature).filter(Boolean),
  ]),
];
function download(text, filename, type) {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([text], { type: type + ";charset=utf-8" }));
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 30000);
}
function csv(rows, name) {
  const cell = (value) => {
    let s = String(value ?? "");
    if (/^\s*[=+@-]/.test(s)) s = "'" + s;
    return '"' + s.replaceAll('"', '""') + '"';
  };
  download("\uFEFF" + rows.map((row) => row.map(cell).join(",")).join("\r\n"), name + ".csv", "text/csv");
}
// A feature observation is visible in the same view, but never counted or
// exported as a call until there is a separate record for it.
function pendingFeatures(c) {
  const known = new Set((c.calls ?? []).filter((r) => r.functionName).map((r) => r.feature));
  return (c.features ?? []).filter((f) => f.source && !known.has(f.name));
}
export function records(c, ai) {
  const names = documents(c);
  const calls = c.calls ?? [];
  const watches = c.watches ?? [];
  const waiting = pendingFeatures(c);
  const active = c.dynamic && !c.report;
  const mode = ai ? "AI 自动整理" : "本地自动整理";
  return `<section class="card records">
    <div class="card-head"><h2>功能文档</h2><span class="count">${c.features?.length ?? 0}</span><span class="spacer"></span>${active ? `<small class="record-mode">${mode}</small>` : ""}</div>
    ${
      names
        .map((name, i) => {
          const doc = c.features?.find((f) => f.name === name);
          const count = calls.filter((r) => r.feature === name).length;
          const rounds = watches.filter((w) => w.name === name).length;
          return `<div class="feature-row"><span><b>${esc(name)}</b><small>${esc(doc?.source ?? (doc ? "手动记录" : "待补充文档"))} · ${count ? count + " 条调用" : "调用待验证"}${rounds ? " · 观察 " + rounds + " 轮" : ""}</small></span>
        ${doc || !c.report ? button("doc", doc ? "查看" : "补充", i) : ""}
        ${doc ? button("md", "导出", i) : ""}</div>`;
        })
        .join("") ||
      `<p>${c.report ? "暂无功能文档。" : active ? "在对话中描述操作和结果，同一功能会持续补充。" : "启动 Frida 后，随对话自动整理功能和调用。"}</p>`
    }
    <div class="card-head"><h2>功能调用</h2><span class="count">${calls.length}</span>${waiting.length ? `<small>${waiting.length} 项待验证</small>` : ""}<span class="spacer"></span>
    ${calls.length || waiting.length ? button("table", "查看表格") : ""}</div>
    ${active ? `<p>对话中的明确调用日志会自动入表。仅有操作描述时标为待验证。${ai ? "聊天内容会发送给所选模型，请先脱敏。" : "连接模型后可由 AI 归纳。"}</p>` : ""}
    ${c.report ? "" : `<details><summary>手动补充与导入</summary><div class="record-actions">${button("new-doc", "新建文档")}${active ? button("new-call", "记录调用") + button("import", "导入 JSON") : ""}</div></details>`}
    <div class="card-head"><h2>功能观察</h2><span class="count">${watches.length}</span><span class="spacer"></span>${watches.length ? button("watch-csv", "导出观察 CSV") : ""}</div>
    ${
      watches.length
        ? `<p>共 ${watches.length} 轮观察，记录 ${watches.reduce((n, w) => n + (w.changes?.length ?? 0), 0)} 项模块变化。功能观察与函数调用分开导出；变化只说明采样时刻的列表差异（时间相关，待验证），不计入调用次数。</p>`
        : `<p>Frida 观测中说出想研究的功能即可开始持续观察；模块变化单独列在这里，不混入调用记录。</p>`
    }
    </section>`;
}
function fieldForm(fields, values, names, readOnly) {
  return (
    `<div class="fields">` +
    Object.entries(fields)
      .map(([key, label]) => {
        const value = esc(values[key]);
        const isDoc = fields === docFields;
        const attrs = `data-field="${key}" ${readOnly || (key === "name" && values.name) ? "readonly" : ""} maxlength="${isDoc ? (key === "name" ? 120 : 3000) : bounds[key]}"`;
        const short = ["name", "feature", "functionName", "address", "observedAt"].includes(key);
        return `<label class="${["name", "steps", "stack", "notes"].includes(key) ? "wide" : ""}">${label}
      ${
        short
          ? `<input ${attrs} value="${value}" ${key === "feature" ? 'list="features"' : ""}>`
          : `<textarea ${attrs} rows="${key === "stack" ? 4 : 2}">${value}</textarea>`
      }</label>`;
      })
      .join("") +
    `</div><datalist id="features">${names.map((name) => `<option value="${esc(name)}"></option>`).join("")}</datalist>`
  );
}
export function bindRecords({ current, api, refresh, toast }) {
  const dialog = document.createElement("dialog");
  dialog.className = "records-modal";
  document.body.append(dialog);
  dialog.addEventListener("keydown", (e) => e.stopPropagation());
  dialog.addEventListener("close", () => dialog.replaceChildren());
  let saving = false;
  dialog.addEventListener("cancel", (e) => {
    if (saving) e.preventDefault();
  });
  function open(title, contents, save = "", wide = false) {
    dialog.classList.toggle("table-view", wide);
    dialog.innerHTML = `<div class="row"><h2>${title}</h2><span class="spacer"></span>${button("dismiss", "关闭")}</div>
    ${contents}<output class="bad" role="alert"></output>
    ${save ? `<div class="row"><button class="primary" data-record="${save}">${save === "save-doc" ? "保存文档" : "保存调用记录"}</button></div>` : ""}`;
    dialog.showModal();
  }
  document.addEventListener("click", async (e) => {
    const b = e.target.closest("[data-record]");
    if (!b || saving) return;
    const c = current(),
      op = b.dataset.record;
    const names = documents(c),
      name = names[Number(b.dataset.index)];
    const features = c.features ?? [],
      calls = c.calls ?? [],
      key = c.id.slice(0, 8);
    const index = features.findIndex((f) => f.name === name);
    if (op === "dismiss") return dialog.close();
    if (op === "modules") {
      const d = c.dynamic;
      const asSet = (arr) => new Set(arr.map((m) => m.toLowerCase()));
      const imported = asSet(c.sample.imports.map((item) => item.name)),
        first = asSet(d.first.modules),
        last = asSet(d.last?.modules ?? []);
      const paths = d.modulePaths ?? {};
      const selfDir = (c.sample.path || "").toLowerCase().replace(/[\\/][^\\/]*$/, "");
      const embedded = new Set((c.sample.resources ?? []).filter((r) => r.pe).map((r) => r.name.toLowerCase()));
      const originText = (path) => {
        if (!path) return "未知";
        const lower = path.toLowerCase();
        const cut = Math.max(lower.lastIndexOf("\\"), lower.lastIndexOf("/"));
        const file = lower.slice(cut + 1);
        if (lower.slice(0, cut) === selfDir) return "同目录伴随";
        if (embedded.has(file)) return "嵌入资源";
        if (/[\\/]windows[\\/](?:system32|syswow64|winsxs|systemapps|systemresources|servicing)[\\/]/i.test(lower))
          return "系统";
        return "其他路径";
      };
      return csv(
        [
          ["模块", "直接导入", "初始快照", "最近快照", "路径", "来源"],
          ...(d.modulesSeen ?? [...new Set([...d.first.modules, ...(d.last?.modules ?? [])])]).map((n) => {
            const k = n.toLowerCase();
            const path = paths[k] ?? "";
            return [
              n,
              imported.has(k) ? "是" : "否",
              first.has(k) ? "是" : "否",
              d.last ? (last.has(k) ? "是" : "否") : "未知",
              path,
              originText(path),
            ];
          }),
        ],
        "modules-" + key,
      );
    }
    if (op === "watch-csv") {
      const dirText = { appeared: "新出现", disappeared: "不再出现" };
      const statusText = { pending: "等待启动", active: "观察中", ended: "已结束" };
      const endText = {
        completed: "操作完成",
        switched: "切换目标",
        restarted: "重新测试归档",
        stopped: "手动停止观测",
        exited: "程序自行退出",
        disconnected: "观测连接中断",
        interrupted: "服务重启中断",
        failed: "观测失败",
      };
      return csv(
        [
          [
            "功能",
            "轮次",
            "观察编号",
            "状态",
            "结束原因",
            "开始采样",
            "结束采样",
            "模块",
            "变化",
            "首次采样",
            "末次采样",
            "次数",
            "静态同名导入",
            "基线已存在",
            "规则版本",
            "规则来源",
            "结论",
          ],
          ...(c.watches ?? []).flatMap((w) => {
            const baseline = new Set((w.baseline ?? []).map((n) => n.toLowerCase()));
            const rev = (w.rules ?? []).at(-1);
            return (w.changes ?? []).map((ch) => [
              w.name,
              w.round,
              w.watchId,
              statusText[w.status] ?? w.status,
              endText[w.endReason] ?? w.endReason ?? "",
              w.startSample,
              w.endSample ?? "",
              ch.module,
              dirText[ch.direction] ?? ch.direction,
              ch.firstSample,
              ch.lastSample,
              ch.count,
              ch.directImport ? "是" : "否",
              baseline.has(ch.module.toLowerCase()) ? "是" : "否",
              rev?.revision ?? "",
              rev?.source ?? "",
              ch.direction === "appeared" ? "同期变化，待验证" : "仅说明快照差异",
            ]);
          }),
        ],
        "watch-" + key,
      );
    }
    if (op === "csv")
      return csv(
        [
          ["序号", ...Object.values(callColumns)],
          ...calls.map((r, i) => [i + 1, ...Object.keys(callColumns).map((k) => r[k])]),
        ],
        "calls-" + key,
      );
    if (op === "md") {
      try {
        const { markdown } = await api("feature-markdown", { id: c.id, index });
        download(markdown, "feature-" + key + "-" + (index + 1) + ".md", "text/markdown");
      } catch (err) {
        toast(err.message);
      }
      return;
    }
    if (op === "table") {
      const waiting = pendingFeatures(c).map((f) => ({
        feature: f.name,
        purpose: f.description || f.steps || f.actual,
        source: f.source,
        recordedAt: f.updatedAt,
      }));
      open(
        "功能调用记录",
        `<div class="row table-actions"><input aria-label="筛选调用" placeholder="搜索功能、函数或调用内容">${calls.length ? button("csv", "导出调用 CSV") : ""}</div>
        ${waiting.length ? "<p>待验证的功能尚无具体函数记录，不计入调用次数和 CSV。</p>" : ""}
        <div class="scroll"><table><thead><tr><th>编号 / 状态</th>${Object.values(callColumns)
          .map((v) => `<th>${v}</th>`)
          .join("")}</tr></thead>
        <tbody>${[...calls, ...waiting]
          .map(
            (r, i) =>
              `<tr><td>${i < calls.length ? "#" + (i + 1) : "待验证"}</td>${Object.keys(callColumns)
                .map((k) => `<td>${esc(r[k] || "—")}</td>`)
                .join("")}</tr>`,
          )
          .join("")}</tbody></table></div>`,
        "",
        true,
      );
      dialog.querySelector("input").oninput = (ev) => {
        const q = ev.target.value.trim().toLowerCase();
        dialog
          .querySelectorAll("tbody tr")
          .forEach((row) => (row.hidden = !row.textContent.toLowerCase().includes(q)));
      };
      return;
    }
    if (op === "new-doc" || op === "doc") {
      const values = op === "new-doc" ? {} : (features[index] ?? { name });
      const refs = values.name
        ? calls.flatMap((r, i) => (r.feature === values.name ? ["#" + (i + 1)] : []))
        : [];
      open(
        "功能文档",
        `<p>${values.source ? esc(values.source) + " · " : ""}${values.observation ? "第 " + esc(values.observation.sample) + " 次采样，" + esc(values.observation.modules) + " 个模块 · " : ""}${refs.length ? "已关联 " + refs.join("、") + "。" : "暂无关联调用。"}${c.report ? "" : "保存后，手动修改的字段将保留。"}</p>` +
          fieldForm(docFields, values, names, !!c.report),
        c.report ? "" : "save-doc",
      );
      return;
    }
    if (op === "new-call")
      return open(
        "记录一次功能调用",
        `<p>至少填写功能或函数名。选择已有功能即可关联文档。请先去除密钥和个人信息。</p>` +
          fieldForm(callFields, {}, names, false),
        "save-call",
      );
    if (op === "import") {
      open(
        "导入自有程序调试日志",
        `<p>选择 UTF-8 JSON 文件或粘贴对象数组。最多 100 行，请先脱敏。字段包括 ${Object.keys(callFields).join("、")}。调用栈可用字符串数组。</p><input type="file" accept=".json,application/json" aria-label="调试日志文件"><textarea id="log-json" rows="9" aria-label="JSON 调用记录" placeholder='[{"feature":"功能名称","functionName":"函数名"}]'></textarea>`,
        "save-import",
      );
      dialog.querySelector("input").onchange = async (e) => {
        const f = e.target.files[0],
          target = dialog.querySelector("#log-json");
        if (!f) return;
        if (f.size > 500000) {
          dialog.querySelector("output").textContent = "请将文件分成 500 KB 以内的小批次。";
          return;
        }
        try {
          target.value = await f.text();
        } catch {
          dialog.querySelector("output").textContent = "文件读取失败。";
        }
      };
      return;
    }
    if (!op.startsWith("save-")) return;
    saving = true;
    b.disabled = true;
    try {
      const fields = Object.fromEntries(
        [...dialog.querySelectorAll("[data-field]")].map((el) => [el.dataset.field, el.value]),
      );
      const imported = op === "save-import";
      let result;
      if (op === "save-doc") {
        if (
          !dialog.querySelector("[data-field=name]").readOnly &&
          features.some((f) => f.name === fields.name.trim())
        )
          throw Error("该功能已有文档，请关闭后点击编辑。");
        result = await api("feature", { id: c.id, doc: fields });
      } else {
        const rows = imported ? JSON.parse(dialog.querySelector("#log-json").value) : [fields];
        result = await api("calls", { id: c.id, rows, imported });
      }
      if (current()?.id === c.id) {
        Object.assign(current(), result);
        refresh();
      }
      dialog.close();
      toast(op === "save-doc" ? "功能文档已保存" : "调用记录已保存");
    } catch (err) {
      dialog.querySelector("output").textContent =
        err instanceof SyntaxError ? "请输入格式正确的 JSON 数组。" : err.message;
    } finally {
      saving = false;
      b.disabled = false;
    }
  });
}
