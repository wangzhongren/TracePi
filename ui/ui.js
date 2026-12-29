import { bindRecords, records } from "./records.js";
const $ = (s) => document.querySelector(s);
const glyphs = {
  bubble: "M5 4h14a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H9l-6 4V6a2 2 0 0 1 2-2ZM8 9h8m-8 4h5",
  inspect: "M4 4h16q2 0 2 2v12q0 2-2 2H4q-2 0-2-2V6q0-2 2-2ZM15 4v16",
  alert: "M10.5 4q1.5-2.7 3 0l8 14q1 2-1 2h-17q-2 0-1-2ZM12 9v4m0 3v.1",
  trash: "M3 6h18M9 6V3h6v3M6 6l1 15h10l1-15M10 10v7m4-7v7",
  plus: "M12 5v14M5 12h14",
  panel: "M4 3h16q2 0 2 2v14q0 2-2 2H4q-2 0-2-2V5q0-2 2-2ZM9 3v18",
  search: "M18 10.5a7.5 7.5 0 1 1-15 0 7.5 7.5 0 1 1 15 0M16 16l5 5",
  down: "m6 9 6 6 6-6",
  right: "m9 6 6 6-6 6",
  up: "M12 20V4m-7 7 7-7 7 7",
  arrow: "M4 12h16m-6-6 6 6-6 6",
  check: "m5 12 4 4L19 6",
  done: "M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M7.5 12l3 3 6-6",
  box: "m3 7 9-5 9 5-9 5ZM3 7v10l9 5 9-5V7M12 12v10M8 4.4l9 5",
  help: "M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M9 9a3 3 0 1 1 4 2.8q-1 .5-1 2M12 17h.01",
  settings:
    "M10 2h4l.7 2.3 2 .9L19 4l2.5 3.5-1.6 2 .2 2.5 2 1.5-1.6 4-2.5-.2-1.7 1.6L16 21.4l-4 .6-1.4-2.1-2.2-.6L6 20.4l-3-3 1-2.5-.6-2.2L1.5 11 2.4 7l2.5-.5 1.6-1.6L7 2.8ZM16 12a4 4 0 1 1-8 0 4 4 0 1 1 8 0",
  file: "M5 2h9l5 5v14H5zM14 2v6h5M8 12h8m-8 4h5",
  binary: "M5 2h9l5 5v15H5q-1 0-1-1V3q0-1 1-1M14 2v6h5M8 12h2v5H8zM14 12h1v5m-1 0h2",
  copy: "M10 8h9q2 0 2 2v9q0 2-2 2h-9q-2 0-2-2v-9q0-2 2-2ZM15 5V4a1 1 0 0 0-1-1H4a1 1 0 0 0-1 1v10a1 1 0 0 0 1 1h1",
  play: "M6 4.7q0-1.9 1.7-.9l12 7.3q1.5.9 0 1.8l-12 7.3q-1.7 1-1.7-.9Z",
  layers: "m2 7 10-5 10 5-10 5ZM2 12l10 5 10-5M2 17l10 5 10-5",
  spark:
    "M10 3c-1.4 6.1-2.4 7-8 9 5.6 1.6 6.6 2.6 8 9 1.5-6.4 2.4-7.4 8-9-5.6-2-6.5-2.9-8-9ZM19 2v6m-3-3h6M19 16v5m-2.5-2.5h5",
  cpu: "M5 5h14v14H5zM9 9h6v6H9zM9 2v3m6-3v3M9 19v3m6-3v3M2 9h3m-3 6h3m14-6h3m-3 6h3",
  link: "M6 3h5v5H6zM14 16h5v5h-5zM4 16h5v5H4zM8.5 8v4h8v4M8 12H6.5v4",
  download: "M12 3v12m-5-5 5 5 5-5M4 16v4h16v-4",
  close: "m6 6 12 12M6 18 18 6",
  refresh: "M3 4v6h6M3 10a9 9 0 1 1 1 7",
  pulse: "M2 12h5l4-9 4 18 3-9h4",
};
const icon = (n) =>
  `<svg aria-hidden="true" viewBox="0 0 24 24" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round" fill="none"><path d="${glyphs[n]}"/></svg>`;
document.querySelectorAll("[data-i]").forEach((e) => (e.outerHTML = icon(e.dataset.i)));
const esc = (s) =>
  String(s ?? "").replace(
    /[&<>"']/g,
    (t) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[t],
  );
const hex = (n) => "0x" + n.toString(16).toUpperCase().padStart(8, "0");
const bytes = (n) =>
  n < 1024 ? n + " B" : n < 1048576 ? (n / 1024).toFixed(1) + " KB" : (n / 1048576).toFixed(2) + " MB";
const colors = ["#4269ed", "#20b8a4", "#8e73ef", "#eda74d", "#63aeed", "#e47d9d", "#607396"];
const color = (i) => colors[i % colors.length];
const when = (t) =>
  new Date(t).toLocaleString("zh-CN", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  });
const modal = $("#modal");
let data,
  c,
  s,
  metric = "size",
  busy = false,
  timer;
let model = "";
const narrow = matchMedia("(max-width: 830px)");
let panelOpen = !narrow.matches;
const modelName = () =>
  model.startsWith("custom:") ? data.settings.profiles[model.slice(7)]?.name : model.split("/").at(-1);
const activeModel = () => {
  const a = data.settings.active;
  return data.models.includes(a) || (a.startsWith("custom:") && data.settings.profiles[a.slice(7)]) ? a : "";
};
let chat = [];
const compactSidebar = matchMedia("(max-width: 1040px)");
const syncSidebar = () => document.body.classList.toggle("hide", compactSidebar.matches);
syncSidebar();
compactSidebar.addEventListener("change", syncSidebar);

function toast(text, sticky = false) {
  clearTimeout(timer);
  $("#toast").textContent = text;
  $("#toast").hidden = false;
  if (!sticky) timer = setTimeout(() => ($("#toast").hidden = true), 4200);
}
async function api(op, args = {}) {
  const r = await fetch("/api", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-TracePi": $('meta[name="local"]').content },
    body: JSON.stringify({ op, ...args }),
  });
  const result = await r.json();
  if (!r.ok) throw Error(result.error || "工作台连接失败");
  return result;
}
async function task(label, fn) {
  if (busy) return;
  busy = true;
  document.body.classList.add("busy");
  toast(label, true);
  try {
    await fn();
    if ($("#toast").textContent === label) $("#toast").hidden = true;
  } catch (e) {
    toast(e.message || "操作失败");
  } finally {
    document.body.classList.remove("busy");
    busy = false;
  }
}
function load(x) {
  if (x.cancelled) return;
  if (c?.id !== x.record?.id) panelOpen = !narrow.matches;
  data = x;
  c = data.record;
  s = c?.sample;
  metric = "size";
  chat = c?.chat ?? [];
  model = activeModel();
  render();
  window.scrollTo(0, 0);
}
function history() {
  const q = $("#filter").value.trim().toLowerCase();
  let list = data.history.slice();
  if (c && !list.some((a) => a.id === c.id))
    list.unshift({ id: c.id, name: s.name, phase: c.phase, example: c.example, created: c.created });
  $("#history").innerHTML =
    list
      .filter((h) => h.name.toLowerCase().includes(q))
      .map(
        (h) => `
    <button data-act="history" data-id="${esc(h.id)}" class="case ${c?.id === h.id ? "on" : ""}">${icon("file")}
    <div><strong>${esc(h.name)}</strong><small>${h.example ? "示例 · " : when(h.created) + " · "}${{ static: "静态完成", observing: "观测中", ended: "待生成报告", failed: "启动失败", complete: "报告已生成" }[h.phase]}${h.turns ? " · " + h.turns + " 条" : ""}</small></div></button>`,
      )
      .join("") || `<p class="muted" style="padding:10px">${q ? "暂无匹配记录" : "暂无分析记录"}</p>`;
}
function syncPanels() {
  $("#main").classList.toggle("panel-open", panelOpen);
  const control = $("#focus");
  control.hidden = false;
  control.setAttribute("aria-controls", "inspector");
  control.setAttribute("aria-expanded", panelOpen);
  control.innerHTML =
    icon(narrow.matches && panelOpen ? "bubble" : "inspect") +
    (narrow.matches ? (panelOpen ? "返回对话" : "分析面板") : panelOpen ? "收起分析" : "展开分析");
}
narrow.addEventListener("change", () => {
  panelOpen = !narrow.matches;
  syncPanels();
});
const needsAdmin = (x) => x?.elevation === "requireAdministrator" || x?.elevation === "highestAvailable";
const elevationLabels = { asInvoker: "普通权限", highestAvailable: "以最高可用权限运行", requireAdministrator: "需要管理员权限" };
const originLabels = { same: "同目录伴随", embedded: "嵌入资源", system: "系统", other: "其他路径", unknown: "—" };
const dirOf = (p) => {
  const i = Math.max(p.lastIndexOf("\\"), p.lastIndexOf("/"));
  return i > 0 ? p.slice(0, i) : p;
};
function sampleHeader() {
  if (!c) return "";
  return `<div class="file"><span class="fileico">${icon("binary")}</span>
    <div class="name"><div class="row"><h1 title="${esc(s.path)}">${esc(s.name)}</h1>${c.example ? '<span class="badge">示例</span>' : ""}${s.kind === "dll" ? '<span class="badge">DLL</span>' : ""}${needsAdmin(s) ? '<span class="badge admin" title="程序清单要求提升权限；需以管理员身份运行 TracePi 才能用 Frida 启动">需要管理员权限</span>' : ""}</div>
    <div class="meta">${esc(s.format)}<i></i>${esc(s.arch)}<i></i>${bytes(s.bytes)}<i></i>${esc(s.subsystem)}</div></div>
    <button class="icon" data-act="hash" aria-label="复制 SHA-256" title="复制 SHA-256 · ${esc(s.sha)}">${icon("copy")}</button></div>`;
}
const live = () => c?.phase === "observing";
const pendingReport = () => live() || c?.phase === "ended";
function monitorTitle() {
  if (live()) return "Frida 观测中";
  return c.dynamic?.status === "exited" ? "程序已退出" : "观测已断开";
}
function sampleText() {
  return `${c.dynamic.samples} 次采样 · ${Math.floor(c.dynamic.elapsed / 1000)} 秒`;
}
function errorBanner() {
  if (!c.error) return "";
  const elevate =
    data?.elevated === false && (needsAdmin(s) || /0x2e4|管理员权限/.test(c.error))
      ? ' <button class="outline" type="button" data-act="frida-elevate">以管理员身份重新启动</button>'
      : "";
  return `<p class="bad">上次启动失败：${esc(c.error)}${elevate}</p>`;
}
function observationControls() {
  if (!c) return "";
  if (pendingReport())
    return `<section class="monitor">
    <div class="row"><b>${monitorTitle()}</b><span class="spacer"></span><small id="sample-count">${sampleText()}</small></div>
    <p>${live() ? "操作程序后可在主对话中提问。关闭「Frida」开关或点击下方按钮结束观测，默认保留程序运行。" : "已保留最后一次有效快照，可继续提问；也可以重新打开「Frida」开关再次运行程序继续观测。"}</p>
    ${live() ? '<label class="review"><input id="close-target" type="checkbox">同时结束本次启动的主进程（未保存内容会丢失）</label>' : ""}
    <button class="primary" data-act="finish">${icon("file")}${live() ? "停止并生成报告" : "生成报告"}</button>
    </section>`;
  const download = c.report
    ? `<button class="outline preview" data-act="jump" data-target="report-card">${icon("file")}逆向报告</button><button class="icon" data-act="export" title="导出报告" aria-label="导出报告">${icon("download")}</button>`
    : "";
  if (c.phase === "complete")
    return `<div class="row status-line"><span class="intro good">${icon("done")}报告已生成 · 任务仍可继续分析</span><span class="spacer"></span>${download}</div>
      ${errorBanner()}
      <p class="muted status-line">打开「Frida」开关可再次确认运行并在同一任务里继续观测；停止时会按最新记录重新生成报告并更新测试。</p>`;
  if (c.error) return errorBanner();
  return "";
}
function render() {
  const editor = $("textarea");
  const draft = editor && (editor.dataset.case === c?.id || !editor.dataset.case) ? editor.value : "";
  $("#model").innerHTML =
    icon("cpu") + "<span>" + esc(model ? modelName() : "连接模型") + "</span>" + icon("down");
  $("#crumb").innerHTML = c ? icon("right") + "<span>" + esc(s.name) + "</span>" : "";
  history();
  $("#main").innerHTML = `${assistant()}
    <section id="inspector" aria-label="分析面板">
      <div class="inspector-body">${sampleHeader()}${observationControls()}<div class="stack" id="result"></div></div>
    </section>`;
  syncPanels();
  showResult();
  if (c) showChat();
  $("textarea").value = draft;
}
function openPanel(target) {
  panelOpen = true;
  syncPanels();
  const body = $(".inspector-body");
  if (body) body.scrollTop = 0;
  showResult(target);
}
function sections() {
  const total = s.sections.reduce((acc, v) => acc + v[metric], 0);
  return `<section class="card" id="sections-card"><div class="card-head">${icon("layers")}<h2>PE 区段</h2><span class="count">${s.sections.length}</span>
    <span class="spacer"></span><div class="tabs">
    <button data-act="size" class="${metric === "size" ? "on" : ""}">文件大小</button><button data-act="virtual" class="${metric === "virtual" ? "on" : ""}">虚拟大小</button></div></div>
    <div class="band">${s.sections
      .map((v, i) => {
        if (!v[metric]) return "";
        const pct = (v[metric] / total) * 100,
          name = esc(v.name);
        return `<button data-act="section" data-n="${i}" title="${name} · ${v[metric]} B · ${pct.toFixed(2)}%" style="flex:${v[metric]} 1 0;background:${color(i)}" aria-label="查看 ${name}">${pct > 20 ? name + " <em>" + pct.toFixed(1) + "%</em>" : ""}</button>`;
      })
      .join("")}</div>
    <div class="scroll"><table><thead><tr><th>区段名</th><th>RVA</th><th>${metric === "size" ? "文件" : "虚拟"}大小</th><th>权限</th><th>信息熵</th></tr></thead>
    <tbody>${s.sections
      .map(
        (
          v,
          i,
        ) => `<tr data-n="${i}"><td><span class="swatch" style="background:${color(i)}"></span>${esc(v.name)}</td>
    <td>${hex(v.rva)}</td><td title="${v[metric]} B">${bytes(v[metric])}</td><td><span class="perm">${esc(v.flags)}</span></td>
    <td><span class="ent">${v.entropy.toFixed(2)}<span class="meter"><div style="background:${color(i)};width:${(v.entropy / 8) * 100}%"></div></span></span></td></tr>`,
      )
      .join("")}</tbody></table></div></section>`;
}
function imports() {
  return `<section class="card"><div class="card-head">${icon("link")}<h2>导入表</h2><span class="count">${s.importTotal}</span><span class="spacer"></span><span class="muted">${s.importCount} 个导入符号</span></div>
  ${s.imports.map((i) => `<details><summary>${icon("right")}<b>${esc(i.name)}</b><span class="spacer"></span><span class="muted">${i.count} 个符号</span></summary><div class="symbols">${i.symbols.map((n) => "<code>" + esc(n) + "</code>").join("")}${i.symbols.length < i.count ? "仅列出前 200 个" : ""}</div></details>`).join("") || '<div class="text">未解析到普通导入项。</div>'}
  ${s.importTotal > 128 ? '<div class="text">仅展示前 128 个库。</div>' : ""}</section>
  <section class="card"><div class="card-head">${icon("file")}<h2>文件信息</h2></div><div class="text"><p>入口 RVA　${hex(s.entry)}　 ·　 映像大小　${bytes(s.image)}</p>${s.kind === "dll" ? "<p>样本类型　DLL（动态链接库，只支持静态分析）</p>" : ""}${s.elevation ? `<p>执行级别　${esc(s.elevation)}${elevationLabels[s.elevation] ? `（${esc(elevationLabels[s.elevation])}）` : ""}</p>` : ""}${s.overlay ? `<p>覆盖层　PE 末尾还有 ${bytes(s.overlay)} 附加数据（未解析）</p>` : ""}<p>路径　${esc(s.path)}</p><p>SHA-256　<code>${esc(s.sha)}</code></p></div></section>`;
}
function exportsCard() {
  const ex = s.exports ?? [];
  if (!ex.length) return "";
  const total = s.exportTotal ?? ex.length;
  return `<section class="card" id="exports-card"><div class="card-head">${icon("link")}<h2>导出表</h2><span class="count">${total}</span><span class="spacer"></span><span class="muted">${ex.length} 个已列出</span></div>
  <div class="symbols">${ex.map((e) => `<code title="序号 ${e.ordinal}${e.forwarder ? " · 转发到 " + esc(e.forwarder) : ""}">${esc(e.name)}${e.forwarder ? " → " + esc(e.forwarder) : ""}</code>`).join("")}</div>
  ${total > ex.length ? '<div class="text">仅列出前 200 个符号。</div>' : ""}</section>`;
}
function assets() {
  const res = s.resources ?? [],
    files = s.files ?? [];
  if (!res.length && !files.length && !s.overlay) return "";
  const peCount = res.filter((r) => r.pe).length;
  const seen = new Set((c.dynamic?.modulesSeen ?? []).map((n) => n.toLowerCase()));
  const kindText = { dll: "DLL", exe: "EXE", file: "文件" };
  return `<section class="card" id="assets-card"><div class="card-head">${icon("file")}<h2>资源与同目录文件</h2><span class="count">${res.length + files.length}</span></div>
  ${s.overlay ? `<div class="text"><p>覆盖层：PE 最后一个区段之后还有 <strong>${bytes(s.overlay)}</strong> 附加数据（未解析）。</p></div>` : ""}
  ${
    res.length
      ? `<div class="text"><p><b>嵌入资源</b> ${s.resourceTotal ?? res.length} 项${peCount ? `，其中 ${peCount} 项以 MZ/PE 头开头，疑似嵌入的 DLL 或 EXE` : ""}。</p></div>
    <div class="scroll"><table><thead><tr><th>类型</th><th>名称</th><th>语言</th><th>大小</th><th>嵌入 PE</th></tr></thead><tbody>${res
      .map(
        (r) =>
          `<tr><td>${esc(r.type)}</td><td>${esc(r.name)}</td><td>${r.lang || "—"}</td><td title="${r.size} B">${bytes(r.size)}</td><td>${r.pe ? `<span class="badge admin">${esc(r.pe.arch)} ${esc(r.pe.format)}</span>` : "—"}</td></tr>`,
      )
      .join("")}</tbody></table></div>${(s.resourceTotal ?? res.length) > res.length ? `<div class="text">仅列出前 ${res.length} 项资源。</div>` : ""}`
      : ""
  }
  ${
    files.length
      ? `<div class="text"><p><b>同目录文件</b> ${s.fileTotal ?? files.length} 个${(s.fileTotal ?? files.length) > files.length ? `（仅列出前 ${files.length} 个）` : ""}。DLL/EXE 可与静态导入表和运行时模块对照；“分析”会把它作为新样本打开静态信息。</p></div>
    <div class="scroll"><table><thead><tr><th>文件</th><th>类型</th><th>架构</th><th>大小</th><th>导出</th><th>关联</th><th></th></tr></thead><tbody>${files
      .map((f) => {
        const key = f.name.toLowerCase();
        const imported = s.imports.some((i) => i.name.toLowerCase() === key);
        const loaded = seen.has(key);
        const tags =
          [
            imported ? '<span class="badge">导入表</span>' : "",
            loaded ? '<span class="badge">运行时已加载</span>' : "",
          ]
            .filter(Boolean)
            .join(" ") || "—";
        return `<tr><td>${esc(f.name)}</td><td>${esc(kindText[f.kind] || "文件")}</td><td>${esc(f.arch || "—")}${f.format ? " " + esc(f.format) : ""}</td><td title="${f.size} B">${bytes(f.size)}</td><td>${f.exports === undefined ? "—" : f.exports}</td><td>${tags}</td><td>${f.kind === "dll" || f.kind === "exe" ? `<button class="outline" type="button" data-act="sibling" data-name="${esc(f.name)}">分析</button>` : ""}</td></tr>`;
      })
      .join("")}</tbody></table></div>`
      : ""
  }
  </section>`;
}
const thinkingLabels = { off: "关闭", minimal: "极低", low: "低", medium: "中", high: "高", xhigh: "极高", max: "最高" };
function thinkingSelect() {
  const info = data?.thinking || { level: "off", effective: "off", levels: [] };
  const levels = Array.isArray(info.levels) ? info.levels : [];
  const enabled = !!model && levels.length > 1;
  const current = enabled ? (levels.includes(info.effective) ? info.effective : levels[0]) : "off";
  const title = !model
    ? "连接模型后可调节思考强度"
    : !enabled
      ? "当前模型不支持调节思考强度"
      : "思考强度随模型配置保存，用于后续模型请求";
  const options = enabled
    ? levels.map((l) => `<option value="${esc(l)}" ${l === current ? "selected" : ""}>${esc(thinkingLabels[l] || l)}</option>`).join("")
    : `<option value="off">${model ? "不支持" : "未连接"}</option>`;
  return `<label class="thinking" title="${esc(title)}"><span>思考强度</span><select id="thinking-level" aria-label="思考强度" ${enabled ? "" : "disabled"}>${options}</select></label>`;
}
function switchHtml(id, label, checked, disabled, title) {
  return `<label class="switch" title="${esc(title)}"><input type="checkbox" id="${id}" role="switch" ${checked ? "checked" : ""} ${disabled ? "disabled" : ""}><span class="knob"></span><span class="switch-label">${esc(label)}</span></label>`;
}
function fridaSwitch() {
  const on = live();
  const dll = s?.kind === "dll";
  const canStart = !!c && !dll && ["static", "failed", "complete", "ended"].includes(c.phase);
  const disabled = !on && !canStart;
  let title = !c
    ? "请先选择程序"
    : dll
      ? "DLL 不能直接运行，只支持静态分析；可在加载它的 EXE 任务中打开 Frida 观测运行时模块"
      : on
        ? "关闭：停止 Frida 观测并生成报告（默认保留程序运行）"
        : c.phase === "complete"
          ? "重新打开：再次确认运行并启动 Frida，在同一任务里继续观测"
          : c.phase === "ended"
            ? "重新打开：再次确认运行并启动 Frida"
            : "打开并确认后：用 Frida Spawn 在本机运行程序（无沙箱）";
  if (!on && canStart && needsAdmin(s) && data?.elevated === false)
    title = "该程序要求管理员权限：打开开关后会请求以管理员身份重新启动 TracePi。" + title;
  return switchHtml("frida-switch", "Frida", on, disabled, title);
}
function fridaConfirm() {
  if (!c || !s || s.kind === "dll") return;
  if (live()) return openPanel("dynamic-card");
  if (!["static", "failed", "complete", "ended"].includes(c.phase)) return;
  const previous = chat.findLast((t) => t.q && !t.action && !t.error)?.q ?? "";
  const again = c.phase === "complete" || c.phase === "ended";
  // 清单声明需要提升权限，或上次启动因 0x2e4 被拒绝：普通权限下必然失败，直接提供一键提权重启。
  const adminLevel = needsAdmin(s) ? s.elevation : /0x2e4|管理员权限/.test(c.error || "") ? "" : null;
  const canElevate = adminLevel !== null && data?.elevated === false;
  const levelText = adminLevel ? `（${esc(adminLevel)}）` : "";
  const admin =
    adminLevel === null
      ? ""
      : data?.elevated === true
        ? `<p class="muted">该程序要求管理员权限${levelText}；TracePi 正以管理员身份运行，可直接启动。</p>`
        : canElevate
          ? `<p class="bad">该程序要求管理员权限${levelText}，Frida 以普通权限无法启动它（Win32 错误 740 / 0x2e4）。点击下方按钮后 Windows 会弹出 UAC 确认，同意后 TracePi 将以管理员身份重新启动并回到当前任务，再确认一次即可运行。也可以关闭 TracePi 后右键「启动工作台.cmd」选择「以管理员身份运行」。</p>`
          : `<p class="bad">该程序要求管理员权限${levelText}；若启动失败（错误 0x2e4），请以管理员身份运行 TracePi。</p>`;
  popup(
    again || c.error ? "重新运行并启动 Frida？" : "在本机运行并启动 Frida？",
    `<p class="target-path" dir="ltr">${esc(s.path)}</p>
    ${c.error ? `<p class="bad">上次启动失败：${esc(c.error)}</p>` : ""}
    ${admin}
    ${
      again
        ? `<p class="muted">${
            c.phase === "complete"
              ? "将开始新的观测会话：停止时会按最新记录重新生成报告并更新测试结果；对话、功能文档、调用记录和注入数据保留。"
              : "将开始新的观测会话，替换当前尚未生成报告的观测快照；对话、功能文档和调用记录保留。"
          }</p>`
        : ""
    }
    <div class="warning">${icon("alert")}<span>在本机直接运行，无沙箱。程序可读写文件、联网并留下子进程。仅运行可信且获授权的程序。</span></div>
    ${
      model && !canElevate
        ? `<label class="review"><input id="fridaReview" type="checkbox">同时使用 Pi 研判并写入报告</label>
      <div id="fridaReviewOptions" hidden><input id="fridaGoal" maxlength="350" aria-label="分析目标" placeholder="留空沿用最近的分析问题" value="${esc(previous.slice(0, 350))}">
      <p>将目标和分析证据发送给 ${esc(modelName())}。</p></div>`
        : ""
    }`,
    canElevate ? "以管理员身份重新启动" : "确认运行并启动",
    canElevate ? "frida-elevate" : "frida-start",
  );
}
async function toggleFrida(el) {
  if (el.checked) {
    el.checked = false;
    fridaConfirm();
    return;
  }
  if (!live()) {
    el.checked = false;
    return;
  }
  el.disabled = true;
  const closeTarget = !!$("#close-target")?.checked;
  await task("正在停止 Frida 并整理报告…", async () => {
    const x = await api("finish", { id: c.id, confirm: true, closeTarget });
    load(x);
    toast("Frida 已停止，报告已生成；可随时重新打开开关继续观测。");
  });
  el.disabled = false;
}
function injectionCard() {
  const inj = c?.injections;
  if (!inj || (!inj.scripts?.length && !inj.events?.length)) return "";
  const scripts = inj.scripts || [];
  const events = (inj.events || []).slice(-30);
  return `<section class="card inj-card"><div class="card-head">${icon("spark")}<h2>Frida 注入脚本</h2><span class="count">${scripts.length}</span><span class="spacer"></span><small class="record-mode">${live() ? "自动可注入" : "已封存"}</small></div>
    <div class="text"><p>${live() ? "Frida 运行中，注入已自动开启：主聊天可以让 AI 编写 Frida 注入脚本并注入当前进程，动态获取函数调用等数据。" : "观测已结束，注入脚本已停止，以下为已回传的数据。"}</p></div>
    <div class="scroll"><table><thead><tr><th>脚本</th><th>用途</th><th>注入采样</th><th>状态</th><th>回传</th></tr></thead><tbody>${scripts
      .map(
        (s) =>
          `<tr><td>${esc(s.id)}</td><td>${esc(s.purpose || "—")}</td><td>#${s.sample}</td><td>${s.error ? "失败：" + esc(s.error) : s.removedAt ? "已卸载" : "运行中"}</td><td>${s.events}</td></tr>`,
      )
      .join("")}</tbody></table></div>
    ${
      events.length
        ? `<div class="scroll inj-events"><table><thead><tr><th>脚本</th><th>采样</th><th>数据</th></tr></thead><tbody>${events
            .map((e) => `<tr><td>${esc(e.script)}</td><td>#${e.sample}</td><td><code>${esc(e.data.slice(0, 400))}</code></td></tr>`)
            .join("")}</tbody></table></div>${inj.dropped ? `<p class="muted">超出上限而丢弃 ${inj.dropped} 条事件。</p>` : ""}`
        : '<div class="text"><p>尚未收到脚本回传的数据。</p></div>'
    }</section>`;
}
function dynamic() {
  const d = c.dynamic,
    x = data.comparison;
  let head = `<section class="card" id="dynamic-card"><div class="card-head">${icon("pulse")}<h2>Frida 动态观测</h2><span class="spacer"></span>${c.phase === "complete" ? `<button class="outline" data-act="jump" data-target="tests-card">${icon("check")}查看测试</button>` : ""}</div>`;
  if (!d)
    return (
      head +
      `<div class="text">${c.error ? '<p class="bad">观测未完成 · ' + esc(c.error) + "</p>" : ""}
    <p>验证主模块的运行架构和映像大小，并确认哪些静态导入库出现在运行时模块列表中。</p>
    <p>Frida 以 Spawn 方式启动所选程序。观测期间可以操作程序和连续提问。停止观测后才生成报告。</p></div></section>`
    );
  const origins = new Map((x.origins ?? []).map((o) => [o.name.toLowerCase(), o]));
  return (
    head +
    `<div class="text"><p>Frida ${esc(d.frida)}　·　${d.mode === "spawn" ? "Spawn　·　" : ""}PID ${d.pid}　·　<span id="elapsed">${d.elapsed} ms</span></p>
    ${d.interactive ? `<p>${{ running: "自动刷新模块快照，提问时会再次采样。", exited: "程序已自行退出。", detached: "已停止观测，未主动关闭程序。", terminated: "已按选择结束主进程。", disconnected: "观测连接中断，程序状态未知。" }[d.status] || ""}</p>` : ""}
    <p>实际架构 <strong>${esc(d.first.arch)}</strong>，与静态记录${x.archMatch ? "一致" : "有差异"}。主模块映像为 ${bytes(d.first.image)}，与 PE 头${x.imageMatch ? "一致" : "有差异"}。</p>
    <p>已列出的 ${s.imports.length} 个导入库中，${x.matched.length} 个同名模块已加载。</p>
    ${x.missing.length ? "<p>未观察到同名模块　" + esc(x.missing.join("、")) + "</p>" : ""}
    ${d.last ? "" : '<p class="bad">仅获取了第一次快照。</p>'}</div></section>
    <section class="card"><div class="card-head">${icon("layers")}<h2>模块清单</h2><span class="count">${x.modules.length}</span><span class="spacer"></span><button class="outline" data-record="modules">导出模块 CSV</button></div>
    ${d.modulesTruncated ? '<p class="bad">清单已达到 2048 项上限。</p>' : ""}
    <div class="scroll"><table><thead><tr><th>模块</th><th>来源</th><th>所在目录</th><th>直接导入</th><th>${d.mode === "spawn" ? "恢复前" : "首次快照"}</th><th>${d.interactive ? "最新快照" : d.mode === "spawn" ? "恢复后" : "第二次"}</th></tr></thead><tbody>
    ${x.modules
      .map((n) => {
        const o = origins.get(n.toLowerCase());
        return `<tr><td>${esc(n)}</td><td>${o ? esc(originLabels[o.origin] || o.origin) : "—"}</td><td class="muted" title="${esc(o?.path || "")}">${esc(o?.path ? dirOf(o.path) : "—")}</td><td>${x.matched.some((v) => v.toLowerCase() === n.toLowerCase()) ? "是" : "—"}</td><td>${d.first.modules.includes(n) ? "✓" : "—"}</td><td>${d.last?.modules.includes(n) ? "✓" : "—"}</td></tr>`;
      })
      .join("")}</tbody></table></div></section>${injectionCard()}`
  );
}
// ---------- 第二阶段：功能观察面板 ----------
function ruleText(steps) {
  return (steps || [])
    .map((step) =>
      step.op === "changes"
        ? "changes（相邻快照全部差异）"
        : step.op === "select"
          ? "select（" + step.contains.join("、") + "）"
          : "imports（静态导入同名核对）",
    )
    .join(" → ");
}
function watchRows(rows) {
  if (!rows || !rows.length)
    return `<div class="text"><p>尚未记录到模块变化。没有变化不能说明功能未执行。</p></div>`;
  return `<div class="scroll"><table><thead><tr><th>采样</th><th>模块</th><th>变化</th><th>次数</th><th>静态同名导入</th><th>基线已存在</th><th>结论</th></tr></thead><tbody>${rows
    .map(
      (r) =>
        `<tr class="${r.selected ? "hit" : ""}"><td>${r.firstSample} → ${r.lastSample}</td><td>${esc(r.module)}</td><td>${esc(r.directionText || (r.direction === "appeared" ? "新出现" : "不再出现"))}</td><td>${r.count}</td><td>${r.importsChecked === false && !r.directImport ? "—" : r.directImport ? "是" : "否"}</td><td>${r.baselineExisted ? "是" : "否"}</td><td>${esc(r.conclusion)}</td></tr>`,
    )
    .join("")}</tbody></table></div>`;
}
function watchPanel() {
  const w = data.watch;
  if (!c || !w) return "";
  const rounds = w.rounds ?? [];
  const note =
    "模块变化只说明采样时刻的列表差异（时间相关，待验证），不能证明函数被调用；功能观察与函数调用分开记录，不计入调用次数。";
  if (!rounds.length)
    return `<section class="card watch-card" id="watch-card"><div class="card-head">${icon("pulse")}<h2>功能观察</h2><span class="count">0</span></div>
      <div class="text"><p>没有功能目标。在对话里说出想研究的功能（例如“我要分析导出 PDF 功能”），工作台会立即取新快照作为基线，并持续比较相邻有效采样。</p><p class="muted">${note}</p></div></section>`;
  const active = w.active;
  const pending = w.pending;
  const auto = c.autoReview ?? w.autoReview ?? { enabled: false, requests: 0 };
  const latestAssessment = active?.assessments?.at(-1);
  let html = `<section class="card watch-card" id="watch-card"><div class="card-head">${icon("pulse")}<h2>功能观察</h2><span class="count">${rounds.length}</span><span class="spacer"></span><small class="record-mode">${esc(active ? "观察中" : pending ? "等待启动" : live() ? "等待下一个功能" : "已封存")}</small></div>`;
  if (active) {
    const v = active.view;
    html += `<div class="text watch-now">
      <p><strong>${esc(active.name)}</strong> · 第 ${active.round} 轮 · <span id="watch-range">采样 #${active.startSample}–#${active.currentSample}</span> · <span id="watch-samples">有效采样 ${active.validSamples} 次</span> · 变化 ${active.changeCount} 项 · <span id="watch-updated">最后更新 ${active.lastSampleAt ? when(active.lastSampleAt) : "—"}</span></p>
      <p>规则 第 ${v.revision} 版 · ${esc(v.source)} · ${esc(v.stepsText)} · 生效采样 #${v.effectiveSample}${v.recomputeFrom !== undefined ? ` · 回算 #${v.recomputeFrom}–#${v.recomputeTo}` : ""}${v.note ? " · " + esc(v.note) : ""}</p>
      ${v.selectTerms && v.selectTerms.length ? `<p>筛选词 ${esc(v.selectTerms.join("、"))} · ${v.matchedCount ? "匹配 " + v.matchedCount + " 项" : "未命中，仍保留全部原始变化"}</p>` : ""}
      ${active.ruleError ? `<p class="bad">最近规则请求：${esc(active.ruleError.reason)}</p>` : ""}
      ${active.truncated ? '<p class="bad">模块列表达到上限，部分采样已跳过差异对比，未产生变化条目的采样不代表没有变化。</p>' : ""}
      ${active.gaps?.length ? `<p class="bad">数据缺口 ${active.gaps.length} 处：${esc(active.gaps.slice(0, 4).map((g) => "采样 #" + g.afterSample + " 后（" + g.reason + "）").join("；"))}</p>` : ""}
    </div>
    ${watchRows(v.rows)}
    ${live() ? `<div class="watch-review"><label class="review"><input id="autoReview" type="checkbox" ${auto.enabled ? "checked" : ""} ${model ? "" : "disabled"}>变化时自动研判（仅在出现新变化组合时请求模型）</label>
      <p class="muted">${auto.enabled ? `模型 ${esc(auto.model || modelName())} · 已请求 ${auto.requests ?? 0} 次` : model ? "关闭时仍持续本地采样与筛选。" : "连接模型后可用；关闭时仍持续本地采样。"}${auto.lastError ? " · " + esc(auto.lastError) : ""}</p></div>` : ""}
    ${latestAssessment ? `<div class="assessment"><b>模型研判（${esc(latestAssessment.model)} · 采样 #${latestAssessment.sample} · 模型推断，需核对）</b><p>${esc(latestAssessment.hypothesis)}</p><p class="muted">证据 ${latestAssessment.evidenceRefs.length ? latestAssessment.evidenceRefs.map((r) => "[" + esc(r) + "]").join(" ") : "无有效引用"}${latestAssessment.limitations.length ? " · 限制 " + esc(latestAssessment.limitations.join("；")) : ""}</p></div>` : ""}`;
  } else if (pending) {
    html += `<div class="text"><p><strong>${esc(pending.name)}</strong> · 第 ${pending.round} 轮 · 等待启动</p><p>确认运行并启动 Frida 并取得有效快照后，才会以该快照为基线开始观察。</p></div>`;
  } else {
    html += `<div class="text"><p>等待下一个功能。${live() ? "Frida 会话保持运行，空闲期间仍保留会话快照。" : "当前没有进行中的功能观察。"}</p></div>`;
  }
  const ended = rounds.filter((r) => r.status === "ended");
  if (ended.length)
    html += ended
      .map(
        (r) =>
          `<details class="round"><summary>${icon("right")}<b>第 ${r.round} 轮 · ${esc(r.name)}</b><span class="muted">${esc(r.endReasonText || "已结束")} · 采样 #${r.startSample}–#${r.endSample ?? r.startSample} · 有效采样 ${r.validSamples} 次 · 变化 ${r.changeCount} 项 · 规则第 ${r.view.revision} 版 ${esc(r.view.source)}</span></summary>
          <div class="text"><p>规则：${esc(r.view.stepsText)} · 生效采样 #${r.view.effectiveSample}${r.view.recomputeFrom !== undefined ? ` · 回算 #${r.view.recomputeFrom}–#${r.view.recomputeTo}` : ""}${r.gaps?.length ? ` · 数据缺口 ${r.gaps.length} 处` : ""}${r.truncated ? " · 列表截断" : ""}</p>
          ${r.assessments?.length ? r.assessments.slice(-2).map((a) => `<p><b>模型研判（${esc(a.model)}，采样 #${a.sample}）</b>：${esc(a.hypothesis)} ${a.evidenceRefs.map((x) => "[" + esc(x) + "]").join(" ")}</p>`).join("") : ""}</div>
          ${watchRows(r.view.rows)}</details>`,
      )
      .join("");
  const rep = w.repeat;
  if (rep && (rep.repeated.length || rep.once.length || rep.idle.length))
    html += `<div class="text repeat">
      <p><b>重复出现</b>：${rep.repeated.length ? esc(rep.repeated.map((e) => `${e.feature} · ${e.module}（${e.directionText}，第 ${e.rounds.join("、")} 轮）`).join("；")) : "无"}</p>
      <p><b>只出现一次</b>：${rep.once.length ? esc(rep.once.map((e) => `${e.feature} · ${e.module}（${e.directionText}）`).join("；")) : "无"}</p>
      <p><b>空闲时也出现</b>：${rep.idle.length ? esc(rep.idle.map((e) => `${e.module}（${e.directionText}）`).join("；")) : "无"}</p></div>`;
  if (w.idle?.changes?.length)
    html += `<details class="round"><summary>${icon("right")}<b>空闲采样变化</b><span class="muted">无功能目标期间 · ${w.idle.changes.length} 项</span></summary>${watchRows(
      w.idle.changes.map((ch) => ({
        firstSample: ch.firstSample,
        lastSample: ch.lastSample,
        module: ch.module,
        directionText: ch.direction === "appeared" ? "新出现" : "不再出现",
        count: ch.count,
        directImport: ch.directImport,
        importsChecked: true,
        baselineExisted: false,
        selected: false,
        conclusion: ch.direction === "appeared" ? "同期变化，待验证" : "仅说明快照差异",
      })),
    )}</details>`;
  html += `<div class="text"><p class="muted">${note}</p></div></section>`;
  return html;
}

// ---------- 测试用例、DLL 与独立测试页 ----------
function testReadinessReason() {
  if (!c) return "尚未选择程序。";
  if (c.phase === "failed") return "观测失败：" + (c.error || "动态观测未完成") + "。已停止测试。";
  if (c.phase === "observing") return "Frida 正在观测中：停止观测并生成报告后，可按最新记录生成或核对测试用例。";
  if (c.phase === "ended") return "尚未生成观测报告：请先在右侧生成报告，再从同一份记录生成测试用例。";
  if (c.phase !== "complete") return "生成观测报告后才能生成测试用例。";
  if (!c.dynamic?.first) return "缺少首次观测 D1，无法生成测试用例。";
  if (c.dynamic.sha !== s.sha) return "静态与动态记录的样本摘要不一致，拒绝出具测试结论。";
  return "";
}
function testResultsHtml(t) {
  if (!t) return "";
  let html = "";
  if (t.results?.length)
    html += `<div class="test-list">${t.results
      .map(
        (r) => `<article class="test-item status-${r.status}">
      <div class="row"><b>${esc(r.id)} · ${esc(r.title)}</b><span class="badge test-status ${r.status}">${esc(r.statusText)}</span><span class="spacer"></span><small class="muted">${esc(r.kindText)}${r.module ? " · " + esc(r.module) : ""}${r.origin ? " · " + esc(r.origin) : ""}</small></div>
      <dl class="test-detail"><dt>预期</dt><dd>${esc(r.expected)}</dd><dt>实际</dt><dd>${esc(r.actual)}</dd><dt>证据</dt><dd>${(r.evidence || []).map((e) => "[" + esc(e) + "]").join(" ")}</dd><dt>限制</dt><dd>${esc(r.limitations)}</dd></dl>
    </article>`,
      )
      .join("")}</div>`;
  else html += "<p>没有可执行的测试用例。</p>";
  if (t.invalid?.length)
    html += `<div class="invalid"><p><b>无效建议（已单独列出并忽略，不影响其余用例）</b></p><ul>${t.invalid
      .map((i) => `<li>第 ${i.index} 条 · ${esc(i.reason)} <code>${esc(String(i.raw || "").slice(0, 140))}</code></li>`)
      .join("")}</ul></div>`;
  return html;
}
function reviewHtml(t) {
  if (!t?.review?.length) return "";
  return `<section class="card"><div class="card-head">${icon("file")}<h2>本地复核 · 功能文档与调用记录</h2><span class="count">${t.review.length}</span></div>
    <div class="review-list">${t.review
      .map(
        (r) => `<div class="review-item"><div class="row"><b>${esc(r.feature)}</b><span class="badge test-status ${r.status}">${esc(r.statusText)}</span><small class="muted">调用 ${r.calls} 次</small></div>
        <p>预期：${esc(r.expected || "—")}</p>
        <p>观察：${esc(r.values.map((v) => `${v.functionName}(${v.inputs}) → ${v.returnValue}${v.outputs !== "—" ? " · 出参 " + v.outputs : ""}`).join("；") || "—")}</p>
        <p class="muted">${esc(r.note)} ${esc(r.limitations)}</p></div>`,
      )
      .join("")}</div></section>`;
}
function testsPanel() {
  const reason = testReadinessReason();
  if (reason)
    return `<section class="card" id="tests-card"><div class="card-head">${icon("check")}<h2>测试用例 · 从观测记录生成</h2></div><div class="text"><p class="bad">${esc(reason)}</p><p>测试只读取同一份观测记录，不会重新启动目标程序。</p></div></section>`;
  const t = c.tests,
    dll = c.dll;
  const canAI = !!model;
  return `<section class="card" id="tests-card"><div class="card-head">${icon("spark")}<h2>测试用例 · 从观测记录生成</h2><span class="count">${t?.results?.length ?? 0}</span></div>
    <div class="text">
      <p>模型只提出候选数据，结果由本地独立核对器按固定规则计算：通过、有差异或证据不足。仅接受 architecture_match、image_match、module_presence、module_diff 四种检查类型与当前任务真实存在的证据编号；模型不能直接把判断标为通过。</p>
      <div class="record-actions">
        ${canAI ? `<button class="primary" data-act="tests-gen" data-origin="AI">${icon("spark")}AI 生成测试用例</button>` : ""}
        <button class="${canAI ? "outline" : "primary"}" data-act="tests-gen" data-origin="local">${icon("check")}${canAI ? "本地默认用例" : "生成测试用例"}</button>
        ${t ? `<button class="outline" data-act="tests-run">${icon("refresh")}重新测试</button>` : ""}
      </div>
      ${t ? `<p class="muted">生成方式 ${esc(t.generator)} · 核对器 ${t.checker === "dll" ? "独立测试程序（TracePiChecks.dll）" : "本地核对器"} · ${esc(when(t.at))}${t.note ? " · " + esc(t.note) : ""}</p>` : ""}
      ${t ? '<p class="muted">重新测试只读取同一份记录，不会重新启动 EXE；原始观测记录保持不变。重新打开「Frida」开关再次观测并停止后，测试结果会按最新记录自动更新。</p>' : ""}
    </div>
    ${t ? `<div class="text test-results">${testResultsHtml(t)}</div>` : ""}
    </section>
    ${t ? reviewHtml(t) : ""}
    <section class="card dll-card"><div class="card-head">${icon("binary")}<h2>DLL 生成 · 托管类库</h2>${dll?.ok ? '<span class="count">已生成</span>' : ""}<span class="spacer"></span><button class="outline" data-act="dll-build" ${t?.candidates?.length ? "" : "disabled"}>${icon("play")}${dll?.ok ? "重新生成测试 DLL" : "生成测试 DLL"}</button></div>
      <div class="text">
        <p>把固定的比较规则编译为独立测试程序引用的托管类库（TracePiChecks.dll）与独立测试程序（TracePiTestRunner.exe）。AI 只生成用例数据；类库读取数据并返回结果，不加载进被分析程序。</p>
        ${
          dll?.ok
            ? `<p>位置 <code>cases/${esc(c.id)}/tests/${esc(dll.dll)}</code>（${bytes(dll.dllBytes)}，SHA-256 <code>${esc(String(dll.dllSha).slice(0, 16))}…</code>）<br>独立测试程序 <code>${esc(dll.runner)}</code>（${bytes(dll.runnerBytes)}）· ${esc(dll.compiler || "")} · ${esc(when(dll.at))}</p>
          ${dll.output && dll.output !== "无警告或错误。" ? `<details><summary>查看编译输出</summary><pre>${esc(dll.output)}</pre></details>` : ""}
          ${t?.consistentWithJs === true ? '<p class="good">独立测试程序核对结果与本地核对器一致。</p>' : t?.consistentWithJs === false ? '<p class="bad">独立测试程序与本地核对器结果不一致，已采用本地核对器结果，请检查。</p>' : ""}`
            : dll && !dll.ok
              ? `<p class="bad">上次生成失败：${esc(dll.error || "")}</p>`
              : ""
        }
      </div></section>`;
}
function moduleRows() {
  const d = c.dynamic;
  if (!d || !d.first) return [];
  const first = d.first.modules,
    last = d.last?.modules ?? null;
  const f = new Set(first.map((n) => n.toLowerCase()));
  const l = new Set((last ?? []).map((n) => n.toLowerCase()));
  const names = new Map();
  for (const n of first) names.set(n.toLowerCase(), n);
  for (const n of last ?? []) if (!names.has(n.toLowerCase())) names.set(n.toLowerCase(), n);
  return [...names.values()].map((name) => {
    const k = name.toLowerCase();
    const inFirst = f.has(k),
      inLast = last ? l.has(k) : null;
    const state =
      inLast === null
        ? "缺少最近快照，仅比较首次"
        : inFirst && inLast
          ? "仍在"
          : inFirst
            ? "不再出现"
            : "新增";
    return { name, inFirst, inLast, state, changed: inLast !== null && inFirst !== inLast };
  });
}
function testPagePanel() {
  const reason = testReadinessReason();
  const t = c.tests;
  const mods = moduleRows();
  const diffs = mods.filter((m) => m.changed).length;
  const spawn = c.dynamic?.mode === "spawn";
  return `<section class="card" id="testpage-card"><div class="card-head">${icon("check")}<h2>独立测试页</h2>${t ? `<span class="count">${t.results.length} 项</span>` : ""}<span class="spacer"></span>
      <button class="primary" data-act="open-test-page" ${reason ? "disabled" : ""}>${icon("play")}打开独立测试页</button>
      ${t ? `<button class="outline" data-act="tests-run">${icon("refresh")}重新测试</button>` : ""}</div>
    <div class="text">
      <p>顶部显示任务名与观测时间，中部为各项判断及证据，下方支持模块搜索与“仅看变化”筛选。独立测试页通过本地回环地址的只读结果流（WebSocket）接收本任务结果，校验页面来源与任务访问凭据；服务不接收脚本、进程操作或文件路径，也不需要模型密钥。</p>
      ${reason ? `<p class="bad">${esc(reason)}</p>` : t ? "" : '<p class="muted">尚未生成测试用例：可先在上方“测试用例”中生成，测试页仍可查看模块列表。</p>'}
      <p><b>${esc(s.name)}</b>${c.observedAt ? " · 观测时间 " + esc(new Date(c.observedAt).toLocaleString("zh-CN", { hour12: false })) : ""}</p>
    </div>
    ${t ? `<div class="text test-results">${testResultsHtml(t)}</div>` : ""}
    <div class="card-head sub"><h2>模块搜索与筛选</h2><span class="count">${mods.length}</span><span class="spacer"></span><span class="muted">${diffs} 项变化（${spawn ? "恢复前 → 最近快照" : "第一次 → 第二次"}）</span></div>
    <div class="module-filter"><input id="mod-search" aria-label="搜索模块" placeholder="搜索模块名" autocomplete="off"><label><input type="checkbox" id="mod-changes"> 仅看变化</label></div>
    <div class="scroll"><table class="module-table"><thead><tr><th>模块</th><th>${spawn ? "恢复前" : "第一次"}</th><th>${spawn ? "最近快照" : "第二次"}</th><th>变化</th></tr></thead><tbody>
    ${mods
      .map(
        (m) =>
          `<tr data-name="${esc(m.name.toLowerCase())}" data-diff="${m.changed ? "1" : "0"}"><td>${esc(m.name)}</td><td>${m.inFirst ? "✓" : "—"}</td><td>${m.inLast === null ? "未知" : m.inLast ? "✓" : "—"}</td><td>${esc(m.state)}</td></tr>`,
      )
      .join("")}</tbody></table></div>
  </section>`;
}
function applyModuleFilter() {
  const q = ($("#mod-search")?.value || "").trim().toLowerCase();
  const only = !!$("#mod-changes")?.checked;
  document.querySelectorAll(".module-table tbody tr").forEach((row) => {
    const name = row.dataset.name || "";
    const diff = row.dataset.diff === "1";
    row.hidden = (!!q && !name.includes(q)) || (only && !diff);
  });
}

function report() {
  let inTable = false,
    html = "";
  for (const line of c.report.split("\n")) {
    if (line.startsWith("|")) {
      if (!inTable) html += '<div class="scroll"><table>';
      inTable = true;
      if (!/^\|(?:\s*:?-{3,}:?\s*\|)+$/.test(line))
        html +=
          "<tr>" +
          line
            .slice(1, -1)
            .split(/(?<!\\)\|/)
            .map((v) => "<td>" + esc(v.replace(/\\(.)/g, "$1")) + "</td>")
            .join("") +
          "</tr>";
      continue;
    }
    if (inTable) {
      html += "</table></div>";
      inTable = false;
    }
    const text = esc(line.replace(/\\(.)/g, "$1"));
    if (line.startsWith("## ")) html += "<h3>" + text.slice(3) + "</h3>";
    else if (line.startsWith("**") && line.endsWith("**"))
      html += "<p><strong>" + text.slice(2, -2) + "</strong></p>";
    else if (line && !line.startsWith("# ")) html += "<p>" + text + "</p>";
  }
  return `<section class="card" id="report-card"><div class="card-head">${icon("file")}<h2>逆向分析报告</h2><span class="spacer"></span><button class="icon" data-act="copy" title="复制 Markdown">${icon("copy")}</button></div><div class="report">${html}</div></section>`;
}
function inspectorContent() {
  if (!c)
    return `<div class="unloaded">
    <div class="fileico">${icon("binary")}</div><h2>等待选择程序</h2>
    <p>选择 EXE 后，这里会显示 PE 区段、导入表和文件信息。</p>
    <button class="outline" disabled>${icon("play")}启动 Frida</button>
    <small>完成静态分析后可用</small></div>`;
  const parts = [dynamic(), watchPanel(), records(c, !!model), sections(), imports(), exportsCard(), assets()];
  if (c.phase === "complete" || c.tests) parts.push(testsPanel(), testPagePanel());
  if (c.report) parts.push(report());
  return parts.join("");
}
function showResult(target) {
  const result = $("#result");
  if (!result) return;
  result.innerHTML = inspectorContent();
  if (typeof target === "string" && target) {
    const el = document.getElementById(target);
    if (el) el.scrollIntoView({ block: "start", behavior: "smooth" });
  }
}
function intro() {
  if (!c)
    return `<div class="welcome"><img src="/logo.svg" width="52" alt="">
    <h2>想分析哪个 Windows 程序？</h2>
    <p>选择本机 EXE 或 DLL 开始静态分析，然后在这里连续提问。</p>
    <button class="primary" data-act="new">${icon("file")}选择程序</button></div>`;
  const d = c.dynamic,
    x = data.comparison;
  const text = d
    ? `主模块为 <strong>${esc(d.first.arch)}</strong>，${x.modules.length} 个运行时模块中，有 <strong>${x.matched.length}</strong> 个与静态导入库同名。`
    : `样本为 <strong>${esc(s.arch)} ${esc(s.format)}</strong> ${s.kind === "dll" ? "DLL" : "程序"}，包含 <strong>${s.sections.length}</strong> 个区段${s.exports?.length ? `，导出 <strong>${s.exportTotal ?? s.exports.length}</strong> 个符号` : ""}，从 <strong>${s.importTotal}</strong> 个库导入了 <strong>${s.importCount}</strong> 个符号。`;
  const hint = pendingReport()
    ? live()
      ? "在聊天里描述操作和结果；Frida 运行中注入已自动开启，可让 AI 编写 Frida 注入脚本并注入当前进程，动态获取函数调用、入参、返回值等数据。"
      : "在聊天里描述操作和结果，功能文档与调用表会随对话更新。"
    : c.phase === "failed"
      ? "尚未生成报告，请检查右侧错误信息。"
      : c.report
        ? "报告已生成。任务不会锁定：重新打开「Frida」开关可继续观测，停止时会按最新记录更新报告与测试。"
        : d
          ? "快照只说明模块加载情况，无法确认具体函数是否已执行。"
          : s.kind === "dll"
            ? "DLL 不能直接运行，只支持静态分析。可以查看导出表、嵌入资源和同目录文件，或回到加载它的 EXE 任务开启 Frida 观测。"
            : "可以先问我某个区段或依赖库的作用，再用 Frida 对照运行时加载的模块。右侧还会列出嵌入资源、覆盖层和同目录的 DLL/EXE/资源文件。";
  const title = pendingReport()
    ? monitorTitle()
    : c.phase === "failed"
      ? "启动失败"
      : c.report
        ? "报告已生成"
        : d
          ? "快照已保留"
          : "静态分析完成";
  return `<div class="summary"><div class="intro">${icon(pendingReport() ? "pulse" : c.phase === "failed" ? "alert" : "done")}${title}</div>
    <p>${text}</p><div class="note">${hint}</div></div><div id="chat"></div>`;
}
function assistant() {
  return `<section class="assistant" aria-label="对话分析">
    <div class="card-head">${icon("spark")}<h2>Pi 分析助手</h2><span class="spacer"></span>
    ${pendingReport() ? `<button class="live-badge ${live() ? "running" : ""}" data-act="monitor"><i></i><span>${monitorTitle()}</span><small id="live-count">${live() ? c.dynamic.samples + " 次采样" : "待生成报告"}</small></button>` : ""}
     ${c ? `<button class="icon" data-act="clear" title="清空对话" aria-label="清空对话">${icon("trash")}</button>` : ""}</div>
    <div class="messages" aria-live="polite">${intro()}</div>
    <div class="compose">
    ${c ? `<div class="suggestions"><button data-act="deps">${icon("link")}分析依赖</button><button data-act="explain">${icon("layers")}解读区段</button><button data-act="advance">${pendingReport() ? "查看观测" : c.report ? "查看报告" : "继续验证"} ${icon("arrow")}</button></div>` : ""}
    <form><textarea maxlength="4000" data-case="${esc(c?.id)}" rows="2" aria-label="向 Pi 提问" placeholder="${pendingReport() ? (live() ? "描述操作或已脱敏日志，也可说「我要分析导出功能」开始观察…" : "描述刚才的操作、结果或已脱敏日志…") : c ? "输入问题，或说「查看报告」…" : "可以先写下问题，选择程序后再发送…"}"></textarea>
    <div class="row"><button class="muted" type="button" data-act="settings">${esc(model ? modelName() : "本地问答 · 连接模型")}</button>${fridaSwitch()}${thinkingSelect()}<span class="spacer"></span><button class="primary send" type="submit" title="${c ? "发送" : "请先选择程序"}" aria-label="发送" ${c ? "" : "disabled"}>${icon("up")}</button></div></form>
    </div>
  </section>`;
}

function recordingSummary(r) {
  if (!r) return "";
  const parts = [
    r.source,
    r.names.slice(0, 2).join("、"),
    r.docs && `更新 ${r.docs} 份文档`,
    r.added && `新增 ${r.added} 条调用`,
    r.updated && `补充 ${r.updated} 条调用`,
    r.limit && "记录已达上限",
  ].filter(Boolean);
  return `<button class="chat-cta recorded" data-act="monitor">${icon("done")}${esc(parts.join(" · "))}</button>`;
}
function showChat() {
  const labels = {
    static: "查看静态证据",
    dynamic: "查看运行快照",
    run: "核对 Frida 运行目标",
    report: "查看报告",
    export: "下载 Markdown",
    pick: "选择文件",
    settings: "配置模型",
    watch: "查看功能观察",
  };
  $("#chat").innerHTML = chat
    .map(({ q, a, action, source, time, pending, error, recording }, index) => {
      const user = q ? `<div class="msg own">${esc(q)}</div>` : "";
      const meta =
        esc(source || "Pi") +
        (time
          ? "　" + new Date(time).toLocaleTimeString("zh-CN", { hour: "2-digit", minute: "2-digit" })
          : "");
      if (action === "run" || action === "resume")
        action = c.dynamic && c.phase !== "complete" ? "dynamic" : "run";
      const button = labels[action]
        ? `<button class="chat-cta" data-act="chatstep" data-step="${action}">${labels[action]} ${icon("arrow")}</button>`
        : "";
      return `${user}<div class="turn ${error ? "error" : ""}"><div class="speaker">${icon("spark")}${meta}</div><div class="msg ${pending ? "typing" : ""}">${esc(a)}</div>${recordingSummary(recording)}${button}${error ? `<button class="chat-cta" data-act="retry" data-index="${index}">重试</button>` : ""}</div>`;
    })
    .join("");
  $(".assistant").classList.toggle("has-chat", chat.length > 0);
  const list = $(".messages");
  list.scrollTop = list.scrollHeight;
}
function popup(title, body, ok = "", action = "close") {
  modal.innerHTML = `<div class="row"><h2>${title}</h2><span class="spacer"></span><button class="icon" aria-label="关闭" data-act="close">${icon("close")}</button></div>${body}
  <div class="row">${ok ? '<button class="outline" data-act="close">取消</button>' : ""}<button class="primary" data-act="${action}">${ok || "知道了"}</button></div>`;
  modal.showModal();
}

const services = {
  openai: {
    label: "OpenAI",
    base: "https://api.openai.com/v1",
    example: "gpt-4.1-mini",
    method: "Chat Completions",
  },
  anthropic: {
    label: "Anthropic",
    base: "https://api.anthropic.com",
    example: "claude-sonnet-4-5",
    method: "Messages",
  },
};
let setupKind,
  drafts = {};
modal.addEventListener("close", () => {
  drafts = {};
  modal.replaceChildren();
  modal.classList.remove("setup");
});
function settings() {
  drafts = {};
  const active = model.startsWith("custom:") ? model.slice(7) : model ? "pi" : "local";
  setupKind = active === "local" ? "openai" : active;
  modal.classList.add("setup");
  modal.innerHTML = `<div class="row"><span class="setting-icon">${icon("cpu")}</span><h2>模型设置</h2><span class="spacer"></span><button class="icon" aria-label="关闭设置" data-act="close">${icon("close")}</button></div>
    <div class="current">当前使用　<strong>${esc(modelName() || "本地问答")}</strong></div>
    <div class="service-tabs">${Object.entries({
      openai: "OpenAI",
      anthropic: "Anthropic",
      ...(data.models.length ? { pi: "Pi 已接入" } : {}),
      local: "本地问答",
    })
      .map(([id, label]) => `<button data-act="service" data-kind="${id}">${label}</button>`)
      .join("")}</div>
    <div id="fields"></div><div id="feedback" role="status" hidden></div>
    <div class="row"><button class="muted" data-act="remove">移除配置</button><span class="spacer"></span><button class="outline" data-act="test">测试连接</button><button class="primary" data-act="save">保存并使用</button></div>`;
  showFields();
  modal.showModal();
}
function readFields() {
  if (setupKind === "pi") return { active: $("#choose").value };
  if (setupKind === "local") return { active: "" };
  return {
    kind: setupKind,
    name: $("#modelId").value.trim(),
    baseUrl: $("#endpoint").value.trim(),
    key: $("#secret").value.trim(),
    clearKey: !!$("#clearKey")?.checked,
  };
}
function showFields() {
  modal.querySelectorAll("[data-kind]").forEach((b) => {
    b.classList.toggle("on", b.dataset.kind === setupKind);
    b.setAttribute("aria-pressed", b.dataset.kind === setupKind);
  });
  const def = services[setupKind],
    saved = data.settings.profiles[setupKind],
    item = drafts[setupKind] ?? saved;
  $("#feedback").hidden = true;
  modal.querySelector('[data-act="remove"]').hidden = !saved;
  modal.querySelector('[data-act="test"]').hidden = !def;
  const info = `<div class="privacy">发送问题或启用研判时，将把当前任务的近期对话和分析证据发给所选服务。不会上传 EXE。</div>`;
  if (!def) {
    $("#fields").innerHTML =
      setupKind === "pi"
        ? `<label for="choose">Pi 模型</label><select id="choose">${data.models.map((m) => `<option value="${esc(m)}" ${m === (item?.active || model) ? "selected" : ""}>${esc(m)}</option>`).join("")}</select>${info}`
        : `<p>使用本地规则解读 PE 信息、查看依赖和推进验证。无需 API Key，不会调用外部模型。</p>`;
    return;
  }
  $("#fields").innerHTML = `<div class="subtle">兼容 ${def.label} ${def.method} 接口</div>
    <label for="endpoint">Base URL</label><input id="endpoint" type="url" spellcheck="false" autocomplete="off" maxlength="1000" placeholder="${def.base}" value="${esc(item?.baseUrl ?? def.base)}">
    <div class="hint">${setupKind === "openai" ? "通常以 /v1 结尾，自动补全 /chat/completions。" : "自动补全 /v1/messages，也可填写完整接口地址。"}</div>
    <label for="secret">API Key ${saved?.hasKey ? "<small>已加密保存</small>" : ""}</label>
    <div class="key-field"><input id="secret" type="password" maxlength="4000" autocomplete="new-password" spellcheck="false" placeholder="${saved?.hasKey ? "留空保留当前密钥" : "输入密钥，本机免认证服务可留空"}"><button type="button" data-act="reveal">显示</button></div>
    ${saved?.hasKey ? '<label class="clear-key"><input type="checkbox" id="clearKey"> 不使用已保存的密钥</label>' : ""}
    <label for="modelId">模型名称</label><input id="modelId" spellcheck="false" autocomplete="off" maxlength="180" placeholder="例如 ${def.example}" value="${esc(item?.name)}">
    <div class="hint">请填写服务商提供的模型 ID。密钥由 Windows 当前用户加密保存。</div>${info}`;
  if (item?.key) $("#secret").value = item.key;
  if ($("#clearKey")) $("#clearKey").checked = !!item?.clearKey;
  for (const el of $("#fields").querySelectorAll("input"))
    el.oninput = () => {
      $("#feedback").hidden = true;
    };
}
function feedback(text, bad = false) {
  const el = $("#feedback");
  el.textContent = text;
  el.hidden = false;
  el.classList.toggle("bad", bad);
}
async function configure(op) {
  let config = readFields();
  if (op === "remove") {
    if (!window.confirm("移除该接口的配置及本机保存的密钥？")) return;
    config = { remove: setupKind };
  }
  busy = true;
  modal.querySelectorAll("button,input,select").forEach((x) => (x.disabled = true));
  feedback(op === "test" ? "正在发送一条简短的测试消息，不含样本和对话…" : "正在保存…");
  try {
    if (op === "test") {
      const result = await api("probe", { config });
      feedback("连接成功 · " + result.elapsed + " ms　已收到模型回复，配置尚未变更。");
    } else {
      const saved = await api("settings", { config });
      data.settings = saved;
      if (saved.thinkingInfo) data.thinking = saved.thinkingInfo;
      model = activeModel();
      modal.close();
      render();
      toast(op === "remove" ? "配置已移除" : "已切换到 " + (modelName() || "本地问答"));
    }
  } catch (e) {
    feedback(e.message, true);
  } finally {
    busy = false;
    modal.querySelectorAll("button,input,select").forEach((x) => (x.disabled = false));
  }
}
modal.addEventListener("cancel", (e) => {
  if (busy) e.preventDefault();
});
let polling = false;
let answering = false;
const watchSignature = (w) =>
  JSON.stringify(w, (k, v) => (k === "lastSampleAt" || k === "currentSample" || k === "validSamples" ? undefined : v));
function updateWatchCounters() {
  const a = data.watch?.active;
  if (!a) return;
  if ($("#watch-range")) $("#watch-range").textContent = `采样 #${a.startSample}–#${a.currentSample}`;
  if ($("#watch-samples")) $("#watch-samples").textContent = `有效采样 ${a.validSamples} 次`;
  if ($("#watch-updated"))
    $("#watch-updated").textContent = "最后更新 " + (a.lastSampleAt ? new Date(a.lastSampleAt).toLocaleTimeString("zh-CN", { hour12: false }) : "—");
}
function updateLive(result) {
  if (!live() || !result.dynamic) return;
  const diff = result.dynamic.samples - c.dynamic.samples;
  if (diff < 0) return;
  const changed = JSON.stringify(c.dynamic.last) !== JSON.stringify(result.dynamic.last);
  const watchChanged = result.watch !== undefined && watchSignature(data.watch) !== watchSignature(result.watch);
  const injChanged =
    result.injections !== undefined && JSON.stringify(c.injections ?? null) !== JSON.stringify(result.injections);
  c.dynamic = result.dynamic;
  data.comparison = result.comparison;
  if (result.watches) c.watches = result.watches;
  if (result.idle) c.idle = result.idle;
  if (result.watch !== undefined) data.watch = result.watch;
  if (result.autoReview) c.autoReview = result.autoReview;
  if (result.injections !== undefined) c.injections = result.injections;
  if (result.phase !== c.phase) {
    c.phase = result.phase;
    const item = data.history.find((h) => h.id === c.id);
    if (item) item.phase = c.phase;
    render();
    return;
  }
  const badge = $(".live-badge");
  if (badge) badge.classList.remove("stale");
  if ($("#live-count")) $("#live-count").textContent = c.dynamic.samples + " 次采样";
  if ($("#sample-count")) $("#sample-count").textContent = sampleText();
  if ($("#elapsed")) $("#elapsed").textContent = c.dynamic.elapsed + " ms";
  updateWatchCounters();
  if (changed || watchChanged || injChanged) {
    const summary = document.createElement("div");
    summary.innerHTML = intro();
    $(".summary")?.replaceWith(summary.firstElementChild);
    const body = $(".inspector-body");
    const offset = body?.scrollTop || 0;
    showResult();
    if (body) body.scrollTop = offset;
  }
}
async function pollObservation() {
  if (!live() || polling || (busy && !answering)) return;
  const id = c.id;
  polling = true;
  try {
    const result = await api("poll", { id });
    if (c?.id !== id || !live() || (busy && !answering)) return;
    if (result.phase !== c.phase) {
      if (answering) return;
      const state = await api("state", { id });
      if (!busy && c?.id === id && live()) load(state);
    } else updateLive(result);
  } catch {
    if (live() && c.id === id) {
      $(".live-badge").classList.add("stale");
      $("#live-count").textContent = "同步中断";
      $("#sample-count").textContent = "同步中断，正在重试";
    }
  } finally {
    polling = false;
  }
}
setInterval(pollObservation, 2000);
document.addEventListener("visibilitychange", () => {
  if (!document.hidden) void pollObservation();
});
async function ask(q) {
  if (!q.trim() || busy || !c) return;
  const msg = { q: q.trim(), a: "正在分析…", pending: true };
  chat = [...chat, msg];
  $("textarea").value = "";
  $(".send").disabled = true;
  answering = true;
  document.body.classList.add("busy");
  busy = true;
  showChat();
  try {
    const result = await api("ask", { id: c.id, question: q, model });
    chat = result.chat;
    c.chat = chat;
    updateLive(result);
    if (result.watches) c.watches = result.watches;
    if (result.watch !== undefined) data.watch = result.watch;
    if (result.autoReview) c.autoReview = result.autoReview;
    const watchMoved = result.action === "watch";
    if (result.features || watchMoved) {
      c.features = result.features ?? c.features;
      c.calls = result.calls ?? c.calls;
      if (watchMoved) {
        const body = $(".inspector-body");
        const offset = body?.scrollTop || 0;
        showResult();
        if (body) body.scrollTop = offset;
      } else {
        const panel = $("#result .records");
        if (panel) panel.outerHTML = records(c, !!model);
      }
    }
    const target = { static: "sections-card", dynamic: "dynamic-card", report: "report-card", watch: "watch-card" }[result.action];
    if (target && !narrow.matches) openPanel(target);
    const entry = data.history.find((item) => item.id === c.id);
    if (entry) entry.turns = chat.length;
    history();
  } catch (e) {
    msg.a = e.message;
    msg.error = true;
    msg.pending = false;
    msg.action = "settings";
  } finally {
    answering = false;
    busy = false;
    document.body.classList.remove("busy");
    $(".send").disabled = false;
    showChat();
    $("textarea").focus({ preventScroll: true });
  }
}
async function toggleAutoReview(el) {
  const enabled = el.checked;
  el.disabled = true;
  try {
    const x = await api("auto-review", { id: c.id, enabled, model });
    data = x;
    c = x.record;
    data.watch = x.watch ?? data.watch;
    const body = $(".inspector-body");
    const offset = body?.scrollTop || 0;
    history();
    render();
    const next = $(".inspector-body");
    if (next) next.scrollTop = offset;
    toast(enabled ? "已开启变化时自动研判：仅在新变化组合时请求模型，关闭不影响采样。" : "已关闭变化时自动研判，本地采样继续。");
  } catch (err) {
    el.checked = !enabled;
    el.disabled = false;
    toast(err.message);
  }
}
async function setThinking(level) {
  const el = $("#thinking-level");
  if (el) el.disabled = true;
  try {
    const r = await api("thinking", { level });
    data.settings = r.settings;
    data.thinking = r.thinking;
    if (el) {
      el.value = r.thinking.effective;
      const levels = r.thinking.levels || [];
      el.disabled = !(model && levels.length > 1);
    }
    toast(
      "思考强度已设为「" +
        (thinkingLabels[r.thinking.level] || r.thinking.level) +
        "」" +
        (r.thinking.effective !== r.thinking.level
          ? "（当前模型实际为「" + (thinkingLabels[r.thinking.effective] || r.thinking.effective) + "」）"
          : ""),
    );
  } catch (e) {
    if (el) {
      el.value = data.thinking?.effective || "off";
      el.disabled = false;
    }
    toast(e.message || "设置思考强度失败");
  }
}
document.addEventListener("change", (e) => {
  if (e.target.id === "fridaReview") $("#fridaReviewOptions").hidden = !e.target.checked;
  if (e.target.id === "mod-changes") applyModuleFilter();
  if (e.target.id === "autoReview") toggleAutoReview(e.target);
  if (e.target.id === "thinking-level") setThinking(e.target.value);
  if (e.target.id === "frida-switch") void toggleFrida(e.target);
});
document.addEventListener("input", (e) => {
  if (e.target.id === "mod-search") applyModuleFilter();
});
$("#filter").oninput = history;
document.addEventListener("submit", (e) => {
  e.preventDefault();
  ask($("textarea").value);
});
document.addEventListener("keydown", (e) => {
  if (e.target.matches(".compose textarea") && e.key === "Enter" && !e.shiftKey && !e.isComposing) {
    e.preventDefault();
    ask(e.target.value);
  }
  if (e.key === "Escape" && compactSidebar.matches) document.body.classList.add("hide");
});
document.addEventListener("click", async (e) => {
  if (compactSidebar.matches && !e.target.closest("aside,[data-act=sidebar]"))
    document.body.classList.add("hide");
  const b = e.target.closest("button[data-act]");
  if (!b) return;
  let a = b.dataset.act;
  if (a === "close") {
    modal.close();
    return;
  }
  if (a === "sidebar") {
    document.body.classList.toggle("hide");
    return;
  }
  if (a === "focus") {
    panelOpen = !panelOpen;
    syncPanels();
    if (!panelOpen) {
      if (narrow.matches) $(".messages").scrollTop = $(".messages").scrollHeight;
      $("textarea").focus({ preventScroll: true });
    }
    return;
  }
  if (a === "tab" || a === "monitor") {
    openPanel();
    return;
  }
  if (a === "jump") {
    openPanel(b.dataset.target);
    return;
  }
  if (busy) {
    if (a === "finish" && answering) toast("正在等待 AI 回复，请在本轮结束后停止观测。");
    return;
  }
  if (compactSidebar.matches && b.closest("aside") && a !== "search") document.body.classList.add("hide");
  if (a === "chatstep") {
    a = b.dataset.step;
    if (["static", "dynamic", "report", "watch"].includes(a)) {
      openPanel({ static: "sections-card", dynamic: "dynamic-card", report: "report-card", watch: "watch-card" }[a]);
      return;
    }
    if (a === "run") {
      openPanel();
      fridaConfirm();
      return;
    }
    if (a === "pick") a = "new";
  }
  if (a === "service") {
    drafts[setupKind] = readFields();
    setupKind = b.dataset.kind;
    showFields();
    return;
  }
  if (a === "reveal") {
    const secret = $("#secret");
    secret.type = secret.type === "password" ? "text" : "password";
    b.textContent = secret.type === "text" ? "隐藏" : "显示";
    return;
  }
  if (["save", "test", "remove"].includes(a)) {
    await configure(a);
    return;
  }
  if (a === "retry") {
    const q = chat[Number(b.dataset.index)].q;
    chat = chat.filter((v, i) => i !== Number(b.dataset.index));
    ask(q);
    return;
  }
  if (a === "tests-gen") {
    const origin = b.dataset.origin === "local" ? "local" : "AI";
    const label = origin === "AI" ? "AI 正在根据观测记录生成候选测试用例…" : "正在生成测试用例…";
    await task(label, async () => {
      const x = await api("tests-generate", { id: c.id, origin, ...(origin === "AI" ? { model } : {}) });
      load(x);
      openPanel("tests-card");
      toast("测试用例已生成：" + (x.record.tests?.results.length ?? 0) + " 项。");
    });
    return;
  }
  if (a === "tests-run") {
    await task("正在按同一份记录重新测试（不会重新启动程序）…", async () => {
      const x = await api("tests-run", { id: c.id });
      load(x);
      openPanel(c.tests ? "tests-card" : "testpage-card");
      toast("已重新测试：只读取同一份记录，原始观测记录不变。");
    });
    return;
  }
  if (a === "dll-build") {
    await task("正在编译托管类库与独立测试程序…", async () => {
      try {
        const x = await api("dll-build", { id: c.id });
        load(x);
        openPanel("tests-card");
        toast(x.record.tests?.consistentWithJs ? "测试 DLL 已生成，独立测试程序核对结果一致。" : "测试 DLL 已生成。");
      } catch (err) {
        try {
          load(await api("state", { id: c.id }));
        } catch {}
        throw err;
      }
    });
    return;
  }
  if (a === "open-test-page") {
    if (!c || testReadinessReason()) return toast(testReadinessReason() || "暂不能打开独立测试页。");
    const win = window.open("about:blank", "_blank");
    try {
      const res = await api("test-page", { id: c.id });
      if (win) {
        try {
          win.opener = null;
        } catch {}
        win.location.href = res.url;
      } else {
        try {
          await navigator.clipboard.writeText(res.url);
          toast("浏览器阻止了新窗口，测试页地址已复制到剪贴板（含任务凭据，请勿外传）。");
        } catch {
          toast("浏览器阻止了新窗口，请允许弹窗后重试。");
        }
      }
    } catch (err) {
      try {
        win?.close();
      } catch {}
      toast(err.message);
    }
    return;
  }
  if (a === "advance") {
    if (pendingReport()) openPanel("dynamic-card");
    else ask(c.report ? "查看报告" : "继续验证");
    return;
  }
  if (a === "finish" && b.matches(".monitor button") && pendingReport()) {
    const closeTarget = live() && $("#close-target").checked;
    b.disabled = true;
    await task("正在结束观测并整理报告…", async () => {
      const x = await api("finish", { id: c.id, confirm: true, closeTarget });
      load(x);
      openPanel("report-card");
      toast("观测已结束，报告已生成。");
    });
    b.disabled = false;
    return;
  }
  if (a === "new" || a === "demo" || a === "history") {
    const op = a === "new" ? "pick" : a === "demo" ? "demo" : "state";
    await task(op === "pick" ? "请选择本机 EXE，随后将自动进行静态分析…" : "正在读取分析记录…", async () =>
      load(await api(op, { id: b.dataset.id })),
    );
  } else if (a === "search") {
    $("#filter").hidden = !$("#filter").hidden;
    $("#filter").value = "";
    history();
    $("#filter").focus();
  } else if (a === "size" || a === "virtual") {
    metric = a;
    showResult();
  } else if (a === "section") {
    document.querySelectorAll(".focus").forEach((el) => el.classList.remove("focus"));
    const row = $('tr[data-n="' + b.dataset.n + '"]');
    row.classList.add("focus");
    row.scrollIntoView({ block: "nearest" });
    b.classList.add("focus");
  } else if (a === "sibling") {
    if (!c) return;
    const name = b.dataset.name;
    await task("正在静态分析 " + name + "…", async () => load(await api("sibling", { id: c.id, name })));
  } else if (a === "frida-elevate") {
    if (!c) return;
    const id = c.id;
    if (modal.open) modal.close();
    await task("正在请求管理员权限，请在 Windows 提示框中点击「是」…", async () => {
      const r = await api("elevate");
      location.href = r.origin + "/?case=" + encodeURIComponent(id) + "&frida=1";
    });
  } else if (a === "frida-start") {
    if (!c || !["static", "failed", "complete", "ended"].includes(c.phase)) {
      modal.close();
      return;
    }
    const review = $("#fridaReview")?.checked ? { model, goal: ($("#fridaGoal").value || "").slice(0, 350) } : {};
    const id = c.id;
    const sha = s.sha;
    modal.close();
    await task(review.model ? "Pi 正在核对静态证据，随后启动 Frida…" : "Frida 正在启动程序…", async () => {
      const x = await api("observe", { id, sha, confirm: true, ...review });
      load(x);
      toast(
        x.record.error
          ? "启动失败，请检查右侧提示。"
          : x.record.phase === "observing"
            ? "Frida 已启动，可边操作边提问。"
            : "程序已退出，等待手动生成报告。",
      );
    });
  } else if (a === "export") {
    const link = document.createElement("a");
    link.href = "/report/" + encodeURIComponent(c.id) + ".md";
    link.download = "TracePi-" + c.id.slice(0, 8) + ".md";
    link.click();
    toast("已请求下载，项目内副本位于 cases/" + c.id + "/report.md");
  } else if (a === "hash" || a === "copy") {
    try {
      await navigator.clipboard.writeText(a === "hash" ? s.sha : c.report);
      toast("已复制到剪贴板");
    } catch {
      toast("复制失败，请检查浏览器剪贴板权限。");
    }
  } else if (a === "explain" || a === "deps") ask(a === "deps" ? "查看依赖摘要" : "解读区段分布");
  else if (a === "clear") {
    if (!chat.length) return toast("当前任务还没有对话。");
    popup(
      "清空当前对话？",
      "<p>将清除当前任务的聊天和提问历史。已整理的功能文档、调用记录、报告和分析证据会保留。</p>",
      "清空对话",
      "clear-confirm",
    );
  } else if (a === "clear-confirm") {
    modal.close();
    await task("正在清空…", async () => {
      const result = await api("clear", { id: c.id });
      chat = result.chat;
      c.chat = chat;
      showChat();
      const entry = data.history.find((item) => item.id === c.id);
      if (entry) entry.turns = 0;
      history();
      toast("当前任务的对话已清空");
    });
  } else if (a === "settings") settings();
  else if (a === "help")
    popup(
      "使用 TracePi",
      `<p><strong>1　静态分析</strong><br>点击「新建分析」选择本机 EXE 或 DLL，样本大小不设限制。此阶段只读取文件。点击色块定位区段，展开导入库查看符号；「导出表」列出 DLL/EXE 的导出符号；「资源与同目录文件」列出嵌入资源（以 MZ/PE 头开头的会标记为疑似嵌入 DLL/EXE）、PE 末尾覆盖层，以及同目录的 DLL/EXE/资源文件，并与导入表、运行时模块对照，DLL/EXE 可点「分析」单独打开静态信息。DLL 不能直接运行，只支持静态分析。</p>
  <p><strong>2　Frida 开关</strong><br>聊天框下方的「Frida」开关用于启动和停止观测。打开后核对程序路径并确认，即在本机直接运行程序并启动 Frida，无沙箱，仅运行可信且获授权的程序；再次关闭会停止观测并生成报告（默认保留程序运行）。若程序清单要求管理员权限（requireAdministrator），打开 Frida 开关时会弹出 UAC 请求以管理员身份重新启动 TracePi 并回到当前任务（也可关闭 TracePi 后右键「启动工作台.cmd」以管理员身份运行）。只要没有手动停止且目标程序仍在运行，观测会一直存在：会话意外断开或 TracePi 重启后会自动重新连接到同一进程继续观测。任务不会锁定：生成报告后重新打开「Frida」开关可再次确认运行并在同一任务里继续观测，停止时会按最新记录重新生成报告并更新测试结果。</p>
  <p><strong>3　Frida 注入</strong><br>Frida 运行期间注入自动开启：连接模型后，主聊天可以直接编写 Frida 脚本并通过 frida_inject 注入当前进程，动态获取函数调用、入参、返回值等数据。模型编写的脚本会在目标进程内执行，请先核对脚本内容；脚本错误不影响观测，观测结束后只能查看已回传的数据。</p>
  <p><strong>4　持续功能观察</strong><br>Frida 观测中，在聊天里说出想研究的功能，例如“我要分析导出 PDF 功能”。工作台立即取新快照作为基线，之后后台持续采样并把相邻快照的模块差异写入功能观察表（时间相关，待验证，不等于函数调用）。说“重点看打印相关的变化”可生成新版筛选规则，“再测一次导出 PDF”归档新一轮，“现在分析打印功能”切换目标，“这项操作完成了”结束当前时段并保留 Frida 会话。周期约 2 秒，与页面是否打开无关。</p>
  <p><strong>5　测试与 DLL、测试页面</strong><br>在右侧面板生成观测报告后，从同一份记录生成测试用例（AI 提案或本地默认），结果分为通过、有差异、证据不足；还可把固定的比较规则编译为托管类库 TracePiChecks.dll 与独立测试程序并打开只读独立测试页，支持模块搜索与“仅看变化”筛选。重新观测并停止后，测试结果会按最新记录自动更新。</p>
  <p><strong>逆向报告</strong><br>停止观测后保存到项目 cases 目录，可预览或导出 Markdown，报告会附上功能观察、注入采集与测试结果。</p><p>在中间连续提问，右侧面板按顺序展示观测、功能观察、记录、静态信息、测试与报告。试试“查看依赖摘要”“继续验证”“下载报告”。模型设置支持 OpenAI 和 Anthropic 接口，未连接时使用本地规则。</p>`,
    );
});
try {
  bindRecords({ current: () => c, api, refresh: showResult, toast });
  const query = new URLSearchParams(location.search);
  const wanted = /^[a-f0-9-]{36}$/.test(query.get("case") || "") ? query.get("case") : "";
  const initial = await api("state", wanted ? { id: wanted } : {});
  load(initial, ["observing", "ended"].includes(initial.record?.phase) ? 1 : 0);
  // 以管理员身份重新启动后回到原任务：清理一次性参数，并直接打开运行确认框，再确认一次即可启动。
  if (wanted || query.has("frida")) window.history.replaceState(null, "", location.pathname);
  if (query.get("frida") === "1" && c && ["static", "failed", "complete", "ended"].includes(c.phase)) fridaConfirm();
} catch (e) {
  $("#main").textContent = "无法载入工作台。" + e.message;
}
