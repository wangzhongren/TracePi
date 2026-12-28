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
  tab = 0,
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
function load(x, page = 0) {
  if (x.cancelled) return;
  if (c?.id !== x.record?.id) panelOpen = !narrow.matches;
  data = x;
  c = data.record;
  s = c?.sample;
  tab = page;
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
    <div><strong>${esc(h.name)}</strong><small>${h.example ? "示例 · " : when(h.created) + " · "}${{ static: "静态完成", observing: "观测中", ended: "待生成报告", failed: "启动失败", complete: "已完成" }[h.phase]}${h.turns ? " · " + h.turns + " 条" : ""}</small></div></button>`,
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
function sampleHeader() {
  if (!c) return "";
  return `<div class="file"><span class="fileico">${icon("binary")}</span>
    <div class="name"><div class="row"><h1 title="${esc(s.path)}">${esc(s.name)}</h1>${c.example ? '<span class="badge">示例</span>' : ""}</div>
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
function observationControls() {
  if (!c) return "";
  if (pendingReport())
    return `<section class="monitor">
    <div class="row"><b>${monitorTitle()}</b><span class="spacer"></span><small id="sample-count">${sampleText()}</small></div>
    <p>${live() ? "操作程序后可在主对话中提问。停止观测默认保留程序运行。" : "已保留最后一次有效快照，可继续提问。报告尚未生成。"}</p>
    ${live() ? '<label class="review"><input id="close-target" type="checkbox">同时结束本次启动的主进程（未保存内容会丢失）</label>' : ""}
    <button class="primary" data-act="finish">${icon("file")}${live() ? "停止并生成报告" : "生成报告"}</button>
    </section>`;
  const download = c.report
    ? `<button class="outline preview" data-act="tab" data-i="2">${icon("file")}逆向报告</button><button class="icon" data-act="export" title="导出报告" aria-label="导出报告">${icon("download")}</button>`
    : "";
  if (c.phase === "complete")
    return `<div class="row status-line"><span class="intro good">${icon("done")}Frida 观测完成</span><span class="spacer"></span>${download}</div>`;
  if (c.id !== data.active)
    return `<div class="resume"><p>这是历史任务。重新选择原程序并核对文件后，才能启动 Frida。</p>
      <div class="row"><button class="primary" data-act="resume">${icon("refresh")}恢复任务</button>${download}</div></div>`;
  return `<div class="launch">
    <div id="target" dir="ltr">${esc(s.path)}</div>
    ${c.error ? `<p class="bad">启动失败 · ${esc(c.error)}</p>` : ""}
    <div class="warning" id="warning">${icon("alert")}<span>在本机直接运行，无沙箱。程序可读写文件、联网并留下子进程。仅运行可信且获授权的程序。</span></div>
    ${
      model
        ? `<label class="review"><input id="aiReview" type="checkbox">同时使用 Pi 研判并写入报告</label>
      <div id="reviewOptions" hidden><input id="goal" maxlength="350" aria-label="分析目标" placeholder="留空沿用最近的分析问题">
      <p>将目标和分析证据发送给 ${esc(modelName())}。</p></div>`
        : ""
    }
    <div class="row"><button class="primary" data-act="confirm" aria-describedby="target warning" title="通过 Frida Spawn 启动，手动停止观测后生成报告">${icon("play")}${c.error ? "确认重试 Frida" : "确认运行并启动 Frida"}</button>${download || '<span class="mode">Spawn</span>'}</div>
  </div>`;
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
      <nav class="steps" aria-label="分析阶段">
        <button class="step" data-act="tab" data-i="0"><span>01 静态分析</span><small>${c ? "已完成" : "待选择"}</small></button>
        <button class="step" data-act="tab" data-i="1" ${c ? "" : "disabled"}><span>02 Frida</span><small>${live() ? "观测中" : c?.phase === "ended" ? "待报告" : c?.dynamic ? "已完成" : c?.error ? "未完成" : "待观测"}</small></button>
        <button class="step reserved" disabled><span>03 DLL 生成</span><small>未开放</small></button>
        <button class="step reserved" disabled><span>04 测试页面</span><small>未开放</small></button>
      </nav>
      <div class="inspector-body">${sampleHeader()}${observationControls()}<div class="stack" id="result"></div></div>
    </section>`;
  syncPanels();
  showResult();
  if (c) showChat();
  $("textarea").value = draft;
}
function openPanel(page) {
  panelOpen = true;
  syncPanels();
  if (page !== tab) {
    tab = page;
    showResult();
  }
  $(".inspector-body").scrollTop = 0;
}
function sections() {
  const total = s.sections.reduce((acc, v) => acc + v[metric], 0);
  return `<section class="card"><div class="card-head">${icon("layers")}<h2>PE 区段</h2><span class="count">${s.sections.length}</span>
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
  <section class="card"><div class="card-head">${icon("file")}<h2>文件信息</h2></div><div class="text"><p>入口 RVA　${hex(s.entry)}　 ·　 映像大小　${bytes(s.image)}</p><p>路径　${esc(s.path)}</p><p>SHA-256　<code>${esc(s.sha)}</code></p></div></section>`;
}
function dynamic() {
  const d = c.dynamic,
    x = data.comparison;
  let head = `<section class="card"><div class="card-head">${icon("pulse")}<h2>Frida 动态观测</h2></div>`;
  if (!d)
    return (
      head +
      `<div class="text">${c.error ? '<p class="bad">观测未完成 · ' + esc(c.error) + "</p>" : ""}
    <p>验证主模块的运行架构和映像大小，并确认哪些静态导入库出现在运行时模块列表中。</p>
    <p>Frida 以 Spawn 方式启动所选程序。观测期间可以操作程序和连续提问。停止观测后才生成报告。</p>
    ${c.id !== data.active ? "<p>当前为存档。重新选择同一文件后才能执行新的观测。</p>" : ""}</div></section>`
    );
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
    <div class="scroll"><table><thead><tr><th>模块</th><th>直接导入</th><th>${d.mode === "spawn" ? "恢复前" : "首次快照"}</th><th>${d.interactive ? "最新快照" : d.mode === "spawn" ? "恢复后" : "第二次"}</th></tr></thead><tbody>
    ${x.modules.map((n) => `<tr><td>${esc(n)}</td><td>${x.matched.some((v) => v.toLowerCase() === n.toLowerCase()) ? "是" : "—"}</td><td>${d.first.modules.includes(n) ? "✓" : "—"}</td><td>${d.last?.modules.includes(n) ? "✓" : "—"}</td></tr>`).join("")}</tbody></table></div></section>`
  );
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
  return `<section class="card"><div class="card-head">${icon("file")}<h2>逆向分析报告</h2><span class="spacer"></span><button class="icon" data-act="copy" title="复制 Markdown">${icon("copy")}</button></div><div class="report">${html}</div></section>`;
}
function showResult() {
  document.querySelectorAll('[data-act="tab"]').forEach((step) => {
    step.setAttribute("aria-pressed", Number(step.dataset.i) === tab);
  });
  $("#result").innerHTML = !c
    ? `<div class="unloaded">
    <div class="fileico">${icon("binary")}</div><h2>等待选择程序</h2>
    <p>选择 EXE 后，这里会显示 PE 区段、导入表和文件信息。</p>
    <button class="outline" disabled>${icon("play")}启动 Frida</button>
    <small>完成静态分析后可用</small></div>`
    : tab === 0
      ? sections() + imports() + records(c, !!model)
      : tab === 1
        ? records(c, !!model) + dynamic()
        : report();
}
function intro() {
  if (!c)
    return `<div class="welcome"><img src="/logo.svg" width="52" alt="">
    <h2>想分析哪个 Windows 程序？</h2>
    <p>选择本机 EXE 开始静态分析，然后在这里连续提问。</p>
    <button class="primary" data-act="new">${icon("file")}选择程序</button></div>`;
  const d = c.dynamic,
    x = data.comparison;
  const text = d
    ? `主模块为 <strong>${esc(d.first.arch)}</strong>，${x.modules.length} 个运行时模块中，有 <strong>${x.matched.length}</strong> 个与静态导入库同名。`
    : `样本为 <strong>${esc(s.arch)} ${esc(s.format)}</strong> 程序，包含 <strong>${s.sections.length}</strong> 个区段，从 <strong>${s.importTotal}</strong> 个库导入了 <strong>${s.importCount}</strong> 个符号。`;
  const hint = pendingReport()
    ? "在聊天里描述操作和结果，功能文档与调用表会随对话更新。"
    : c.error
      ? "尚未生成报告，请检查右侧错误信息。"
      : d
        ? "快照只说明模块加载情况，无法确认具体函数是否已执行。"
        : "可以先问我某个区段或依赖库的作用，再用 Frida 对照运行时加载的模块。";
  return `<div class="summary"><div class="intro">${icon(pendingReport() ? "pulse" : c.error ? "alert" : "done")}${pendingReport() ? monitorTitle() : c.error ? "启动失败" : d ? "动态验证完成" : "静态分析完成"}</div>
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
    <form><textarea maxlength="4000" data-case="${esc(c?.id)}" rows="2" aria-label="向 Pi 提问" placeholder="${pendingReport() ? "描述刚才的操作、结果或已脱敏日志…" : c ? "输入问题，或说「查看报告」…" : "可以先写下问题，选择程序后再发送…"}"></textarea>
    <div class="row"><button class="muted" type="button" data-act="settings">${esc(model ? modelName() : "本地问答 · 连接模型")}</button><span class="spacer"></span><button class="primary send" type="submit" title="${c ? "发送" : "请先选择程序"}" aria-label="发送" ${c ? "" : "disabled"}>${icon("up")}</button></div></form>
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
    resume: "恢复任务",
    settings: "配置模型",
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
        action = c.dynamic ? "dynamic" : c.id === data.active ? "run" : "resume";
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
      data.settings = await api("settings", { config });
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
function updateLive(result) {
  if (!live() || !result.dynamic) return;
  const diff = result.dynamic.samples - c.dynamic.samples;
  if (diff < 0) return;
  const changed = JSON.stringify(c.dynamic.last) !== JSON.stringify(result.dynamic.last);
  c.dynamic = result.dynamic;
  data.comparison = result.comparison;
  if (result.phase !== c.phase) {
    c.phase = result.phase;
    const item = data.history.find((h) => h.id === c.id);
    if (item) item.phase = c.phase;
    render();
    return;
  }
  const badge = $(".live-badge");
  badge.classList.remove("stale");
  $("#live-count").textContent = c.dynamic.samples + " 次采样";
  $("#sample-count").textContent = sampleText();
  if ($("#elapsed")) $("#elapsed").textContent = c.dynamic.elapsed + " ms";
  if (changed) {
    const summary = document.createElement("div");
    summary.innerHTML = intro();
    $(".summary").replaceWith(summary.firstElementChild);
    if (tab === 1) {
      const table = $("#result .scroll");
      const offset = table?.scrollTop || 0;
      showResult();
      $("#result .scroll").scrollTop = offset;
    }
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
      if (!busy && c?.id === id && live()) load(state, tab);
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
    if (result.features) {
      c.features = result.features;
      c.calls = result.calls;
      const panel = $("#result .records");
      if (panel) panel.outerHTML = records(c, !!model);
    }
    const page = { static: 0, dynamic: 1, report: 2 }[result.action];
    if (typeof page === "number" && !narrow.matches) openPanel(page);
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
document.addEventListener("change", (e) => {
  if (e.target.id === "aiReview") $("#reviewOptions").hidden = !e.target.checked;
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
    openPanel(a === "monitor" ? 1 : Number(b.dataset.i));
    return;
  }
  if (busy) {
    if (a === "finish" && answering) toast("正在等待 AI 回复，请在本轮结束后停止观测。");
    return;
  }
  if (compactSidebar.matches && b.closest("aside") && a !== "search") document.body.classList.add("hide");
  if (a === "chatstep") {
    a = b.dataset.step;
    if (["static", "dynamic", "report", "run"].includes(a)) {
      openPanel({ static: 0, dynamic: 1, report: 2, run: 1 }[a]);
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
  if (a === "advance") {
    if (pendingReport()) openPanel(1);
    else ask(c.report ? "查看报告" : "继续验证");
    return;
  }
  if (a === "finish" && b.matches(".monitor button") && pendingReport()) {
    const closeTarget = live() && $("#close-target").checked;
    b.disabled = true;
    await task("正在结束观测并整理报告…", async () => {
      const x = await api("finish", { id: c.id, confirm: true, closeTarget });
      load(x, 2);
      toast("观测已结束，报告已生成。");
    });
    b.disabled = false;
    return;
  }
  if (a === "resume") {
    await task("请重新选择原程序，工作台会核对样本…", async () => load(await api("resume", { id: c.id })));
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
  } else if (a === "confirm" && b.matches(".launch [data-act=confirm]")) {
    if (!c || c.id !== data.active || c.phase === "complete") return;
    const previous = chat.findLast((t) => t.q && !t.action && !t.error)?.q ?? "";
    const review = $("#aiReview")?.checked
      ? { model, goal: ($("#goal").value || previous).slice(0, 350) }
      : {};
    const label = b.innerHTML;
    b.disabled = true;
    b.textContent = "Frida 观测中…";
    await task(review.model ? "Pi 正在核对静态证据，随后启动 Frida…" : "Frida 正在启动程序…", async () => {
      const x = await api("observe", { id: c.id, sha: s.sha, confirm: true, ...review });
      load(x, 1);
      toast(
        c.error
          ? "启动失败，请检查右侧提示。"
          : live()
            ? "Frida 已启动，可边操作边提问。"
            : "程序已退出，等待手动生成报告。",
      );
    });
    b.disabled = false;
    b.innerHTML = label;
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
      `<p><strong>1　静态分析</strong><br>点击「新建分析」选择本机 EXE（最大 128 MiB）。此阶段只读取文件。点击色块定位区段，展开导入库查看符号。</p>
  <p><strong>2　动态验证</strong><br>在分析面板核对路径，确认程序可信后点击「确认运行并启动 Frida」。启动后可边操作程序边提问。点击「停止并生成报告」结束观测，默认保留程序运行。未知程序请在隔离虚拟机内分析。</p>
  <p><strong>逆向报告</strong><br>手动停止后保存到项目 cases 目录，可预览或导出 Markdown。第三步和第四步为预留位置，不影响报告生成。</p><p>在中间连续提问，右侧可切换静态分析、Frida 观测和报告。试试“查看依赖摘要”“继续验证”“下载报告”。模型设置支持 OpenAI 和 Anthropic 接口，未连接时使用本地规则。</p>`,
    );
});
try {
  bindRecords({ current: () => c, api, refresh: showResult, toast });
  const initial = await api("state");
  load(initial, ["observing", "ended"].includes(initial.record?.phase) ? 1 : 0);
} catch (e) {
  $("#main").textContent = "无法载入工作台。" + e.message;
}
