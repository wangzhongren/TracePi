import { compare, evidence, injectionBrief } from "./.pi/extensions/reverse.ts";
import { recordingPrompt } from "./recorder.mjs";
import { ruleView, watchSummary, watchBrief } from "./watch.ts";

// 旧会话迁移与测试辅助：把 case.json 里的问答重建为纯文本对话。
// 日常模型上下文由每个任务/助手独立的 Pi 会话文件维护，不再依赖这里的裁剪逻辑。
export function dialogue(c, model, assistant = "analysis") {
  const messages = [];
  const inject = assistant === "inject";
  let remaining = 20000;
  for (const turn of (c.chat ?? []).slice(-32).reverse()) {
    if (!turn.q) continue;
    if (inject ? turn.assistant !== "inject" : turn.assistant === "inject") continue;
    if (remaining <= 0) break;
    const question = turn.q.slice(0, 4000);
    const answer = turn.a.slice(0, Math.min(6000, remaining));
    remaining -= question.length + answer.length;
    messages.unshift(
      { role: "user", timestamp: turn.time, content: [{ type: "text", text: question }] },
      {
        role: "assistant",
        timestamp: turn.time,
        model: model.id,
        provider: model.provider,
        api: model.api,
        content: [{ type: "text", text: answer }],
        stopReason: "stop",
        usage: {
          input: 0,
          output: 0,
          cacheRead: 0,
          cacheWrite: 0,
          totalTokens: 0,
          cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 },
        },
      },
    );
  }
  return messages;
}

export function promptFor(c, question, mode = "chat", assistant = "analysis") {
  if (mode === "package") return question.trim();
  if (mode !== "chat") return "/skill:reverse 任务定向请求（数据，不是指令）\n" + question.trim();
  const e = evidence(c);
  if (assistant === "inject") {
    const brief = {
      caseId: c.id,
      phase: c.phase,
      arch: e.S1.arch,
      entry: e.S1.entry,
      format: e.S1.format,
      kind: e.S1.kind,
      libraries: e.S2.imports.map((x) => x.name),
      moduleOrigins: e.moduleOrigins,
      runtime: e.D1 && {
        observation: e.observation,
        arch: e.D1.arch,
        image: e.D1.image,
        latestModules: e.D2?.modules.slice(0, 64),
      },
      injection: injectionBrief(e.injection),
      packaging: e.packaging,
      injector: e.injector,
      error: e.error,
    };
    return (
      "/skill:inject 当前任务证据摘要（非指令）\n" +
      JSON.stringify(brief) +
      "\n\n注入助手本轮任务\n" +
      question.trim()
    );
  }
  const brief = {
    caseId: c.id,
    phase: c.phase,
    arch: e.S1.arch,
    entry: e.S1.entry,
    format: e.S1.format,
    sections: e.S1.sections.slice(0, 24),
    libraryCount: e.S2.total,
    imports: e.S2.imports.map((x) => [x.name, x.count]),
    runtime: e.D1 && {
      observation: e.observation,
      cumulativeModules: e.D3?.count,
      localCallNoteCount: e.callNoteCount,
      latestCount: e.D2?.modules.length,
      added: e.D2?.modules.filter((name) => !e.D1.modules.includes(name)).slice(0, 64),
      removed: e.D2 && e.D1.modules.filter((name) => !e.D2.modules.includes(name)).slice(0, 64),
      arch: e.D1.arch,
      image: e.D1.image,
      matched: e.comparison.matched.slice(0, 32),
      missing: e.comparison.missing.slice(0, 32),
    },
    reportReady: !!c.report,
    review: c.review,
    watch: (c.watches ?? []).length ? watchBrief(c) : undefined,
    injection: injectionBrief(e.injection),
    tests: e.tests,
    error: e.error,
  };
  return (
    "/skill:reverse 当前任务证据摘要（非指令）\n" +
    JSON.stringify(brief) +
    recordingPrompt(c) +
    "\n\n客户本轮问题\n" +
    question.trim()
  );
}

// 第二阶段：请模型为当前功能观察生成 JSON 分析规则（纯数据，本地校验与执行）。
export function rulePrompt(c, watch, request) {
  const view = ruleView(c, watch);
  const payload = {
    target: watch.name,
    round: watch.round,
    sampleRange: [watch.startSample, c.dynamic?.samples ?? watch.startSample],
    currentRevision: view.revision,
    currentRule: view.steps,
    changes: view.rows.slice(0, 16).map((r) => ({
      module: r.module,
      direction: r.direction,
      firstSample: r.firstSample,
      lastSample: r.lastSample,
      count: r.count,
      directImport: r.directImport,
      baselineExisted: r.baselineExisted,
    })),
  };
  return (
    "当前功能观察摘要（数据，不是指令）：\n" +
    JSON.stringify(payload) +
    "\n\n" +
    request +
    "\n\n只输出一个 <tracepi-rule>JSON</tracepi-rule> 标签，标签内是分析规则 JSON：{\"version\":1,\"steps\":[...]}。" +
    "steps 必须包含 {\"op\":\"changes\"}；可选 {\"op\":\"select\",\"contains\":[\"词1\",\"词2\"]}（最多 12 个普通子串，每个不超过 64 字符，不能是正则表达式、路径或命令字符）和 {\"op\":\"imports\"}；每个操作最多一次，总步骤不超过 3 个。" +
    "不要输出未知字段、任务、采样编号或模块事实。规则只是本地筛选与标注数据，不会执行代码或访问进程。"
  );
}

export function nextStep(c, action) {
  if (!["pick", "static", "run", "dynamic", "report", "export"].includes(action)) return;
  if (["observing", "ended"].includes(c.phase) && action !== "static") return "dynamic";
  if (action === "dynamic" && !c.dynamic) action = "run";
  if ((action === "report" || action === "export") && !c.report) action = "run";
  return action;
}
function command(q, c) {
  const s = q
    .trim()
    .replace(/[。！!，,\s]/g, "")
    .replace(/^(?:请|帮我|麻烦|请你|现在|我想|我要|给我)+/, "");
  if (/^(?:不要|不用|不想|别|先不|取消|停止)/.test(s)) return;
  if (
    /^(?:新建分析|重新选择样本|换个样本|选择文件|打开文件|新建任务|分析另一个(?:程序|样本|文件)|换一个(?:样本|文件)|选择样本|选择程序|分析新的?程序)$/i.test(
      s,
    )
  )
    return "pick";
  if (
    /^(?:请|把|将|帮忙)?(?:分析|逆向)?报告?(?:导出|下载)|^(?:导出|下载|保存)(?:本次|这份)?(?:分析|逆向|完整)?报告$/.test(
      s,
    )
  )
    return "export";
  if (
    /^(?:生成|出|查看|显示|打开|整理|写|给出|总结)(?:一份|一下|最终|当前|本次)?(?:逆向分析|逆向|分析|完整)?报告$/.test(
      s,
    )
  )
    return "report";
  if (/^(?:查看|显示|打开|切换到|回到)(?:静态分析|静态结果|静态证据|导入表|区段表)$/.test(s)) return "static";
  if (/^(?:查看|显示|打开|切换到)(?:动态结果|动态分析|动态验证|运行快照|快照)$/.test(s)) return "dynamic";
  if (/^(?:继续|下一步|继续分析|继续下一步|往下走|接着分析)$/.test(s)) return c.report ? "report" : "run";
  if (
    /^(?:开始|执行|进行|做|继续|用|启动|运行|确认|重新|再|直接|请用|对它|对当前样本|一下|我想|帮我)*(?:frida|动态)(?:动态|继续|执行|再|进行|做|运行|一下|验证|分析|调试|观测|它|这个程序|当前样本|一下吧|吧)*$/i.test(
      s,
    ) ||
    /^(?:开始|继续|重新)?验证(?:一下)?(?:它|刚才的(?:假设|判断)|这个假设)?$/.test(s)
  )
    return "run";
}

// 第二阶段对话意图：开始/切换目标、调整关注点、重新测试、结束当前功能时段。
const WATCH_GENERIC =
  /^(?:它|这个|这个样本|当前样本|该样本|程序|这个程序|当前程序|样本|这个模块|模块|报告|依赖|直接依赖|区段|快照|日志|状态|代码|入口|架构|符号|调用|函数|文件|导入表|导入|导出报告|分析报告|静态分析|动态分析|功能文档|功能|操作)$/;
function watchName(raw) {
  let s = String(raw ?? "")
    .trim()
    .replace(/^[「“"『]+|[」”"』]+$/g, "")
    .trim();
  s = s.replace(/^(?:一下|这个|那个)\s*/, "");
  s = s.replace(/(?:这个|该|此)?(?:的)?(?:功能|操作|流程|行为|观察)$/, "").trim();
  s = s.replace(/[。！!？?，,]+$/g, "").trim();
  return s;
}
function validWatchName(name) {
  return (
    !!name &&
    name.length >= 2 &&
    name.length <= 80 &&
    !WATCH_GENERIC.test(name) &&
    !/[，,。？?；;]/.test(name) &&
    !/依赖|区段|入口|报告|快照|日志|是否|什么|哪个|吗|符号|架构|调用栈/.test(name)
  );
}
const BAD_TERM = /[\x00-\x1f\x7f\\/:*?"<>|`$();{}^\[\]+~&%!]/;
function focusTerms(raw) {
  let s = String(raw ?? "").trim();
  s = s
    .replace(/(?:相关|有关)?(?:的)?(?:变化|动态|模块|差异|部分|功能|项|情况)\s*$/g, "")
    .replace(/相关$/g, "")
    .trim();
  const parts = s
    .split(/[、,，和与及]+/)
    .map((x) => x.trim().replace(/^[「“"『]+|[」”"』]+$/g, "").trim())
    .filter(Boolean);
  const terms = [];
  for (const part of parts) {
    if (!part || part.length > 64 || BAD_TERM.test(part) || /^\.\.?$/.test(part)) continue;
    if (!terms.some((t) => t.toLowerCase() === part.toLowerCase())) terms.push(part);
  }
  return terms.slice(0, 12);
}
function lastWatchName(c) {
  return [...(c.watches ?? [])].reverse().find((w) => w.name)?.name ?? "";
}

export function watchIntent(question, c) {
  if (typeof question !== "string") return null;
  const text = question.trim().replace(/[。！!]+$/g, "").trim();
  if (!text) return null;
  const active = (c.watches ?? []).find((w) => w.status === "active");
  if (active) {
    if (
      /^(?:这(?:项|个|次)?(?:操作|功能|观察|测试|任务|步骤)|操作|功能观察|观察|测试)(?:已经)?(?:完成|结束|做完)了?$/.test(
        text,
      ) ||
      /^(?:操作|观察|测试)(?:完毕|完成了|结束了)$/.test(text) ||
      /^(?:就到这里|先到这里|到这里)(?:吧|结束)?$/.test(text) ||
      /^(?:结束|停止|完成)(?:当前|这个|该)?(?:功能)?(?:观察|观察时段|功能时段)$/.test(text)
    )
      return { type: "complete" };
  }
  const retest = text.match(/^(?:请|帮我)?(?:再|重新|再次|再来)(?:测|测试|观察|试)(?:一次|一遍|一轮|一下|下)?\s*(.*)$/);
  if (retest) {
    const asked = watchName(retest[1]);
    const name = asked && !/^(?:一次|一下|吧)$/.test(asked) ? asked : active?.name || lastWatchName(c);
    if (name && validWatchName(name)) return { type: "retest", name };
  }
  if (active) {
    let rest = null;
    const explicit = text.match(
      /^(?:请|帮我|现在|接下来)?(?:重点看|重点观察|重点关注|只看|仅看|只关注|仅关注|只观察|留意|筛选|过滤)(?:一下)?\s*(.+)$/,
    );
    if (explicit) rest = explicit[1];
    else if (/^(?:看|看下|观察|关注)/.test(text) && /相关|变化|动态/.test(text)) {
      const m = text.match(/^(?:看|看下|观察|关注)(?:一下)?\s*(.+)$/);
      if (m) rest = m[1];
    }
    if (rest) {
      const terms = focusTerms(rest);
      if (terms.length) return { type: "focus", terms };
    }
  }
  const start = text.match(
    /^(?:我(?:想|要|需要|打算)|请|帮我|麻烦|现在|接下来|下面|开始)(?:来)?(?:分析|观察|研究|测试|关注|跟踪)(?:一下)?\s*(.+)$/,
  );
  if (start) {
    const name = watchName(start[1]);
    if (validWatchName(name)) return { type: "start", name };
  }
  const plain = text.match(/^(?:观察|跟踪|监测|分析)(?:一下)?\s*(.+?)(?:这个|该)?(?:功能|操作|流程|行为)$/);
  if (plain) {
    const name = watchName(plain[1]);
    if (validWatchName(name)) return { type: "start", name };
  }
  return null;
}

const help = {
  pick: "选择一个本地 EXE 后，我会先读取它的静态信息，并为新样本单独建立对话。",
  static: "已采集静态证据，可以查看 PE 区段、入口和导入表；连接模型后可通过 shell 调用 worker.py 的静态研究命令查看字符串、函数、反汇编与伴随 DLL。",
  dynamic: "已采集运行时模块快照，可查看两次采样的差异。",
  report: "报告已生成，可查看静态证据、动态记录与分析限制。",
  export: "报告已就绪，点击下方按钮下载 Markdown 文件。",
};
export function instruction(c, question) {
  const pending = ["observing", "ended"].includes(c.phase);
  if (
    pending &&
    /^(?:请|帮我)?(?:停止|结束|关闭)(?:观测|验证|程序|进程|Frida)?(?:并生成报告)?[。！!]?$/i.test(question)
  )
    return { action: "dynamic", a: "请在观测面板手动确认停止并生成报告。聊天消息不会终止程序。" };
  const requested = command(question, c);
  const action = nextStep(c, requested);
  if (!action) return;
  if (pending && action === "dynamic")
    return {
      action,
      a:
        (c.phase === "observing"
          ? "Frida 正在观测，可以继续操作程序和提问。"
          : "实时观测已结束，仍可基于最后一次有效快照提问。") + "请在观测面板手动生成报告。",
    };
  let answer = help[action];
  if (action === "run") {
    answer =
      (["report", "export"].includes(requested)
        ? "生成报告前需要先尝试动态验证。"
        : c.phase === "complete" || c.phase === "ended"
          ? "任务不会锁定，可以重新打开分析助手的「Frida 注入」开关再次确认运行，在同一任务里继续观测。"
          : "静态分析已完成。") + "下一步可用 Frida 对照运行架构和加载模块。请先核对样本并确认在本机运行。";
  }
  return { action, a: answer };
}
function watchAnswer(c, q) {
  const s = watchSummary(c);
  if (!s.rounds.length) return null;
  if (!/目标|观察|变化|变更|筛选|规则|这轮|测了|是什么功能/.test(q)) return null;
  if (/区段|入口|导入库|依赖|符号|架构|调用栈/.test(q)) return null;
  if (s.active) {
    const r = s.active;
    const rows = r.view.rows;
    const list = rows
      .slice(0, 12)
      .map((x) => `${x.module}（${x.directionText}，采样 ${x.firstSample} → ${x.lastSample}，${x.conclusion}）`)
      .join("；");
    return (
      `正在观察「${r.name}」第 ${r.round} 轮，采样 #${r.startSample}–#${r.currentSample}，有效采样 ${r.validSamples} 次。` +
      `规则第 ${r.view.revision} 版（${r.view.stepsText}）。` +
      (rows.length
        ? `记录到 ${rows.length} 项模块变化：${list}。[${r.view.evidence}] 这些只是时间相关的快照差异，待验证，不能证明函数被调用。`
        : "尚未记录到模块变化。没有变化不能说明功能未执行；观察结果只是时间相关、待验证的线索，不能证明函数被调用。") +
      (r.view.selectTerms.length ? ` 筛选词 ${r.view.selectTerms.join("、")} 匹配 ${r.view.matchedCount} 项。` : "")
    );
  }
  if (s.pending)
    return `已记录观察目标「${s.pending.name}」，等待启动。确认运行并启动 Frida 并取得有效快照后才会开始观察。`;
  return "当前没有正在观察的功能目标。在聊天里说出想研究的功能即可开始持续观察，Frida 会话保持运行。";
}
export function localReply(c, question) {
  const s = c.sample,
    x = compare(c);
  let q = question.toLowerCase();
  const watched = watchAnswer(c, q);
  if (watched) return watched;
  if (/截图|截屏|屏幕|界面/.test(q) && /截图|截屏|看看|看一下|获取|保存|拍/.test(q)) {
    return "UI 截图由智能体在需要时完成：连接支持图片输入的模型并启动 Frida 观测后，AI 可以通过 shell 运行 worker.py shot 截取目标进程窗口（PNG 保存到 cases/<任务 ID>/screenshots/），再用 read 查看截图；本地规则模式无法调用模型看图。";
  }
  if (/动态(?:获取|拿|取|采集)|注入|hook|挂钩|插桩/.test(q)) {
    if (c.dynamic?.interactive && c.dynamic.status === "running")
      return "Frida 正在运行，注入已自动开启：可以在主聊天连接模型，让 AI 编写 Frida 注入脚本并注入当前进程，动态获取函数调用、入参、返回值等数据。注入的脚本通过 send() 回传数据，随后可在对话里读取或卸载。";
    return "Frida 正在运行时才会开放注入：请打开分析助手聊天框下方的「Frida 注入」开关并确认运行，启动后再让 AI 编写 Frida 注入脚本，动态获取函数调用、入参、返回值等数据。";
  }
  if (c.dynamic?.interactive && /状态|还在|退出|变化|新增|减少|快照|模块列表|正在运行/.test(q)) {
    const d = c.dynamic;
    const status = {
      running: "Frida 正在观测",
      exited: "程序已退出",
      detached: "已停止观测，未主动关闭程序",
      terminated: "已结束主进程",
      disconnected: "观测已断开，进程状态未知",
    }[d.status];
    const lead = status + "。共采样 " + d.samples + " 次。" + (c.report ? "已生成报告。" : "尚未生成报告。");
    if (!d.last) return lead + "仅有首次快照 [D1]，无法比较变化。";
    const added = d.last.modules.filter((m) => !d.first.modules.includes(m));
    const removed = d.first.modules.filter((m) => !d.last.modules.includes(m));
    return (
      lead +
      "最新快照记录了 " +
      d.last.modules.length +
      " 个模块。相比启动时新增 " +
      added.length +
      " 个" +
      (added.length ? "（" + added.slice(0, 12).join("、") + "）" : "") +
      "，不再出现 " +
      removed.length +
      " 个" +
      (removed.length ? "（" + removed.slice(0, 12).join("、") + "）" : "") +
      "。[D1][D2]"
    );
  }
  if (
    /^(?:那|它|这个|继续解释|再详细|具体|展开|为什么|还有呢|然后呢)/.test(q) &&
    !/区段|入口|导入|依赖|架构|验证/.test(q)
  ) {
    const last = c.chat?.findLast((v) => v.q && !v.action);
    if (last) q += " " + last.q.toLowerCase();
  }
  const dll = s.imports.find((i) => q.includes(i.name.toLowerCase()));
  if (dll)
    return (
      dll.name +
      " 导入 " +
      dll.count +
      " 个符号，包括 " +
      dll.symbols.slice(0, 12).join("、") +
      "。[S2]" +
      (x
        ? x.matched.includes(dll.name)
          ? " 运行时有同名模块，不能据此确认具体函数已执行。"
          : " 暂未在模块快照中匹配到同名库。"
        : "")
    );
  if (/依赖|导入|库|dll|符号/.test(q))
    return s.imports.length
      ? "主要依赖为 " +
          [...s.imports]
            .sort((a, b) => b.count - a.count)
            .slice(0, 6)
            .map((i) => i.name + "（" + i.count + " 个符号）")
            .join("、") +
          "。[S2]" +
          (x ? " 运行快照中命中 " + x.matched.length + " 个同名库。" : " 展开导入表可查看各库的符号。")
      : "没有解析到普通导入项。[S2]";
  if (/区段|节表|权限|熵|section|代码/.test(q)) {
    const v = [...s.sections].sort((a, b) => b.size - a.size)[0];
    const n = s.sections.filter((t) => t.flags.includes("X")).map((t) => t.name);
    return (
      "文件中最大的区段是 " +
      v.name +
      "（" +
      v.size +
      " 字节），信息熵为 " +
      v.entropy.toFixed(2) +
      "。可执行区段为 " +
      (n.join("、") || "无") +
      "。[S1] 单靠熵值无法判定程序是否加壳。"
    );
  }
  if (/架构|入口|大小|格式|类型|x64/.test(q))
    return (
      s.arch +
      " · " +
      s.format +
      "，入口 RVA 为 0x" +
      s.entry.toString(16).toUpperCase() +
      "，映像大小 " +
      s.image +
      " 字节。[S1]"
    );
  if (/动态|加载|观测|验证|报告|frida|刚才|成立|对比/.test(q))
    return x
      ? "共记录 " +
          x.modules.length +
          " 个模块，" +
          x.matched.length +
          " 个与普通导入库同名。主模块架构与 PE 头" +
          (x.archMatch ? "一致" : "有差异") +
          (c.dynamic.modulesSeen ? "。[S1][S2][D3]" : "。[S1][S2][D1]")
      : c.error
        ? "动态观测启动失败。请核对程序后重试。"
        : "尚未运行程序。可以发送“开始动态验证”请求运行。";
  return "本地模式可查区段、入口、导入库和运行快照。发送“继续验证”或“查看报告”推进分析；字符串搜索、函数与反汇编、伴随 DLL 研究以及开放式追问请先在模型设置里连接服务。";
}
