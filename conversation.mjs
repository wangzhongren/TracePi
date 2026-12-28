import { compare, evidence } from "./.pi/extensions/reverse.ts";
import { recordingPrompt } from "./recorder.mjs";

// The case file is authoritative. Reconstruct plain dialogue, never replay tool calls,
// tool outputs or provider-specific reasoning from an earlier sample or model.
export function dialogue(c, model) {
  const messages = [];
  let remaining = 20000;
  for (const turn of (c.chat ?? []).slice(-32).reverse()) {
    if (!turn.q) continue;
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

export function promptFor(c, question) {
  const e = evidence(c);
  const brief = {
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

export function nextStep(c, action, active) {
  if (!["pick", "static", "run", "dynamic", "report", "export"].includes(action)) return;
  if (["observing", "ended"].includes(c.phase) && action !== "static") return "dynamic";
  if (action === "dynamic" && !c.dynamic) action = "run";
  if (action === "run" && c.phase === "complete") return "dynamic";
  if ((action === "report" || action === "export") && !c.report) action = "run";
  if (action === "run" && !active) return "resume";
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
const help = {
  pick: "选择一个本地 EXE 后，我会先读取它的静态信息，并为新样本单独建立对话。",
  resume: "这是历史任务。请重新选择原文件，校验通过后可以接着验证。之前的对话会保留。",
  static: "已采集静态证据，可以查看 PE 区段、入口和导入表。",
  dynamic: "已采集运行时模块快照，可查看两次采样的差异。",
  report: "报告已生成，可查看静态证据、动态记录与分析限制。",
  export: "报告已就绪，点击下方按钮下载 Markdown 文件。",
};
export function instruction(c, question, active) {
  const pending = ["observing", "ended"].includes(c.phase);
  if (
    pending &&
    /^(?:请|帮我)?(?:停止|结束|关闭)(?:观测|验证|程序|进程|Frida)?(?:并生成报告)?[。！!]?$/i.test(question)
  )
    return { action: "dynamic", a: "请在观测面板手动确认停止并生成报告。聊天消息不会终止程序。" };
  const requested = command(question, c);
  const action = nextStep(c, requested, active);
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
      (["report", "export"].includes(requested) ? "生成报告前需要先尝试动态验证。" : "静态分析已完成。") +
      "下一步可用 Frida 对照运行架构和加载模块。请先核对样本并确认在本机运行。";
  }
  return { action, a: answer };
}
export function localReply(c, question) {
  const s = c.sample,
    x = compare(c);
  let q = question.toLowerCase();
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
  return "本地模式可查区段、入口、导入库和运行快照。发送“继续验证”或“查看报告”推进分析。开放式追问请先在模型设置里连接服务。";
}
