// TracePi Frida 控制面板脚本模板
//
// 使用流程：
// 1. 复制本模板并修改 handlers 与 hook 逻辑，保存后通过 frida_inject 注入。
// 2. 用 frida_inject action=inject 注入测试；日志用 send(数据) 回传，会实时流式显示在右侧。
// 3. 测试通过后把正在运行的脚本注册到右侧控制面板：
//    frida_inject action=register
//      id: "<脚本编号，如 p1>"
//      title: "<面板标题>"
//      description: "<可选说明>"
//      buttons: [{ id: "status", label: "读取状态" }]
//
// 约定：
// - 日志：任何 send(数据) 都会作为一条日志实时出现在面板；脚本错误也会显示。
// - 按钮：buttons[].id 对应 handlers 中的函数名（如 "status"）。
//   用户点击按钮时，面板通过 recv("action") 把动作下发给脚本，模板调用对应函数，
//   并把返回值或异常作为一条日志回传。处理函数可以返回 Promise。
// - 统一用 send()，不要用 console.log。

const handlers = {
  // 示例按钮：返回当前进程与模块概况
  status() {
    return {
      pid: Process.id,
      main: Process.mainModule ? Process.mainModule.name : "",
      modules: Process.enumerateModules().length,
    };
  },

  // 在这里添加按钮处理函数，例如：
  // dump() {
  //   const mod = Process.mainModule;
  //   send({ message: "读取主模块", name: mod ? mod.name : "", base: mod ? mod.base.toString() : "" });
  //   return "完成";
  // },
};

recv("action", function (message) {
  const action = message && message.action;
  const fn = handlers[action];
  if (typeof fn !== "function") {
    send({
      tracePi: "panel",
      action: action,
      ok: false,
      error: "未知按钮动作（handlers 中缺少对应函数）：" + action,
    });
    return;
  }
  const fail = (error) =>
    send({ tracePi: "panel", action: action, ok: false, error: String((error && error.stack) || error) });
  try {
    const result = fn(message.args);
    if (result && typeof result.then === "function") {
      result.then((value) => send({ tracePi: "panel", action: action, ok: true, result: value }), fail);
      return;
    }
    send({ tracePi: "panel", action: action, ok: true, result: result });
  } catch (error) {
    fail(error);
  }
});

send({ tracePi: "ready", main: Process.mainModule ? Process.mainModule.name : "", pid: Process.id });
