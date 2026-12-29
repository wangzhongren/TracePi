// TracePi Frida 控制面板脚本模板
//
// 使用流程：
// 1. 复制本模板并修改 handlers 与 hook 逻辑，保存后通过 frida_inject 注入。
// 2. 用 frida_inject action=inject 注入测试；日志用 send(数据) 回传，会实时流式显示在控制面板窗口。
// 3. 测试通过后把正在运行的脚本注册到控制面板：
//    frida_inject action=register
//      id: "<脚本编号，如 p1>"
//      title: "<面板标题>"
//      description: "<可选说明>"
//      buttons: [
//        { id: "status", label: "读取状态", description: "返回进程与模块概况" },
//        { id: "echo", label: "回显文本", description: "把输入内容原样返回",
//          input: { label: "文本内容", placeholder: "输入要回显的文本", default: "", required: true, multiline: false } }
//      ]
//
// 约定：
// - 日志：任何 send(数据) 都会作为一条日志实时出现在控制面板窗口；脚本错误也会显示。
// - 菜单操作：buttons[].id 对应 handlers 中的函数名（如 "status"）。
//   用户在独立控制面板窗口左侧菜单选中操作、点击「执行」时，面板通过 recv("action")
//   把动作下发给脚本，模板调用对应函数并把返回值或异常作为日志回传。处理函数可以返回 Promise。
// - 输入：buttons[].input 声明需要用户输入文本时，窗口会出现输入框和「执行」按钮；
//   处理函数的第一个参数会收到输入文本（字符串，未声明输入的操作为 undefined）。
// - 统一用 send()，不要用 console.log。
// - Frida 的 recv 回调只投递一次消息：模板在每次处理动作前重新注册 recv("action", onAction)，
//   自己改写分发逻辑时也必须这样重新注册，否则同一个脚本只能执行一次操作。

const handlers = {
  // 示例操作：返回当前进程与模块概况
  status() {
    return {
      pid: Process.id,
      main: Process.mainModule ? Process.mainModule.name : "",
      modules: Process.enumerateModules().length,
    };
  },

  // 需要输入的操作示例：在注册的 buttons 中为它声明 input 后，输入框内容会作为 text 传入
  echo(text) {
    return { echo: text === undefined ? "" : String(text) };
  },

  // 在这里添加菜单操作处理函数，例如：
  // dump() {
  //   const mod = Process.mainModule;
  //   send({ message: "读取主模块", name: mod ? mod.name : "", base: mod ? mod.base.toString() : "" });
  //   return "完成";
  // },
};

function onAction(message) {
  // 重新注册，保证后续操作（包括带输入的操作）仍能送达
  recv("action", onAction);
  const action = message && message.action;
  const base = { tracePi: "panel", action: action };
  if (typeof message.args === "string") base.input = message.args;
  const fn = handlers[action];
  if (typeof fn !== "function") {
    send(Object.assign({}, base, { ok: false, error: "未知按钮动作（handlers 中缺少对应函数）：" + action }));
    return;
  }
  const fail = (error) =>
    send(Object.assign({}, base, { ok: false, error: String((error && error.stack) || error) }));
  try {
    const result = fn(message.args);
    if (result && typeof result.then === "function") {
      result.then((value) => send(Object.assign({}, base, { ok: true, result: value })), fail);
      return;
    }
    send(Object.assign({}, base, { ok: true, result: result }));
  } catch (error) {
    fail(error);
  }
}

recv("action", onAction);

send({ tracePi: "ready", main: Process.mainModule ? Process.mainModule.name : "", pid: Process.id });
