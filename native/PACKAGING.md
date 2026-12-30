# TracePi MinHook 打包规范（生成 `hooks.gen.cpp`）

打包会话把选中的 Frida 注入脚本转换为一个原生 DLL：`TracePiHooks.dll`。DLL 内包含
MinHook 钩子引擎、一个回环地址的 WebSocket 服务（RFC 6455），以及注入助手生成的
`hooks.gen.cpp`。运行时由 `native/tracepi_runtime.cpp` 提供，`hooks.gen.cpp` 只需要
注册钩子、动作并回传事件。

## 生成文件的最小结构

```cpp
#include "tracepi_runtime.hpp"   // 必须包含；内部已包含 windows.h 与 tp::Json

// 1. 原函数类型与函数指针
typedef BOOL (WINAPI *Sleep_t)(DWORD);
static Sleep_t Sleep_original = nullptr;

// 2. Detour：参数与返回值必须与原函数完全一致，并调用原函数
static BOOL WINAPI Sleep_detour(DWORD milliseconds) {
  tp::HookEvent("p1_sleep", "p1", "enter", tp::obj({{"ms", (double)milliseconds}}));
  BOOL r = Sleep_original(milliseconds);
  tp::HookEvent("p1_sleep", "p1", "leave", tp::obj({{"ret", (double)r}}));
  return r;
}

// 3. 全局作用域注册钩子（hookId, scriptId, target, detour, originalVar）
TP_ADD_HOOK("p1_sleep", "p1", "KERNEL32.dll!Sleep", Sleep_detour, Sleep_original);

// 4. 可选：注册可被 WebSocket action 命令调用的动作（actionId, scriptId, label, handler）
static tp::Json StatusAction(const tp::Json& args) {
  tp::Json out = tp::Json::object();
  out.set("pid", (double)GetCurrentProcessId());
  out.set("ok", true);
  return out;
}
TP_ADD_ACTION("p1_status", "p1", "读取状态", StatusAction);
```

- **不要**定义 `DllMain`、`main` 或 `TracePiStart` 等导出，运行时已经提供。
- 可用 `native/example_hooks.cpp` 作为参考；只允许标准 C++17、STL 与 Win32 API，可链接系统库
  `ws2_32 user32 advapi32 shell32 ole32 psapi`。
- 生成面向目标样本架构（x64 或 x86）的代码；指针整数用 `uintptr_t` / `DWORD_PTR`。

## 钩子目标字符串

| 写法 | 含义 |
| --- | --- |
| `KERNEL32.dll!Sleep` | 已加载模块的导出函数（`GetProcAddress`） |
| `KERNEL32.dll!#123` | 导出序号 |
| `App.exe!0x1234` / `Helper.dll!0x1234` | 模块基址 + RVA（主程序内部函数） |

- 模块名不区分大小写；主程序模块用其文件名（如 `AliWorkbench.exe!0x1234`）。
- 模块尚未加载时会记录错误并每 300ms 自动重试，加载后再挂钩；`list`/`status` 可看到
  `installed`、`enabled`、`hits` 与 `error`。
- 同一目标地址只能注册一个 MinHook 钩子。多个 Frida 脚本 hook 同一函数时，必须合并成一个
  detour，在同一个 detour 里依次执行各脚本的逻辑（按 scriptId 分别回传事件）。
- 默认加载后立即启用全部钩子；环境变量 `TRACEPI_HOOKS_DISABLED=1` 可改为默认停用。

## 事件回传

- `tp::HookEvent(hookId, scriptId, phase, data)`：记录一次钩子事件并计入 `hits`；
  `phase` 常用 `"enter"` / `"leave"`，也可用 `"log"`、`"error"` 等；`data` 是 `tp::Json`。
- `tp::EmitEvent(scriptId, data)`：普通日志/数据（`hook` 为空，`phase="message"`）。
- 事件会立即广播给所有已连接的 WebSocket 客户端（`{"type":"event",...}`），并保存在最多
  512 条的环形缓冲中，可用 `events` 命令补读。不要在高频钩子里无条件回传超大或无限多的数据；
  只回传与分析目标相关的字段。
- 字符串数据请转为 UTF-8 的 `std::string`；宽字符可用 `tp::ReadWide(ptr, maxChars)` 或
  `tp::Utf16ToUtf8(ptr, maxChars)`。需要按长度限制截断可能含中文的字符串时，必须使用
  `tp::Utf8Truncate(text, maxBytes)`（按 UTF-8 字符边界截断），不要用 `substr(0, N)` 或
  `resize(N)` 按字节硬切；运行时序列化时会把非法字节替换为 `\ufffd`，但截断本身仍应保证
  输出是合法 UTF-8，否则 WebSocket 文本帧会被 Chromium/Electron 拒绝。

## 动作（外部调度）

`TP_ADD_ACTION(actionId, scriptId, label, handler)` 注册的动作可被 WebSocket 命令调用：

```json
{"id":"req-1","cmd":"action","action":"p1_status","args":{"input":"用户输入的文本"}}
```

返回 `{"type":"reply","id":"req-1","ok":true,"result":<handler 返回值>}`。`handler` 签名是
`tp::Json(const tp::Json& args)`，抛出的异常会被运行时捕获并作为错误回复。动作可能从任意
客户端线程调用，访问共享状态时要加锁。Frida 脚本的 `handlers.<name>` 应转换为动作，通常
动作 id 用 `<脚本编号>_<函数名>`（如 `p1_status`）。

控制面板按钮在 Frida 脚本中声明 `input` 时，处理函数的第一个参数是用户输入的文本。对应的
C++ 动作必须从 `args` 读取这段文本：兼容 `args` 直接是 JSON 字符串，以及 `args` 是带
`input` 字段的对象（`{"input":"..."}`）两种调用方式：

```cpp
std::string input;
if (args.isString()) input = args.asString();
else if (const tp::Json* v = args.get("input"); v && v->isString()) input = v->asString();
```

## `tp::Json` 常用方法

```cpp
tp::Json o = tp::Json::object();
o.set("name", std::string("test"));
o.set("count", 3.0);              // 数字统一用 double / int 等数值类型
o.set("ok", true);
o.set("items", tp::Json::array().push(tp::Json(1)).push(tp::Json(2)));
std::string text = o.dump();      // 序列化为 JSON 字符串
// 读取 args：
const tp::Json* key = args.get("key");
std::string s = key ? key->asString() : "";
long long n = args.get("n") ? args.get("n")->asInt(0) : 0;
```

`tp::obj({{"k", v}, ...})` 是构造对象的简写。`tp::Json::parse(text, &ok)` 可解析 JSON 字符串。

## 从 Frida 脚本转换的对应关系

| Frida JS | 原生 DLL |
| --- | --- |
| `Interceptor.attach(target, { onEnter(args){...}, onLeave(ret){...} })` | 对应函数签名的 detour + `TP_ADD_HOOK`，enter/leave 调用 `tp::HookEvent` |
| `Module.getExportByName(dll, name)` / `Module.findBaseAddress` + `add(rva)` | `TP_ADD_HOOK` 的 target 字符串 |
| `send(data)` | `tp::HookEvent` / `tp::EmitEvent` |
| `recv("action", ...)` / 控制面板 `handlers.<name>(input)` | `TP_ADD_ACTION`；声明了 `input` 的按钮从 `args` 读取输入文本（字符串或 `args.input`） |
| `NativeFunction` 调用原 API 或其他 API | 声明函数类型，通过 `GetProcAddress` 或 `original` 指针调用 |
| `args[0]`、`this.context`、`retval` | detour 的真实参数、`original(...)` 的返回值；需要寄存器/栈信息时用汇编或 `__builtin_frame_address` 等自行实现，无法保证与 Frida 完全一致 |
| `readUtf16String()` 等 | 带上限的指针读取（`tp::ReadWide(ptr, maxChars)`），并判断空指针 |

无法用纯 C++ 等价实现的部分（复杂 JS 逻辑、动态闭包、解析 HTML/网络协议等）应在生成代码中
用 C++ 重新实现核心逻辑，或在注释中明确说明限制。不要生成访问网络、修改系统设置或与钩子目标
无关的代码。

## 并发与稳定性

- Detour 会在任意线程、任意时机被调用：避免抛异常穿过边界、避免长时间阻塞、避免在 detour 内
  调用正在 hook 的 API（会递归）；必要时用 `thread_local bool in_hook` 防重入。
- 共享计数器/缓冲使用 `std::atomic` 或 `std::mutex`；不要在持锁时调用可能被 hook 的 API。
- 指针参数先判空，读字符串/内存时限制最大长度，捕获并避免非法访问（必要时使用
  `IsBadReadPtr`/`IsBadStringPtrW` 等保护）。
- 不要假设钩子一定安装成功：`original` 只有安装成功并被调用时才非空。
- 不要调用 `ExitProcess`、写注册表、创建网络连接或文件；只做观察与回传，除非脚本明确要求切换
  行为且已说明风险。

## WebSocket 协议

- DLL 加载后自动启动 WebSocket 服务，默认监听 `ws://127.0.0.1:17654`；环境变量
  `TRACEPI_WS_PORT` 可覆盖默认端口；导出 `TracePiStart(port)` 可指定/切换端口（`0` 保持当前），
  `TracePiStop()` 停止并卸载钩子，`TracePiPort()` 返回当前端口，`TracePiStatusJson()` 返回状态 JSON。
- 连接成功后服务器发送 `hello`（包含 `hooks`、`actions`、`events.lastSeq` 等信息）。
- 外部 → DLL（每行一个 JSON 对象，`id` 可选用于关联回复）：

| 命令 | 示例 | 说明 |
| --- | --- | --- |
| `list` / `status` | `{"id":"1","cmd":"list"}` | 获取 DLL、PID、钩子列表（installed/enabled/hits/error）、动作列表 |
| `enable` / `disable` | `{"id":"2","cmd":"disable","hook":"p1_sleep"}` | 按钩子 id 或脚本 id 启用/停用 MinHook 钩子 |
| `action` | `{"id":"3","cmd":"action","action":"p1_status","args":{}}` | 调用生成代码注册的动作，回复 `result` |
| `events` | `{"id":"4","cmd":"events","since":0,"limit":100}` | 读取环形缓冲事件（最多 512 条） |
| `ping` | `{"id":"5","cmd":"ping"}` | 返回 `{"pong":true}` |

- DLL → 外部：`{"type":"reply","id":"...","ok":true,"result":...}` 或 `{"ok":false,"error":"..."}`
  以及 `{"type":"event","seq":1,"time":...,"pid":...,"tid":...,"hook":"p1_sleep","script":"p1","phase":"enter","data":{...}}`。
- 所有监听仅绑定 `127.0.0.1`，不要改为 `0.0.0.0`。
