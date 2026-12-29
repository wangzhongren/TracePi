// 示例：把 Frida 脚本的功能搬进 MinHook DLL。
// 这个文件只作为模型生成 hooks.gen.cpp 时的参考，打包脚本不会编译它本身。
#include "tracepi_runtime.hpp"

// ---- 钩子：记录 KERNEL32.dll!Sleep 的调用参数与返回值 ----
typedef DWORD(WINAPI* Sleep_t)(DWORD);

static Sleep_t Sleep_original = nullptr;

static DWORD WINAPI Sleep_detour(DWORD milliseconds) {
  tp::HookEvent("p1_sleep", "p1", "enter", tp::obj({{"ms", static_cast<double>(milliseconds)}}));
  DWORD result = Sleep_original(milliseconds);
  tp::HookEvent("p1_sleep", "p1", "leave", tp::obj({{"ret", static_cast<double>(result)}}));
  return result;
}

TP_ADD_HOOK("p1_sleep", "p1", "KERNEL32.dll!Sleep", Sleep_detour, Sleep_original);

// ---- 动作：对应 Frida 脚本里的 handlers.status ----
static tp::Json StatusAction(const tp::Json& /*args*/) {
  tp::Json out = tp::Json::object();
  out.set("pid", static_cast<double>(GetCurrentProcessId()));
  out.set("main", tp::ReadWide(L""));
  out.set("ok", true);
  return out;
}

TP_ADD_ACTION("p1_status", "p1", "读取状态", StatusAction);
