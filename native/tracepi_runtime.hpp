// TracePi MinHook packaging runtime API.
// Generated hook modules include this header and use TP_ADD_HOOK / TP_ADD_ACTION.
#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <cstdint>
#include <functional>
#include <initializer_list>
#include <string>
#include <utility>
#include <vector>

namespace tp {

class Json {
public:
  enum class Type { Null, Bool, Number, String, Array, Object };

  Json();
  Json(std::nullptr_t);
  Json(bool value);
  Json(int value);
  Json(unsigned int value);
  Json(long value);
  Json(unsigned long value);
  Json(long long value);
  Json(unsigned long long value);
  Json(double value);
  Json(const char* value);
  Json(const std::string& value);

  static Json object();
  static Json array();
  static Json parse(const std::string& text, bool* ok = nullptr);

  Type type() const { return type_; }
  bool isNull() const { return type_ == Type::Null; }
  bool isBool() const { return type_ == Type::Bool; }
  bool isNumber() const { return type_ == Type::Number; }
  bool isString() const { return type_ == Type::String; }
  bool isArray() const { return type_ == Type::Array; }
  bool isObject() const { return type_ == Type::Object; }

  bool asBool(bool fallback = false) const;
  double asNumber(double fallback = 0) const;
  long long asInt(long long fallback = 0) const;
  const std::string& asString() const;

  Json& set(const std::string& key, const Json& value);
  Json& push(const Json& value);
  const Json* get(const std::string& key) const;

  std::string dump() const;
  std::string toString() const;

private:
  Type type_ = Type::Null;
  bool bool_ = false;
  double num_ = 0;
  std::string str_;
  std::vector<Json> arr_;
  std::vector<std::pair<std::string, Json>> obj_;

  friend class JsonParser;
};

Json obj(std::initializer_list<std::pair<const char*, Json>> items);

// 把 UTF-16 字符串安全地转为 UTF-8（最多读取 maxChars 个字符，遇 NUL 停止）。
std::string Utf16ToUtf8(const wchar_t* text, size_t maxChars = 512);
std::string ReadWide(const wchar_t* text, size_t maxChars = 512);
// 按 UTF-8 字符边界截断，返回不超过 maxBytes 字节的合法 UTF-8 字符串。
// 含中文等宽字符的文本请用它代替 substr(0, N)，避免截出非法 UTF-8 字节。
std::string Utf8Truncate(const std::string& text, size_t maxBytes);

using ActionHandler = std::function<Json(const Json& args)>;

// 注册一个 MinHook 钩子：target 支持 "模块!导出名"、"模块!#序号"、"模块!0xRVA"。
// detourFn 是生成的跳板函数，originalVar 用于接收 MinHook 生成的原函数指针。
void RegisterHook(const char* id, const char* script, const char* target, void* detour, void** original);
void RegisterAction(const char* id, const char* script, const char* label, ActionHandler handler);

// 通过 WebSocket 广播事件。HookEvent 用于钩子 enter/leave 等回调；EmitEvent 用于普通日志/数据。
void HookEvent(const std::string& hookId, const std::string& script, const char* phase, const Json& data);
void EmitEvent(const std::string& script, const Json& data);

} // namespace tp

#define TP_CAT_IMPL_(a, b) a##b
#define TP_CAT_(a, b) TP_CAT_IMPL_(a, b)

// 在全局作用域注册钩子，例如：
//   TP_ADD_HOOK("p1_sleep", "p1", "KERNEL32.dll!Sleep", Sleep_detour, Sleep_original);
#define TP_ADD_HOOK(hookId, scriptId, target, detourFn, originalVar)                                     \
  static const bool TP_CAT_(tp_hook_registration_, __LINE__) =                                           \
      (tp::RegisterHook((hookId), (scriptId), (target), reinterpret_cast<void*>(&(detourFn)),            \
                        reinterpret_cast<void**>(&(originalVar))),                                       \
       true)

// 在全局作用域注册可由 WebSocket action 命令或控制面板调用的动作。
#define TP_ADD_ACTION(actionId, scriptId, label, fn)                                                     \
  static const bool TP_CAT_(tp_action_registration_, __LINE__) =                                         \
      (tp::RegisterAction((actionId), (scriptId), (label), tp::ActionHandler(fn)), true)

extern "C" {
// 确保运行时已启动（安装钩子、启动 WebSocket 服务），port=0 表示使用默认/当前端口。
// 返回 0 成功；-1 启动失败；-2 更换端口失败。可在加载 DLL 后立即调用。
__declspec(dllexport) int TracePiStart(unsigned short port);
// 停止 WebSocket 服务并卸载全部钩子。
__declspec(dllexport) int TracePiStop();
// 当前 WebSocket 监听端口（未启动时为 0）。
__declspec(dllexport) unsigned short TracePiPort();
// 当前状态（hooks/actions/最近事件序号等）的 JSON 字符串，调用方不需要释放。
__declspec(dllexport) const char* TracePiStatusJson();
}
