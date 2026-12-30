// TracePi MinHook + WebSocket runtime.
// This file is compiled into the packaged DLL together with generated hook code.
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include "tracepi_runtime.hpp"
#include "MinHook.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#ifndef TRACEPI_DEFAULT_PORT
#define TRACEPI_DEFAULT_PORT 17654
#endif

// ============================================================================
// Minimal JSON
// ============================================================================
namespace tp {

namespace {

void AppendUtf8(std::string& out, unsigned int cp) {
  if (cp <= 0x7F) {
    out.push_back(static_cast<char>(cp));
  } else if (cp <= 0x7FF) {
    out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
    out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
  } else if (cp <= 0xFFFF) {
    out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
    out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
    out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
  } else {
    out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
    out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
    out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
    out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
  }
}

// 返回从 i 开始的合法 UTF-8 序列字节数；非法或不完整序列返回 0。
size_t Utf8ValidSpan(const std::string& s, size_t i) {
  const unsigned char* p = reinterpret_cast<const unsigned char*>(s.data()) + i;
  const size_t avail = s.size() - i;
  const unsigned char c = p[0];
  if (c < 0x80) return 1;
  size_t need = 0;
  if (c >= 0xC2 && c <= 0xDF) need = 2;
  else if (c >= 0xE0 && c <= 0xEF) need = 3;
  else if (c >= 0xF0 && c <= 0xF4) need = 4;
  if (need == 0 || avail < need) return 0;
  const unsigned char c1 = p[1];
  if (c == 0xE0) { if (c1 < 0xA0 || c1 > 0xBF) return 0; }
  else if (c == 0xED) { if (c1 < 0x80 || c1 > 0x9F) return 0; }
  else if (c == 0xF0) { if (c1 < 0x90 || c1 > 0xBF) return 0; }
  else if (c == 0xF4) { if (c1 < 0x80 || c1 > 0x8F) return 0; }
  else if (c1 < 0x80 || c1 > 0xBF) return 0;
  for (size_t k = 2; k < need; ++k) {
    if ((p[k] & 0xC0) != 0x80) return 0;
  }
  return need;
}

void DumpString(const std::string& s, std::string& out) {
  out.push_back('"');
  size_t i = 0;
  while (i < s.size()) {
    unsigned char c = static_cast<unsigned char>(s[i]);
    if (c == '"') { out += "\\\""; ++i; continue; }
    if (c == '\\') { out += "\\\\"; ++i; continue; }
    if (c == '\b') { out += "\\b"; ++i; continue; }
    if (c == '\f') { out += "\\f"; ++i; continue; }
    if (c == '\n') { out += "\\n"; ++i; continue; }
    if (c == '\r') { out += "\\r"; ++i; continue; }
    if (c == '\t') { out += "\\t"; ++i; continue; }
    if (c < 0x20) {
      char buf[8];
      std::snprintf(buf, sizeof(buf), "\\u%04x", c);
      out += buf;
      ++i;
      continue;
    }
    if (c < 0x80) {
      out.push_back(static_cast<char>(c));
      ++i;
      continue;
    }
    size_t n = Utf8ValidSpan(s, i);
    if (n > 0) {
      out.append(s, i, n);
      i += n;
      continue;
    }
    // 非法或不完整的 UTF-8 字节不能进入 WebSocket 文本帧（Chromium 会直接断开连接），
    // 用替换字符转义，并吞掉紧随其后的续字节，避免同一被截断字符产生多个替换符。
    out += "\\ufffd";
    ++i;
    while (i < s.size() && (static_cast<unsigned char>(s[i]) & 0xC0) == 0x80) ++i;
  }
  out.push_back('"');
}

} // namespace

std::string Utf8Truncate(const std::string& text, size_t maxBytes) {
  std::string out;
  out.reserve(maxBytes < text.size() ? maxBytes : text.size());
  size_t i = 0;
  while (i < text.size()) {
    size_t n = Utf8ValidSpan(text, i);
    if (n == 0) break;
    if (out.size() + n > maxBytes) break;
    out.append(text, i, n);
    i += n;
  }
  return out;
}

class JsonParser {
public:
  explicit JsonParser(const std::string& text) : s_(text) {}

  bool parse(Json& out) {
    skip();
    if (!value(out)) return false;
    skip();
    return pos_ == s_.size();
  }

private:
  const std::string& s_;
  size_t pos_ = 0;
  int depth_ = 0;

  void skip() {
    while (pos_ < s_.size() &&
           (s_[pos_] == ' ' || s_[pos_] == '\t' || s_[pos_] == '\r' || s_[pos_] == '\n'))
      ++pos_;
  }
  bool literal(const char* lit) {
    size_t n = std::strlen(lit);
    if (s_.compare(pos_, n, lit) != 0) return false;
    pos_ += n;
    return true;
  }
  bool value(Json& out) {
    if (++depth_ > 64) return false;
    skip();
    if (pos_ >= s_.size()) return false;
    bool ok = false;
    char c = s_[pos_];
    if (c == '{') ok = object(out);
    else if (c == '[') ok = array(out);
    else if (c == '"') {
      std::string v;
      ok = string(v);
      if (ok) out = Json(v);
    } else if (c == 't') {
      ok = literal("true");
      if (ok) out = Json(true);
    } else if (c == 'f') {
      ok = literal("false");
      if (ok) out = Json(false);
    } else if (c == 'n') {
      ok = literal("null");
      if (ok) out = Json();
    } else {
      ok = number(out);
    }
    --depth_;
    return ok;
  }
  bool object(Json& out) {
    out = Json::object();
    ++pos_;
    skip();
    if (pos_ < s_.size() && s_[pos_] == '}') {
      ++pos_;
      return true;
    }
    for (;;) {
      skip();
      if (pos_ >= s_.size() || s_[pos_] != '"') return false;
      std::string key;
      if (!string(key)) return false;
      skip();
      if (pos_ >= s_.size() || s_[pos_] != ':') return false;
      ++pos_;
      Json v;
      if (!value(v)) return false;
      out.set(key, v);
      skip();
      if (pos_ >= s_.size()) return false;
      if (s_[pos_] == ',') {
        ++pos_;
        continue;
      }
      if (s_[pos_] == '}') {
        ++pos_;
        return true;
      }
      return false;
    }
  }
  bool array(Json& out) {
    out = Json::array();
    ++pos_;
    skip();
    if (pos_ < s_.size() && s_[pos_] == ']') {
      ++pos_;
      return true;
    }
    for (;;) {
      Json v;
      if (!value(v)) return false;
      out.push(v);
      skip();
      if (pos_ >= s_.size()) return false;
      if (s_[pos_] == ',') {
        ++pos_;
        continue;
      }
      if (s_[pos_] == ']') {
        ++pos_;
        return true;
      }
      return false;
    }
  }
  bool string(std::string& out) {
    if (s_[pos_] != '"') return false;
    ++pos_;
    out.clear();
    while (pos_ < s_.size()) {
      unsigned char c = static_cast<unsigned char>(s_[pos_++]);
      if (c == '"') return true;
      if (c == '\\') {
        if (pos_ >= s_.size()) return false;
        char e = s_[pos_++];
        switch (e) {
        case '"': out.push_back('"'); break;
        case '\\': out.push_back('\\'); break;
        case '/': out.push_back('/'); break;
        case 'b': out.push_back('\b'); break;
        case 'f': out.push_back('\f'); break;
        case 'n': out.push_back('\n'); break;
        case 'r': out.push_back('\r'); break;
        case 't': out.push_back('\t'); break;
        case 'u': {
          unsigned int cp = 0;
          if (pos_ + 4 > s_.size()) return false;
          for (int i = 0; i < 4; ++i) {
            char h = s_[pos_++];
            cp <<= 4;
            if (h >= '0' && h <= '9') cp |= static_cast<unsigned>(h - '0');
            else if (h >= 'a' && h <= 'f') cp |= static_cast<unsigned>(h - 'a' + 10);
            else if (h >= 'A' && h <= 'F') cp |= static_cast<unsigned>(h - 'A' + 10);
            else return false;
          }
          if (cp >= 0xD800 && cp <= 0xDBFF && pos_ + 6 <= s_.size() && s_[pos_] == '\\' &&
              s_[pos_ + 1] == 'u') {
            pos_ += 2;
            unsigned int low = 0;
            for (int i = 0; i < 4; ++i) {
              char h = s_[pos_++];
              low <<= 4;
              if (h >= '0' && h <= '9') low |= static_cast<unsigned>(h - '0');
              else if (h >= 'a' && h <= 'f') low |= static_cast<unsigned>(h - 'a' + 10);
              else if (h >= 'A' && h <= 'F') low |= static_cast<unsigned>(h - 'A' + 10);
              else return false;
            }
            if (low >= 0xDC00 && low <= 0xDFFF)
              cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
          }
          AppendUtf8(out, cp);
          break;
        }
        default: return false;
        }
      } else {
        out.push_back(static_cast<char>(c));
      }
    }
    return false;
  }
  bool number(Json& out) {
    size_t start = pos_;
    if (pos_ < s_.size() && (s_[pos_] == '-' || s_[pos_] == '+')) ++pos_;
    bool any = false;
    while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') {
      ++pos_;
      any = true;
    }
    if (pos_ < s_.size() && s_[pos_] == '.') {
      ++pos_;
      while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') {
        ++pos_;
        any = true;
      }
    }
    if (!any) return false;
    if (pos_ < s_.size() && (s_[pos_] == 'e' || s_[pos_] == 'E')) {
      ++pos_;
      if (pos_ < s_.size() && (s_[pos_] == '-' || s_[pos_] == '+')) ++pos_;
      while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') ++pos_;
    }
    out = Json(std::strtod(s_.substr(start, pos_ - start).c_str(), nullptr));
    return true;
  }
};

Json::Json() = default;
Json::Json(std::nullptr_t) {}
Json::Json(bool value) : type_(Type::Bool), bool_(value) {}
Json::Json(int value) : type_(Type::Number), num_(static_cast<double>(value)) {}
Json::Json(unsigned int value) : type_(Type::Number), num_(static_cast<double>(value)) {}
Json::Json(long value) : type_(Type::Number), num_(static_cast<double>(value)) {}
Json::Json(unsigned long value) : type_(Type::Number), num_(static_cast<double>(value)) {}
Json::Json(long long value) : type_(Type::Number), num_(static_cast<double>(value)) {}
Json::Json(unsigned long long value) : type_(Type::Number), num_(static_cast<double>(value)) {}
Json::Json(double value) : type_(Type::Number), num_(value) {}
Json::Json(const char* value) : type_(Type::String), str_(value ? value : "") {}
Json::Json(const std::string& value) : type_(Type::String), str_(value) {}

Json Json::object() {
  Json j;
  j.type_ = Type::Object;
  return j;
}

Json Json::array() {
  Json j;
  j.type_ = Type::Array;
  return j;
}

Json Json::parse(const std::string& text, bool* ok) {
  Json out;
  JsonParser parser(text);
  bool good = parser.parse(out);
  if (ok) *ok = good;
  return good ? out : Json();
}

bool Json::asBool(bool fallback) const {
  return type_ == Type::Bool ? bool_ : fallback;
}

double Json::asNumber(double fallback) const {
  return type_ == Type::Number ? num_ : fallback;
}

long long Json::asInt(long long fallback) const {
  return type_ == Type::Number ? static_cast<long long>(num_) : fallback;
}

const std::string& Json::asString() const {
  static const std::string empty;
  return type_ == Type::String ? str_ : empty;
}

Json& Json::set(const std::string& key, const Json& value) {
  if (type_ != Type::Object) {
    type_ = Type::Object;
    obj_.clear();
  }
  for (auto& item : obj_) {
    if (item.first == key) {
      item.second = value;
      return *this;
    }
  }
  obj_.emplace_back(key, value);
  return *this;
}

Json& Json::push(const Json& value) {
  if (type_ != Type::Array) {
    type_ = Type::Array;
    arr_.clear();
  }
  arr_.push_back(value);
  return *this;
}

const Json* Json::get(const std::string& key) const {
  if (type_ != Type::Object) return nullptr;
  for (const auto& item : obj_) {
    if (item.first == key) return &item.second;
  }
  return nullptr;
}

std::string Json::dump() const {
  std::string out;
  switch (type_) {
  case Type::Null: out = "null"; break;
  case Type::Bool: out = bool_ ? "true" : "false"; break;
  case Type::Number: {
    double v = num_;
    if (!std::isfinite(v)) {
      out = "null";
    } else if (std::fabs(v) < 9.0e15 && std::floor(v) == v) {
      char buf[32];
      std::snprintf(buf, sizeof(buf), "%lld", static_cast<long long>(v));
      out = buf;
    } else {
      char buf[48];
      std::snprintf(buf, sizeof(buf), "%.17g", v);
      out = buf;
    }
    break;
  }
  case Type::String: DumpString(str_, out); break;
  case Type::Array:
    out.push_back('[');
    for (size_t i = 0; i < arr_.size(); ++i) {
      if (i) out.push_back(',');
      out += arr_[i].dump();
    }
    out.push_back(']');
    break;
  case Type::Object:
    out.push_back('{');
    for (size_t i = 0; i < obj_.size(); ++i) {
      if (i) out.push_back(',');
      DumpString(obj_[i].first, out);
      out.push_back(':');
      out += obj_[i].second.dump();
    }
    out.push_back('}');
    break;
  }
  return out;
}

std::string Json::toString() const {
  return type_ == Type::String ? str_ : dump();
}

Json obj(std::initializer_list<std::pair<const char*, Json>> items) {
  Json j = Json::object();
  for (const auto& item : items) j.set(item.first, item.second);
  return j;
}

std::string Utf16ToUtf8(const wchar_t* text, size_t maxChars) {
  if (!text || maxChars == 0) return std::string();
  size_t len = 0;
  while (len < maxChars && text[len] != 0) ++len;
  if (len == 0) return std::string();
  int need = WideCharToMultiByte(CP_UTF8, 0, text, static_cast<int>(len), nullptr, 0, nullptr, nullptr);
  if (need <= 0) return std::string();
  std::string out(static_cast<size_t>(need), '\0');
  WideCharToMultiByte(CP_UTF8, 0, text, static_cast<int>(len), &out[0], need, nullptr, nullptr);
  return out;
}

std::string ReadWide(const wchar_t* text, size_t maxChars) {
  return Utf16ToUtf8(text, maxChars);
}

} // namespace tp

// ============================================================================
// SHA1 / Base64 for WebSocket handshake
// ============================================================================
namespace {

uint32_t Rol32(uint32_t v, int bits) { return (v << bits) | (v >> (32 - bits)); }

void Sha1(const unsigned char* data, size_t len, unsigned char out[20]) {
  uint32_t h0 = 0x67452301u, h1 = 0xEFCDAB89u, h2 = 0x98BADCFEu, h3 = 0x10325476u, h4 = 0xC3D2E1F0u;
  std::vector<unsigned char> msg(data, data + len);
  uint64_t bits = static_cast<uint64_t>(len) * 8;
  msg.push_back(0x80);
  while ((msg.size() % 64) != 56) msg.push_back(0);
  for (int i = 7; i >= 0; --i) msg.push_back(static_cast<unsigned char>((bits >> (i * 8)) & 0xFF));
  for (size_t chunk = 0; chunk < msg.size(); chunk += 64) {
    uint32_t w[80];
    for (int i = 0; i < 16; ++i) {
      w[i] = (static_cast<uint32_t>(msg[chunk + i * 4]) << 24) |
             (static_cast<uint32_t>(msg[chunk + i * 4 + 1]) << 16) |
             (static_cast<uint32_t>(msg[chunk + i * 4 + 2]) << 8) |
             static_cast<uint32_t>(msg[chunk + i * 4 + 3]);
    }
    for (int i = 16; i < 80; ++i) w[i] = Rol32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    uint32_t a = h0, b = h1, c = h2, d = h3, e = h4;
    for (int i = 0; i < 80; ++i) {
      uint32_t f, k;
      if (i < 20) {
        f = (b & c) | ((~b) & d);
        k = 0x5A827999u;
      } else if (i < 40) {
        f = b ^ c ^ d;
        k = 0x6ED9EBA1u;
      } else if (i < 60) {
        f = (b & c) | (b & d) | (c & d);
        k = 0x8F1BBCDCu;
      } else {
        f = b ^ c ^ d;
        k = 0xCA62C1D6u;
      }
      uint32_t temp = Rol32(a, 5) + f + e + k + w[i];
      e = d;
      d = c;
      c = Rol32(b, 30);
      b = a;
      a = temp;
    }
    h0 += a;
    h1 += b;
    h2 += c;
    h3 += d;
    h4 += e;
  }
  uint32_t hs[5] = {h0, h1, h2, h3, h4};
  for (int i = 0; i < 5; ++i) {
    out[i * 4] = static_cast<unsigned char>((hs[i] >> 24) & 0xFF);
    out[i * 4 + 1] = static_cast<unsigned char>((hs[i] >> 16) & 0xFF);
    out[i * 4 + 2] = static_cast<unsigned char>((hs[i] >> 8) & 0xFF);
    out[i * 4 + 3] = static_cast<unsigned char>(hs[i] & 0xFF);
  }
}

std::string Base64(const unsigned char* data, size_t len) {
  static const char* table = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  out.reserve(((len + 2) / 3) * 4);
  for (size_t i = 0; i < len; i += 3) {
    uint32_t v = static_cast<uint32_t>(data[i]) << 16;
    if (i + 1 < len) v |= static_cast<uint32_t>(data[i + 1]) << 8;
    if (i + 2 < len) v |= static_cast<uint32_t>(data[i + 2]);
    out.push_back(table[(v >> 18) & 0x3F]);
    out.push_back(table[(v >> 12) & 0x3F]);
    out.push_back(i + 1 < len ? table[(v >> 6) & 0x3F] : '=');
    out.push_back(i + 2 < len ? table[v & 0x3F] : '=');
  }
  return out;
}

std::string ToLower(std::string s) {
  for (char& c : s)
    if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
  return s;
}

std::string Trim(const std::string& s) {
  size_t a = 0, b = s.size();
  while (a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n')) ++a;
  while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' || s[b - 1] == '\n')) --b;
  return s.substr(a, b - a);
}

uint64_t NowUnixMs() {
  FILETIME ft;
  GetSystemTimeAsFileTime(&ft);
  ULARGE_INTEGER ui;
  ui.LowPart = ft.dwLowDateTime;
  ui.HighPart = ft.dwHighDateTime;
  return (ui.QuadPart - 116444736000000000ULL) / 10000ULL;
}

// ============================================================================
// WebSocket server (RFC 6455, single file, loopback)
// ============================================================================
struct WsClient {
  SOCKET sock = INVALID_SOCKET;
  std::mutex sendMu;
  std::atomic<bool> open{true};
  std::atomic<bool> finished{false};
  std::thread thread;
};

class WsServer {
public:
  using Sender = std::function<void(const std::string&)>;
  using MessageHandler = std::function<void(const Sender&, const std::string&)>;
  using HelloProvider = std::function<std::string()>;

  void SetMessageHandler(MessageHandler h) { messageHandler_ = std::move(h); }
  void SetHelloProvider(HelloProvider h) { helloProvider_ = std::move(h); }

  uint16_t Port() const { return port_; }
  bool Running() const { return running_.load(); }

  bool Start(uint16_t port, std::string& error) {
    if (running_.load()) return true;
    WSADATA wsa;
    int rc = WSAStartup(MAKEWORD(2, 2), &wsa);
    if (rc != 0) {
      error = "WSAStartup 失败：" + std::to_string(rc);
      return false;
    }
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) {
      error = "创建 WebSocket 套接字失败：" + std::to_string(WSAGetLastError());
      WSACleanup();
      return false;
    }
    BOOL reuse = TRUE;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse), sizeof(reuse));
    sockaddr_in addr;
    std::memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    if (bind(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR) {
      int e = WSAGetLastError();
      closesocket(s);
      WSACleanup();
      error = "WebSocket 端口 " + std::to_string(port) + " 绑定失败（错误 " + std::to_string(e) + "）";
      return false;
    }
    if (listen(s, SOMAXCONN) == SOCKET_ERROR) {
      int e = WSAGetLastError();
      closesocket(s);
      WSACleanup();
      error = "WebSocket 监听失败（错误 " + std::to_string(e) + "）";
      return false;
    }
    int namelen = sizeof(addr);
    if (getsockname(s, reinterpret_cast<sockaddr*>(&addr), &namelen) == 0) port_ = ntohs(addr.sin_port);
    else port_ = port;
    listenSock_ = s;
    running_.store(true);
    acceptThread_ = std::thread([this] { AcceptLoop(); });
    return true;
  }

  void Stop() {
    if (!running_.exchange(false)) {
      // 仍确保清理（例如启动到一半）。
      JoinAll();
      return;
    }
    {
      std::lock_guard<std::mutex> lk(clientsMu_);
      for (auto& c : clients_) {
        c->open.store(false);
        std::lock_guard<std::mutex> slk(c->sendMu);
        if (c->sock != INVALID_SOCKET) shutdown(c->sock, SD_BOTH);
      }
    }
    if (acceptThread_.joinable()) acceptThread_.join();
    if (listenSock_ != INVALID_SOCKET) {
      closesocket(listenSock_);
      listenSock_ = INVALID_SOCKET;
    }
    JoinAll();
    port_ = 0;
    WSACleanup();
  }

  bool Restart(uint16_t port, std::string& error) {
    uint16_t old = port_;
    Stop();
    if (Start(port, error)) return true;
    std::string ignored;
    if (old != 0) Start(old, ignored);
    return false;
  }

  void Broadcast(const std::string& text) {
    std::vector<std::shared_ptr<WsClient>> copy;
    {
      std::lock_guard<std::mutex> lk(clientsMu_);
      copy = clients_;
    }
    for (auto& c : copy) SendText(c, text);
  }

  void SendText(const std::shared_ptr<WsClient>& client, const std::string& text) {
    SendFrame(client, 0x1, text);
  }

private:
  SOCKET listenSock_ = INVALID_SOCKET;
  std::atomic<bool> running_{false};
  uint16_t port_ = 0;
  std::thread acceptThread_;
  std::mutex clientsMu_;
  std::vector<std::shared_ptr<WsClient>> clients_;
  MessageHandler messageHandler_;
  HelloProvider helloProvider_;
  std::mutex sendFrameMu_; // only used for handshake raw writes

  static bool SendAll(SOCKET s, const char* data, size_t len) {
    size_t sentTotal = 0;
    while (sentTotal < len) {
      int n = send(s, data + sentTotal, static_cast<int>(std::min<size_t>(len - sentTotal, 1 << 20)), 0);
      if (n <= 0) return false;
      sentTotal += static_cast<size_t>(n);
    }
    return true;
  }

  void SendRaw(SOCKET s, const std::string& text) {
    std::lock_guard<std::mutex> lk(sendFrameMu_);
    SendAll(s, text.data(), text.size());
  }

  void SendFrame(const std::shared_ptr<WsClient>& c, unsigned char opcode, const std::string& payload) {
    std::lock_guard<std::mutex> lk(c->sendMu);
    if (!c->open.load() || c->sock == INVALID_SOCKET) return;
    std::string header;
    header.push_back(static_cast<char>(0x80 | opcode));
    size_t n = payload.size();
    if (n < 126) {
      header.push_back(static_cast<char>(n));
    } else if (n <= 0xFFFF) {
      header.push_back(static_cast<char>(126));
      header.push_back(static_cast<char>((n >> 8) & 0xFF));
      header.push_back(static_cast<char>(n & 0xFF));
    } else {
      header.push_back(static_cast<char>(127));
      for (int i = 7; i >= 0; --i) header.push_back(static_cast<char>((static_cast<uint64_t>(n) >> (i * 8)) & 0xFF));
    }
    std::string frame = header + payload;
    if (!SendAll(c->sock, frame.data(), frame.size())) c->open.store(false);
  }

  void JoinAll() {
    std::vector<std::shared_ptr<WsClient>> all;
    {
      std::lock_guard<std::mutex> lk(clientsMu_);
      all.swap(clients_);
    }
    for (auto& c : all) {
      c->open.store(false);
      {
        std::lock_guard<std::mutex> slk(c->sendMu);
        if (c->sock != INVALID_SOCKET) {
          shutdown(c->sock, SD_BOTH);
          closesocket(c->sock);
          c->sock = INVALID_SOCKET;
        }
      }
      if (c->thread.joinable()) c->thread.join();
    }
  }

  void ReapClients() {
    std::vector<std::shared_ptr<WsClient>> dead;
    {
      std::lock_guard<std::mutex> lk(clientsMu_);
      for (auto it = clients_.begin(); it != clients_.end();) {
        if ((*it)->finished.load()) {
          dead.push_back(*it);
          it = clients_.erase(it);
        } else {
          ++it;
        }
      }
    }
    for (auto& c : dead)
      if (c->thread.joinable()) c->thread.join();
  }

  void AcceptLoop() {
    while (running_.load()) {
      fd_set rfds;
      FD_ZERO(&rfds);
      FD_SET(listenSock_, &rfds);
      timeval tv;
      tv.tv_sec = 0;
      tv.tv_usec = 200000;
      int ready = select(0, &rfds, nullptr, nullptr, &tv);
      if (ready > 0 && FD_ISSET(listenSock_, &rfds)) {
        SOCKET s = accept(listenSock_, nullptr, nullptr);
        if (s != INVALID_SOCKET) {
          auto client = std::make_shared<WsClient>();
          client->sock = s;
          {
            std::lock_guard<std::mutex> lk(clientsMu_);
            clients_.push_back(client);
          }
          client->thread = std::thread([this, client] {
            ClientLoop(client);
            client->open.store(false);
            {
              std::lock_guard<std::mutex> slk(client->sendMu);
              if (client->sock != INVALID_SOCKET) {
                closesocket(client->sock);
                client->sock = INVALID_SOCKET;
              }
            }
            client->finished.store(true);
          });
        }
      }
      if (ready < 0) Sleep(10);
      ReapClients();
    }
  }

  bool Handshake(const std::shared_ptr<WsClient>& c, std::string& leftover) {
    std::string request;
    char buf[4096];
    uint64_t deadline = GetTickCount64() + 5000;
    while (request.find("\r\n\r\n") == std::string::npos) {
      if (!running_.load() || !c->open.load() || GetTickCount64() > deadline) return false;
      fd_set rfds;
      FD_ZERO(&rfds);
      FD_SET(c->sock, &rfds);
      timeval tv{0, 200000};
      int ready = select(0, &rfds, nullptr, nullptr, &tv);
      if (ready <= 0) continue;
      int n = recv(c->sock, buf, sizeof(buf), 0);
      if (n <= 0) return false;
      request.append(buf, n);
      if (request.size() > 65536) return false;
    }
    size_t headEnd = request.find("\r\n\r\n");
    leftover = request.substr(headEnd + 4);
    std::string head = request.substr(0, headEnd);
    std::string key;
    size_t lineStart = 0;
    while (lineStart < head.size()) {
      size_t lineEnd = head.find("\r\n", lineStart);
      if (lineEnd == std::string::npos) lineEnd = head.size();
      std::string line = head.substr(lineStart, lineEnd - lineStart);
      size_t colon = line.find(':');
      if (colon != std::string::npos) {
        std::string name = ToLower(Trim(line.substr(0, colon)));
        if (name == "sec-websocket-key") key = Trim(line.substr(colon + 1));
      }
      lineStart = lineEnd + 2;
    }
    if (key.empty()) return false;
    std::string combined = key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    unsigned char digest[20];
    Sha1(reinterpret_cast<const unsigned char*>(combined.data()), combined.size(), digest);
    std::string acceptKey = Base64(digest, 20);
    std::string response = "HTTP/1.1 101 Switching Protocols\r\n"
                           "Upgrade: websocket\r\n"
                           "Connection: Upgrade\r\n"
                           "Sec-WebSocket-Accept: " + acceptKey + "\r\n\r\n";
    return SendAll(c->sock, response.data(), response.size());
  }

  static bool ParseFrame(const std::string& buf, size_t& consumed, unsigned char& opcode, bool& fin,
                         std::string& payload) {
    if (buf.size() < 2) return false;
    unsigned char b0 = static_cast<unsigned char>(buf[0]);
    unsigned char b1 = static_cast<unsigned char>(buf[1]);
    fin = (b0 & 0x80) != 0;
    opcode = b0 & 0x0F;
    bool masked = (b1 & 0x80) != 0;
    uint64_t len = b1 & 0x7F;
    size_t pos = 2;
    if (len == 126) {
      if (buf.size() < 4) return false;
      len = (static_cast<uint64_t>(static_cast<unsigned char>(buf[2])) << 8) |
            static_cast<unsigned char>(buf[3]);
      pos = 4;
    } else if (len == 127) {
      if (buf.size() < 10) return false;
      len = 0;
      for (int i = 0; i < 8; ++i)
        len = (len << 8) | static_cast<unsigned char>(buf[2 + i]);
      pos = 10;
    }
    if (len > 8 * 1024 * 1024) {
      consumed = buf.size();
      opcode = 8;
      payload.clear();
      return true;
    }
    size_t maskPos = pos;
    if (masked) pos += 4;
    if (buf.size() < pos + len) return false;
    payload.assign(buf.data() + pos, static_cast<size_t>(len));
    if (masked) {
      const unsigned char* mask = reinterpret_cast<const unsigned char*>(buf.data() + maskPos);
      for (size_t i = 0; i < payload.size(); ++i) payload[i] = static_cast<char>(payload[i] ^ mask[i % 4]);
    }
    consumed = pos + static_cast<size_t>(len);
    return true;
  }

  void ClientLoop(const std::shared_ptr<WsClient>& c) {
    std::string buffer;
    if (!Handshake(c, buffer)) return;
    if (helloProvider_) {
      std::string hello = helloProvider_();
      if (!hello.empty()) SendFrame(c, 0x1, hello);
    }
    auto sender = [this, c](const std::string& text) { SendFrame(c, 0x1, text); };
    std::string fragments;
    char tmp[8192];
    while (running_.load() && c->open.load()) {
      fd_set rfds;
      FD_ZERO(&rfds);
      FD_SET(c->sock, &rfds);
      timeval tv{0, 200000};
      int ready = select(0, &rfds, nullptr, nullptr, &tv);
      if (ready < 0) break;
      if (ready > 0 && FD_ISSET(c->sock, &rfds)) {
        int n = recv(c->sock, tmp, sizeof(tmp), 0);
        if (n <= 0) break;
        buffer.append(tmp, n);
        if (buffer.size() > 10 * 1024 * 1024) break;
      }
      for (;;) {
        size_t consumed = 0;
        unsigned char opcode = 0;
        bool fin = false;
        std::string payload;
        if (!ParseFrame(buffer, consumed, opcode, fin, payload)) break;
        buffer.erase(0, consumed);
        if (opcode == 0x8) {
          SendFrame(c, 0x8, "");
          c->open.store(false);
          return;
        } else if (opcode == 0x9) {
          SendFrame(c, 0xA, payload);
        } else if (opcode == 0xA) {
          // pong
        } else if (opcode == 0x1 || opcode == 0x0) {
          fragments += payload;
          if (fragments.size() > 8 * 1024 * 1024) {
            fragments.clear();
            continue;
          }
          if (fin) {
            std::string message = std::move(fragments);
            fragments.clear();
            if (messageHandler_) {
              try {
                messageHandler_(sender, message);
              } catch (...) {
              }
            }
          }
        }
      }
    }
  }
};

WsServer g_ws;

// ============================================================================
// Runtime state
// ============================================================================
struct HookEntry {
  std::string id;
  std::string script;
  std::string target;
  void* detour = nullptr;
  void** original = nullptr;
  void* address = nullptr;
  bool installed = false;
  bool enabled = false;
  std::atomic<uint64_t> hits{0};
  std::string error;
};

struct ActionEntry {
  std::string id;
  std::string script;
  std::string label;
  tp::ActionHandler handler;
};

std::mutex& HookMutex() {
  static std::mutex* m = new std::mutex();
  return *m;
}
std::vector<std::shared_ptr<HookEntry>>& Hooks() {
  static auto* v = new std::vector<std::shared_ptr<HookEntry>>();
  return *v;
}
std::vector<std::shared_ptr<ActionEntry>>& Actions() {
  static auto* v = new std::vector<std::shared_ptr<ActionEntry>>();
  return *v;
}

std::mutex g_eventMu;
std::deque<tp::Json> g_eventRing;
uint64_t g_eventSeq = 0;
constexpr size_t kMaxEvents = 512;

std::mutex g_lifeMu;
std::condition_variable g_lifeCv;
int g_lifeState = 0; // 0 idle, 1 starting, 2 running, 3 failed
std::string g_lifeError;
std::atomic<uint16_t> g_activePort{0};
std::atomic<bool> g_hooksDisabled{false};
bool g_mhInitialized = false;
std::mutex g_wsLifeMu;
std::atomic<bool> g_retryRunning{false};
std::thread g_retryThread;

uint16_t DefaultPort() {
  char buf[32];
  DWORD n = GetEnvironmentVariableA("TRACEPI_WS_PORT", buf, sizeof(buf));
  if (n > 0 && n < sizeof(buf)) {
    long v = std::strtol(buf, nullptr, 10);
    if (v > 0 && v <= 65535) return static_cast<uint16_t>(v);
  }
  return TRACEPI_DEFAULT_PORT;
}

std::string MainModuleFileName() {
  char buf[MAX_PATH];
  DWORD n = GetModuleFileNameA(nullptr, buf, MAX_PATH);
  if (n == 0) return std::string();
  std::string full(buf, n);
  size_t slash = full.find_last_of("\\/");
  return slash == std::string::npos ? full : full.substr(slash + 1);
}

bool ResolveTarget(const std::string& target, void** out, std::string& error) {
  size_t bang = target.find('!');
  if (bang == std::string::npos) {
    error = "目标格式应为 模块!导出名 / 模块!0xRVA / 模块!#序号：" + target;
    return false;
  }
  std::string module = Trim(target.substr(0, bang));
  std::string symbol = Trim(target.substr(bang + 1));
  if (module.empty() || symbol.empty()) {
    error = "目标格式无效：" + target;
    return false;
  }
  HMODULE h = GetModuleHandleA(module.c_str());
  if (!h) {
    std::string mainName = ToLower(MainModuleFileName());
    if (mainName == ToLower(module)) h = GetModuleHandleA(nullptr);
  }
  if (!h) {
    error = "模块尚未加载：" + module;
    return false;
  }
  void* addr = nullptr;
  if (symbol[0] == '#') {
    int ordinal = std::atoi(symbol.c_str() + 1);
    FARPROC p = GetProcAddress(h, MAKEINTRESOURCEA(ordinal));
    if (!p) {
      error = "无法解析序号导出：" + target;
      return false;
    }
    addr = reinterpret_cast<void*>(p);
  } else if (symbol.size() > 2 && symbol[0] == '0' && (symbol[1] == 'x' || symbol[1] == 'X')) {
    char* end = nullptr;
    unsigned long long rva = std::strtoull(symbol.c_str() + 2, &end, 16);
    if (!end || *end != '\0') {
      error = "RVA 格式无效：" + target;
      return false;
    }
    addr = reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(h) + static_cast<uintptr_t>(rva));
  } else {
    FARPROC p = GetProcAddress(h, symbol.c_str());
    if (!p) {
      error = "无法解析导出符号：" + target;
      return false;
    }
    addr = reinterpret_cast<void*>(p);
  }
  *out = addr;
  return true;
}

bool InstallHookLocked(HookEntry& hook) {
  if (hook.installed) return true;
  void* addr = nullptr;
  std::string error;
  if (!ResolveTarget(hook.target, &addr, error)) {
    hook.error = error;
    return false;
  }
  MH_STATUS st = MH_CreateHook(addr, hook.detour, hook.original);
  if (st != MH_OK) {
    hook.error = std::string("MinHook 创建失败：") + MH_StatusToString(st);
    return false;
  }
  hook.address = addr;
  hook.installed = true;
  hook.error.clear();
  if (!g_hooksDisabled.load()) {
    MH_STATUS en = MH_EnableHook(addr);
    if (en != MH_OK && en != MH_ERROR_ENABLED) {
      hook.error = std::string("MinHook 启用失败：") + MH_StatusToString(en);
      return true; // 已创建，保留 installed，允许稍后重试 enable
    }
    hook.enabled = true;
  }
  return true;
}

void RetryPendingHooks() {
  while (g_retryRunning.load()) {
    Sleep(300);
    if (!g_retryRunning.load()) break;
    std::lock_guard<std::mutex> lk(HookMutex());
    if (!g_mhInitialized) continue;
    for (auto& h : Hooks()) {
      if (!h->installed) InstallHookLocked(*h);
    }
  }
}

void BroadcastEventJson(const std::string& line) {
  g_ws.Broadcast(line);
}

tp::Json BuildEvent(const std::string& hookId, const std::string& script, const std::string& phase,
                    const tp::Json& data) {
  tp::Json ev = tp::Json::object();
  ev.set("type", "event");
  ev.set("seq", static_cast<double>(g_eventSeq));
  ev.set("time", static_cast<double>(NowUnixMs()));
  ev.set("pid", static_cast<double>(GetCurrentProcessId()));
  ev.set("tid", static_cast<double>(GetCurrentThreadId()));
  ev.set("hook", hookId);
  ev.set("script", script);
  ev.set("phase", phase);
  ev.set("data", data);
  return ev;
}

tp::Json BuildStatusLocked() {
  tp::Json j = tp::Json::object();
  j.set("dll", "TracePiHooks");
  j.set("version", "1.0");
  j.set("pid", static_cast<double>(GetCurrentProcessId()));
  j.set("arch", std::string(sizeof(void*) == 8 ? "x64" : "x86"));
  j.set("port", static_cast<double>(g_activePort.load()));
  tp::Json hooks = tp::Json::array();
  {
    std::lock_guard<std::mutex> lk(HookMutex());
    for (const auto& h : Hooks()) {
      tp::Json o = tp::Json::object();
      o.set("id", h->id);
      o.set("script", h->script);
      o.set("target", h->target);
      o.set("installed", h->installed);
      o.set("enabled", h->enabled);
      o.set("hits", static_cast<double>(h->hits.load()));
      if (!h->error.empty()) o.set("error", h->error);
      hooks.push(o);
    }
  }
  j.set("hooks", hooks);
  tp::Json actions = tp::Json::array();
  {
    std::lock_guard<std::mutex> lk(HookMutex());
    for (const auto& a : Actions()) {
      tp::Json o = tp::Json::object();
      o.set("id", a->id);
      o.set("script", a->script);
      o.set("label", a->label);
      actions.push(o);
    }
  }
  j.set("actions", actions);
  {
    std::lock_guard<std::mutex> lk(g_eventMu);
    tp::Json ev = tp::Json::object();
    ev.set("lastSeq", static_cast<double>(g_eventSeq));
    ev.set("buffered", static_cast<double>(g_eventRing.size()));
    j.set("events", ev);
  }
  return j;
}

int DoStart() {
  std::string error;
  uint16_t port = DefaultPort();
  if (!g_ws.Start(port, error)) {
    g_lifeError = error;
    return -1;
  }
  {
    std::lock_guard<std::mutex> lk(HookMutex());
    const char* disabled = std::getenv("TRACEPI_HOOKS_DISABLED");
    g_hooksDisabled.store(disabled && std::strcmp(disabled, "1") == 0);
    MH_STATUS st = MH_Initialize();
    if (st != MH_OK && st != MH_ERROR_ALREADY_INITIALIZED) {
      g_lifeError = std::string("MinHook 初始化失败：") + MH_StatusToString(st);
      g_ws.Stop();
      return -1;
    }
    g_mhInitialized = true;
    for (auto& h : Hooks()) InstallHookLocked(*h);
  }
  g_activePort.store(g_ws.Port());
  g_retryRunning.store(true);
  g_retryThread = std::thread(RetryPendingHooks);
  return 0;
}

int EnsureStarted() {
  std::unique_lock<std::mutex> lk(g_lifeMu);
  for (;;) {
    if (g_lifeState == 2) return 0;
    if (g_lifeState == 3) return -1;
    if (g_lifeState == 1) {
      g_lifeCv.wait(lk);
      continue;
    }
    g_lifeState = 1;
    break;
  }
  lk.unlock();
  int rc = DoStart();
  lk.lock();
  g_lifeState = rc == 0 ? 2 : 3;
  g_lifeCv.notify_all();
  return rc;
}

void StopInternal() {
  g_retryRunning.store(false);
  if (g_retryThread.joinable()) g_retryThread.join();
  {
    std::lock_guard<std::mutex> lk(g_wsLifeMu);
    g_ws.Stop();
  }
  {
    std::lock_guard<std::mutex> lk(HookMutex());
    if (g_mhInitialized) {
      MH_DisableHook(MH_ALL_HOOKS);
      for (auto& h : Hooks()) {
        h->enabled = false;
        h->installed = false;
        h->address = nullptr;
        h->error.clear();
      }
      MH_Uninitialize();
      g_mhInitialized = false;
    }
  }
  g_activePort.store(0);
}

// ============================================================================
// WebSocket command dispatch
// ============================================================================
void SendReply(const WsServer::Sender& sender, const tp::Json* requestId, bool ok, const tp::Json& value) {
  tp::Json reply = tp::Json::object();
  reply.set("type", "reply");
  if (requestId) reply.set("id", *requestId);
  reply.set("ok", ok);
  if (ok) reply.set("result", value);
  else reply.set("error", value);
  sender(reply.dump());
}

void HandleCommand(const WsServer::Sender& sender, const std::string& text) {
  bool parsed = false;
  tp::Json req = tp::Json::parse(text, &parsed);
  const tp::Json* requestId = parsed ? req.get("id") : nullptr;
  if (!parsed || !req.isObject()) {
    SendReply(sender, nullptr, false, tp::Json(std::string("JSON 格式无效")));
    return;
  }
  const tp::Json* cmdVal = req.get("cmd");
  std::string cmd = cmdVal && cmdVal->isString() ? cmdVal->asString() : std::string();
  try {
    if (cmd == "ping") {
      SendReply(sender, requestId, true, tp::obj({{"pong", true}}));
      return;
    }
    if (cmd == "list" || cmd == "status") {
      SendReply(sender, requestId, true, BuildStatusLocked());
      return;
    }
    if (cmd == "enable" || cmd == "disable") {
      const tp::Json* hookVal = req.get("hook");
      if (!hookVal) hookVal = req.get("name");
      std::string key = hookVal && hookVal->isString() ? hookVal->asString() : std::string();
      if (key.empty()) throw std::runtime_error("需要 hook 参数（钩子 id 或脚本 id）");
      bool enable = cmd == "enable";
      std::vector<std::shared_ptr<HookEntry>> matches;
      std::lock_guard<std::mutex> lk(HookMutex());
      for (auto& h : Hooks())
        if (h->id == key) matches.push_back(h);
      if (matches.empty())
        for (auto& h : Hooks())
          if (h->script == key) matches.push_back(h);
      if (matches.empty()) throw std::runtime_error("未找到钩子：" + key);
      tp::Json changed = tp::Json::array();
      tp::Json states = tp::Json::array();
      for (auto& h : matches) {
        if (!h->installed) InstallHookLocked(*h);
        if (h->installed) {
          bool before = h->enabled;
          if (enable) {
            if (!h->enabled) {
              MH_STATUS st = MH_EnableHook(h->address);
              if (st == MH_OK || st == MH_ERROR_ENABLED) h->enabled = true;
              else h->error = std::string("MinHook 启用失败：") + MH_StatusToString(st);
            }
          } else {
            if (h->enabled) {
              MH_STATUS st = MH_DisableHook(h->address);
              if (st == MH_OK || st == MH_ERROR_DISABLED) h->enabled = false;
              else h->error = std::string("MinHook 禁用失败：") + MH_StatusToString(st);
            }
          }
          if (before != h->enabled) changed.push(tp::Json(h->id));
        }
        tp::Json o = tp::Json::object();
        o.set("id", h->id);
        o.set("installed", h->installed);
        o.set("enabled", h->enabled);
        if (!h->error.empty()) o.set("error", h->error);
        states.push(o);
      }
      tp::Json result = tp::Json::object();
      result.set("changed", changed);
      result.set("hooks", states);
      SendReply(sender, requestId, true, result);
      return;
    }
    if (cmd == "action" || cmd == "invoke" || cmd == "call") {
      const tp::Json* nameVal = req.get("action");
      if (!nameVal) nameVal = req.get("name");
      std::string name = nameVal && nameVal->isString() ? nameVal->asString() : std::string();
      if (name.empty()) throw std::runtime_error("需要 action 参数");
      std::shared_ptr<ActionEntry> action;
      {
        std::lock_guard<std::mutex> lk(HookMutex());
        for (auto& a : Actions())
          if (a->id == name) {
            action = a;
            break;
          }
      }
      if (!action) throw std::runtime_error("未找到动作：" + name);
      tp::Json args = tp::Json::object();
      if (const tp::Json* a = req.get("args")) args = *a;
      tp::Json result;
      try {
        result = action->handler(args);
      } catch (const std::exception& e) {
        throw std::runtime_error(std::string("动作执行异常：") + e.what());
      } catch (...) {
        throw std::runtime_error("动作执行异常");
      }
      SendReply(sender, requestId, true, result);
      return;
    }
    if (cmd == "events") {
      long long since = 0;
      if (const tp::Json* s = req.get("since")) since = s->asInt(0);
      long long limit = 100;
      if (const tp::Json* l = req.get("limit")) limit = l->asInt(100);
      if (limit < 1) limit = 1;
      if (limit > kMaxEvents) limit = static_cast<long long>(kMaxEvents);
      tp::Json events = tp::Json::array();
      uint64_t lastSeq = 0;
      {
        std::lock_guard<std::mutex> lk(g_eventMu);
        lastSeq = g_eventSeq;
        std::deque<tp::Json> selected;
        for (const auto& ev : g_eventRing) {
          const tp::Json* seq = ev.get("seq");
          if (seq && seq->asInt(0) > since) selected.push_back(ev);
        }
        while (selected.size() > static_cast<size_t>(limit)) selected.pop_front();
        for (const auto& ev : selected) events.push(ev);
      }
      tp::Json result = tp::Json::object();
      result.set("events", events);
      result.set("lastSeq", static_cast<double>(lastSeq));
      SendReply(sender, requestId, true, result);
      return;
    }
    throw std::runtime_error("未知命令：" + cmd);
  } catch (const std::exception& e) {
    SendReply(sender, requestId, false, tp::Json(std::string(e.what())));
  } catch (...) {
    SendReply(sender, requestId, false, tp::Json(std::string("命令执行失败")));
  }
}

std::string BuildHello() {
  tp::Json j = BuildStatusLocked();
  j.set("type", "hello");
  return j.dump();
}

DWORD WINAPI AutoStartThread(LPVOID) {
  Sleep(30);
  EnsureStarted();
  return 0;
}

} // namespace

// ============================================================================
// Public API (tp:: registration and events)
// ============================================================================
namespace tp {

void RegisterHook(const char* id, const char* script, const char* target, void* detour, void** original) {
  if (!id || !*id || !target || !*target) return;
  auto entry = std::make_shared<HookEntry>();
  entry->id = id;
  entry->script = script ? script : "";
  entry->target = target;
  entry->detour = detour;
  entry->original = original;
  std::lock_guard<std::mutex> lk(HookMutex());
  for (const auto& existing : Hooks()) {
    if (existing->id == entry->id) return; // 重复注册忽略
  }
  Hooks().push_back(entry);
}

void RegisterAction(const char* id, const char* script, const char* label, ActionHandler handler) {
  if (!id || !*id || !handler) return;
  auto entry = std::make_shared<ActionEntry>();
  entry->id = id;
  entry->script = script ? script : "";
  entry->label = label ? label : "";
  entry->handler = std::move(handler);
  std::lock_guard<std::mutex> lk(HookMutex());
  for (const auto& existing : Actions()) {
    if (existing->id == entry->id) return;
  }
  Actions().push_back(entry);
}

void HookEvent(const std::string& hookId, const std::string& script, const char* phase, const Json& data) {
  {
    std::lock_guard<std::mutex> lk(HookMutex());
    for (const auto& h : Hooks()) {
      if (h->id == hookId) {
        h->hits.fetch_add(1, std::memory_order_relaxed);
        break;
      }
    }
  }
  Json ev;
  {
    std::lock_guard<std::mutex> lk(g_eventMu);
    ++g_eventSeq;
    ev = BuildEvent(hookId, script, phase ? phase : "event", data);
    g_eventRing.push_back(ev);
    while (g_eventRing.size() > kMaxEvents) g_eventRing.pop_front();
  }
  BroadcastEventJson(ev.dump());
}

void EmitEvent(const std::string& script, const Json& data) {
  Json ev;
  {
    std::lock_guard<std::mutex> lk(g_eventMu);
    ++g_eventSeq;
    ev = BuildEvent("", script, "message", data);
    g_eventRing.push_back(ev);
    while (g_eventRing.size() > kMaxEvents) g_eventRing.pop_front();
  }
  BroadcastEventJson(ev.dump());
}

} // namespace tp

// ============================================================================
// Exports and DllMain
// ============================================================================
extern "C" __declspec(dllexport) int TracePiStart(unsigned short port) {
  int rc = EnsureStarted();
  if (rc != 0) return -1;
  if (port != 0 && g_ws.Port() != port) {
    std::lock_guard<std::mutex> lk(g_wsLifeMu);
    std::string error;
    if (!g_ws.Restart(port, error)) {
      std::lock_guard<std::mutex> el(g_lifeMu);
      g_lifeError = error;
      return -2;
    }
    g_activePort.store(g_ws.Port());
  }
  return 0;
}

extern "C" __declspec(dllexport) int TracePiStop() {
  bool wasStarting = false;
  {
    std::lock_guard<std::mutex> lk(g_lifeMu);
    if (g_lifeState == 1) wasStarting = true;
    if (g_lifeState == 0) return 0;
  }
  if (wasStarting) {
    std::unique_lock<std::mutex> lk(g_lifeMu);
    g_lifeCv.wait(lk, [] { return g_lifeState != 1; });
  }
  StopInternal();
  {
    std::lock_guard<std::mutex> lk(g_lifeMu);
    g_lifeState = 0;
    g_lifeError.clear();
    g_lifeCv.notify_all();
  }
  return 0;
}

extern "C" __declspec(dllexport) unsigned short TracePiPort() {
  return g_activePort.load();
}

extern "C" __declspec(dllexport) const char* TracePiStatusJson() {
  static thread_local std::string buffer;
  buffer = BuildStatusLocked().dump();
  return buffer.c_str();
}

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved) {
  if (reason == DLL_PROCESS_ATTACH) {
    DisableThreadLibraryCalls(instance);
    // 初始化 WebSocket 处理器需要访问本文件的静态对象；把回调设置放到 EnsureStarted 之前。
    g_ws.SetMessageHandler(HandleCommand);
    g_ws.SetHelloProvider(BuildHello);
    HANDLE thread = CreateThread(nullptr, 0, AutoStartThread, nullptr, 0, nullptr);
    if (thread) CloseHandle(thread);
  } else if (reason == DLL_PROCESS_DETACH && reserved == nullptr) {
    TracePiStop();
  }
  return TRUE;
}
