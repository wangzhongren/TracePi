// TracePi 注入器：以挂起方式启动目标程序，载入 TracePiHooks.dll 后恢复运行。
// 通过 stdin 接收 stop（调用目标进程中的 TracePiStop 停用钩子与 WebSocket）或 quit（直接退出）。
// stdout 每行一个 JSON 事件：injected / stopped / exited / error。
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <tlhelp32.h>
#include <shellapi.h>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

static void Emit(const std::string& line) {
  std::fwrite(line.data(), 1, line.size(), stdout);
  std::fputc('\n', stdout);
  std::fflush(stdout);
}

static std::string JsonEscape(const std::string& text) {
  std::string out;
  out.reserve(text.size() + 16);
  for (unsigned char c : text) {
    switch (c) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default:
        if (c < 0x20) {
          char buf[8];
          std::snprintf(buf, sizeof(buf), "\\u%04x", c);
          out += buf;
        } else {
          out.push_back(static_cast<char>(c));
        }
    }
  }
  return out;
}

static void EmitError(const std::string& error) {
  Emit("{\"event\":\"error\",\"error\":\"" + JsonEscape(error) + "\"}");
}

static std::wstring DirectoryOf(const std::wstring& path) {
  size_t pos = path.find_last_of(L"\\/");
  return pos == std::wstring::npos ? std::wstring(L".") : path.substr(0, pos);
}

static DWORD64 FindRemoteModule(DWORD pid, const wchar_t* moduleName) {
  HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
  if (snap == INVALID_HANDLE_VALUE) return 0;
  MODULEENTRY32W entry{};
  entry.dwSize = sizeof(entry);
  DWORD64 base = 0;
  if (Module32FirstW(snap, &entry)) {
    do {
      if (_wcsicmp(entry.szModule, moduleName) == 0) {
        base = reinterpret_cast<DWORD64>(entry.modBaseAddr);
        break;
      }
    } while (Module32NextW(snap, &entry));
  }
  CloseHandle(snap);
  return base;
}

static bool RvaToOffset(const std::vector<BYTE>& data, DWORD exportRva, DWORD* out) {
  if (data.size() < sizeof(IMAGE_DOS_HEADER)) return false;
  const IMAGE_DOS_HEADER* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(data.data());
  if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
  if (dos->e_lfanew < 0 || static_cast<size_t>(dos->e_lfanew) + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) > data.size()) return false;
  const BYTE* nt = data.data() + dos->e_lfanew;
  if (*reinterpret_cast<const DWORD*>(nt) != IMAGE_NT_SIGNATURE) return false;
  const IMAGE_FILE_HEADER* file = reinterpret_cast<const IMAGE_FILE_HEADER*>(nt + sizeof(DWORD));
  const BYTE* opt = nt + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER);
  if (static_cast<size_t>(opt - data.data()) + file->SizeOfOptionalHeader > data.size()) return false;
  IMAGE_SECTION_HEADER* sections = reinterpret_cast<IMAGE_SECTION_HEADER*>(const_cast<BYTE*>(opt + file->SizeOfOptionalHeader));
  if (reinterpret_cast<const BYTE*>(sections) < data.data() || reinterpret_cast<const BYTE*>(sections + file->NumberOfSections) > data.data() + data.size())
    return false;
  for (WORD i = 0; i < file->NumberOfSections; i++) {
    DWORD va = sections[i].VirtualAddress;
    DWORD span = sections[i].Misc.VirtualSize > sections[i].SizeOfRawData ? sections[i].Misc.VirtualSize : sections[i].SizeOfRawData;
    if (exportRva >= va && exportRva < va + span) {
      DWORD delta = exportRva - va;
      if (delta >= sections[i].SizeOfRawData) return false;
      DWORD off = sections[i].PointerToRawData + delta;
      if (off >= data.size()) return false;
      *out = off;
      return true;
    }
  }
  return false;
}

static DWORD FindExportRva(const std::wstring& path, const char* name) {
  HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
  if (file == INVALID_HANDLE_VALUE) return 0;
  LARGE_INTEGER size{};
  if (!GetFileSizeEx(file, &size) || size.QuadPart <= 0 || size.QuadPart > (1LL << 30)) {
    CloseHandle(file);
    return 0;
  }
  std::vector<BYTE> data(static_cast<size_t>(size.QuadPart));
  DWORD read = 0;
  BOOL ok = ReadFile(file, data.data(), static_cast<DWORD>(data.size()), &read, nullptr);
  CloseHandle(file);
  if (!ok || read != data.size()) return 0;
  if (data.size() < sizeof(IMAGE_DOS_HEADER)) return 0;
  const IMAGE_DOS_HEADER* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(data.data());
  if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0) return 0;
  if (static_cast<size_t>(dos->e_lfanew) + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) > data.size()) return 0;
  const BYTE* nt = data.data() + dos->e_lfanew;
  if (*reinterpret_cast<const DWORD*>(nt) != IMAGE_NT_SIGNATURE) return 0;
  const IMAGE_FILE_HEADER* fileHeader = reinterpret_cast<const IMAGE_FILE_HEADER*>(nt + sizeof(DWORD));
  const BYTE* opt = nt + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER);
  if (static_cast<size_t>(opt - data.data()) + fileHeader->SizeOfOptionalHeader > data.size()) return 0;
  WORD magic = *reinterpret_cast<const WORD*>(opt);
  size_t dirOffset = magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC ? 112 : (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC ? 96 : 0);
  if (!dirOffset || fileHeader->SizeOfOptionalHeader < dirOffset + sizeof(IMAGE_DATA_DIRECTORY)) return 0;
  IMAGE_DATA_DIRECTORY exportDir = *reinterpret_cast<const IMAGE_DATA_DIRECTORY*>(opt + dirOffset);
  if (!exportDir.VirtualAddress || !exportDir.Size) return 0;
  DWORD exportOff = 0;
  if (!RvaToOffset(data, exportDir.VirtualAddress, &exportOff) || exportOff + sizeof(IMAGE_EXPORT_DIRECTORY) > data.size()) return 0;
  const IMAGE_EXPORT_DIRECTORY* dir = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(data.data() + exportOff);
  DWORD namesOff = 0, ordsOff = 0, funcsOff = 0;
  if (!RvaToOffset(data, dir->AddressOfNames, &namesOff) || !RvaToOffset(data, dir->AddressOfNameOrdinals, &ordsOff) ||
      !RvaToOffset(data, dir->AddressOfFunctions, &funcsOff))
    return 0;
  if (static_cast<size_t>(namesOff) + dir->NumberOfNames * sizeof(DWORD) > data.size()) return 0;
  if (static_cast<size_t>(ordsOff) + dir->NumberOfNames * sizeof(WORD) > data.size()) return 0;
  const DWORD* names = reinterpret_cast<const DWORD*>(data.data() + namesOff);
  const WORD* ords = reinterpret_cast<const WORD*>(data.data() + ordsOff);
  for (DWORD i = 0; i < dir->NumberOfNames; i++) {
    DWORD nameOff = 0;
    if (!RvaToOffset(data, names[i], &nameOff)) continue;
    if (nameOff >= data.size()) continue;
    const char* text = reinterpret_cast<const char*>(data.data() + nameOff);
    size_t maxLen = data.size() - nameOff;
    if (std::strncmp(text, name, maxLen) != 0) continue;
    WORD ord = ords[i];
    size_t funcOff = static_cast<size_t>(funcsOff) + static_cast<size_t>(ord) * sizeof(DWORD);
    if (funcOff + sizeof(DWORD) > data.size()) return 0;
    return *reinterpret_cast<const DWORD*>(data.data() + funcOff);
  }
  return 0;
}

static bool RemoteStop(HANDLE process, DWORD64 base, const std::wstring& dllPath, std::string& error) {
  DWORD rva = FindExportRva(dllPath, "TracePiStop");
  if (!rva) {
    error = "无法在 TracePiHooks.dll 中解析 TracePiStop 导出";
    return false;
  }
  uintptr_t remote = static_cast<uintptr_t>(base + rva);
  HANDLE thread = CreateRemoteThread(process, nullptr, 0, reinterpret_cast<LPTHREAD_START_ROUTINE>(remote), nullptr, 0, nullptr);
  if (!thread) {
    error = "创建远程停止线程失败（Win32 错误 " + std::to_string(GetLastError()) + "）";
    return false;
  }
  DWORD wait = WaitForSingleObject(thread, 8000);
  DWORD code = 0;
  if (wait == WAIT_OBJECT_0) GetExitCodeThread(thread, &code);
  CloseHandle(thread);
  if (wait != WAIT_OBJECT_0) {
    error = "等待 TracePiStop 返回超时";
    return false;
  }
  if (code != 0) {
    error = "TracePiStop 返回错误码 " + std::to_string(code);
    return false;
  }
  return true;
}

static bool InjectDll(HANDLE process, const std::wstring& dllPath, std::string& error) {
  SIZE_T bytes = (dllPath.size() + 1) * sizeof(wchar_t);
  void* remote = VirtualAllocEx(process, nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
  if (!remote) {
    error = "无法在目标进程中分配内存（Win32 错误 " + std::to_string(GetLastError()) + "）";
    return false;
  }
  if (!WriteProcessMemory(process, remote, dllPath.c_str(), bytes, nullptr)) {
    error = "写入 DLL 路径失败（Win32 错误 " + std::to_string(GetLastError()) + "）";
    VirtualFreeEx(process, remote, 0, MEM_RELEASE);
    return false;
  }
  HMODULE kernel32 = GetModuleHandleW(L"kernel32.dll");
  FARPROC loadLibrary = kernel32 ? GetProcAddress(kernel32, "LoadLibraryW") : nullptr;
  if (!loadLibrary) {
    error = "无法解析 LoadLibraryW";
    VirtualFreeEx(process, remote, 0, MEM_RELEASE);
    return false;
  }
  HANDLE thread = CreateRemoteThread(process, nullptr, 0, reinterpret_cast<LPTHREAD_START_ROUTINE>(loadLibrary), remote, 0, nullptr);
  if (!thread) {
    error = "创建远程 LoadLibrary 线程失败（Win32 错误 " + std::to_string(GetLastError()) + "）";
    VirtualFreeEx(process, remote, 0, MEM_RELEASE);
    return false;
  }
  DWORD wait = WaitForSingleObject(thread, 15000);
  DWORD code = 0;
  if (wait == WAIT_OBJECT_0) GetExitCodeThread(thread, &code);
  CloseHandle(thread);
  VirtualFreeEx(process, remote, 0, MEM_RELEASE);
  if (wait != WAIT_OBJECT_0) {
    error = "等待远程 LoadLibraryW 返回超时";
    return false;
  }
  if (code == 0) {
    error = "目标进程加载 TracePiHooks.dll 失败（请确认 DLL 与目标架构一致且文件完整）";
    return false;
  }
  return true;
}

int main() {
  int argc = 0;
  LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
  if (!argv || argc < 3) {
    EmitError("用法：TracePiInjector.exe <目标程序> <TracePiHooks.dll> [端口]");
    if (argv) LocalFree(argv);
    return 2;
  }
  std::wstring target = argv[1];
  std::wstring dllPath = argv[2];
  int port = argc >= 4 ? _wtoi(argv[3]) : 0;
  LocalFree(argv);
  if (port > 0 && port <= 65535) {
    wchar_t portText[16];
    _snwprintf(portText, 16, L"%d", port);
    SetEnvironmentVariableW(L"TRACEPI_WS_PORT", portText);
  }
  SetEnvironmentVariableW(L"TRACEPI_HOOKS_DISABLED", nullptr);

  std::wstring commandLine = L"\"" + target + L"\"";
  std::vector<wchar_t> cmd(commandLine.begin(), commandLine.end());
  cmd.push_back(0);
  std::wstring workDir = DirectoryOf(target);
  STARTUPINFOW si{};
  si.cb = sizeof(si);
  PROCESS_INFORMATION pi{};
  if (!CreateProcessW(target.c_str(), cmd.data(), nullptr, nullptr, FALSE, CREATE_SUSPENDED | CREATE_NO_WINDOW, nullptr, workDir.c_str(), &si, &pi)) {
    DWORD err = GetLastError();
    std::string message = "无法启动目标程序（Win32 错误 " + std::to_string(err) + "）";
    if (err == 740) message = "目标程序要求管理员权限（Win32 错误 740）：请以管理员身份运行 TracePi 后重试。";
    else if (err == 2) message = "找不到目标程序文件：" + std::string(target.begin(), target.end());
    EmitError(message);
    return 1;
  }

  std::string error;
  if (!InjectDll(pi.hProcess, dllPath, error)) {
    TerminateProcess(pi.hProcess, 1);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    EmitError(error);
    return 1;
  }
  DWORD64 base = FindRemoteModule(pi.dwProcessId, L"TracePiHooks.dll");
  if (!base) {
    TerminateProcess(pi.hProcess, 1);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    EmitError("DLL 已载入但未在目标进程模块列表中找到 TracePiHooks.dll");
    return 1;
  }
  if (ResumeThread(pi.hThread) == static_cast<DWORD>(-1)) {
    DWORD err = GetLastError();
    TerminateProcess(pi.hProcess, 1);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    EmitError("恢复目标主线程失败（Win32 错误 " + std::to_string(err) + "）");
    return 1;
  }
  CloseHandle(pi.hThread);
  char baseHex[32];
  std::snprintf(baseHex, sizeof(baseHex), "0x%llX", static_cast<unsigned long long>(base));
  Emit("{\"event\":\"injected\",\"pid\":" + std::to_string(pi.dwProcessId) + ",\"base\":\"" + baseHex + "\",\"arch\":\"" +
       (sizeof(void*) == 8 ? "x64" : "x86") + "\"}");

  HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
  std::string pending;
  bool stopping = false;
  for (;;) {
    DWORD wait = WaitForSingleObject(pi.hProcess, 100);
    if (wait == WAIT_OBJECT_0) {
      DWORD exitCode = 0;
      GetExitCodeProcess(pi.hProcess, &exitCode);
      Emit("{\"event\":\"exited\",\"pid\":" + std::to_string(pi.dwProcessId) + ",\"code\":" + std::to_string(exitCode) + "}");
      break;
    }
    DWORD available = 0;
    if (PeekNamedPipe(input, nullptr, 0, nullptr, &available, nullptr)) {
      if (available > 0) {
        char buffer[512];
        DWORD got = 0;
        if (ReadFile(input, buffer, available < sizeof(buffer) ? available : sizeof(buffer), &got, nullptr) && got > 0) {
          pending.append(buffer, got);
          size_t newline;
          while ((newline = pending.find('\n')) != std::string::npos) {
            std::string line = pending.substr(0, newline);
            pending.erase(0, newline + 1);
            while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t')) line.pop_back();
            if (line == "stop") {
              std::string stopError;
              if (RemoteStop(pi.hProcess, base, dllPath, stopError)) {
                Emit("{\"event\":\"stopped\",\"ok\":true}");
              } else {
                Emit("{\"event\":\"stopped\",\"ok\":false,\"error\":\"" + JsonEscape(stopError) + "\"}");
              }
              stopping = true;
              break;
            }
            if (line == "quit") {
              Emit("{\"event\":\"quit\"}");
              stopping = true;
              break;
            }
          }
        }
      }
    } else {
      DWORD err = GetLastError();
      if (err == ERROR_BROKEN_PIPE || err == ERROR_PIPE_NOT_CONNECTED) {
        // 服务端已退出：尽量停用钩子与 WebSocket，避免后台残留。
        std::string ignored;
        RemoteStop(pi.hProcess, base, dllPath, ignored);
        break;
      }
    }
    if (stopping) break;
  }
  CloseHandle(pi.hProcess);
  return 0;
}
