// Test harness: loads a packaged TracePiHooks.dll, starts its WebSocket server and keeps the
// process alive until "quit" is written to stdin so the test can exercise the wire protocol.
#include <windows.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>

int main(int argc, char** argv) {
  if (argc < 3) return 2;
  SetEnvironmentVariableA("TRACEPI_HOOKS_DISABLED", nullptr);
  SetEnvironmentVariableA("TRACEPI_WS_PORT", argv[2]);
  HMODULE mod = LoadLibraryA(argv[1]);
  if (!mod) {
    std::printf("load failed %lu\n", static_cast<unsigned long>(GetLastError()));
    std::fflush(stdout);
    return 3;
  }
  typedef int (*StartFn)(unsigned short);
  typedef int (*StopFn)();
  StartFn start = reinterpret_cast<StartFn>(GetProcAddress(mod, "TracePiStart"));
  StopFn stop = reinterpret_cast<StopFn>(GetProcAddress(mod, "TracePiStop"));
  if (!start || !stop) {
    std::printf("missing exports\n");
    std::fflush(stdout);
    return 4;
  }
  int rc = start(static_cast<unsigned short>(std::atoi(argv[2])));
  std::printf("loaded %d\n", rc);
  std::fflush(stdout);
  char buf[64];
  while (std::fgets(buf, sizeof(buf), stdin)) {
    if (std::strncmp(buf, "quit", 4) == 0) break;
  }
  stop();
  std::printf("stopped\n");
  std::fflush(stdout);
  return 0;
}
