// Injection test target: stays alive and calls Sleep in a loop so packaged hooks can be observed.
#include <windows.h>

int main() {
  for (int i = 0; i < 1200; i++) Sleep(50);
  return 0;
}
