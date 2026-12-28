// Harmless test target. No files, networking, registry writes or windows.
#include <windows.h>
#include <uxtheme.h>
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "uxtheme.lib")

int WINAPI wWinMain(HINSTANCE app, HINSTANCE prev, PWSTR cmd, int show) {
    WCHAR locale[LOCALE_NAME_MAX_LENGTH] = {0};
    GetUserDefaultLocaleName(locale, LOCALE_NAME_MAX_LENGTH);
    GetSystemMetrics(SM_CXSCREEN);
    GetStockObject(DEFAULT_GUI_FONT);
    IsAppThemed();
    Sleep(6000);
    return 0;
}
