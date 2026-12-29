#include "main_window.hpp"

#include <windows.h>
#include <objbase.h>

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR, int cmd_show) {
    HRESULT hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);

    limpeza::MainWindow window;
    int exit_code = 1;
    if (window.create(instance, cmd_show)) {
        exit_code = window.run_message_loop();
    }

    if (SUCCEEDED(hr)) {
        CoUninitialize();
    }
    return exit_code;
}
