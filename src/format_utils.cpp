#include "format_utils.hpp"

#include <windows.h>
#include <shlobj.h>

#include <algorithm>
#include <cstdio>
#include <cwctype>
#include <iomanip>
#include <sstream>
#include <vector>

namespace limpeza {

std::wstring format_bytes(uint64_t bytes) {
    constexpr double kKB = 1024.0;
    constexpr double kMB = kKB * 1024.0;
    constexpr double kGB = kMB * 1024.0;
    constexpr double kTB = kGB * 1024.0;

    wchar_t buf[64]{};
    if (bytes >= static_cast<uint64_t>(kTB)) {
        std::swprintf(buf, 64, L"%.2f TB", static_cast<double>(bytes) / kTB);
    } else if (bytes >= static_cast<uint64_t>(kGB)) {
        std::swprintf(buf, 64, L"%.2f GB", static_cast<double>(bytes) / kGB);
    } else if (bytes >= static_cast<uint64_t>(kMB)) {
        std::swprintf(buf, 64, L"%.2f MB", static_cast<double>(bytes) / kMB);
    } else if (bytes >= static_cast<uint64_t>(kKB)) {
        std::swprintf(buf, 64, L"%.1f KB", static_cast<double>(bytes) / kKB);
    } else {
        std::swprintf(buf, 64, L"%llu B", static_cast<unsigned long long>(bytes));
    }
    return buf;
}

std::wstring current_timestamp() {
    SYSTEMTIME st{};
    GetLocalTime(&st);
    wchar_t buf[32]{};
    std::swprintf(buf, 32, L"%04u-%02u-%02u %02u:%02u:%02u",
                  st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return buf;
}

std::wstring current_filename_timestamp() {
    SYSTEMTIME st{};
    GetLocalTime(&st);
    wchar_t buf[32]{};
    std::swprintf(buf, 32, L"%04u%02u%02u_%02u%02u%02u",
                  st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return buf;
}

std::string wide_to_utf8(const std::wstring& w) {
    if (w.empty()) return {};
    int needed = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), needed, nullptr, nullptr);
    return out;
}

std::wstring utf8_to_wide(const std::string& s) {
    if (s.empty()) return {};
    int needed = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (needed <= 0) return {};
    std::wstring out(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), needed);
    return out;
}

std::wstring to_lower_ascii_and_unicode(const std::wstring& input) {
    if (input.empty()) return {};
    std::wstring out = input;
    CharLowerBuffW(out.data(), static_cast<DWORD>(out.size()));
    return out;
}

bool is_process_elevated() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        return false;
    }
    TOKEN_ELEVATION elevation{};
    DWORD size = sizeof(elevation);
    bool elevated = false;
    if (GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &size)) {
        elevated = (elevation.TokenIsElevated != 0);
    }
    CloseHandle(token);
    return elevated;
}

std::wstring get_known_env_dir(const wchar_t* env_name) {
    DWORD needed = GetEnvironmentVariableW(env_name, nullptr, 0);
    if (needed == 0) return {};
    std::wstring buf(needed, L'\0');
    DWORD written = GetEnvironmentVariableW(env_name, buf.data(), needed);
    if (written == 0) return {};
    buf.resize(written);
    return buf;
}

std::wstring get_windows_dir() {
    wchar_t buf[MAX_PATH]{};
    UINT len = GetWindowsDirectoryW(buf, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) return L"C:\\Windows";
    return std::wstring(buf, len);
}

std::wstring get_user_downloads_dir() {
    PWSTR path = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_Downloads, 0, nullptr, &path)) && path != nullptr) {
        std::wstring result(path);
        CoTaskMemFree(path);
        return result;
    }
    std::wstring profile = get_known_env_dir(L"USERPROFILE");
    if (!profile.empty()) return profile + L"\\Downloads";
    return {};
}

std::wstring get_local_app_data_dir() {
    PWSTR path = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &path)) && path != nullptr) {
        std::wstring result(path);
        CoTaskMemFree(path);
        return result;
    }
    return get_known_env_dir(L"LOCALAPPDATA");
}

std::wstring get_executable_path() {
    std::wstring buf(32768, L'\0');
    DWORD len = GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
    buf.resize(len);
    return buf;
}

} // namespace limpeza
