#include "logger.hpp"
#include "format_utils.hpp"

#include <windows.h>

#include <fstream>

namespace limpeza {

std::wstring LocalLogger::default_logs_directory() {
    std::wstring local_app = get_local_app_data_dir();
    if (!local_app.empty()) {
        return local_app + L"\\LimpezaSegura\\logs";
    }
    return L".\\logs";
}

namespace {

bool ensure_directory_recursive(const std::wstring& dir) {
    if (dir.empty()) return false;
    DWORD attrs = GetFileAttributesW(dir.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        return true;
    }
    size_t pos = dir.find_last_of(L'\\');
    if (pos != std::wstring::npos && pos > 2) {
        ensure_directory_recursive(dir.substr(0, pos));
    }
    return CreateDirectoryW(dir.c_str(), nullptr) != 0 || GetLastError() == ERROR_ALREADY_EXISTS;
}

} // namespace

bool LocalLogger::start_session(const std::wstring& custom_logs_dir) {
    std::lock_guard<std::mutex> lock(mutex_);
    logs_dir_ = custom_logs_dir.empty() ? default_logs_directory() : custom_logs_dir;
    if (!ensure_directory_recursive(logs_dir_)) {
        return false;
    }

    log_file_path_ = logs_dir_ + L"\\limpeza_" + current_filename_timestamp() + L".log";

    HANDLE h = CreateFileW(
        log_file_path_.c_str(),
        GENERIC_WRITE,
        FILE_SHARE_READ,
        nullptr,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }

    // Write UTF-8 BOM + Header
    const unsigned char bom[3] = {0xEF, 0xBB, 0xBF};
    DWORD written = 0;
    WriteFile(h, bom, 3, &written, nullptr);

    std::string header =
        "# Limpeza Segura - Registro local de auditoria\r\n"
        "# Politica de privacidade: somente metadados (data, categoria, caminho, tamanho, resultado).\r\n"
        "# Nenhum conteudo de documento, senha ou dado pessoal e registrado.\r\n"
        "DataHora | Categoria | Caminho | Tamanho | Resultado\r\n";
    WriteFile(h, header.data(), static_cast<DWORD>(header.size()), &written, nullptr);
    CloseHandle(h);
    return true;
}

std::wstring LocalLogger::sanitize_field(const std::wstring& input) {
    std::wstring out;
    out.reserve(input.size());
    for (wchar_t ch : input) {
        if (ch == L'\r' || ch == L'\n' || ch == L'\t') {
            out.push_back(L' ');
        } else if (ch == L'|') {
            out.push_back(L'/');
        } else {
            out.push_back(ch);
        }
    }
    return out;
}

void LocalLogger::append_line(const std::wstring& line) {
    if (log_file_path_.empty()) return;
    HANDLE h = CreateFileW(
        log_file_path_.c_str(),
        FILE_APPEND_DATA,
        FILE_SHARE_READ,
        nullptr,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) return;

    std::string utf8 = wide_to_utf8(line) + "\r\n";
    DWORD written = 0;
    WriteFile(h, utf8.data(), static_cast<DWORD>(utf8.size()), &written, nullptr);
    CloseHandle(h);
}

void LocalLogger::log_entry(const std::wstring& category,
                            const std::wstring& path,
                            uint64_t size_bytes,
                            const std::wstring& result) {
    std::lock_guard<std::mutex> lock(mutex_);
    std::wstring line = current_timestamp() + L" | " +
                        sanitize_field(category) + L" | " +
                        sanitize_field(path) + L" | " +
                        format_bytes(size_bytes) + L" (" + std::to_wstring(size_bytes) + L" B) | " +
                        sanitize_field(result);
    append_line(line);
}

void LocalLogger::log_event(const std::wstring& category, const std::wstring& message) {
    std::lock_guard<std::mutex> lock(mutex_);
    std::wstring line = current_timestamp() + L" | " +
                        sanitize_field(category) + L" | - | 0 B | " +
                        sanitize_field(message);
    append_line(line);
}

} // namespace limpeza
