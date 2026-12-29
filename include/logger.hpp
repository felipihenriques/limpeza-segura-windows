#pragma once

#include "app_types.hpp"

#include <cstdint>
#include <mutex>
#include <string>

namespace limpeza {

class LocalLogger {
public:
    LocalLogger() = default;

    // Initializes a new UTF-8 (with BOM) log file in logs_dir.
    // Never logs file contents, credentials, or personal document content.
    bool start_session(const std::wstring& custom_logs_dir = L"");

    void log_entry(const std::wstring& category,
                   const std::wstring& path,
                   uint64_t size_bytes,
                   const std::wstring& result);

    void log_event(const std::wstring& category, const std::wstring& message);

    const std::wstring& log_file_path() const { return log_file_path_; }
    const std::wstring& logs_directory() const { return logs_dir_; }

    static std::wstring default_logs_directory();

private:
    static std::wstring sanitize_field(const std::wstring& input);
    void append_line(const std::wstring& line);

    std::mutex mutex_;
    std::wstring logs_dir_;
    std::wstring log_file_path_;
};

} // namespace limpeza
