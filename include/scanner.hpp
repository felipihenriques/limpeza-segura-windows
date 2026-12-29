#pragma once

#include "app_types.hpp"
#include "path_guard.hpp"

#include <atomic>
#include <functional>
#include <string>
#include <vector>

namespace limpeza {

struct ScanOptions {
    uint64_t protect_recent_hours = 24; // Preserve files modified within last 24h by default
    bool include_recycle_bin = true;
    bool include_explicit_downloads = true;
};

using ProgressCallback = std::function<void(int percent, const std::wstring& status_text)>;

class SafeScanner {
public:
    explicit SafeScanner(const PathGuard& guard);

    // Read-only analysis across all authorized categories. Never modifies or deletes files.
    AnalysisReport analyze(const ScanOptions& options,
                           const std::atomic<bool>& cancel_flag,
                           const ProgressCallback& progress_cb = nullptr) const;

    // Lists individual regular files inside the user's Downloads folder (read-only) for explicit user selection.
    static std::vector<FileEntry> list_downloads_files();

private:
    void scan_directory_safe(const std::wstring& dir,
                             CategoryId category,
                             uint64_t protect_recent_hours,
                             CategorySummary& summary,
                             const std::atomic<bool>& cancel_flag,
                             int depth) const;

    void query_recycle_bin(CategorySummary& summary) const;

    const PathGuard& guard_;
};

} // namespace limpeza
