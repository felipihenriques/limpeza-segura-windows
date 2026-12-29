#pragma once

#include "app_types.hpp"
#include "logger.hpp"
#include "path_guard.hpp"
#include "scanner.hpp"

#include <atomic>
#include <set>
#include <string>
#include <vector>

namespace limpeza {

struct CleanOptions {
    bool simulation_mode = true;                  // Safe default: simulation until user turns it off
    bool allow_empty_recycle_bin_confirmed = false; // Must be explicitly confirmed by user
    bool allow_permanent_fallback_confirmed = false; // Only when user explicitly confirms items that cannot use Recycle Bin
    bool block_due_to_active_threat = false;      // Halts cleaning if ransomware/compromise is suspected
    uint64_t protect_recent_hours = 24;           // Re-check recency right before deleting
    std::wstring custom_logs_dir;                 // Optional custom logs dir (used in tests)
};

class SafeCleaner {
public:
    explicit SafeCleaner(const PathGuard& guard);

    // Executes cleanup (or simulation) ONLY on selected categories from a prior AnalysisReport.
    // Re-validates EVERY path through PathGuard right before any deletion.
    CleanupReport clean(const AnalysisReport& analysis,
                        const std::set<CategoryId>& selected_categories,
                        const CleanOptions& options,
                        const std::atomic<bool>& cancel_flag,
                        const ProgressCallback& progress_cb = nullptr) const;

    // Permanently deletes ONLY the specific items that failed Recycle Bin transfer,
    // AFTER explicit user confirmation, re-validating every single path.
    CleanupReport clean_confirmed_permanent_items(const std::vector<FileEntry>& items,
                                                  const CleanOptions& options,
                                                  const std::atomic<bool>& cancel_flag,
                                                  const ProgressCallback& progress_cb = nullptr) const;

    // Helper: moves a single validated file to the Windows Recycle Bin without silently nuking it.
    // Returns S_OK on success, or an error HRESULT (e.g. if file cannot be recycled).
    static long move_to_recycle_bin_strict(const std::wstring& path);

private:
    const PathGuard& guard_;
};

} // namespace limpeza
