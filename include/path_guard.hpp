#pragma once

#include "app_types.hpp"

#include <set>
#include <string>
#include <vector>

namespace limpeza {

struct AuthorizedRoot {
    CategoryId category = CategoryId::UserTemp;
    std::wstring root_path;
    bool thumbnails_only = false; // Only thumbcache_*.db / iconcache_*.db
};

struct PathValidationResult {
    bool allowed = false;
    std::wstring normalized_path;
    std::wstring reason;
};

enum class FileLockState {
    Unlocked,
    InUse,
    AccessDenied,
    NotFound,
    OtherError
};

class PathGuard {
public:
    PathGuard();

    // Builds the default authorized roots for the current Windows user & OS.
    static PathGuard create_system_default();

    // Registers an authorized root (validated so broad/protected roots cannot be registered).
    bool add_authorized_root(const AuthorizedRoot& root);

    // Registers an explicitly user-selected single file from Downloads.
    bool add_explicit_download_file(const std::wstring& file_path);
    void clear_explicit_downloads();
    const std::set<std::wstring>& explicit_downloads() const { return explicit_downloads_; }

    const std::vector<AuthorizedRoot>& authorized_roots() const { return roots_; }

    // Full multi-layer security validation before inspecting or deleting any path.
    PathValidationResult validate_target(const std::wstring& raw_path, CategoryId category) const;

    // Checks whether a directory itself is safe to traverse (must not be reparse point/junction or blocked).
    PathValidationResult validate_traversal_dir(const std::wstring& dir_path, CategoryId category) const;

    // Static helpers usable in diagnostics & tests.
    static bool normalize_path_strict(const std::wstring& raw, std::wstring& out_normalized, std::wstring& out_error);
    static bool is_blocked_file_attributes(unsigned long attrs, std::wstring& out_reason);
    static bool is_reparse_or_cloud_placeholder(const std::wstring& path, std::wstring& out_reason);
    static FileLockState check_file_lock(const std::wstring& path);
    static bool is_file_recent_hours(const std::wstring& path, uint64_t hours_threshold);

private:
    bool is_hard_blocked_path(const std::wstring& lower_norm, CategoryId category, std::wstring& out_reason) const;
    bool is_protected_root_candidate(const std::wstring& lower_norm, std::wstring& out_reason) const;
    static bool is_descendant_of(const std::wstring& child_lower, const std::wstring& parent_lower);
    static bool has_blocked_segment(const std::wstring& lower_norm, CategoryId category, std::wstring& out_reason);
    static bool has_sensitive_filename(const std::wstring& lower_norm, std::wstring& out_reason);
    static bool matches_thumbnail_pattern(const std::wstring& lower_filename);

    std::vector<AuthorizedRoot> roots_;
    std::set<std::wstring> explicit_downloads_; // lower-cased normalized exact file paths
    std::wstring lower_user_profile_;
    std::wstring lower_app_data_;
    std::wstring lower_local_app_data_;
    std::wstring lower_windows_dir_;
    std::wstring lower_downloads_dir_;
};

} // namespace limpeza
