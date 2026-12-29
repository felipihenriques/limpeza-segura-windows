#include "scanner.hpp"
#include "format_utils.hpp"

#include <windows.h>
#include <shellapi.h>

#include <algorithm>
#include <array>

namespace limpeza {

namespace {

constexpr int kMaxRecursionDepth = 24;

CategorySummary make_category_template(CategoryId id) {
    CategorySummary s{};
    s.id = id;
    s.display_name = category_display_name(id);
    switch (id) {
        case CategoryId::UserTemp:
            s.description = L"Arquivos tempor\x00E1rios criados por programas do usu\x00E1rio (%TEMP%).";
            s.warning_note = L"Arquivos em uso ou modificados nas \x00FAltimas 24h s\x00E3o preservados automaticamente.";
            s.deletion_mode = DeletionMode::RecycleBinPreferred;
            s.default_selected = true;
            break;
        case CategoryId::WindowsTemp:
            s.description = L"Arquivos tempor\x00E1rios do sistema em Windows\\Temp.";
            s.warning_note = L"Alguns arquivos podem exigir privil\x00E9gios de Administrador; arquivos em uso s\x00E3o ignorados.";
            s.deletion_mode = DeletionMode::RecycleBinPreferred;
            s.default_selected = true;
            s.may_require_admin = true;
            break;
        case CategoryId::BrowserCaches:
            s.description = L"Somente caches recri\x00E1veis de Edge, Chrome, Brave, Opera e Firefox.";
            s.warning_note = L"Aviso: p\x00E1ginas podem carregar mais devagar no primeiro uso. Senhas, favoritos, cookies e hist\x00F3rico N\x00C3O s\x00E3o removidos.";
            s.deletion_mode = DeletionMode::RecycleBinPreferred;
            s.default_selected = true;
            break;
        case CategoryId::ShaderCaches:
            s.description = L"Caches de shaders gr\x00E1" L"ficos recri\x00E1veis (DirectX, NVIDIA, AMD, Intel).";
            s.warning_note = L"Recriado automaticamente por jogos e aplicativos; pode haver breve recompila\x00E7\x00E3o na primeira abertura.";
            s.deletion_mode = DeletionMode::RecycleBinPreferred;
            s.default_selected = false;
            break;
        case CategoryId::ThumbnailsAndWinCaches:
            s.description = L"Miniaturas (thumbcache_*.db / iconcache_*.db) e cache tempor\x00E1rio INetCache.";
            s.warning_note = L"O Windows recria as miniaturas automaticamente ao abrir pastas.";
            s.deletion_mode = DeletionMode::RecycleBinPreferred;
            s.default_selected = true;
            break;
        case CategoryId::RecycleBin:
            s.description = L"Itens atualmente na Lixeira do Windows (C:, D: e unidades fixas).";
            s.warning_note = L"Esvaziar a Lixeira \x00E9 permanente e exige confirma\x00E7\x00E3o expl\x00ED" L"cita antes de executar.";
            s.deletion_mode = DeletionMode::EmptyRecycleBinOfficial;
            s.default_selected = false;
            s.requires_explicit_confirmation = true;
            break;
        case CategoryId::ExplicitDownloads:
            s.description = L"Somente arquivos individuais selecionados manualmente em Downloads.";
            s.warning_note = L"Nenhum item de Downloads \x00E9 selecionado automaticamente.";
            s.deletion_mode = DeletionMode::RecycleBinPreferred;
            s.default_selected = false;
            s.requires_explicit_confirmation = true;
            break;
    }
    return s;
}

} // namespace

SafeScanner::SafeScanner(const PathGuard& guard) : guard_(guard) {}

void SafeScanner::scan_directory_safe(const std::wstring& dir,
                                      CategoryId category,
                                      uint64_t protect_recent_hours,
                                      CategorySummary& summary,
                                      const std::atomic<bool>& cancel_flag,
                                      int depth) const {
    if (cancel_flag.load() || depth > kMaxRecursionDepth) return;

    // Validate directory before traversing (blocks junctions/symlinks/protected paths)
    PathValidationResult dir_check = guard_.validate_traversal_dir(dir, category);
    if (!dir_check.allowed) {
        summary.blocked_security_count++;
        return;
    }

    std::wstring pattern = dir_check.normalized_path + L"\\*";
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileExW(
        pattern.c_str(),
        FindExInfoBasic,
        &fd,
        FindExSearchNameMatch,
        nullptr,
        FIND_FIRST_EX_LARGE_FETCH);
    if (h == INVALID_HANDLE_VALUE) {
        return;
    }

    do {
        if (cancel_flag.load()) break;

        std::wstring name = fd.cFileName;
        if (name == L"." || name == L"..") continue;

        std::wstring full_path = dir_check.normalized_path + L"\\" + name;

        // NEVER follow symlinks / junctions / reparse points!
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            summary.blocked_security_count++;
            FileEntry entry{};
            entry.path = full_path;
            entry.category = category;
            entry.eligible = false;
            entry.skip_reason = L"Bloqueado: link simb\x00F3lico ou junction n\x00E3o seguido.";
            summary.kept_items.push_back(std::move(entry));
            summary.kept_count++;
            continue;
        }

        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            scan_directory_safe(full_path, category, protect_recent_hours, summary, cancel_flag, depth + 1);
            continue;
        }

        uint64_t size_bytes = (static_cast<uint64_t>(fd.nFileSizeHigh) << 32) | fd.nFileSizeLow;

        // Full PathGuard validation for every single file
        PathValidationResult file_check = guard_.validate_target(full_path, category);
        if (!file_check.allowed) {
            summary.blocked_security_count++;
            FileEntry entry{};
            entry.path = full_path;
            entry.size_bytes = size_bytes;
            entry.category = category;
            entry.eligible = false;
            entry.skip_reason = file_check.reason;
            summary.kept_items.push_back(std::move(entry));
            summary.kept_count++;
            summary.kept_bytes += size_bytes;
            continue;
        }

        FileEntry entry{};
        entry.path = file_check.normalized_path;
        entry.size_bytes = size_bytes;
        entry.category = category;

        // Check if file is recent (modified within threshold hours)
        if (protect_recent_hours > 0 && PathGuard::is_file_recent_hours(entry.path, protect_recent_hours)) {
            entry.is_recent = true;
            entry.eligible = false;
            entry.skip_reason = L"Arquivo recente (< " + std::to_wstring(protect_recent_hours) +
                                L"h) preservado para evitar conflito com aplicativos em execu\x00E7\x00E3o.";
            summary.kept_items.push_back(std::move(entry));
            summary.kept_count++;
            summary.kept_bytes += size_bytes;
            continue;
        }

        // Check if file is currently locked / in use
        FileLockState lock_state = PathGuard::check_file_lock(entry.path);
        if (lock_state == FileLockState::InUse) {
            entry.is_in_use = true;
            entry.eligible = false;
            entry.skip_reason = L"Arquivo em uso por outro programa (preservado sem encerrar aplicativos).";
            summary.kept_items.push_back(std::move(entry));
            summary.kept_count++;
            summary.kept_bytes += size_bytes;
            continue;
        }
        if (lock_state == FileLockState::AccessDenied) {
            entry.eligible = false;
            entry.skip_reason = L"Sem permiss\x00E3o de escrita (pode exigir privil\x00E9gios de Administrador ou estar protegido).";
            summary.kept_items.push_back(std::move(entry));
            summary.kept_count++;
            summary.kept_bytes += size_bytes;
            continue;
        }

        entry.eligible = true;
        summary.eligible_items.push_back(std::move(entry));
        summary.eligible_count++;
        summary.eligible_bytes += size_bytes;

    } while (FindNextFileW(h, &fd));

    FindClose(h);
}

void SafeScanner::query_recycle_bin(CategorySummary& summary) const {
    DWORD drives = GetLogicalDrives();
    for (int i = 0; i < 26; ++i) {
        if ((drives & (1u << i)) == 0) continue;
        wchar_t root[4] = {static_cast<wchar_t>(L'A' + i), L':', L'\\', L'\0'};
        if (GetDriveTypeW(root) != DRIVE_FIXED) continue;

        SHQUERYRBINFO info{};
        info.cbSize = sizeof(SHQUERYRBINFO);
        if (SUCCEEDED(SHQueryRecycleBinW(root, &info))) {
            summary.eligible_count += static_cast<uint64_t>(info.i64NumItems);
            summary.eligible_bytes += static_cast<uint64_t>(info.i64Size);
            summary.authorized_roots.push_back(std::wstring(root) + L" (Lixeira oficial)");
        }
    }
}

AnalysisReport SafeScanner::analyze(const ScanOptions& options,
                                    const std::atomic<bool>& cancel_flag,
                                    const ProgressCallback& progress_cb) const {
    AnalysisReport report{};
    report.started_at = current_timestamp();

    std::vector<CategoryId> order = {
        CategoryId::UserTemp,
        CategoryId::WindowsTemp,
        CategoryId::BrowserCaches,
        CategoryId::ShaderCaches,
        CategoryId::ThumbnailsAndWinCaches
    };
    if (options.include_recycle_bin) {
        order.push_back(CategoryId::RecycleBin);
    }
    if (options.include_explicit_downloads && !guard_.explicit_downloads().empty()) {
        order.push_back(CategoryId::ExplicitDownloads);
    }

    const int total_steps = static_cast<int>(order.size());
    int step = 0;

    for (CategoryId cat : order) {
        if (cancel_flag.load()) {
            report.cancelled = true;
            break;
        }

        CategorySummary summary = make_category_template(cat);
        if (progress_cb) {
            int pct = total_steps > 0 ? (step * 100) / total_steps : 0;
            progress_cb(pct, L"Analisando: " + summary.display_name + L"...");
        }

        if (cat == CategoryId::RecycleBin) {
            query_recycle_bin(summary);
        } else if (cat == CategoryId::ExplicitDownloads) {
            for (const auto& lower_path : guard_.explicit_downloads()) {
                if (cancel_flag.load()) break;
                PathValidationResult vr = guard_.validate_target(lower_path, CategoryId::ExplicitDownloads);
                if (!vr.allowed) {
                    summary.blocked_security_count++;
                    continue;
                }
                WIN32_FILE_ATTRIBUTE_DATA data{};
                if (!GetFileAttributesExW(vr.normalized_path.c_str(), GetFileExInfoStandard, &data)) {
                    continue;
                }
                uint64_t sz = (static_cast<uint64_t>(data.nFileSizeHigh) << 32) | data.nFileSizeLow;
                FileEntry entry{};
                entry.path = vr.normalized_path;
                entry.size_bytes = sz;
                entry.category = CategoryId::ExplicitDownloads;
                entry.eligible = true;
                summary.eligible_items.push_back(std::move(entry));
                summary.eligible_count++;
                summary.eligible_bytes += sz;
            }
        } else {
            for (const auto& root : guard_.authorized_roots()) {
                if (root.category != cat) continue;
                summary.authorized_roots.push_back(root.root_path);
                scan_directory_safe(root.root_path, cat, options.protect_recent_hours, summary, cancel_flag, 0);
                if (cancel_flag.load()) break;
            }
        }

        report.total_eligible_items += summary.eligible_count;
        report.total_eligible_bytes += summary.eligible_bytes;
        report.total_kept_items += summary.kept_count;
        report.total_kept_bytes += summary.kept_bytes;
        report.total_blocked_security += summary.blocked_security_count;

        report.categories.push_back(std::move(summary));
        step++;
    }

    if (cancel_flag.load()) {
        report.cancelled = true;
    }

    report.finished_at = current_timestamp();
    if (progress_cb) {
        progress_cb(100, report.cancelled ? L"An\x00E1lise cancelada." : L"An\x00E1lise conclu\x00ED" L"da.");
    }
    return report;
}

std::vector<FileEntry> SafeScanner::list_downloads_files() {
    std::vector<FileEntry> result;
    std::wstring downloads = get_user_downloads_dir();
    if (downloads.empty()) return result;

    std::wstring rep_reason;
    if (PathGuard::is_reparse_or_cloud_placeholder(downloads, rep_reason)) {
        return result;
    }

    std::wstring pattern = downloads + L"\\*";
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW(pattern.c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return result;

    do {
        std::wstring name = fd.cFileName;
        if (name == L"." || name == L"..") continue;
        // List only regular non-reparse files at top level of Downloads (never subdirectories or cloud placeholders)
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) continue;
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) continue;

        std::wstring full = downloads + L"\\" + name;
        if (PathGuard::is_reparse_or_cloud_placeholder(full, rep_reason)) continue;

        FileEntry e{};
        e.path = full;
        e.size_bytes = (static_cast<uint64_t>(fd.nFileSizeHigh) << 32) | fd.nFileSizeLow;
        e.category = CategoryId::ExplicitDownloads;
        e.eligible = true;
        result.push_back(std::move(e));
    } while (FindNextFileW(h, &fd));

    FindClose(h);

    std::sort(result.begin(), result.end(), [](const FileEntry& a, const FileEntry& b) {
        return a.size_bytes > b.size_bytes;
    });
    return result;
}

} // namespace limpeza
