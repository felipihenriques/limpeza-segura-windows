#include "cleaner.hpp"
#include "format_utils.hpp"

#include <windows.h>
#include <objbase.h>
#include <shellapi.h>
#include <shobjidl.h>

#ifndef FOFX_RECYCLEONDELETE
#define FOFX_RECYCLEONDELETE 0x00080000
#endif
#ifndef FOFX_ADDUNDORECORD
#define FOFX_ADDUNDORECORD 0x20000000
#endif

namespace limpeza {

SafeCleaner::SafeCleaner(const PathGuard& guard) : guard_(guard) {}

long SafeCleaner::move_to_recycle_bin_strict(const std::wstring& path) {
    // Use IFileOperation with FOFX_RECYCLEONDELETE so Windows REFUSES silent permanent deletion
    // if the file is too large or Recycle Bin is disabled for that volume.
    HRESULT hr_init = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    bool should_uninit = SUCCEEDED(hr_init);

    IFileOperation* pfo = nullptr;
    HRESULT hr = CoCreateInstance(CLSID_FileOperation, nullptr, CLSCTX_ALL, IID_PPV_ARGS(&pfo));
    if (SUCCEEDED(hr) && pfo != nullptr) {
        DWORD flags = FOF_ALLOWUNDO | FOF_SILENT | FOF_NOCONFIRMATION | FOF_NOERRORUI | FOFX_RECYCLEONDELETE;
        hr = pfo->SetOperationFlags(flags);
        if (SUCCEEDED(hr)) {
            IShellItem* psi = nullptr;
            hr = SHCreateItemFromParsingName(path.c_str(), nullptr, IID_PPV_ARGS(&psi));
            if (SUCCEEDED(hr) && psi != nullptr) {
                hr = pfo->DeleteItem(psi, nullptr);
                if (SUCCEEDED(hr)) {
                    hr = pfo->PerformOperations();
                    if (SUCCEEDED(hr)) {
                        BOOL any_aborted = FALSE;
                        if (SUCCEEDED(pfo->GetAnyOperationsAborted(&any_aborted)) && any_aborted) {
                            hr = HRESULT_FROM_WIN32(ERROR_CANCELLED);
                        }
                    }
                }
                psi->Release();
            }
        }
        pfo->Release();
    }

    if (should_uninit) {
        CoUninitialize();
    }
    return static_cast<long>(hr);
}

CleanupReport SafeCleaner::clean(const AnalysisReport& analysis,
                                 const std::set<CategoryId>& selected_categories,
                                 const CleanOptions& options,
                                 const std::atomic<bool>& cancel_flag,
                                 const ProgressCallback& progress_cb) const {
    CleanupReport report{};
    report.started_at = current_timestamp();
    report.simulation_mode = options.simulation_mode;

    LocalLogger logger;
    logger.start_session(options.custom_logs_dir);
    report.log_file_path = logger.log_file_path();

    logger.log_event(L"Sess\x00E3o",
                     options.simulation_mode
                         ? L"Iniciando limpeza em MODO DE SIMULA\x00C7\x00C3O (nenhum arquivo ser\x00E1 apagado)."
                         : L"Iniciando limpeza segura com valida\x00E7\x00E3o de caminhos.");

    // Requirement 10: Halt automatic cleanup if active compromise/ransomware is suspected!
    if (options.block_due_to_active_threat && !options.simulation_mode) {
        report.blocked_by_active_threat = true;
        report.summary_notes.push_back(
            L"Limpeza interrompida por seguran\x00E7" L"a: h\x00E1 ind\x00ED" L"cios de amea\x00E7" L"a cr\x00EDtica/comprometimento ativo detectados pelo Microsoft Defender. "
            L"N\x00E3o apague arquivos tempor\x00E1rios ou evid\x00EAncias antes de seguir as orienta\x00E7\x00F5es oficiais do Defender.");
        logger.log_event(L"Seguran\x00E7" L"a", L"Limpeza bloqueada devido a amea\x00E7" L"a cr\x00EDtica ativa no Microsoft Defender.");
        report.finished_at = current_timestamp();
        return report;
    }

    // Calculate total work items for progress bar
    uint64_t total_work = 0;
    for (const auto& cat : analysis.categories) {
        if (selected_categories.count(cat.id) == 0) continue;
        if (cat.id == CategoryId::RecycleBin) {
            total_work += 1;
        } else {
            total_work += cat.eligible_items.size();
        }
    }

    uint64_t done_work = 0;

    for (const auto& cat : analysis.categories) {
        if (selected_categories.count(cat.id) == 0) continue;

        // Record already-kept items from analysis into report accounting
        for (const auto& kept : cat.kept_items) {
            report.analyzed_items++;
            report.kept_items++;
            report.kept_bytes += kept.size_bytes;

            ItemCleanOutcome out = ItemCleanOutcome::KeptFailed;
            if (kept.is_in_use) out = ItemCleanOutcome::KeptInUse;
            else if (kept.is_recent) out = ItemCleanOutcome::KeptRecent;
            else if (kept.skip_reason.find(L"Bloqueado") != std::wstring::npos) out = ItemCleanOutcome::KeptBlockedByGuard;
            else if (kept.skip_reason.find(L"permiss") != std::wstring::npos) {
                out = ItemCleanOutcome::KeptPermissionDenied;
                report.permission_denied_count++;
            }

            report.records.push_back({cat.id, kept.path, kept.size_bytes, out, kept.skip_reason});
            logger.log_entry(cat.display_name, kept.path, kept.size_bytes, kept.skip_reason);
        }

        if (cancel_flag.load()) {
            report.cancelled = true;
            break;
        }

        // Special handling for Recycle Bin (official Windows API, explicit confirmation required)
        if (cat.id == CategoryId::RecycleBin) {
            report.analyzed_items += cat.eligible_count;
            if (progress_cb) {
                int pct = total_work > 0 ? static_cast<int>((done_work * 100) / total_work) : 50;
                progress_cb(pct, L"Processando Lixeira do Windows...");
            }

            if (options.simulation_mode) {
                report.removed_or_simulated_items += cat.eligible_count;
                report.removed_or_simulated_bytes += cat.eligible_bytes;
                std::wstring msg = L"Simula\x00E7\x00E3o: esvaziaria " + std::to_wstring(cat.eligible_count) +
                                   L" item(ns) da Lixeira (" + format_bytes(cat.eligible_bytes) + L").";
                report.records.push_back({cat.id, L"Lixeira do Windows", cat.eligible_bytes, ItemCleanOutcome::Simulated, msg});
                logger.log_entry(cat.display_name, L"Lixeira do Windows", cat.eligible_bytes, msg);
            } else if (!options.allow_empty_recycle_bin_confirmed) {
                report.kept_items += cat.eligible_count;
                report.kept_bytes += cat.eligible_bytes;
                std::wstring msg = L"Lixeira mantida: esvaziamento exige confirma\x00E7\x00E3o expl\x00ED" L"cita.";
                report.records.push_back({cat.id, L"Lixeira do Windows", cat.eligible_bytes, ItemCleanOutcome::KeptNeedsPermanentConfirm, msg});
                logger.log_entry(cat.display_name, L"Lixeira do Windows", cat.eligible_bytes, msg);
            } else if (cat.eligible_count > 0) {
                HRESULT hr = SHEmptyRecycleBinW(nullptr, nullptr, SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND);
                if (SUCCEEDED(hr)) {
                    report.removed_or_simulated_items += cat.eligible_count;
                    report.removed_or_simulated_bytes += cat.eligible_bytes;
                    std::wstring msg = L"Lixeira esvaziada com confirma\x00E7\x00E3o expl\x00ED" L"cita.";
                    report.records.push_back({cat.id, L"Lixeira do Windows", cat.eligible_bytes, ItemCleanOutcome::RecycleBinEmptied, msg});
                    logger.log_entry(cat.display_name, L"Lixeira do Windows", cat.eligible_bytes, msg);
                } else {
                    report.kept_items += cat.eligible_count;
                    report.kept_bytes += cat.eligible_bytes;
                    std::wstring msg = L"N\x00E3o foi poss\x00EDvel esvaziar a Lixeira (c\x00F3" L"digo HRESULT).";
                    report.records.push_back({cat.id, L"Lixeira do Windows", cat.eligible_bytes, ItemCleanOutcome::KeptFailed, msg});
                    logger.log_entry(cat.display_name, L"Lixeira do Windows", cat.eligible_bytes, msg);
                }
            }
            done_work++;
            continue;
        }

        // Standard file items: re-validate EVERY path immediately before acting
        for (const auto& item : cat.eligible_items) {
            report.analyzed_items++;

            if (cancel_flag.load()) {
                report.cancelled = true;
                report.kept_items++;
                report.kept_bytes += item.size_bytes;
                report.records.push_back({cat.id, item.path, item.size_bytes, ItemCleanOutcome::KeptCancelled, L"Cancelado pelo usu\x00E1rio."});
                continue;
            }

            if (progress_cb && (done_work % 10 == 0 || done_work == 0)) {
                int pct = total_work > 0 ? static_cast<int>((done_work * 100) / total_work) : 0;
                progress_cb(pct, (options.simulation_mode ? L"Simulando: " : L"Limpando: ") + cat.display_name);
            }
            done_work++;

            // 1. Re-validate through PathGuard (prevents TOCTOU symlink/junction attacks)
            PathValidationResult vr = guard_.validate_target(item.path, cat.id);
            if (!vr.allowed) {
                report.kept_items++;
                report.kept_bytes += item.size_bytes;
                report.records.push_back({cat.id, item.path, item.size_bytes, ItemCleanOutcome::KeptBlockedByGuard, vr.reason});
                logger.log_entry(cat.display_name, item.path, item.size_bytes, L"BLOQUEADO: " + vr.reason);
                continue;
            }

            // 2. Check existence
            DWORD attrs = GetFileAttributesW(vr.normalized_path.c_str());
            if (attrs == INVALID_FILE_ATTRIBUTES) {
                report.kept_items++;
                report.records.push_back({cat.id, vr.normalized_path, item.size_bytes, ItemCleanOutcome::KeptNotFound, L"Arquivo j\x00E1 n\x00E3o existe."});
                logger.log_entry(cat.display_name, vr.normalized_path, item.size_bytes, L"Ignorado: n\x00E3o encontrado.");
                continue;
            }
            if ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                report.kept_items++;
                report.records.push_back({cat.id, vr.normalized_path, item.size_bytes, ItemCleanOutcome::KeptBlockedByGuard, L"Diret\x00F3rio ignorado por seguran\x00E7" L"a."});
                continue;
            }

            // 3. Re-check recency (except explicitly user-picked Downloads)
            if (cat.id != CategoryId::ExplicitDownloads &&
                options.protect_recent_hours > 0 &&
                PathGuard::is_file_recent_hours(vr.normalized_path, options.protect_recent_hours)) {
                std::wstring msg = L"Mantido: modificado recentemente (< " + std::to_wstring(options.protect_recent_hours) + L"h).";
                report.kept_items++;
                report.kept_bytes += item.size_bytes;
                report.records.push_back({cat.id, vr.normalized_path, item.size_bytes, ItemCleanOutcome::KeptRecent, msg});
                logger.log_entry(cat.display_name, vr.normalized_path, item.size_bytes, msg);
                continue;
            }

            // 4. Re-check file lock / in-use state
            FileLockState lock_state = PathGuard::check_file_lock(vr.normalized_path);
            if (lock_state == FileLockState::InUse) {
                std::wstring msg = L"Ignorado: arquivo em uso por outro processo.";
                report.kept_items++;
                report.kept_bytes += item.size_bytes;
                report.records.push_back({cat.id, vr.normalized_path, item.size_bytes, ItemCleanOutcome::KeptInUse, msg});
                logger.log_entry(cat.display_name, vr.normalized_path, item.size_bytes, msg);
                continue;
            }
            if (lock_state == FileLockState::AccessDenied) {
                std::wstring msg = L"Ignorado: acesso negado (pode exigir privil\x00E9gios de Administrador).";
                report.kept_items++;
                report.kept_bytes += item.size_bytes;
                report.permission_denied_count++;
                report.records.push_back({cat.id, vr.normalized_path, item.size_bytes, ItemCleanOutcome::KeptPermissionDenied, msg});
                logger.log_entry(cat.display_name, vr.normalized_path, item.size_bytes, msg);
                continue;
            }

            // 5. Simulation mode: NEVER touch disk!
            if (options.simulation_mode) {
                report.removed_or_simulated_items++;
                report.removed_or_simulated_bytes += item.size_bytes;
                std::wstring msg = L"Simula\x00E7\x00E3o: seria movido para a Lixeira.";
                report.records.push_back({cat.id, vr.normalized_path, item.size_bytes, ItemCleanOutcome::Simulated, msg});
                logger.log_entry(cat.display_name, vr.normalized_path, item.size_bytes, msg);
                continue;
            }

            // 6. Real cleanup: prefer moving safely to the Recycle Bin!
            long hr = move_to_recycle_bin_strict(vr.normalized_path);
            if (SUCCEEDED(hr)) {
                report.removed_or_simulated_items++;
                report.removed_or_simulated_bytes += item.size_bytes;
                std::wstring msg = L"Movido com seguran\x00E7" L"a para a Lixeira.";
                report.records.push_back({cat.id, vr.normalized_path, item.size_bytes, ItemCleanOutcome::MovedToRecycleBin, msg});
                logger.log_entry(cat.display_name, vr.normalized_path, item.size_bytes, msg);
            } else if (options.allow_permanent_fallback_confirmed) {
                // Only permanently delete if explicitly pre-confirmed
                if (DeleteFileW(vr.normalized_path.c_str())) {
                    report.removed_or_simulated_items++;
                    report.removed_or_simulated_bytes += item.size_bytes;
                    std::wstring msg = L"Removido permanentemente ap\x00F3s confirma\x00E7\x00E3o expl\x00ED" L"cita.";
                    report.records.push_back({cat.id, vr.normalized_path, item.size_bytes, ItemCleanOutcome::DeletedPermanentlyConfirmed, msg});
                    logger.log_entry(cat.display_name, vr.normalized_path, item.size_bytes, msg);
                } else {
                    DWORD err = GetLastError();
                    bool denied = (err == ERROR_ACCESS_DENIED);
                    if (denied) report.permission_denied_count++;
                    std::wstring msg = denied ? L"Mantido: acesso negado." : L"Mantido: falha ao remover permanentemente.";
                    report.kept_items++;
                    report.kept_bytes += item.size_bytes;
                    report.records.push_back({cat.id, vr.normalized_path, item.size_bytes,
                                              denied ? ItemCleanOutcome::KeptPermissionDenied : ItemCleanOutcome::KeptFailed,
                                              msg});
                    logger.log_entry(cat.display_name, vr.normalized_path, item.size_bytes, msg);
                }
            } else {
                // Cannot move to Recycle Bin -> keep and queue for explicit permanent confirmation!
                std::wstring msg = L"Mantido: n\x00E3o foi poss\x00EDvel mover para a Lixeira; requer confirma\x00E7\x00E3o para exclus\x00E3o permanente.";
                report.kept_items++;
                report.kept_bytes += item.size_bytes;
                report.needs_permanent_confirm_items.push_back(item);
                report.records.push_back({cat.id, vr.normalized_path, item.size_bytes, ItemCleanOutcome::KeptNeedsPermanentConfirm, msg});
                logger.log_entry(cat.display_name, vr.normalized_path, item.size_bytes, msg);
            }
        }
    }

    report.finished_at = current_timestamp();
    logger.log_event(L"Resumo",
                     L"Conclu\x00ED" L"do. Analisados=" + std::to_wstring(report.analyzed_items) +
                     L", Removidos/Simulados=" + std::to_wstring(report.removed_or_simulated_items) +
                     L" (" + format_bytes(report.removed_or_simulated_bytes) +
                     L"), Mantidos=" + std::to_wstring(report.kept_items));

    if (progress_cb) {
        progress_cb(100, report.cancelled ? L"Opera\x00E7\x00E3o cancelada." : L"Opera\x00E7\x00E3o conclu\x00ED" L"da.");
    }
    return report;
}

CleanupReport SafeCleaner::clean_confirmed_permanent_items(const std::vector<FileEntry>& items,
                                                           const CleanOptions& options,
                                                           const std::atomic<bool>& cancel_flag,
                                                           const ProgressCallback& progress_cb) const {
    CleanupReport report{};
    report.started_at = current_timestamp();
    report.simulation_mode = options.simulation_mode;

    LocalLogger logger;
    logger.start_session(options.custom_logs_dir);
    report.log_file_path = logger.log_file_path();

    if (options.block_due_to_active_threat && !options.simulation_mode) {
        report.blocked_by_active_threat = true;
        report.finished_at = current_timestamp();
        return report;
    }

    const size_t total = items.size();
    for (size_t i = 0; i < total; ++i) {
        const auto& item = items[i];
        report.analyzed_items++;

        if (cancel_flag.load()) {
            report.cancelled = true;
            report.kept_items++;
            report.kept_bytes += item.size_bytes;
            continue;
        }

        if (progress_cb && total > 0) {
            progress_cb(static_cast<int>((i * 100) / total), L"Removendo itens confirmados...");
        }

        PathValidationResult vr = guard_.validate_target(item.path, item.category);
        if (!vr.allowed) {
            report.kept_items++;
            report.kept_bytes += item.size_bytes;
            report.records.push_back({item.category, item.path, item.size_bytes, ItemCleanOutcome::KeptBlockedByGuard, vr.reason});
            logger.log_entry(category_display_name(item.category), item.path, item.size_bytes, L"BLOQUEADO: " + vr.reason);
            continue;
        }

        FileLockState ls = PathGuard::check_file_lock(vr.normalized_path);
        if (ls == FileLockState::InUse) {
            report.kept_items++;
            report.kept_bytes += item.size_bytes;
            report.records.push_back({item.category, vr.normalized_path, item.size_bytes, ItemCleanOutcome::KeptInUse, L"Em uso."});
            logger.log_entry(category_display_name(item.category), vr.normalized_path, item.size_bytes, L"Ignorado: em uso.");
            continue;
        }

        if (options.simulation_mode) {
            report.removed_or_simulated_items++;
            report.removed_or_simulated_bytes += item.size_bytes;
            report.records.push_back({item.category, vr.normalized_path, item.size_bytes, ItemCleanOutcome::Simulated, L"Simula\x00E7\x00E3o permanente."});
            continue;
        }

        if (DeleteFileW(vr.normalized_path.c_str())) {
            report.removed_or_simulated_items++;
            report.removed_or_simulated_bytes += item.size_bytes;
            report.records.push_back({item.category, vr.normalized_path, item.size_bytes,
                                      ItemCleanOutcome::DeletedPermanentlyConfirmed,
                                      L"Removido permanentemente ap\x00F3s confirma\x00E7\x00E3o."});
            logger.log_entry(category_display_name(item.category), vr.normalized_path, item.size_bytes,
                             L"Removido permanentemente ap\x00F3s confirma\x00E7\x00E3o.");
        } else {
            report.kept_items++;
            report.kept_bytes += item.size_bytes;
            report.records.push_back({item.category, vr.normalized_path, item.size_bytes,
                                      ItemCleanOutcome::KeptFailed, L"Falha ao excluir."});
            logger.log_entry(category_display_name(item.category), vr.normalized_path, item.size_bytes,
                             L"Mantido: falha ao excluir.");
        }
    }

    report.finished_at = current_timestamp();
    if (progress_cb) progress_cb(100, L"Conclu\x00ED" L"do.");
    return report;
}

} // namespace limpeza
