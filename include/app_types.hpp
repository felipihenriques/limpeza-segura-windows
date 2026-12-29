#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace limpeza {

enum class CategoryId {
    UserTemp = 0,
    WindowsTemp,
    BrowserCaches,
    ShaderCaches,
    ThumbnailsAndWinCaches,
    RecycleBin,
    ExplicitDownloads
};

enum class DeletionMode {
    RecycleBinPreferred,
    EmptyRecycleBinOfficial,
    ExplicitPermanentAfterConfirm
};

struct FileEntry {
    std::wstring path;
    uint64_t size_bytes = 0;
    CategoryId category = CategoryId::UserTemp;
    bool is_recent = false;        // Modified within last 24h
    bool is_in_use = false;        // Locked by another process
    bool eligible = true;          // Eligible for cleaning
    std::wstring skip_reason;      // Clear explanation when kept
};

struct CategorySummary {
    CategoryId id = CategoryId::UserTemp;
    std::wstring display_name;
    std::wstring description;
    std::wstring warning_note;
    DeletionMode deletion_mode = DeletionMode::RecycleBinPreferred;
    bool default_selected = false;
    bool requires_explicit_confirmation = false;
    bool may_require_admin = false;

    std::vector<std::wstring> authorized_roots;
    std::vector<FileEntry> eligible_items;
    std::vector<FileEntry> kept_items;

    uint64_t eligible_count = 0;
    uint64_t eligible_bytes = 0;
    uint64_t kept_count = 0;
    uint64_t kept_bytes = 0;
    uint64_t blocked_security_count = 0;
};

struct AnalysisReport {
    std::wstring started_at;
    std::wstring finished_at;
    bool cancelled = false;
    std::vector<CategorySummary> categories;
    std::vector<std::wstring> notices;

    uint64_t total_eligible_items = 0;
    uint64_t total_eligible_bytes = 0;
    uint64_t total_kept_items = 0;
    uint64_t total_kept_bytes = 0;
    uint64_t total_blocked_security = 0;
};

enum class ItemCleanOutcome {
    Simulated,
    MovedToRecycleBin,
    DeletedPermanentlyConfirmed,
    RecycleBinEmptied,
    KeptInUse,
    KeptRecent,
    KeptBlockedByGuard,
    KeptNeedsPermanentConfirm,
    KeptPermissionDenied,
    KeptNotFound,
    KeptFailed,
    KeptCancelled
};

struct CleanedItemRecord {
    CategoryId category = CategoryId::UserTemp;
    std::wstring path;
    uint64_t size_bytes = 0;
    ItemCleanOutcome outcome = ItemCleanOutcome::KeptFailed;
    std::wstring reason;
};

struct CleanupReport {
    std::wstring started_at;
    std::wstring finished_at;
    bool simulation_mode = true;
    bool cancelled = false;
    bool blocked_by_active_threat = false;
    std::wstring log_file_path;

    uint64_t analyzed_items = 0;
    uint64_t removed_or_simulated_items = 0;
    uint64_t removed_or_simulated_bytes = 0;
    uint64_t kept_items = 0;
    uint64_t kept_bytes = 0;
    uint64_t permission_denied_count = 0;

    std::vector<CleanedItemRecord> records;
    std::vector<FileEntry> needs_permanent_confirm_items;
    std::vector<std::wstring> summary_notes;
};

struct DiskDiagnostic {
    std::wstring drive_letter;      // e.g. L"C:\\"
    std::wstring volume_label;
    std::wstring filesystem;
    std::wstring media_type;        // SSD, HDD, NVMe, Desconhecido
    std::wstring health_status;     // Saudavel, Aviso, Nao saudavel, Desconhecido
    std::wstring operational_status;
    std::wstring physical_model;
    uint64_t total_bytes = 0;
    uint64_t free_bytes = 0;
    double free_percent = 0.0;
    bool low_space_warning = false;
    bool health_alert = false;
};

struct SystemDiagnostics {
    std::wstring checked_at;
    bool is_elevated = false;
    bool wmi_storage_available = false;
    std::wstring storage_query_note;
    std::vector<DiskDiagnostic> disks;
    std::vector<std::wstring> findings; // Differentiates low space, large cache, disk health alerts
    std::wstring disclaimer;
};

enum class DefenderScanType {
    Quick = 1,
    Full = 2
};

struct DefenderThreat {
    std::wstring threat_id;
    std::wstring name;
    std::wstring severity;          // Baixa, Moderada, Alta, Grave, Desconhecida
    int severity_id = 0;            // 1=Low, 2=Moderate, 4=High, 5=Severe
    std::wstring status;            // Ativa, Em quarentena, Removida, etc.
    std::wstring recommended_action;
    std::vector<std::wstring> resources; // Reported locations
    bool is_critical_compromise = false; // Ransomware, credential theft, active severe threat
    std::wstring detected_time;
};

struct DefenderStatus {
    std::wstring checked_at;
    bool available = false;
    bool service_running = false;
    bool antivirus_enabled = false;
    bool realtime_protection_enabled = false;
    bool signatures_outdated = false;
    int signature_age_days = -1;
    std::wstring signature_version;
    std::wstring signature_last_updated;
    std::wstring quick_scan_end_time;
    std::wstring full_scan_end_time;
    std::wstring mpcmdrun_path;
    std::wstring warning_message;
    std::vector<DefenderThreat> active_threats;
    bool compromise_suspected = false;
};

struct DefenderScanResult {
    DefenderScanType scan_type = DefenderScanType::Quick;
    std::wstring started_at;
    std::wstring finished_at;
    bool succeeded = false;
    bool cancelled = false;
    bool threats_found = false;
    bool compromise_suspected = false;
    bool elevation_recommended = false;
    int exit_code = -1;
    std::wstring summary;
    std::wstring raw_output;
    std::vector<DefenderThreat> threats;
};

struct DefenderRemediationResult {
    std::wstring executed_at;
    bool succeeded = false;
    bool needs_elevation = false;
    std::wstring summary;
    std::wstring details;
};

inline std::wstring category_display_name(CategoryId id) {
    switch (id) {
        case CategoryId::UserTemp:
            return L"Arquivos tempor\x00E1rios do usu\x00E1rio";
        case CategoryId::WindowsTemp:
            return L"Arquivos tempor\x00E1rios do Windows";
        case CategoryId::BrowserCaches:
            return L"Caches recri\x00E1veis de navegadores";
        case CategoryId::ShaderCaches:
            return L"Caches de shaders gr\x00E1" L"ficos recri\x00E1veis";
        case CategoryId::ThumbnailsAndWinCaches:
            return L"Miniaturas e caches tempor\x00E1rios do Windows";
        case CategoryId::RecycleBin:
            return L"Lixeira do Windows";
        case CategoryId::ExplicitDownloads:
            return L"Downloads (sele\x00E7\x00E3o individual expl\x00ED" L"cita)";
    }
    return L"Categoria desconhecida";
}

inline std::wstring outcome_display_name(ItemCleanOutcome outcome) {
    switch (outcome) {
        case ItemCleanOutcome::Simulated: return L"Simulado (n\x00E3o removido)";
        case ItemCleanOutcome::MovedToRecycleBin: return L"Movido para a Lixeira";
        case ItemCleanOutcome::DeletedPermanentlyConfirmed: return L"Removido permanentemente (confirmado)";
        case ItemCleanOutcome::RecycleBinEmptied: return L"Lixeira esvaziada (confirmado)";
        case ItemCleanOutcome::KeptInUse: return L"Mantido (arquivo em uso)";
        case ItemCleanOutcome::KeptRecent: return L"Mantido (arquivo recente)";
        case ItemCleanOutcome::KeptBlockedByGuard: return L"Bloqueado por prote\x00E7\x00E3o de caminho";
        case ItemCleanOutcome::KeptNeedsPermanentConfirm: return L"Mantido (aguarda confirma\x00E7\x00E3o permanente)";
        case ItemCleanOutcome::KeptPermissionDenied: return L"Mantido (sem permiss\x00E3o / requer Admin)";
        case ItemCleanOutcome::KeptNotFound: return L"Ignorado (n\x00E3o encontrado)";
        case ItemCleanOutcome::KeptFailed: return L"Mantido (falha ao remover)";
        case ItemCleanOutcome::KeptCancelled: return L"Mantido (cancelado pelo usu\x00E1rio)";
    }
    return L"Desconhecido";
}

} // namespace limpeza
