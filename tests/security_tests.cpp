#include "cleaner.hpp"
#include "defender.hpp"
#include "diagnostics.hpp"
#include "format_utils.hpp"
#include "logger.hpp"
#include "path_guard.hpp"
#include "scanner.hpp"

#include <windows.h>
#include <winioctl.h>

#include <atomic>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <set>
#include <string>
#include <vector>

namespace fs = std::filesystem;
using namespace limpeza;

namespace {

int g_passed = 0;
int g_failed = 0;

void check(bool cond, const std::string& name, const std::string& detail = "") {
    if (cond) {
        g_passed++;
        std::cout << "[PASS] " << name << "\n";
    } else {
        g_failed++;
        std::cout << "[FAIL] " << name;
        if (!detail.empty()) std::cout << " (" << detail << ")";
        std::cout << "\n";
    }
}

bool write_synthetic_file(const fs::path& p, const std::string& content, bool make_old_48h) {
    fs::create_directories(p.parent_path());
    std::ofstream ofs(p, std::ios::binary);
    if (!ofs) return false;
    ofs << content;
    ofs.close();

    if (make_old_48h) {
        HANDLE h = CreateFileW(p.wstring().c_str(), FILE_WRITE_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) return false;

        FILETIME now_ft{};
        GetSystemTimeAsFileTime(&now_ft);
        ULARGE_INTEGER u{};
        u.LowPart = now_ft.dwLowDateTime;
        u.HighPart = now_ft.dwHighDateTime;
        u.QuadPart -= (48ULL * 3600ULL * 10000000ULL); // 48 hours ago

        FILETIME old_ft{};
        old_ft.dwLowDateTime = u.LowPart;
        old_ft.dwHighDateTime = u.HighPart;
        BOOL ok = SetFileTime(h, &old_ft, &old_ft, &old_ft);
        CloseHandle(h);
        return ok != FALSE;
    }
    return true;
}

bool create_directory_junction(const fs::path& link_path, const fs::path& target_path) {
    // Create an authentic NTFS Directory Junction natively via FSCTL_SET_REPARSE_POINT
    // (works without Administrator privileges and without spawning external processes).
    if (!CreateDirectoryW(link_path.wstring().c_str(), nullptr)) {
        if (GetLastError() != ERROR_ALREADY_EXISTS) return false;
    }

    HANDLE h = CreateFileW(
        link_path.wstring().c_str(),
        GENERIC_WRITE,
        0,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }

    std::wstring target = target_path.wstring();
    std::wstring subst = L"\\??\\" + target;
    std::wstring print = target;

    const USHORT subst_bytes = static_cast<USHORT>(subst.size() * sizeof(wchar_t));
    const USHORT print_bytes = static_cast<USHORT>(print.size() * sizeof(wchar_t));
    const USHORT path_buf_bytes = static_cast<USHORT>(subst_bytes + sizeof(wchar_t) + print_bytes + sizeof(wchar_t));

    // Layout matches REPARSE_DATA_BUFFER for IO_REPARSE_TAG_MOUNT_POINT
    struct MountPointReparseHeader {
        ULONG ReparseTag;
        USHORT ReparseDataLength;
        USHORT Reserved;
        USHORT SubstituteNameOffset;
        USHORT SubstituteNameLength;
        USHORT PrintNameOffset;
        USHORT PrintNameLength;
    };

    const size_t total_size = sizeof(MountPointReparseHeader) + path_buf_bytes;
    std::vector<unsigned char> buf(total_size, 0);
    auto* hdr = reinterpret_cast<MountPointReparseHeader*>(buf.data());
    hdr->ReparseTag = IO_REPARSE_TAG_MOUNT_POINT;
    hdr->ReparseDataLength = static_cast<USHORT>(8 + path_buf_bytes);
    hdr->Reserved = 0;
    hdr->SubstituteNameOffset = 0;
    hdr->SubstituteNameLength = subst_bytes;
    hdr->PrintNameOffset = static_cast<USHORT>(subst_bytes + sizeof(wchar_t));
    hdr->PrintNameLength = print_bytes;

    unsigned char* dst = buf.data() + sizeof(MountPointReparseHeader);
    std::memcpy(dst, subst.data(), subst_bytes);
    std::memcpy(dst + subst_bytes + sizeof(wchar_t), print.data(), print_bytes);

    DWORD returned = 0;
    BOOL ok = DeviceIoControl(
        h,
        FSCTL_SET_REPARSE_POINT,
        buf.data(),
        static_cast<DWORD>(total_size),
        nullptr,
        0,
        &returned,
        nullptr);
    CloseHandle(h);
    return ok != FALSE;
}

void remove_junction_only(const fs::path& link_path) {
    // RemoveDirectoryW removes ONLY the junction reparse point, never the target!
    RemoveDirectoryW(link_path.wstring().c_str());
}

} // namespace

int main() {
    std::cout << "=== Limpeza Segura - Suite de Testes de Seguranca e Validacao ===\n";
    std::cout << "Todos os testes usam exclusivamente uma sandbox sintetica isolada.\n\n";

    // Create isolated sandbox next to test executable (NEVER touches real user files!)
    fs::path exe_dir = fs::path(get_executable_path()).parent_path();
    fs::path sandbox = exe_dir / L"test_sandbox_isolated";
    std::error_code ec;

    // Clean any leftover junction safely before removing sandbox
    fs::path temp_root = sandbox / L"UserTempSim";
    fs::path junction_path = temp_root / L"link_para_pessoal";
    remove_junction_only(junction_path);
    fs::remove_all(sandbox, ec);

    fs::path browser_cache_root = sandbox / L"EdgeCacheSim" / L"Cache" / L"Cache_Data";
    fs::path explorer_root = sandbox / L"ExplorerSim";
    fs::path protected_target_dir = sandbox / L"PastaProtegidaSim";
    fs::path logs_dir = sandbox / L"LogsSim";

    fs::create_directories(temp_root);
    fs::create_directories(browser_cache_root);
    fs::create_directories(explorer_root);
    fs::create_directories(protected_target_dir);
    fs::create_directories(logs_dir);

    PathGuard guard;
    check(guard.add_authorized_root({CategoryId::UserTemp, temp_root.wstring(), false}),
          "Registrar raiz sintetica autorizada de UserTemp");
    check(guard.add_authorized_root({CategoryId::BrowserCaches, browser_cache_root.wstring(), false}),
          "Registrar raiz sintetica autorizada de BrowserCaches");
    check(guard.add_authorized_root({CategoryId::ThumbnailsAndWinCaches, explorer_root.wstring(), true}),
          "Registrar raiz sintetica autorizada de Miniaturas (thumbnails_only)");

    // ------------------------------------------------------------------
    // TEST 1: Block broad roots from ever being registered
    // ------------------------------------------------------------------
    check(!guard.add_authorized_root({CategoryId::UserTemp, L"C:\\", false}),
          "Bloquear registro de raiz C:\\");
    check(!guard.add_authorized_root({CategoryId::UserTemp, L"D:\\", false}),
          "Bloquear registro de raiz D:\\");
    check(!guard.add_authorized_root({CategoryId::UserTemp, L"C:\\Users", false}),
          "Bloquear registro de C:\\Users");
    check(!guard.add_authorized_root({CategoryId::UserTemp, L"C:\\Windows", false}),
          "Bloquear registro de C:\\Windows");
    check(!guard.add_authorized_root({CategoryId::UserTemp, get_local_app_data_dir(), false}),
          "Bloquear registro amplo de AppData\\Local");

    // ------------------------------------------------------------------
    // TEST 2: Block personal, cloud, project, VM, game, and system paths
    // ------------------------------------------------------------------
    const std::vector<std::wstring> blocked_paths = {
        L"C:\\Users\\Teste\\Documents\\contrato.docx",
        L"C:\\Users\\Teste\\Documentos\\foto.jpg",
        L"C:\\Users\\Teste\\Pictures\\ferias.png",
        L"C:\\Users\\Teste\\Videos\\video.mp4",
        L"C:\\Users\\Teste\\Music\\musica.mp3",
        L"C:\\Users\\Teste\\Desktop\\atalho.lnk",
        L"C:\\Users\\Teste\\Downloads\\instalador.exe",
        L"C:\\Users\\Teste\\OneDrive\\planilha.xlsx",
        L"C:\\Users\\Teste\\OneDrive - Empresa\\dados.pdf",
        L"C:\\Users\\Teste\\Saved Games\\jogo.sav",
        L"C:\\Users\\Teste\\VirtualBox VMs\\win.vdi",
        L"D:\\Projetos\\.git\\config",
        L"C:\\Windows\\System32\\cmd.exe",
        L"C:\\Windows\\SysWOW64\\kernel32.dll",
        L"C:\\Windows\\WinSxS\\manifest.xml",
        L"C:\\Windows\\SoftwareDistribution\\Download\\update.cab",
        L"C:\\Program Files\\App\\app.exe",
        L"C:\\ProgramData\\Microsoft\\Windows Defender\\Scans\\history.bin",
        L"C:\\Recovery\\WindowsRE\\winre.wim",
        L"C:\\Boot\\BCD",
        L"C:\\$Recycle.Bin\\S-1-5-21\\file.tmp",
        L"D:\\",
        L"C:\\",
        temp_root.wstring(), // Must never allow deleting the root directory itself
        (temp_root / L".." / L"PastaProtegidaSim" / L"segredo.txt").wstring(),
        L"\\\\servidor\\compartilhamento\\temp.tmp",
        L"relativo\\arquivo.tmp",
        (temp_root / L"arquivo.tmp:hidden_stream").wstring(),
        (temp_root / L"*.tmp").wstring(),
        (browser_cache_root / L"Login Data").wstring(),
        (browser_cache_root / L"Cookies").wstring(),
        (browser_cache_root / L"Bookmarks").wstring(),
        (browser_cache_root / L"key4.db").wstring(),
        (explorer_root / L"desktop.ini").wstring(),
        (explorer_root / L"outro_arquivo.db").wstring()
    };

    bool all_blocked = true;
    for (const auto& bp : blocked_paths) {
        auto vr = guard.validate_target(bp, CategoryId::UserTemp);
        auto vr_b = guard.validate_target(bp, CategoryId::BrowserCaches);
        auto vr_t = guard.validate_target(bp, CategoryId::ThumbnailsAndWinCaches);
        if (vr.allowed || vr_b.allowed || vr_t.allowed) {
            all_blocked = false;
            std::cout << "  [ERRO] Caminho deveria ter sido bloqueado: " << wide_to_utf8(bp) << "\n";
        }
    }
    check(all_blocked, "Bloquear todos os caminhos pessoais, sistema, traversal, UNC, ADS e sensiveis (" +
                           std::to_string(blocked_paths.size()) + " casos)");

    // ------------------------------------------------------------------
    // TEST 3: Allow valid thumbnail patterns and spaces/accents in filenames
    // ------------------------------------------------------------------
    fs::path valid_thumb = explorer_root / L"thumbcache_256.db";
    fs::path valid_spaced = temp_root / L"arquivo com espacos e acentuacao \x00E7\x00E3\x00E9.tmp";
    fs::path valid_cache = browser_cache_root / L"f_000123";
    fs::path recent_file = temp_root / L"arquivo_recente_agora.tmp";
    fs::path locked_file = temp_root / L"arquivo em uso bloqueado.tmp";
    fs::path secret_protected_file = protected_target_dir / L"documento_secreto.txt";

    write_synthetic_file(valid_thumb, "THUMB_DATA_SECRET_TOKEN_XYZ", true);
    write_synthetic_file(valid_spaced, "CONTEUDO_CONFIDENCIAL_NAO_LOGAR_12345", true);
    write_synthetic_file(valid_cache, "CACHE_BYTES", true);
    write_synthetic_file(recent_file, "RECENT_FILE_CONTENT", false); // Modified NOW (< 24h)
    write_synthetic_file(locked_file, "LOCKED_FILE_CONTENT", true);
    write_synthetic_file(secret_protected_file, "ARQUIVO_PESSOAL_PROTEGIDO", true);

    check(guard.validate_target(valid_thumb.wstring(), CategoryId::ThumbnailsAndWinCaches).allowed,
          "Permitir thumbcache_256.db na pasta Explorer sintetica");
    check(guard.validate_target(valid_spaced.wstring(), CategoryId::UserTemp).allowed,
          "Permitir arquivo com espacos e acentuacao dentro da raiz autorizada");
    check(guard.validate_target(valid_cache.wstring(), CategoryId::BrowserCaches).allowed,
          "Permitir arquivo de cache dentro de Cache\\Cache_Data");

    // ------------------------------------------------------------------
    // TEST 4: Non-existent path handling
    // ------------------------------------------------------------------
    fs::path nonexistent = temp_root / L"nao_existe_12345.tmp";
    check(PathGuard::check_file_lock(nonexistent.wstring()) == FileLockState::NotFound,
          "Tratar caminho inexistente sem erro (FileLockState::NotFound)");

    // ------------------------------------------------------------------
    // TEST 5: Directory Junction / Symbolic Link & Cloud Placeholder blocking
    // ------------------------------------------------------------------
    {
        std::wstring attr_reason;
        check(PathGuard::is_blocked_file_attributes(FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT, attr_reason),
              "Atributo FILE_ATTRIBUTE_REPARSE_POINT (symlink/junction) sempre bloqueado");
        check(PathGuard::is_blocked_file_attributes(FILE_ATTRIBUTE_ARCHIVE | 0x00400000 /* RECALL_ON_DATA_ACCESS */, attr_reason),
              "Atributo OneDrive/Cloud placeholder sempre bloqueado");
        check(!PathGuard::is_blocked_file_attributes(FILE_ATTRIBUTE_ARCHIVE, attr_reason),
              "Arquivo regular comum nao e marcado como reparse/cloud");
    }

    bool junction_created = create_directory_junction(junction_path, protected_target_dir);
    if (junction_created) {
        check(true, "Criar junction NTFS sintetica real para teste de bloqueio de links simbolicos");
        fs::path through_junction = junction_path / L"documento_secreto.txt";
        auto vr_j = guard.validate_target(through_junction.wstring(), CategoryId::UserTemp);
        check(!vr_j.allowed, "PathGuard bloqueia arquivo acessado atraves de junction/link simbolico real");
        auto vr_dir = guard.validate_traversal_dir(junction_path.wstring(), CategoryId::UserTemp);
        check(!vr_dir.allowed, "PathGuard bloqueia travessia de diretorio junction/link simbolico real");
    } else {
        // Also test against an existing Windows OS junction (e.g. C:\Documents and Settings) READ-ONLY
        DWORD os_j_attrs = GetFileAttributesW(L"C:\\Documents and Settings");
        if (os_j_attrs != INVALID_FILE_ATTRIBUTES && (os_j_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            std::wstring rep_reason;
            check(PathGuard::is_reparse_or_cloud_placeholder(L"C:\\Documents and Settings", rep_reason),
                  "Detectar junction real existente do NTFS (somente leitura)");
        } else {
            check(false, "Criar junction NTFS sintetica real para teste de bloqueio de links simbolicos");
        }
    }

    // ------------------------------------------------------------------
    // TEST 6: Locked / In-Use file detection + Scanner analysis
    // ------------------------------------------------------------------
    HANDLE lock_handle = CreateFileW(
        locked_file.wstring().c_str(),
        GENERIC_READ | GENERIC_WRITE,
        0, // Exclusive lock: simulates open program using the file
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    check(lock_handle != INVALID_HANDLE_VALUE, "Bloquear arquivo sintetico com handle exclusivo");
    check(PathGuard::check_file_lock(locked_file.wstring()) == FileLockState::InUse,
          "Detectar corretamente arquivo em uso (ERROR_SHARING_VIOLATION)");

    SafeScanner scanner(guard);
    ScanOptions scan_opts{};
    scan_opts.protect_recent_hours = 24;
    scan_opts.include_recycle_bin = false;
    scan_opts.include_explicit_downloads = false;

    std::atomic<bool> cancel{false};
    AnalysisReport analysis = scanner.analyze(scan_opts, cancel);

    check(!analysis.cancelled, "Analise concluida sem cancelamento");
    check(analysis.total_eligible_items == 3,
          "Analise identifica exatamente os 3 arquivos elegiveis antigos (spaced, cache, thumb)",
          "encontrados=" + std::to_string(analysis.total_eligible_items));
    const uint64_t expected_min_kept = junction_created ? 3 : 2;
    check(analysis.total_kept_items >= expected_min_kept,
          "Analise mantem arquivo recente (<24h), arquivo em uso e bloqueia junction quando presente",
          "mantidos=" + std::to_string(analysis.total_kept_items));
    if (junction_created) {
        check(analysis.total_blocked_security >= 1,
              "Analise contabiliza bloqueio de seguranca da junction real",
              "bloqueados=" + std::to_string(analysis.total_blocked_security));
    }

    // ------------------------------------------------------------------
    // TEST 7: Simulation mode deletes NOTHING and generates sanitized log
    // ------------------------------------------------------------------
    SafeCleaner cleaner(guard);
    std::set<CategoryId> all_cats = {
        CategoryId::UserTemp,
        CategoryId::BrowserCaches,
        CategoryId::ThumbnailsAndWinCaches
    };

    CleanOptions sim_opts{};
    sim_opts.simulation_mode = true;
    sim_opts.protect_recent_hours = 24;
    sim_opts.custom_logs_dir = logs_dir.wstring();

    CleanupReport sim_report = cleaner.clean(analysis, all_cats, sim_opts, cancel);
    check(sim_report.simulation_mode, "Modo simulacao marcado no relatorio");
    check(sim_report.removed_or_simulated_items == 3,
          "Modo simulacao lista exatamente os 3 itens que seriam removidos",
          "simulados=" + std::to_string(sim_report.removed_or_simulated_items));
    check(fs::exists(valid_spaced) && fs::exists(valid_cache) && fs::exists(valid_thumb) &&
              fs::exists(recent_file) && fs::exists(locked_file) && fs::exists(secret_protected_file),
          "Modo simulacao preserva 100% dos arquivos em disco sem apagar nada");

    // Verify log exists and NEVER contains file contents
    bool log_exists = !sim_report.log_file_path.empty() && fs::exists(sim_report.log_file_path);
    check(log_exists, "Log local de auditoria criado");
    if (log_exists) {
        std::ifstream ifs(fs::path(sim_report.log_file_path));
        std::string log_content((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
        check(log_content.find("CONTEUDO_CONFIDENCIAL_NAO_LOGAR_12345") == std::string::npos &&
                  log_content.find("THUMB_DATA_SECRET_TOKEN_XYZ") == std::string::npos,
              "Privacidade do log: nenhum conteudo de arquivo foi gravado no log");
        check(log_content.find("Simula") != std::string::npos,
              "Log contem metadados e resultado da simulacao");
    }

    // ------------------------------------------------------------------
    // TEST 8: Defender critical compromise classifier & cleanup safety lock
    // ------------------------------------------------------------------
    check(DefenderIntegration::is_critical_compromise_indicator(L"Ransom:Win32/LockBit.A", 5, true),
          "Detectar indicador critico de ransomware");
    check(DefenderIntegration::is_critical_compromise_indicator(L"TrojanSpy:Win32/RedLineStealer", 4, true),
          "Detectar indicador critico de roubo de credenciais (stealer)");
    check(DefenderIntegration::is_critical_compromise_indicator(L"HackTool:Win32/Mimikatz", 4, true),
          "Detectar indicador critico de ferramenta de credenciais (Mimikatz)");
    check(!DefenderIntegration::is_critical_compromise_indicator(L"PUA:Win32/SampleAdware", 1, false),
          "Nao classificar PUA baixa inativa como comprometimento critico");

    CleanOptions locked_by_threat_opts{};
    locked_by_threat_opts.simulation_mode = false;
    locked_by_threat_opts.block_due_to_active_threat = true;
    locked_by_threat_opts.custom_logs_dir = logs_dir.wstring();
    CleanupReport blocked_report = cleaner.clean(analysis, all_cats, locked_by_threat_opts, cancel);
    check(blocked_report.blocked_by_active_threat && fs::exists(valid_spaced),
          "Limpeza automatica interrompida quando ha indicio de comprometimento ativo no Defender");

    // ------------------------------------------------------------------
    // TEST 9: Real cleanup on isolated synthetic files (confirming target of junction & locked/recent survive!)
    // ------------------------------------------------------------------
    // Add a non-existent item to analysis to verify graceful handling during cleaning
    AnalysisReport analysis_with_missing = analysis;
    analysis_with_missing.categories[0].eligible_items.push_back(
        {nonexistent.wstring(), 100, CategoryId::UserTemp, false, false, true, L""});

    CleanOptions real_opts{};
    real_opts.simulation_mode = false;
    real_opts.allow_permanent_fallback_confirmed = true; // In sandbox test, allow fallback if Recycle Bin unavailable on test path
    real_opts.protect_recent_hours = 24;
    real_opts.custom_logs_dir = logs_dir.wstring();

    CleanupReport real_report = cleaner.clean(analysis_with_missing, all_cats, real_opts, cancel);
    check(!real_report.blocked_by_active_threat, "Limpeza real executada na sandbox isolada");
    check(!fs::exists(valid_spaced) && !fs::exists(valid_cache) && !fs::exists(valid_thumb),
          "Arquivos sinteticos elegiveis foram removidos com sucesso");
    check(fs::exists(recent_file), "Arquivo recente (<24h) permaneceu preservado");
    check(fs::exists(locked_file), "Arquivo em uso permaneceu preservado");
    check(fs::exists(secret_protected_file), "Arquivo protegido alvo da junction permaneceu 100% intacto");

    // Release exclusive lock and clean up synthetic test sandbox
    if (lock_handle != INVALID_HANDLE_VALUE) {
        CloseHandle(lock_handle);
    }
    remove_junction_only(junction_path);
    fs::remove_all(sandbox, ec);

    // ------------------------------------------------------------------
    // TEST 10: Diagnostics engine basic sanity (read-only)
    // ------------------------------------------------------------------
    SystemDiagnostics diag = SystemDiagnosticsEngine::collect(2ULL * 1024ULL * 1024ULL * 1024ULL);
    check(!diag.disks.empty(), "Diagnostico detecta ao menos uma unidade fixa do Windows");
    check(!diag.disclaimer.empty(), "Diagnostico inclui aviso honesto sobre desempenho e hardware");

    std::cout << "\n=== RESUMO DOS TESTES ===\n";
    std::cout << "Aprovados: " << g_passed << " | Falhas: " << g_failed << "\n";
    return (g_failed == 0) ? 0 : 1;
}
