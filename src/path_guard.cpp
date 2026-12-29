#include "path_guard.hpp"
#include "format_utils.hpp"

#include <windows.h>

#include <algorithm>
#include <array>
#include <vector>

#ifndef FILE_ATTRIBUTE_RECALL_ON_OPEN
#define FILE_ATTRIBUTE_RECALL_ON_OPEN 0x00040000
#endif
#ifndef FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
#define FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS 0x00400000
#endif

namespace limpeza {

namespace {

std::wstring strip_trailing_slashes(std::wstring p) {
    while (p.size() > 3 && (p.back() == L'\\' || p.back() == L'/')) {
        p.pop_back();
    }
    return p;
}

std::vector<std::wstring> split_segments(const std::wstring& path) {
    std::vector<std::wstring> segs;
    size_t start = 0;
    while (start < path.size()) {
        size_t pos = path.find(L'\\', start);
        if (pos == std::wstring::npos) {
            if (start < path.size()) segs.push_back(path.substr(start));
            break;
        }
        if (pos > start) segs.push_back(path.substr(start, pos - start));
        start = pos + 1;
    }
    return segs;
}

std::wstring basename_of(const std::wstring& path) {
    size_t pos = path.find_last_of(L'\\');
    if (pos == std::wstring::npos) return path;
    return path.substr(pos + 1);
}

bool dir_exists_and_not_reparse(const std::wstring& path) {
    DWORD attrs = GetFileAttributesW(path.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) return false;
    if ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) return false;
    if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return false;
    return true;
}

void add_chromium_browser_caches(PathGuard& guard, const std::wstring& user_data_dir) {
    if (!dir_exists_and_not_reparse(user_data_dir)) return;

    // Enumerate immediate profile directories (Default, Profile 1, Profile 2, etc.)
    WIN32_FIND_DATAW fd{};
    std::wstring pattern = user_data_dir + L"\\*";
    HANDLE h = FindFirstFileW(pattern.c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;

    static const std::array<const wchar_t*, 5> kSafeSubdirs = {
        L"Cache\\Cache_Data",
        L"Code Cache",
        L"GPUCache",
        L"GrShaderCache",
        L"ShaderCache"
    };

    do {
        std::wstring name = fd.cFileName;
        if (name == L"." || name == L"..") continue;
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) continue;
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) continue;

        std::wstring profile_dir = user_data_dir + L"\\" + name;
        for (const wchar_t* sub : kSafeSubdirs) {
            std::wstring candidate = profile_dir + L"\\" + sub;
            if (dir_exists_and_not_reparse(candidate)) {
                guard.add_authorized_root({CategoryId::BrowserCaches, candidate, false});
            }
        }
    } while (FindNextFileW(h, &fd));

    FindClose(h);

    // Also top-level GrShaderCache / ShaderCache inside User Data if present
    for (const wchar_t* top_sub : {L"GrShaderCache", L"ShaderCache"}) {
        std::wstring candidate = user_data_dir + L"\\" + top_sub;
        if (dir_exists_and_not_reparse(candidate)) {
            guard.add_authorized_root({CategoryId::BrowserCaches, candidate, false});
        }
    }
}

void add_firefox_caches(PathGuard& guard, const std::wstring& local_profiles_dir) {
    if (!dir_exists_and_not_reparse(local_profiles_dir)) return;

    WIN32_FIND_DATAW fd{};
    std::wstring pattern = local_profiles_dir + L"\\*";
    HANDLE h = FindFirstFileW(pattern.c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;

    do {
        std::wstring name = fd.cFileName;
        if (name == L"." || name == L"..") continue;
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) continue;
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) continue;

        std::wstring cache2 = local_profiles_dir + L"\\" + name + L"\\cache2\\entries";
        if (dir_exists_and_not_reparse(cache2)) {
            guard.add_authorized_root({CategoryId::BrowserCaches, cache2, false});
        }
    } while (FindNextFileW(h, &fd));

    FindClose(h);
}

std::wstring get_canonical_final_path(const std::wstring& path) {
    HANDLE h = CreateFileW(
        path.c_str(),
        0, // query metadata only
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) return {};

    std::wstring buf(32768, L'\0');
    DWORD len = GetFinalPathNameByHandleW(h, buf.data(), static_cast<DWORD>(buf.size()), FILE_NAME_NORMALIZED);
    CloseHandle(h);
    if (len == 0 || len >= buf.size()) return {};
    buf.resize(len);
    // Strip leading "\\?\" prefix if present
    if (buf.rfind(L"\\\\?\\", 0) == 0) {
        buf = buf.substr(4);
    }
    return strip_trailing_slashes(buf);
}

} // namespace

PathGuard::PathGuard() {
    std::wstring err;
    std::wstring norm;

    if (normalize_path_strict(get_known_env_dir(L"USERPROFILE"), norm, err)) {
        lower_user_profile_ = to_lower_ascii_and_unicode(norm);
    }
    if (normalize_path_strict(get_known_env_dir(L"APPDATA"), norm, err)) {
        lower_app_data_ = to_lower_ascii_and_unicode(norm);
    }
    if (normalize_path_strict(get_local_app_data_dir(), norm, err)) {
        lower_local_app_data_ = to_lower_ascii_and_unicode(norm);
    }
    if (normalize_path_strict(get_windows_dir(), norm, err)) {
        lower_windows_dir_ = to_lower_ascii_and_unicode(norm);
    }
    if (normalize_path_strict(get_user_downloads_dir(), norm, err)) {
        lower_downloads_dir_ = to_lower_ascii_and_unicode(norm);
    }
}

PathGuard PathGuard::create_system_default() {
    PathGuard guard;

    const std::wstring local_app_data = get_local_app_data_dir();
    const std::wstring win_dir = get_windows_dir();
    const std::wstring temp_env = get_known_env_dir(L"TEMP");
    const std::wstring tmp_env = get_known_env_dir(L"TMP");

    // 1. User Temp
    if (!temp_env.empty()) {
        guard.add_authorized_root({CategoryId::UserTemp, temp_env, false});
    }
    if (!tmp_env.empty() && to_lower_ascii_and_unicode(tmp_env) != to_lower_ascii_and_unicode(temp_env)) {
        guard.add_authorized_root({CategoryId::UserTemp, tmp_env, false});
    }
    if (!local_app_data.empty()) {
        std::wstring fallback_temp = local_app_data + L"\\Temp";
        guard.add_authorized_root({CategoryId::UserTemp, fallback_temp, false});
    }

    // 2. Windows Temp
    if (!win_dir.empty()) {
        guard.add_authorized_root({CategoryId::WindowsTemp, win_dir + L"\\Temp", false});
    }

    // 3. Recreateable Browser Caches ONLY (never cookies/logins/history/bookmarks/profiles)
    if (!local_app_data.empty()) {
        add_chromium_browser_caches(guard, local_app_data + L"\\Microsoft\\Edge\\User Data");
        add_chromium_browser_caches(guard, local_app_data + L"\\Google\\Chrome\\User Data");
        add_chromium_browser_caches(guard, local_app_data + L"\\BraveSoftware\\Brave-Browser\\User Data");
        add_chromium_browser_caches(guard, local_app_data + L"\\Vivaldi\\User Data");

        // Opera / Opera GX cache directories
        for (const wchar_t* opera_cache : {
                 L"\\Opera Software\\Opera Stable\\Cache\\Cache_Data",
                 L"\\Opera Software\\Opera GX Stable\\Cache\\Cache_Data"}) {
            std::wstring candidate = local_app_data + opera_cache;
            if (dir_exists_and_not_reparse(candidate)) {
                guard.add_authorized_root({CategoryId::BrowserCaches, candidate, false});
            }
        }

        // Firefox local cache2 only (never Roaming profile)
        add_firefox_caches(guard, local_app_data + L"\\Mozilla\\Firefox\\Profiles");

        // 4. Graphics Shader Caches (recreated automatically by drivers/games)
        for (const wchar_t* shader_rel : {
                 L"\\D3DSCache",
                 L"\\NVIDIA\\DXCache",
                 L"\\NVIDIA\\GLCache",
                 L"\\AMD\\DxCache",
                 L"\\AMD\\GLCache",
                 L"\\Intel\\ShaderCache"}) {
            std::wstring candidate = local_app_data + shader_rel;
            if (dir_exists_and_not_reparse(candidate)) {
                guard.add_authorized_root({CategoryId::ShaderCaches, candidate, false});
            }
        }

        // 5. Windows Thumbnails (strictly thumbcache_*.db / iconcache_*.db) and WinINet temp cache
        std::wstring explorer_cache = local_app_data + L"\\Microsoft\\Windows\\Explorer";
        if (dir_exists_and_not_reparse(explorer_cache)) {
            guard.add_authorized_root({CategoryId::ThumbnailsAndWinCaches, explorer_cache, true});
        }
        std::wstring inet_cache = local_app_data + L"\\Microsoft\\Windows\\INetCache\\IE";
        if (dir_exists_and_not_reparse(inet_cache)) {
            guard.add_authorized_root({CategoryId::ThumbnailsAndWinCaches, inet_cache, false});
        }
    }

    return guard;
}

bool PathGuard::normalize_path_strict(const std::wstring& raw, std::wstring& out_normalized, std::wstring& out_error) {
    out_normalized.clear();
    out_error.clear();

    if (raw.empty()) {
        out_error = L"Caminho vazio.";
        return false;
    }

    // Reject control characters or embedded NUL
    for (wchar_t ch : raw) {
        if (ch == L'\0' || (ch > 0 && ch < 32)) {
            out_error = L"Caminho cont\x00E9m caracteres inv\x00E1lidos.";
            return false;
        }
    }

    // Reject UNC, device namespace, raw NT, or extended prefix bypasses
    if (raw.size() >= 2 && (raw[0] == L'\\' || raw[0] == L'/') && (raw[1] == L'\\' || raw[1] == L'/')) {
        out_error = L"Caminhos de rede (UNC) ou de dispositivo n\x00E3o s\x00E3o permitidos.";
        return false;
    }

    // Must be an absolute drive path: "C:\..."
    if (raw.size() < 3 ||
        !((raw[0] >= L'A' && raw[0] <= L'Z') || (raw[0] >= L'a' && raw[0] <= L'z')) ||
        raw[1] != L':' ||
        (raw[2] != L'\\' && raw[2] != L'/')) {
        out_error = L"Caminho deve ser absoluto com letra de unidade (ex.: C:\\...).";
        return false;
    }

    // Reject Alternate Data Streams (colon after drive letter) or wildcards
    for (size_t i = 2; i < raw.size(); ++i) {
        if (raw[i] == L':') {
            out_error = L"Alternate Data Streams (:) n\x00E3o s\x00E3o permitidos.";
            return false;
        }
        if (raw[i] == L'*' || raw[i] == L'?') {
            out_error = L"Caracteres curinga (* ou ?) n\x00E3o s\x00E3o permitidos.";
            return false;
        }
    }

    // Convert forward slashes to backslashes and collapse duplicates
    std::wstring clean;
    clean.reserve(raw.size());
    bool prev_slash = false;
    for (wchar_t ch : raw) {
        if (ch == L'/' || ch == L'\\') {
            if (!prev_slash) {
                clean.push_back(L'\\');
                prev_slash = true;
            }
        } else {
            clean.push_back(ch);
            prev_slash = false;
        }
    }

    // Explicitly reject traversal segments "." or ".." BEFORE GetFullPathNameW
    auto segs = split_segments(clean);
    for (const auto& s : segs) {
        if (s == L"." || s == L"..") {
            out_error = L"Segmentos de navega\x00E7\x00E3o relativa (. ou ..) s\x00E3o bloqueados.";
            return false;
        }
    }

    // Normalize via Win32 GetFullPathNameW
    DWORD needed = GetFullPathNameW(clean.c_str(), 0, nullptr, nullptr);
    if (needed == 0) {
        out_error = L"Falha ao normalizar caminho.";
        return false;
    }
    std::wstring full(needed, L'\0');
    DWORD written = GetFullPathNameW(clean.c_str(), needed, full.data(), nullptr);
    if (written == 0 || written >= needed) {
        out_error = L"Falha ao obter caminho completo.";
        return false;
    }
    full.resize(written);
    full = strip_trailing_slashes(full);

    // Ensure drive letter uppercase
    if (full.size() >= 2 && full[0] >= L'a' && full[0] <= L'z') {
        full[0] = static_cast<wchar_t>(full[0] - L'a' + L'A');
    }

    out_normalized = full;
    return true;
}

bool PathGuard::is_protected_root_candidate(const std::wstring& lower_norm, std::wstring& out_reason) const {
    // Never allow drive roots (C:\, D:\), C:\Users, USERPROFILE, APPDATA, LOCALAPPDATA, C:\Windows
    if (lower_norm.size() <= 3) {
        out_reason = L"Raiz de unidade nunca pode ser categoria de limpeza.";
        return true;
    }
    if (lower_norm == L"c:\\users" || lower_norm == L"d:\\users") {
        out_reason = L"Pasta Users nunca pode ser categoria de limpeza.";
        return true;
    }
    if (!lower_user_profile_.empty() && lower_norm == lower_user_profile_) {
        out_reason = L"Pasta do perfil do usu\x00E1rio nunca pode ser categoria de limpeza.";
        return true;
    }
    if (!lower_app_data_.empty() && lower_norm == lower_app_data_) {
        out_reason = L"AppData\\Roaming nunca pode ser limpo amplamente.";
        return true;
    }
    if (!lower_local_app_data_.empty() && lower_norm == lower_local_app_data_) {
        out_reason = L"AppData\\Local nunca pode ser limpo amplamente.";
        return true;
    }
    if (!lower_windows_dir_.empty() && lower_norm == lower_windows_dir_) {
        out_reason = L"Pasta Windows nunca pode ser limpa amplamente.";
        return true;
    }
    // Also reject AppData itself (parent of Local/Roaming)
    if (lower_norm.ends_with(L"\\appdata")) {
        out_reason = L"Pasta AppData nunca pode ser limpa amplamente.";
        return true;
    }
    return false;
}

bool PathGuard::add_authorized_root(const AuthorizedRoot& root) {
    std::wstring norm;
    std::wstring err;
    if (!normalize_path_strict(root.root_path, norm, err)) {
        return false;
    }

    const std::wstring lower = to_lower_ascii_and_unicode(norm);
    std::wstring reason;
    if (is_protected_root_candidate(lower, reason)) {
        return false;
    }
    if (is_hard_blocked_path(lower, root.category, reason)) {
        return false;
    }
    // Also ensure the root itself is not a symlink/junction if it exists
    if (is_reparse_or_cloud_placeholder(norm, reason)) {
        return false;
    }

    // Avoid duplicates
    for (const auto& existing : roots_) {
        if (existing.category == root.category &&
            to_lower_ascii_and_unicode(existing.root_path) == lower) {
            return true;
        }
    }

    AuthorizedRoot copy = root;
    copy.root_path = norm;
    roots_.push_back(std::move(copy));
    return true;
}

bool PathGuard::add_explicit_download_file(const std::wstring& file_path) {
    std::wstring norm;
    std::wstring err;
    if (!normalize_path_strict(file_path, norm, err)) {
        return false;
    }
    const std::wstring lower = to_lower_ascii_and_unicode(norm);
    if (lower_downloads_dir_.empty() || !is_descendant_of(lower, lower_downloads_dir_)) {
        return false;
    }
    std::wstring rep_reason;
    if (is_reparse_or_cloud_placeholder(norm, rep_reason)) {
        return false;
    }
    DWORD attrs = GetFileAttributesW(norm.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        return false; // Only explicit individual files, never directories
    }
    explicit_downloads_.insert(lower);
    return true;
}

void PathGuard::clear_explicit_downloads() {
    explicit_downloads_.clear();
}

bool PathGuard::is_descendant_of(const std::wstring& child_lower, const std::wstring& parent_lower) {
    if (parent_lower.empty() || child_lower.size() <= parent_lower.size()) {
        return false;
    }
    if (child_lower.compare(0, parent_lower.size(), parent_lower) != 0) {
        return false;
    }
    return child_lower[parent_lower.size()] == L'\\';
}

bool PathGuard::has_blocked_segment(const std::wstring& lower_norm, CategoryId category, std::wstring& out_reason) {
    auto segs = split_segments(lower_norm);

    static const std::array<const wchar_t*, 28> kBlockedSegments = {
        L"documents", L"documentos",
        L"desktop", L"\x00E1rea de trabalho", L"area de trabalho",
        L"pictures", L"imagens",
        L"videos", L"v\x00ED" L"deos",
        L"music", L"m\x00FA" L"sicas", L"musicas",
        L"saved games", L"jogos salvos",
        L"onedrive", L"google drive", L"dropbox", L"iclouddrive", L"icloud",
        L"virtualbox vms", L"vmware", L"hyper-v",
        L".git",
        L"windows defender", L"defender",
        L"$recycle.bin", L"system volume information", L"recovery"
    };

    for (size_t i = 1; i < segs.size(); ++i) {
        const std::wstring& seg = segs[i];
        for (const wchar_t* blocked : kBlockedSegments) {
            if (seg == blocked || (std::wstring(blocked) == L"onedrive" && seg.rfind(L"onedrive", 0) == 0)) {
                out_reason = L"Caminho pertence a pasta pessoal, nuvem, projeto, VM ou seguran\x00E7" L"a protegida (" + seg + L").";
                return true;
            }
        }
        if (seg == L"downloads" && category != CategoryId::ExplicitDownloads) {
            out_reason = L"Pasta Downloads \x00E9 preservada por padr\x00E3o (requer sele\x00E7\x00E3o individual expl\x00ED" L"cita).";
            return true;
        }
    }
    return false;
}

bool PathGuard::has_sensitive_filename(const std::wstring& lower_norm, std::wstring& out_reason) {
    const std::wstring name = basename_of(lower_norm);
    static const std::array<const wchar_t*, 20> kSensitiveNames = {
        L"login data", L"login data-journal", L"cookies", L"cookies-journal",
        L"web data", L"history", L"bookmarks", L"bookmarks.bak",
        L"preferences", L"secure preferences", L"local state",
        L"key4.db", L"logins.json", L"places.sqlite", L"cookies.sqlite", L"cert9.db",
        L"ntuser.dat", L"usrclass.dat", L"bootmgr", L"bcd"
    };
    for (const wchar_t* s : kSensitiveNames) {
        if (name == s) {
            out_reason = L"Arquivo sens\x00EDvel de perfil, navegador ou inicializa\x00E7\x00E3o protegido (" + name + L").";
            return true;
        }
    }
    return false;
}

bool PathGuard::is_hard_blocked_path(const std::wstring& lower_norm, CategoryId category, std::wstring& out_reason) const {
    if (lower_norm.size() <= 3) {
        out_reason = L"Raiz da unidade \x00E9 bloqueada.";
        return true;
    }

    // Critical Windows / System paths
    static const std::array<const wchar_t*, 19> kCriticalPrefixes = {
        L":\\windows\\system32",
        L":\\windows\\syswow64",
        L":\\windows\\winsxs",
        L":\\windows\\boot",
        L":\\windows\\servicing",
        L":\\windows\\softwaredistribution",
        L":\\windows\\systemapps",
        L":\\windows\\inf",
        L":\\windows\\logs",
        L":\\windows\\security",
        L":\\windows\\installer",
        L":\\windows\\drivers",
        L":\\program files",
        L":\\program files (x86)",
        L":\\programdata\\microsoft\\windows defender",
        L":\\boot",
        L":\\efi",
        L":\\recovery",
        L":\\system volume information"
    };

    const std::wstring without_drive = lower_norm.substr(1); // ":\..."
    for (const wchar_t* prefix : kCriticalPrefixes) {
        std::wstring p(prefix);
        if (without_drive == p ||
            (without_drive.size() > p.size() &&
             without_drive.compare(0, p.size(), p) == 0 &&
             without_drive[p.size()] == L'\\')) {
            out_reason = L"Caminho cr\x00EDtico do sistema Windows protegido.";
            return true;
        }
    }

    if (has_blocked_segment(lower_norm, category, out_reason)) {
        return true;
    }
    if (has_sensitive_filename(lower_norm, out_reason)) {
        return true;
    }

    return false;
}

bool PathGuard::matches_thumbnail_pattern(const std::wstring& lower_filename) {
    bool prefix_ok = (lower_filename.rfind(L"thumbcache_", 0) == 0) ||
                     (lower_filename.rfind(L"iconcache_", 0) == 0);
    bool suffix_ok = lower_filename.ends_with(L".db");
    return prefix_ok && suffix_ok;
}

bool PathGuard::is_blocked_file_attributes(unsigned long attrs, std::wstring& out_reason) {
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        return false; // Non-existent path is not a reparse point
    }
    if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        out_reason = L"Bloqueado: link simb\x00F3lico, junction ou ponto de nova an\x00E1lise detectado.";
        return true;
    }
    if ((attrs & (FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | FILE_ATTRIBUTE_OFFLINE)) != 0) {
        out_reason = L"Bloqueado: arquivo gerenciado por sincroniza\x00E7\x00E3o na nuvem (OneDrive/Placeholder).";
        return true;
    }
    return false;
}

bool PathGuard::is_reparse_or_cloud_placeholder(const std::wstring& path, std::wstring& out_reason) {
    DWORD attrs = GetFileAttributesW(path.c_str());
    return is_blocked_file_attributes(attrs, out_reason);
}

PathValidationResult PathGuard::validate_target(const std::wstring& raw_path, CategoryId category) const {
    PathValidationResult res{};
    std::wstring norm;
    std::wstring err;
    if (!normalize_path_strict(raw_path, norm, err)) {
        res.allowed = false;
        res.reason = err;
        return res;
    }
    res.normalized_path = norm;
    const std::wstring lower = to_lower_ascii_and_unicode(norm);

    // 1. Hard blocklist check (defense in depth)
    std::wstring block_reason;
    if (is_protected_root_candidate(lower, block_reason) ||
        is_hard_blocked_path(lower, category, block_reason)) {
        res.allowed = false;
        res.reason = block_reason;
        return res;
    }

    // 2. Special handling for ExplicitDownloads: ONLY exact user-picked files
    if (category == CategoryId::ExplicitDownloads) {
        if (explicit_downloads_.find(lower) == explicit_downloads_.end()) {
            res.allowed = false;
            res.reason = L"Arquivo em Downloads n\x00E3o foi selecionado explicitamente pelo usu\x00E1rio.";
            return res;
        }
        std::wstring rep_reason;
        if (is_reparse_or_cloud_placeholder(norm, rep_reason)) {
            res.allowed = false;
            res.reason = rep_reason;
            return res;
        }
        res.allowed = true;
        res.reason = L"Autorizado por sele\x00E7\x00E3o expl\x00ED" L"cita do usu\x00E1rio.";
        return res;
    }

    // 3. Must strictly reside inside an authorized root for this category
    const AuthorizedRoot* matched_root = nullptr;
    std::wstring matched_root_lower;
    for (const auto& r : roots_) {
        if (r.category != category) continue;
        std::wstring r_lower = to_lower_ascii_and_unicode(r.root_path);
        if (lower == r_lower) {
            res.allowed = false;
            res.reason = L"N\x00E3o \x00E9 permitido remover a pasta raiz da categoria.";
            return res;
        }
        if (is_descendant_of(lower, r_lower)) {
            matched_root = &r;
            matched_root_lower = std::move(r_lower);
            break;
        }
    }

    if (matched_root == nullptr) {
        res.allowed = false;
        res.reason = L"Caminho fora das pastas autorizadas para a categoria.";
        return res;
    }

    // 4. Thumbnail-only root restriction
    if (matched_root->thumbnails_only) {
        std::wstring fname = basename_of(lower);
        if (!matches_thumbnail_pattern(fname)) {
            res.allowed = false;
            res.reason = L"Na pasta Explorer, apenas thumbcache_*.db e iconcache_*.db s\x00E3o permitidos.";
            return res;
        }
    }

    // 5. Walk EVERY component from matched_root down to norm to detect any intermediate junction/symlink
    {
        std::wstring rep_reason;
        if (is_reparse_or_cloud_placeholder(matched_root->root_path, rep_reason)) {
            res.allowed = false;
            res.reason = rep_reason;
            return res;
        }

        size_t pos = matched_root->root_path.size();
        while (pos < norm.size()) {
            size_t next_slash = norm.find(L'\\', pos + 1);
            std::wstring prefix = (next_slash == std::wstring::npos) ? norm : norm.substr(0, next_slash);
            if (is_reparse_or_cloud_placeholder(prefix, rep_reason)) {
                res.allowed = false;
                res.reason = rep_reason;
                return res;
            }
            if (next_slash == std::wstring::npos) break;
            pos = next_slash;
        }
    }

    // 6. If target exists, verify canonical resolved final path stays within canonical root
    DWORD target_attrs = GetFileAttributesW(norm.c_str());
    if (target_attrs != INVALID_FILE_ATTRIBUTES) {
        std::wstring final_root = get_canonical_final_path(matched_root->root_path);
        std::wstring final_target = get_canonical_final_path(norm);
        if (!final_root.empty() && !final_target.empty()) {
            std::wstring fr_lower = to_lower_ascii_and_unicode(final_root);
            std::wstring ft_lower = to_lower_ascii_and_unicode(final_target);
            if (!is_descendant_of(ft_lower, fr_lower)) {
                res.allowed = false;
                res.reason = L"Bloqueado: caminho real resolvido aponta para fora da pasta autorizada.";
                return res;
            }
        }
    }

    res.allowed = true;
    res.reason = L"Caminho validado com seguran\x00E7" L"a.";
    return res;
}

PathValidationResult PathGuard::validate_traversal_dir(const std::wstring& dir_path, CategoryId category) const {
    PathValidationResult res{};
    std::wstring norm;
    std::wstring err;
    if (!normalize_path_strict(dir_path, norm, err)) {
        res.allowed = false;
        res.reason = err;
        return res;
    }
    res.normalized_path = norm;
    const std::wstring lower = to_lower_ascii_and_unicode(norm);

    std::wstring block_reason;
    if (is_protected_root_candidate(lower, block_reason) ||
        is_hard_blocked_path(lower, category, block_reason)) {
        res.allowed = false;
        res.reason = block_reason;
        return res;
    }

    bool matches_root_or_child = false;
    for (const auto& r : roots_) {
        if (r.category != category) continue;
        std::wstring r_lower = to_lower_ascii_and_unicode(r.root_path);
        if (lower == r_lower || is_descendant_of(lower, r_lower)) {
            matches_root_or_child = true;
            break;
        }
    }
    if (!matches_root_or_child) {
        res.allowed = false;
        res.reason = L"Diret\x00F3rio fora das ra\x00EDzes autorizadas.";
        return res;
    }

    std::wstring rep_reason;
    if (is_reparse_or_cloud_placeholder(norm, rep_reason)) {
        res.allowed = false;
        res.reason = rep_reason;
        return res;
    }

    res.allowed = true;
    res.reason = L"Diret\x00F3rio autorizado para leitura.";
    return res;
}

FileLockState PathGuard::check_file_lock(const std::wstring& path) {
    HANDLE h = CreateFileW(
        path.c_str(),
        GENERIC_READ | GENERIC_WRITE,
        0, // Request exclusive access to verify nobody holds an open handle
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);

    if (h != INVALID_HANDLE_VALUE) {
        CloseHandle(h);
        return FileLockState::Unlocked;
    }

    DWORD err = GetLastError();
    if (err == ERROR_SHARING_VIOLATION || err == ERROR_LOCK_VIOLATION) {
        return FileLockState::InUse;
    }
    if (err == ERROR_ACCESS_DENIED) {
        return FileLockState::AccessDenied;
    }
    if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
        return FileLockState::NotFound;
    }
    return FileLockState::OtherError;
}

bool PathGuard::is_file_recent_hours(const std::wstring& path, uint64_t hours_threshold) {
    if (hours_threshold == 0) return false;

    WIN32_FILE_ATTRIBUTE_DATA data{};
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &data)) {
        return false;
    }

    FILETIME now_ft{};
    GetSystemTimeAsFileTime(&now_ft);

    ULARGE_INTEGER now_u{};
    now_u.LowPart = now_ft.dwLowDateTime;
    now_u.HighPart = now_ft.dwHighDateTime;

    ULARGE_INTEGER write_u{};
    write_u.LowPart = data.ftLastWriteTime.dwLowDateTime;
    write_u.HighPart = data.ftLastWriteTime.dwHighDateTime;

    // Future timestamps are treated as recent (safe default)
    if (write_u.QuadPart >= now_u.QuadPart) {
        return true;
    }

    const uint64_t diff_100ns = now_u.QuadPart - write_u.QuadPart;
    const uint64_t threshold_100ns = hours_threshold * 3600ULL * 10000000ULL;
    return diff_100ns < threshold_100ns;
}

} // namespace limpeza
