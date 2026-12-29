#include "defender.hpp"
#include "format_utils.hpp"

#include <windows.h>
#include <comdef.h>
#include <objbase.h>
#include <shellapi.h>
#include <wbemidl.h>

#include <algorithm>
#include <array>
#include <sstream>
#include <vector>

namespace limpeza {

namespace {

std::wstring format_cim_datetime(const std::wstring& cim) {
    // Format: yyyymmddHHMMSS.mmmmmm+UUU
    if (cim.size() < 14) return cim;
    return cim.substr(0, 4) + L"-" + cim.substr(4, 2) + L"-" + cim.substr(6, 2) + L" " +
           cim.substr(8, 2) + L":" + cim.substr(10, 2) + L":" + cim.substr(12, 2);
}

std::wstring severity_id_to_text(int severity_id) {
    switch (severity_id) {
        case 1: return L"Baixa";
        case 2: return L"Moderada";
        case 4: return L"Alta";
        case 5: return L"Grave";
        default: return L"Desconhecida";
    }
}

std::wstring recommended_action_for_severity(int severity_id) {
    if (severity_id >= 4) {
        return L"Quarentena ou remedia\x00E7\x00E3o imediata recomendada pelo Microsoft Defender";
    }
    return L"Quarentena recomendada pelo Microsoft Defender";
}

bool query_windefend_service_running() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, L"WinDefend", SERVICE_QUERY_STATUS);
    bool running = false;
    if (svc) {
        SERVICE_STATUS status{};
        if (QueryServiceStatus(svc, &status)) {
            running = (status.dwCurrentState == SERVICE_RUNNING);
        }
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return running;
}

int variant_to_int_def(const VARIANT& v, int fallback = 0) {
    if (v.vt == VT_I2) return v.iVal;
    if (v.vt == VT_UI2) return v.uiVal;
    if (v.vt == VT_I4) return v.lVal;
    if (v.vt == VT_UI4) return static_cast<int>(v.ulVal);
    if (v.vt == VT_UI1) return v.bVal;
    if (v.vt == VT_BOOL) return (v.boolVal != VARIANT_FALSE) ? 1 : 0;
    return fallback;
}

std::vector<std::wstring> variant_to_string_array(const VARIANT& v) {
    std::vector<std::wstring> out;
    if ((v.vt & VT_ARRAY) && v.parray != nullptr) {
        LONG lb = 0, ub = -1;
        SafeArrayGetLBound(v.parray, 1, &lb);
        SafeArrayGetUBound(v.parray, 1, &ub);
        for (LONG i = lb; i <= ub; ++i) {
            BSTR item = nullptr;
            if (SUCCEEDED(SafeArrayGetElement(v.parray, &i, &item)) && item != nullptr) {
                out.emplace_back(item);
                SysFreeString(item);
            }
        }
    } else if (v.vt == VT_BSTR && v.bstrVal != nullptr) {
        out.emplace_back(v.bstrVal);
    }
    return out;
}

void query_wmi_defender_threats(IWbemServices* services, std::vector<DefenderThreat>& out_threats) {
    IEnumWbemClassObject* enumerator = nullptr;
    BSTR lang = SysAllocString(L"WQL");
    BSTR query = SysAllocString(L"SELECT ThreatID, ThreatName, SeverityID, IsActive, Resources FROM MSFT_MpThreat");
    HRESULT hr = services->ExecQuery(lang, query, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr, &enumerator);
    SysFreeString(lang);
    SysFreeString(query);

    if (FAILED(hr) || !enumerator) return;

    IWbemClassObject* obj = nullptr;
    ULONG returned = 0;
    while (enumerator->Next(static_cast<LONG>(WBEM_INFINITE), 1, &obj, &returned) == S_OK && returned > 0) {
        DefenderThreat t{};
        VARIANT v{};
        VariantInit(&v);

        if (SUCCEEDED(obj->Get(L"ThreatID", 0, &v, nullptr, nullptr))) {
            if (v.vt == VT_BSTR && v.bstrVal) t.threat_id = v.bstrVal;
            else if (v.vt == VT_I8) t.threat_id = std::to_wstring(v.llVal);
            else if (v.vt == VT_UI8) t.threat_id = std::to_wstring(v.ullVal);
            else t.threat_id = std::to_wstring(variant_to_int_def(v, 0));
        }
        VariantClear(&v);

        if (SUCCEEDED(obj->Get(L"ThreatName", 0, &v, nullptr, nullptr)) && v.vt == VT_BSTR && v.bstrVal) {
            t.name = v.bstrVal;
        }
        VariantClear(&v);

        if (SUCCEEDED(obj->Get(L"SeverityID", 0, &v, nullptr, nullptr))) {
            t.severity_id = variant_to_int_def(v, 0);
            t.severity = severity_id_to_text(t.severity_id);
        }
        VariantClear(&v);

        bool is_active = false;
        if (SUCCEEDED(obj->Get(L"IsActive", 0, &v, nullptr, nullptr))) {
            is_active = (variant_to_int_def(v, 0) != 0);
        }
        VariantClear(&v);

        t.status = is_active ? L"Ativa (requer a\x00E7\x00E3o)" : L"Detectada / Em hist\x00F3rico";
        t.recommended_action = recommended_action_for_severity(t.severity_id);

        if (SUCCEEDED(obj->Get(L"Resources", 0, &v, nullptr, nullptr))) {
            t.resources = variant_to_string_array(v);
        }
        VariantClear(&v);

        t.is_critical_compromise = DefenderIntegration::is_critical_compromise_indicator(t.name, t.severity_id, is_active);

        if (is_active || !t.name.empty()) {
            out_threats.push_back(std::move(t));
        }
        obj->Release();
    }
    enumerator->Release();
}

void parse_mpcmdrun_output_threats(const std::wstring& output, std::vector<DefenderThreat>& threats) {
    // Fallback parser if WMI MSFT_MpThreat could not be queried
    if (!threats.empty()) return;

    std::wistringstream iss(output);
    std::wstring line;
    DefenderThreat current{};
    bool has_current = false;

    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == L'\r') line.pop_back();
        std::wstring lower = to_lower_ascii_and_unicode(line);

        if (lower.find(L"threat ") != std::wstring::npos && lower.find(L":") != std::wstring::npos) {
            if (has_current && !current.name.empty()) {
                threats.push_back(current);
            }
            current = DefenderThreat{};
            has_current = true;
            size_t pos = line.find(L':');
            if (pos != std::wstring::npos && pos + 1 < line.size()) {
                current.name = line.substr(pos + 1);
                while (!current.name.empty() && current.name.front() == L' ') current.name.erase(current.name.begin());
            }
            current.severity = L"Alta / Informada pelo Defender";
            current.severity_id = 4;
            current.status = L"Detectada nesta verifica\x00E7\x00E3o";
            current.recommended_action = L"Abrir Hist\x00F3rico de Prote\x00E7\x00E3o e aplicar quarentena/remedia\x00E7\x00E3o do Defender";
            current.is_critical_compromise = DefenderIntegration::is_critical_compromise_indicator(current.name, 4, true);
        } else if (has_current && (lower.find(L"file:") != std::wstring::npos || lower.find(L"containerfile:") != std::wstring::npos)) {
            current.resources.push_back(line);
        }
    }
    if (has_current && !current.name.empty()) {
        threats.push_back(current);
    }
}

} // namespace

std::wstring DefenderIntegration::find_official_mpcmdrun() {
    // 1. Official Windows 11 updated Defender platform path:
    //    C:\ProgramData\Microsoft\Windows Defender\Platform\<latest>\MpCmdRun.exe
    const std::wstring platform_root = L"C:\\ProgramData\\Microsoft\\Windows Defender\\Platform";
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((platform_root + L"\\*").c_str(), &fd);
    std::vector<std::wstring> versions;
    if (h != INVALID_HANDLE_VALUE) {
        do {
            std::wstring name = fd.cFileName;
            if (name == L"." || name == L"..") continue;
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
                (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0) {
                std::wstring candidate = platform_root + L"\\" + name + L"\\MpCmdRun.exe";
                if (GetFileAttributesW(candidate.c_str()) != INVALID_FILE_ATTRIBUTES) {
                    versions.push_back(candidate);
                }
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    if (!versions.empty()) {
        std::sort(versions.begin(), versions.end());
        return versions.back();
    }

    // 2. Classic built-in path
    const std::wstring fallback = L"C:\\Program Files\\Windows Defender\\MpCmdRun.exe";
    if (GetFileAttributesW(fallback.c_str()) != INVALID_FILE_ATTRIBUTES) {
        return fallback;
    }
    return {};
}

bool DefenderIntegration::is_critical_compromise_indicator(const std::wstring& threat_name, int severity_id, bool is_active) {
    std::wstring lower = to_lower_ascii_and_unicode(threat_name);
    static const std::array<const wchar_t*, 20> kCriticalKeywords = {
        L"ransom", L"cryptolocker", L"lockbit", L"wannacry", L"ryuk", L"conti", L"blackcat",
        L"pws:", L"psw", L"stealer", L"infostealer", L"redline", L"lumma", L"raccoon", L"vidar",
        L"mimikatz", L"trojanspy", L"keylogger", L"backdoor", L"cobaltstrike"
    };
    for (const wchar_t* kw : kCriticalKeywords) {
        if (lower.find(kw) != std::wstring::npos) {
            return true;
        }
    }
    if (is_active && severity_id >= 5) {
        return true;
    }
    return false;
}

std::wstring DefenderIntegration::compromise_emergency_guidance() {
    return L"ALERTA CR\x00CDTICO DE SEGURAN\x00C7" L"A:\r\n"
           L"H\x00E1 ind\x00ED" L"cios de amea\x00E7" L"a grave (ransomware, roubo de credenciais ou comprometimento ativo).\r\n"
           L"1. A limpeza autom\x00E1tica foi INTERROMPIDA para preservar logs e evid\x00EAncias de seguran\x00E7" L"a.\r\n"
           L"2. DESCONECTE imediatamente este computador da rede (desligue o Wi-Fi ou desconecte o cabo de rede).\r\n"
           L"3. N\x00E3o apague arquivos suspeitos nem logs manualmente.\r\n"
           L"4. Abra o Hist\x00F3rico de Prote\x00E7\x00E3o do Microsoft Defender e siga as a\x00E7\x00F5es oficiais de quarentena/remedia\x00E7\x00E3o ou execute o Microsoft Defender Offline.\r\n"
           L"5. Em caso de suspeita de roubo de credenciais, altere suas senhas a partir de outro dispositivo limpo.";
}

DefenderStatus DefenderIntegration::query_status() {
    DefenderStatus st{};
    st.checked_at = current_timestamp();
    st.mpcmdrun_path = find_official_mpcmdrun();
    st.service_running = query_windefend_service_running();

    HRESULT hr_com = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    bool should_uninit = SUCCEEDED(hr_com);

    CoInitializeSecurity(nullptr, -1, nullptr, nullptr,
                         RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE,
                         nullptr, EOAC_NONE, nullptr);

    IWbemLocator* locator = nullptr;
    HRESULT hr = CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&locator));
    if (SUCCEEDED(hr) && locator) {
        IWbemServices* services = nullptr;
        BSTR ns = SysAllocString(L"ROOT\\Microsoft\\Windows\\Defender");
        hr = locator->ConnectServer(ns, nullptr, nullptr, nullptr, 0, nullptr, nullptr, &services);
        SysFreeString(ns);

        if (SUCCEEDED(hr) && services) {
            CoSetProxyBlanket(services, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr,
                              RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);

            IEnumWbemClassObject* enumerator = nullptr;
            BSTR lang = SysAllocString(L"WQL");
            BSTR query = SysAllocString(
                L"SELECT AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled, "
                L"AntivirusSignatureVersion, AntivirusSignatureAge, AntivirusSignatureLastUpdated, "
                L"QuickScanEndTime, FullScanEndTime FROM MSFT_MpComputerStatus");
            hr = services->ExecQuery(lang, query, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr, &enumerator);
            SysFreeString(lang);
            SysFreeString(query);

            if (SUCCEEDED(hr) && enumerator) {
                IWbemClassObject* obj = nullptr;
                ULONG returned = 0;
                if (enumerator->Next(static_cast<LONG>(WBEM_INFINITE), 1, &obj, &returned) == S_OK && returned > 0) {
                    st.available = true;
                    VARIANT v{};
                    VariantInit(&v);

                    if (SUCCEEDED(obj->Get(L"AMServiceEnabled", 0, &v, nullptr, nullptr))) {
                        st.service_running = (variant_to_int_def(v, 0) != 0);
                    }
                    VariantClear(&v);
                    if (SUCCEEDED(obj->Get(L"AntivirusEnabled", 0, &v, nullptr, nullptr))) {
                        st.antivirus_enabled = (variant_to_int_def(v, 0) != 0);
                    }
                    VariantClear(&v);
                    if (SUCCEEDED(obj->Get(L"RealTimeProtectionEnabled", 0, &v, nullptr, nullptr))) {
                        st.realtime_protection_enabled = (variant_to_int_def(v, 0) != 0);
                    }
                    VariantClear(&v);
                    if (SUCCEEDED(obj->Get(L"AntivirusSignatureVersion", 0, &v, nullptr, nullptr)) && v.vt == VT_BSTR && v.bstrVal) {
                        st.signature_version = v.bstrVal;
                    }
                    VariantClear(&v);
                    if (SUCCEEDED(obj->Get(L"AntivirusSignatureAge", 0, &v, nullptr, nullptr))) {
                        st.signature_age_days = variant_to_int_def(v, -1);
                        if (st.signature_age_days >= 3) {
                            st.signatures_outdated = true;
                        }
                    }
                    VariantClear(&v);
                    if (SUCCEEDED(obj->Get(L"AntivirusSignatureLastUpdated", 0, &v, nullptr, nullptr)) && v.vt == VT_BSTR && v.bstrVal) {
                        st.signature_last_updated = format_cim_datetime(v.bstrVal);
                    }
                    VariantClear(&v);
                    if (SUCCEEDED(obj->Get(L"QuickScanEndTime", 0, &v, nullptr, nullptr)) && v.vt == VT_BSTR && v.bstrVal) {
                        st.quick_scan_end_time = format_cim_datetime(v.bstrVal);
                    }
                    VariantClear(&v);
                    if (SUCCEEDED(obj->Get(L"FullScanEndTime", 0, &v, nullptr, nullptr)) && v.vt == VT_BSTR && v.bstrVal) {
                        st.full_scan_end_time = format_cim_datetime(v.bstrVal);
                    }
                    VariantClear(&v);

                    obj->Release();
                }
                enumerator->Release();
            }

            query_wmi_defender_threats(services, st.active_threats);
            services->Release();
        }
        locator->Release();
    }

    if (should_uninit) CoUninitialize();

    for (const auto& t : st.active_threats) {
        if (t.is_critical_compromise) {
            st.compromise_suspected = true;
            break;
        }
    }

    // Build clear warning if Defender is unavailable, disabled, or outdated
    if (!st.available) {
        if (!st.mpcmdrun_path.empty()) {
            st.warning_message =
                L"Aviso: n\x00E3o foi poss\x00EDvel consultar o estado completo do Microsoft Defender via WMI "
                L"(pode estar gerenciado por outro antiv\x00EDrus, desativado ou restrito por pol\x00EDtica). "
                L"O execut\x00E1vel oficial MpCmdRun.exe est\x00E1 presente em: " + st.mpcmdrun_path;
        } else {
            st.warning_message =
                L"Aviso: Microsoft Defender n\x00E3o est\x00E1 dispon\x00EDvel ou est\x00E1 desativado neste computador. "
                L"Verifique a Seguran\x00E7" L"a do Windows.";
        }
    } else if (!st.service_running || !st.antivirus_enabled || !st.realtime_protection_enabled) {
        st.warning_message =
            L"ATEN\x00C7\x00C3O: O Microsoft Defender ou a Prote\x00E7\x00E3o em Tempo Real est\x00E1 DESATIVADA. "
            L"Verifique a Seguran\x00E7" L"a do Windows imediatamente.";
    } else if (st.signatures_outdated) {
        st.warning_message =
            L"Aviso: As defini\x00E7\x00F5es de v\x00EDrus do Microsoft Defender est\x00E3o desatualizadas h\x00E1 " +
            std::to_wstring(st.signature_age_days) + L" dia(s). Atualize pelo Windows Update / Seguran\x00E7" L"a do Windows.";
    }

    return st;
}

DefenderScanResult DefenderIntegration::run_scan(DefenderScanType scan_type,
                                                 const std::atomic<bool>& cancel_flag,
                                                 const ProgressCallback& progress_cb) {
    DefenderScanResult res{};
    res.scan_type = scan_type;
    res.started_at = current_timestamp();

    std::wstring mpcmdrun = find_official_mpcmdrun();
    if (mpcmdrun.empty()) {
        res.succeeded = false;
        res.finished_at = current_timestamp();
        res.summary = L"Microsoft Defender (MpCmdRun.exe) n\x00E3o encontrado. Verifique se o Defender est\x00E1 instalado e ativo na Seguran\x00E7" L"a do Windows.";
        return res;
    }

    const std::wstring scan_label = (scan_type == DefenderScanType::Full)
                                        ? L"Verifica\x00E7\x00E3o completa do Microsoft Defender"
                                        : L"Verifica\x00E7\x00E3o r\x00E1pida do Microsoft Defender";

    if (progress_cb) {
        progress_cb(10, L"Iniciando " + scan_label + L"...");
    }

    std::wstring cmdline = L"\"" + mpcmdrun + L"\" -Scan -ScanType " +
                           (scan_type == DefenderScanType::Full ? L"2" : L"1");

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE read_pipe = nullptr;
    HANDLE write_pipe = nullptr;
    if (!CreatePipe(&read_pipe, &write_pipe, &sa, 0)) {
        res.finished_at = current_timestamp();
        res.summary = L"Falha interna ao criar pipe para acompanhar o Microsoft Defender.";
        return res;
    }
    SetHandleInformation(read_pipe, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = write_pipe;
    si.hStdError = write_pipe;

    PROCESS_INFORMATION pi{};
    std::vector<wchar_t> mutable_cmd(cmdline.begin(), cmdline.end());
    mutable_cmd.push_back(L'\0');

    BOOL created = CreateProcessW(
        mpcmdrun.c_str(),
        mutable_cmd.data(),
        nullptr,
        nullptr,
        TRUE,
        CREATE_NO_WINDOW,
        nullptr,
        nullptr,
        &si,
        &pi);

    CloseHandle(write_pipe);

    if (!created) {
        DWORD err = GetLastError();
        CloseHandle(read_pipe);
        res.finished_at = current_timestamp();
        res.elevation_recommended = (err == ERROR_ACCESS_DENIED || err == ERROR_ELEVATION_REQUIRED);
        res.summary = L"N\x00E3o foi poss\x00EDvel iniciar o MpCmdRun.exe (c\x00F3" L"digo " + std::to_wstring(err) + L").";
        return res;
    }

    std::string raw_bytes;
    char buffer[2048];
    int tick = 15;

    while (true) {
        if (cancel_flag.load()) {
            TerminateProcess(pi.hProcess, 1);
            res.cancelled = true;
            break;
        }

        DWORD avail = 0;
        while (PeekNamedPipe(read_pipe, nullptr, 0, nullptr, &avail, nullptr) && avail > 0) {
            DWORD to_read = (avail < sizeof(buffer)) ? avail : static_cast<DWORD>(sizeof(buffer));
            DWORD read_now = 0;
            if (ReadFile(read_pipe, buffer, to_read, &read_now, nullptr) && read_now > 0) {
                raw_bytes.append(buffer, read_now);
            } else {
                break;
            }
        }

        DWORD wait_res = WaitForSingleObject(pi.hProcess, 250);
        if (wait_res == WAIT_OBJECT_0) {
            // Drain remaining pipe output
            while (PeekNamedPipe(read_pipe, nullptr, 0, nullptr, &avail, nullptr) && avail > 0) {
                DWORD to_read = (avail < sizeof(buffer)) ? avail : static_cast<DWORD>(sizeof(buffer));
                DWORD read_now = 0;
                if (ReadFile(read_pipe, buffer, to_read, &read_now, nullptr) && read_now > 0) {
                    raw_bytes.append(buffer, read_now);
                } else {
                    break;
                }
            }
            break;
        }

        if (progress_cb) {
            tick = (tick >= 90) ? 20 : (tick + 5);
            progress_cb(tick, scan_label + L" em andamento...");
        }
    }

    DWORD exit_code = 0;
    GetExitCodeProcess(pi.hProcess, &exit_code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    CloseHandle(read_pipe);

    res.exit_code = static_cast<int>(exit_code);
    res.raw_output = utf8_to_wide(raw_bytes);
    res.finished_at = current_timestamp();

    if (res.cancelled) {
        res.summary = scan_label + L" cancelada pelo usu\x00E1rio. Uma an\x00E1lise interrompida n\x00E3o garante aus\x00EAncia de amea\x00E7" L"as.";
        if (progress_cb) progress_cb(100, L"Verifica\x00E7\x00E3o cancelada.");
        return res;
    }

    // Re-query official Defender threat list via WMI + fallback output parse
    DefenderStatus post_status = query_status();
    res.threats = post_status.active_threats;
    if (res.exit_code == 2) {
        parse_mpcmdrun_output_threats(res.raw_output, res.threats);
        res.threats_found = true;
    } else if (!res.threats.empty()) {
        res.threats_found = true;
    }

    for (const auto& t : res.threats) {
        if (t.is_critical_compromise) {
            res.compromise_suspected = true;
            break;
        }
    }

    if (res.exit_code == 0 && !res.threats_found) {
        res.succeeded = true;
        if (scan_type == DefenderScanType::Quick) {
            res.summary =
                L"Verifica\x00E7\x00E3o r\x00E1pida conclu\x00ED" L"da: nenhuma amea\x00E7" L"a foi encontrada nesta an\x00E1lise.\r\n"
                L"Aten\x00E7\x00E3o: uma verifica\x00E7\x00E3o r\x00E1pida n\x00E3o garante que o computador esteja completamente livre de amea\x00E7" L"as. "
                L"Em caso de suspeita, execute a Verifica\x00E7\x00E3o Completa ou o Microsoft Defender Offline.";
        } else {
            res.summary =
                L"Verifica\x00E7\x00E3o completa conclu\x00ED" L"da: nenhuma amea\x00E7" L"a foi encontrada pelo Microsoft Defender.\r\n"
                L"Mantenha a prote\x00E7\x00E3o em tempo real e as defini\x00E7\x00F5es do Windows sempre atualizadas.";
        }
    } else if (res.exit_code == 2 || res.threats_found) {
        res.succeeded = true;
        res.threats_found = true;
        res.summary =
            L"ATEN\x00C7\x00C3O: O Microsoft Defender identificou amea\x00E7" L"a(s)! "
            L"Revise os detalhes abaixo, abra o Hist\x00F3rico de Prote\x00E7\x00E3o e aplique a quarentena/remedia\x00E7\x00E3o oficial recomendada.";
    } else {
        res.succeeded = false;
        res.elevation_recommended = !is_process_elevated();
        res.summary =
            L"A verifica\x00E7\x00E3o do Microsoft Defender retornou c\x00F3" L"digo " + std::to_wstring(res.exit_code) +
            L". O servi\x00E7o do Defender pode estar desativado, gerenciado por outro antiv\x00EDrus ou exigir privil\x00E9gios de Administrador.";
    }

    if (progress_cb) {
        progress_cb(100, L"Verifica\x00E7\x00E3o conclu\x00ED" L"da.");
    }
    return res;
}

DefenderRemediationResult DefenderIntegration::apply_official_remediation() {
    DefenderRemediationResult res{};
    res.executed_at = current_timestamp();

    // Official Defender remediation via WMI MSFT_MpThreat::Remove requires Admin privileges
    if (!is_process_elevated()) {
        res.succeeded = false;
        res.needs_elevation = true;
        res.summary = L"A remedia\x00E7\x00E3o oficial do Microsoft Defender requer privil\x00E9gios de Administrador.";
        res.details = L"Reinicie o aplicativo como Administrador ou abra diretamente o Hist\x00F3rico de Prote\x00E7\x00E3o da Seguran\x00E7" L"a do Windows para aplicar a quarentena recomendada.";
        return res;
    }

    HRESULT hr_com = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    bool should_uninit = SUCCEEDED(hr_com);

    IWbemLocator* locator = nullptr;
    HRESULT hr = CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&locator));
    if (SUCCEEDED(hr) && locator) {
        IWbemServices* services = nullptr;
        BSTR ns = SysAllocString(L"ROOT\\Microsoft\\Windows\\Defender");
        hr = locator->ConnectServer(ns, nullptr, nullptr, nullptr, 0, nullptr, nullptr, &services);
        SysFreeString(ns);

        if (SUCCEEDED(hr) && services) {
            CoSetProxyBlanket(services, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr,
                              RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);

            BSTR class_name = SysAllocString(L"MSFT_MpThreat");
            BSTR method_name = SysAllocString(L"Remove");
            IWbemClassObject* out_params = nullptr;

            hr = services->ExecMethod(class_name, method_name, 0, nullptr, nullptr, &out_params, nullptr);
            SysFreeString(class_name);
            SysFreeString(method_name);

            if (SUCCEEDED(hr)) {
                res.succeeded = true;
                res.summary = L"A\x00E7\x00E3o oficial de quarentena/remedia\x00E7\x00E3o do Microsoft Defender executada.";
                res.details = L"Execute uma nova verifica\x00E7\x00E3o para confirmar que a amea\x00E7" L"a foi mitigada e revise o Hist\x00F3rico de Prote\x00E7\x00E3o.";
            } else {
                res.succeeded = false;
                res.summary = L"N\x00E3o foi poss\x00EDvel concluir a remedia\x00E7\x00E3o autom\x00E1tica via WMI do Microsoft Defender.";
                res.details = L"Abra o Hist\x00F3rico de Prote\x00E7\x00E3o do Windows Security para revisar e confirmar a quarentena diretamente na interface oficial da Microsoft.";
            }
            if (out_params) out_params->Release();
            services->Release();
        } else {
            res.summary = L"Servi\x00E7o WMI do Microsoft Defender indispon\x00EDvel.";
        }
        locator->Release();
    }

    if (should_uninit) CoUninitialize();
    return res;
}

bool DefenderIntegration::open_protection_history() {
    HINSTANCE h = ShellExecuteW(nullptr, L"open", L"windowsdefender://threat", nullptr, nullptr, SW_SHOWNORMAL);
    return reinterpret_cast<intptr_t>(h) > 32;
}

} // namespace limpeza
