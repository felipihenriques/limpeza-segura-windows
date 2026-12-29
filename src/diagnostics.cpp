#include "diagnostics.hpp"
#include "format_utils.hpp"

#include <windows.h>
#include <comdef.h>
#include <objbase.h>
#include <wbemidl.h>
#include <winioctl.h>

#include <cstdio>
#include <map>
#include <string>

namespace limpeza {

namespace {

struct PhysicalDiskInfo {
    int device_index = -1;
    std::wstring model;
    std::wstring media_type = L"Desconhecido";
    std::wstring health_status = L"Desconhecido";
    std::wstring operational_status = L"Desconhecido";
    bool health_alert = false;
};

int query_physical_disk_number(wchar_t drive_letter) {
    wchar_t volume_path[16]{};
    std::swprintf(volume_path, 16, L"\\\\.\\%c:", drive_letter);

    HANDLE h = CreateFileW(
        volume_path,
        0, // No admin required for querying storage device number
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_EXISTING,
        0,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return -1;
    }

    STORAGE_DEVICE_NUMBER sdn{};
    DWORD returned = 0;
    int disk_num = -1;
    if (DeviceIoControl(h,
                        IOCTL_STORAGE_GET_DEVICE_NUMBER,
                        nullptr, 0,
                        &sdn, sizeof(sdn),
                        &returned, nullptr)) {
        if (sdn.DeviceType == FILE_DEVICE_DISK) {
            disk_num = static_cast<int>(sdn.DeviceNumber);
        }
    }
    CloseHandle(h);
    return disk_num;
}

std::wstring decode_media_type(int media_type, int bus_type) {
    if (bus_type == 17) return L"SSD NVMe";
    switch (media_type) {
        case 3: return L"HD (HDD)";
        case 4: return L"SSD";
        case 5: return L"SCM";
        default: return L"Desconhecido";
    }
}

std::wstring decode_health_status(int health, bool& out_alert) {
    out_alert = false;
    switch (health) {
        case 0: return L"Saud\x00E1vel";
        case 1:
            out_alert = true;
            return L"Aviso (requer aten\x00E7\x00E3o)";
        case 2:
            out_alert = true;
            return L"N\x00E3o saud\x00E1vel (alerta cr\x00EDtico)";
        default:
            return L"Desconhecido";
    }
}

std::wstring decode_operational_status(int op) {
    switch (op) {
        case 2: return L"OK";
        case 3: return L"Degradado";
        case 4: return L"Estressado";
        case 5: return L"Falha prevista (SMART)";
        case 6: return L"Erro";
        case 10: return L"Interrompido";
        case 11: return L"Em manuten\x00E7\x00E3o";
        case 15: return L"Dormente";
        default: return L"Normal";
    }
}

int variant_to_int(const VARIANT& v, int fallback = -1) {
    if (v.vt == VT_I2) return v.iVal;
    if (v.vt == VT_UI2) return v.uiVal;
    if (v.vt == VT_I4) return v.lVal;
    if (v.vt == VT_UI4) return static_cast<int>(v.ulVal);
    if (v.vt == VT_INT) return v.intVal;
    if (v.vt == VT_UINT) return static_cast<int>(v.uintVal);
    if (v.vt == VT_BSTR && v.bstrVal != nullptr) {
        try {
            return std::stoi(v.bstrVal);
        } catch (...) {
            return fallback;
        }
    }
    return fallback;
}

bool query_wmi_physical_disks(std::map<int, PhysicalDiskInfo>& out_disks, std::wstring& out_note) {
    HRESULT hr_com = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    bool should_uninit = SUCCEEDED(hr_com);

    // CoInitializeSecurity may already be initialized; ignore RPC_E_TOO_LATE
    CoInitializeSecurity(nullptr, -1, nullptr, nullptr,
                         RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE,
                         nullptr, EOAC_NONE, nullptr);

    IWbemLocator* locator = nullptr;
    HRESULT hr = CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&locator));
    if (FAILED(hr) || !locator) {
        out_note = L"N\x00E3o foi poss\x00EDvel inicializar WMI para consulta detalhada de sa\x00FA" L"de do disco.";
        if (should_uninit) CoUninitialize();
        return false;
    }

    IWbemServices* services = nullptr;
    BSTR ns = SysAllocString(L"ROOT\\Microsoft\\Windows\\Storage");
    hr = locator->ConnectServer(ns, nullptr, nullptr, nullptr, 0, nullptr, nullptr, &services);
    SysFreeString(ns);

    bool success = false;
    if (SUCCEEDED(hr) && services) {
        CoSetProxyBlanket(services, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr,
                          RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);

        IEnumWbemClassObject* enumerator = nullptr;
        BSTR lang = SysAllocString(L"WQL");
        BSTR query = SysAllocString(L"SELECT DeviceId, FriendlyName, MediaType, BusType, HealthStatus, OperationalStatus FROM MSFT_PhysicalDisk");
        hr = services->ExecQuery(lang, query, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr, &enumerator);
        SysFreeString(lang);
        SysFreeString(query);

        if (SUCCEEDED(hr) && enumerator) {
            IWbemClassObject* obj = nullptr;
            ULONG returned = 0;
            while (enumerator->Next(static_cast<LONG>(WBEM_INFINITE), 1, &obj, &returned) == S_OK && returned > 0) {
                PhysicalDiskInfo info{};

                VARIANT v{};
                VariantInit(&v);
                if (SUCCEEDED(obj->Get(L"DeviceId", 0, &v, nullptr, nullptr))) {
                    info.device_index = variant_to_int(v, -1);
                }
                VariantClear(&v);

                if (SUCCEEDED(obj->Get(L"FriendlyName", 0, &v, nullptr, nullptr)) && v.vt == VT_BSTR && v.bstrVal) {
                    info.model = v.bstrVal;
                }
                VariantClear(&v);

                int media_type = 0;
                int bus_type = 0;
                if (SUCCEEDED(obj->Get(L"MediaType", 0, &v, nullptr, nullptr))) {
                    media_type = variant_to_int(v, 0);
                }
                VariantClear(&v);
                if (SUCCEEDED(obj->Get(L"BusType", 0, &v, nullptr, nullptr))) {
                    bus_type = variant_to_int(v, 0);
                }
                VariantClear(&v);
                info.media_type = decode_media_type(media_type, bus_type);

                int health = 5;
                if (SUCCEEDED(obj->Get(L"HealthStatus", 0, &v, nullptr, nullptr))) {
                    health = variant_to_int(v, 5);
                }
                VariantClear(&v);
                info.health_status = decode_health_status(health, info.health_alert);

                if (SUCCEEDED(obj->Get(L"OperationalStatus", 0, &v, nullptr, nullptr))) {
                    if ((v.vt & VT_ARRAY) && v.parray != nullptr) {
                        LONG lbound = 0, ubound = -1;
                        SafeArrayGetLBound(v.parray, 1, &lbound);
                        SafeArrayGetUBound(v.parray, 1, &ubound);
                        if (ubound >= lbound) {
                            LONG idx = lbound;
                            uint16_t op_val = 0;
                            if (SUCCEEDED(SafeArrayGetElement(v.parray, &idx, &op_val))) {
                                info.operational_status = decode_operational_status(op_val);
                                if (op_val == 3 || op_val == 5 || op_val == 6) {
                                    info.health_alert = true;
                                }
                            }
                        }
                    } else {
                        int op_val = variant_to_int(v, 2);
                        info.operational_status = decode_operational_status(op_val);
                    }
                }
                VariantClear(&v);

                if (info.device_index >= 0) {
                    out_disks[info.device_index] = std::move(info);
                    success = true;
                }
                obj->Release();
            }
            enumerator->Release();
        }
        services->Release();
    } else {
        out_note = L"Consulta de sa\x00FA" L"de f\x00EDsica via WMI (Storage) indispon\x00EDvel no contexto atual; exibindo espa\x00E7o informado pelo Windows.";
    }

    locator->Release();
    if (should_uninit) CoUninitialize();
    return success;
}

} // namespace

std::wstring SystemDiagnosticsEngine::performance_disclaimer() {
    return L"Aviso importante: apagar arquivos tempor\x00E1rios e caches libera espa\x00E7o em disco, "
           L"mas raramente resolve lentid\x00E3o causada por limita\x00E7\x00F5es de hardware, "
           L"problemas de sa\x00FA" L"de do disco, drivers desatualizados ou programas em segundo plano. "
           L"Este aplicativo n\x00E3o afirma ter corrigido lentid\x00E3o sem medi\x00E7\x00E3o objetiva.";
}

SystemDiagnostics SystemDiagnosticsEngine::collect(uint64_t analyzed_cleanable_bytes) {
    SystemDiagnostics diag{};
    diag.checked_at = current_timestamp();
    diag.is_elevated = is_process_elevated();
    diag.disclaimer = performance_disclaimer();

    std::map<int, PhysicalDiskInfo> physical_map;
    diag.wmi_storage_available = query_wmi_physical_disks(physical_map, diag.storage_query_note);

    DWORD mask = GetLogicalDrives();
    bool any_low_space = false;
    bool any_health_alert = false;

    for (int i = 0; i < 26; ++i) {
        if ((mask & (1u << i)) == 0) continue;
        wchar_t letter = static_cast<wchar_t>(L'A' + i);
        wchar_t root[4] = {letter, L':', L'\\', L'\0'};
        if (GetDriveTypeW(root) != DRIVE_FIXED) continue;

        DiskDiagnostic d{};
        d.drive_letter = root;

        wchar_t vol_name[MAX_PATH]{};
        wchar_t fs_name[64]{};
        if (GetVolumeInformationW(root, vol_name, MAX_PATH, nullptr, nullptr, nullptr, fs_name, 64)) {
            d.volume_label = vol_name[0] ? vol_name : L"Disco Local";
            d.filesystem = fs_name[0] ? fs_name : L"-";
        } else {
            d.volume_label = L"Disco Local";
            d.filesystem = L"-";
        }

        ULARGE_INTEGER avail{}, total{}, free_total{};
        if (GetDiskFreeSpaceExW(root, &avail, &total, &free_total) && total.QuadPart > 0) {
            d.total_bytes = total.QuadPart;
            d.free_bytes = avail.QuadPart;
            d.free_percent = (static_cast<double>(avail.QuadPart) * 100.0) / static_cast<double>(total.QuadPart);
        }

        int disk_num = query_physical_disk_number(letter);
        auto it = physical_map.find(disk_num);
        if (it != physical_map.end()) {
            d.media_type = it->second.media_type;
            d.health_status = it->second.health_status;
            d.operational_status = it->second.operational_status;
            d.physical_model = it->second.model;
            d.health_alert = it->second.health_alert;
        } else {
            d.media_type = L"N\x00E3o informado";
            d.health_status = diag.wmi_storage_available ? L"N\x00E3o mapeado" : L"Indispon\x00EDvel no modo atual";
            d.operational_status = L"-";
        }

        constexpr uint64_t k15GB = 15ULL * 1024ULL * 1024ULL * 1024ULL;
        if ((letter == L'C' && (d.free_percent < 12.0 || d.free_bytes < k15GB)) ||
            (letter != L'C' && d.free_percent < 8.0)) {
            d.low_space_warning = true;
            any_low_space = true;
        }
        if (d.health_alert) {
            any_health_alert = true;
        }

        diag.disks.push_back(std::move(d));
    }

    // Explicitly differentiate: (1) Disk health alert, (2) Low disk space, (3) Large temporary cache
    if (any_health_alert) {
        diag.findings.push_back(
            L"[ALERTA DE SA\x00DA" L"DE DO DISCO] O Windows relatou aviso ou falha em pelo menos um disco f\x00EDsico. "
            L"Fa\x00E7" L"a backup imediato dos seus arquivos pessoais. Limpar caches N\x00C3O corrige falhas f\x00EDsicas do disco.");
    } else if (diag.wmi_storage_available) {
        diag.findings.push_back(
            L"[SA\x00DA" L"DE DO DISCO] O Windows n\x00E3o relatou alertas de falha f\x00EDsica nos discos consultados.");
    } else {
        diag.findings.push_back(
            L"[SA\x00DA" L"DE DO DISCO] " + diag.storage_query_note);
    }

    if (any_low_space) {
        diag.findings.push_back(
            L"[FALTA DE ESPA\x00C7O] Uma ou mais unidades est\x00E3o com pouco espa\x00E7o livre. "
            L"No SSD do sistema (C:), manter ao menos 15% livres ajuda atualiza\x00E7\x00F5es do Windows e desempenho de grava\x00E7\x00E3o.");
    } else {
        diag.findings.push_back(
            L"[ESPA\x00C7O EM DISCO] Todas as unidades fixas analisadas possuem margem de espa\x00E7o livre dentro do esperado.");
    }

    constexpr uint64_t k1GB = 1024ULL * 1024ULL * 1024ULL;
    if (analyzed_cleanable_bytes >= k1GB) {
        diag.findings.push_back(
            L"[CACHE GRANDE] A an\x00E1lise encontrou " + format_bytes(analyzed_cleanable_bytes) +
            L" em arquivos tempor\x00E1rios/caches seguros eleg\x00EDveis para recupera\x00E7\x00E3o de espa\x00E7o.");
    } else if (analyzed_cleanable_bytes > 0) {
        diag.findings.push_back(
            L"[CACHE MODERADO] Foram encontrados " + format_bytes(analyzed_cleanable_bytes) +
            L" em tempor\x00E1rios/caches seguros eleg\x00EDveis. Esse volume normalmente n\x00E3o explica lentid\x00E3o grave.");
    } else {
        diag.findings.push_back(
            L"[CACHE] Execute 'Analisar computador' para medir o tamanho atual dos caches e tempor\x00E1rios.");
    }

    return diag;
}

} // namespace limpeza
