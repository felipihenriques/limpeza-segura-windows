#pragma once

#include "app_types.hpp"
#include "scanner.hpp"

#include <atomic>
#include <string>

namespace limpeza {

class DefenderIntegration {
public:
    // Finds the official Microsoft Defender MpCmdRun.exe binary on Windows.
    static std::wstring find_official_mpcmdrun();

    // Queries official Microsoft Defender status & active threats via WMI (ROOT\Microsoft\Windows\Defender)
    // and Windows Service Control Manager (WinDefend). Never downloads external tools or signatures.
    static DefenderStatus query_status();

    // Runs an official Microsoft Defender scan (Quick or Full) via MpCmdRun.exe,
    // supporting progress updates and clean cancellation.
    static DefenderScanResult run_scan(DefenderScanType scan_type,
                                       const std::atomic<bool>& cancel_flag,
                                       const ProgressCallback& progress_cb = nullptr);

    // Invokes official Microsoft Defender remediation (WMI MSFT_MpThreat::Remove)
    // ONLY after user confirmation. Requests elevation if needed. Never manually deletes files/logs.
    static DefenderRemediationResult apply_official_remediation();

    // Opens official Windows Security Protection History UI (windowsdefender://threat).
    static bool open_protection_history();

    // Classifies whether a threat name/severity indicates ransomware, credential theft, or active compromise.
    static bool is_critical_compromise_indicator(const std::wstring& threat_name, int severity_id, bool is_active);

    // Guidance text when ransomware / credential theft / active compromise is suspected.
    static std::wstring compromise_emergency_guidance();
};

} // namespace limpeza
