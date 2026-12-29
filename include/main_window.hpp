#pragma once

#include "app_types.hpp"
#include "cleaner.hpp"
#include "defender.hpp"
#include "diagnostics.hpp"
#include "path_guard.hpp"
#include "scanner.hpp"

#include <windows.h>

#include <atomic>
#include <memory>
#include <string>
#include <thread>
#include <vector>

namespace limpeza {

class MainWindow {
public:
    MainWindow();
    ~MainWindow();

    bool create(HINSTANCE instance, int cmd_show);
    int run_message_loop();

private:
    static LRESULT CALLBACK wnd_proc_static(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam);
    LRESULT wnd_proc(UINT msg, WPARAM wparam, LPARAM lparam);

    void create_controls();
    void layout_controls(int width, int height);
    void switch_tab(int tab_index);
    void apply_font(HWND ctrl, HFONT font);

    // Actions
    void start_analysis();
    void start_cleanup();
    void cancel_current_operation();
    void start_diagnostics_refresh();
    void start_defender_status_refresh();
    void start_defender_scan();
    void start_defender_remediation();
    void open_downloads_picker();
    void request_elevation();
    void open_logs_folder();

    // Completion handlers (UI thread)
    void on_progress(int percent, std::wstring* text);
    void on_analysis_done(std::unique_ptr<AnalysisReport> report);
    void on_cleanup_done(std::unique_ptr<CleanupReport> report);
    void on_diagnostics_done(std::unique_ptr<SystemDiagnostics> diag);
    void on_defender_status_done(std::unique_ptr<DefenderStatus> status);
    void on_defender_scan_done(std::unique_ptr<DefenderScanResult> result);
    void on_defender_remed_done(std::unique_ptr<DefenderRemediationResult> result);

    // UI helpers
    void populate_categories_list();
    void populate_disks_list();
    void populate_threats_list(const std::vector<DefenderThreat>& threats);
    void update_category_note();
    void set_report_text(const std::wstring& text);
    void set_busy(bool busy, const std::wstring& status_text);
    void join_worker_if_finished();
    void handle_compromise_lock(bool suspected);

    HINSTANCE instance_ = nullptr;
    HWND hwnd_ = nullptr;
    HFONT ui_font_ = nullptr;
    HFONT bold_font_ = nullptr;
    HFONT mono_font_ = nullptr;

    // Header controls
    HWND lbl_title_ = nullptr;
    HWND lbl_elevation_ = nullptr;
    HWND btn_elevate_ = nullptr;
    HWND btn_open_logs_ = nullptr;

    // Tabs
    HWND tab_ctrl_ = nullptr;
    int current_tab_ = 0;

    // Tab 0: Cleanup
    HWND btn_analyze_ = nullptr;
    HWND btn_clean_ = nullptr;
    HWND btn_cancel_ = nullptr;
    HWND chk_simulation_ = nullptr;
    HWND btn_downloads_pick_ = nullptr;
    HWND list_categories_ = nullptr;
    HWND lbl_category_note_ = nullptr;

    // Tab 1: Diagnostics
    HWND btn_refresh_diag_ = nullptr;
    HWND list_disks_ = nullptr;
    HWND edit_diag_summary_ = nullptr;

    // Tab 2: Defender
    HWND radio_scan_quick_ = nullptr;
    HWND radio_scan_full_ = nullptr;
    HWND btn_defender_scan_ = nullptr;
    HWND btn_defender_cancel_ = nullptr;
    HWND btn_defender_refresh_ = nullptr;
    HWND btn_defender_history_ = nullptr;
    HWND btn_defender_remed_ = nullptr;
    HWND edit_defender_status_ = nullptr;
    HWND list_threats_ = nullptr;

    // Shared bottom
    HWND lbl_status_ = nullptr;
    HWND progress_bar_ = nullptr;
    HWND edit_report_ = nullptr;

    // State
    PathGuard guard_;
    bool has_analysis_ = false;
    AnalysisReport last_analysis_;
    SystemDiagnostics last_diag_;
    DefenderStatus last_defender_status_;
    bool threat_compromise_lock_ = false;
    bool busy_ = false;
    bool is_elevated_ = false;

    std::atomic<bool> cancel_flag_{false};
    std::thread worker_;
};

} // namespace limpeza
