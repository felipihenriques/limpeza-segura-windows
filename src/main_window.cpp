#include "main_window.hpp"
#include "format_utils.hpp"
#include "logger.hpp"
#include "resource.h"

#include <commctrl.h>
#include <shellapi.h>
#include <uxtheme.h>

#include <cstdio>
#include <set>
#include <sstream>

namespace limpeza {

namespace {

constexpr wchar_t kWindowClassName[] = L"LimpezaSeguraMainWindowClass";

// Modal dialog state for explicit per-file Downloads picker (Requirement 4)
struct DownloadsPickerState {
    std::vector<FileEntry> files;
    std::set<std::wstring> selected_lower;
    bool confirmed = false;
    HWND list_view = nullptr;
    HFONT font = nullptr;
};

LRESULT CALLBACK downloads_picker_proc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam) {
    auto* state = reinterpret_cast<DownloadsPickerState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    switch (msg) {
        case WM_CREATE: {
            auto* cs = reinterpret_cast<CREATESTRUCTW*>(lparam);
            state = reinterpret_cast<DownloadsPickerState*>(cs->lpCreateParams);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(state));

            HWND lbl = CreateWindowExW(
                0, L"STATIC",
                L"Por seguran\x00E7" L"a, a pasta Downloads nunca \x00E9 limpa automaticamente.\r\n"
                L"Marque abaixo SOMENTE os arquivos individuais que voc\x00EA deseja incluir na pr\x00F3xima an\x00E1lise (ser\x00E3o movidos para a Lixeira):",
                WS_CHILD | WS_VISIBLE,
                14, 12, 650, 38, hwnd, nullptr, nullptr, nullptr);
            SendMessageW(lbl, WM_SETFONT, reinterpret_cast<WPARAM>(state->font), TRUE);

            state->list_view = CreateWindowExW(
                WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
                WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SHOWSELALWAYS,
                14, 56, 650, 310, hwnd, reinterpret_cast<HMENU>(2001), nullptr, nullptr);
            SendMessageW(state->list_view, WM_SETFONT, reinterpret_cast<WPARAM>(state->font), TRUE);
            ListView_SetExtendedListViewStyle(state->list_view,
                                              LVS_EX_CHECKBOXES | LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER);

            LVCOLUMNW col{};
            col.mask = LVCF_TEXT | LVCF_WIDTH;
            col.pszText = const_cast<LPWSTR>(L"Arquivo em Downloads");
            col.cx = 510;
            ListView_InsertColumn(state->list_view, 0, &col);
            col.pszText = const_cast<LPWSTR>(L"Tamanho");
            col.cx = 115;
            ListView_InsertColumn(state->list_view, 1, &col);

            for (int i = 0; i < static_cast<int>(state->files.size()); ++i) {
                const auto& f = state->files[i];
                size_t slash = f.path.find_last_of(L'\\');
                std::wstring fname = (slash != std::wstring::npos) ? f.path.substr(slash + 1) : f.path;

                LVITEMW item{};
                item.mask = LVIF_TEXT;
                item.iItem = i;
                item.pszText = fname.data();
                ListView_InsertItem(state->list_view, &item);

                std::wstring sz = format_bytes(f.size_bytes);
                ListView_SetItemText(state->list_view, i, 1, sz.data());

                std::wstring lower = to_lower_ascii_and_unicode(f.path);
                if (state->selected_lower.count(lower) > 0) {
                    ListView_SetCheckState(state->list_view, i, TRUE);
                }
            }

            HWND btn_ok = CreateWindowExW(
                0, L"BUTTON", L"Confirmar sele\x00E7\x00E3o",
                WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON,
                390, 380, 140, 30, hwnd, reinterpret_cast<HMENU>(IDOK), nullptr, nullptr);
            HWND btn_cancel = CreateWindowExW(
                0, L"BUTTON", L"Cancelar",
                WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                540, 380, 124, 30, hwnd, reinterpret_cast<HMENU>(IDCANCEL), nullptr, nullptr);
            SendMessageW(btn_ok, WM_SETFONT, reinterpret_cast<WPARAM>(state->font), TRUE);
            SendMessageW(btn_cancel, WM_SETFONT, reinterpret_cast<WPARAM>(state->font), TRUE);
            return 0;
        }
        case WM_COMMAND: {
            int id = LOWORD(wparam);
            if (id == IDOK && state) {
                state->selected_lower.clear();
                for (int i = 0; i < static_cast<int>(state->files.size()); ++i) {
                    if (ListView_GetCheckState(state->list_view, i)) {
                        state->selected_lower.insert(state->files[i].path);
                    }
                }
                state->confirmed = true;
                DestroyWindow(hwnd);
                return 0;
            }
            if (id == IDCANCEL) {
                DestroyWindow(hwnd);
                return 0;
            }
            break;
        }
        case WM_CLOSE:
            DestroyWindow(hwnd);
            return 0;
        default:
            break;
    }
    return DefWindowProcW(hwnd, msg, wparam, lparam);
}

std::wstring build_analysis_report_text(const AnalysisReport& r) {
    std::wostringstream ss;
    ss << L"=== RELAT\x00D3RIO DE AN\x00C1LISE (SOMENTE LEITURA - NENHUM ARQUIVO APAGADO) ===\r\n";
    ss << L"In\x00ED" L"cio: " << r.started_at << L"  |  Fim: " << r.finished_at;
    if (r.cancelled) ss << L"  [CANCELADA]";
    ss << L"\r\n\r\n";

    ss << L"Resumo geral:\r\n";
    ss << L"  - Itens eleg\x00EDveis para limpeza: " << r.total_eligible_items
       << L" (" << format_bytes(r.total_eligible_bytes) << L")\r\n";
    ss << L"  - Itens mantidos automaticamente (em uso, recentes < 24h ou sem permiss\x00E3o): "
       << r.total_kept_items << L" (" << format_bytes(r.total_kept_bytes) << L")\r\n";
    ss << L"  - Caminhos/links bloqueados pelas prote\x00E7\x00F5es de seguran\x00E7" L"a: "
       << r.total_blocked_security << L"\r\n\r\n";

    ss << L"Detalhes por categoria:\r\n";
    for (const auto& cat : r.categories) {
        ss << L"  * " << cat.display_name << L": "
           << cat.eligible_count << L" eleg\x00EDveis (" << format_bytes(cat.eligible_bytes) << L"), "
           << cat.kept_count << L" mantidos\r\n";
        if (!cat.warning_note.empty()) {
            ss << L"    Observa\x00E7\x00E3o: " << cat.warning_note << L"\r\n";
        }
    }

    ss << L"\r\nPr\x00F3ximo passo: revise as categorias marcadas na lista acima e clique em 'Limpar itens selecionados'.\r\n";
    ss << L"Dica: marque 'Modo de simula\x00E7\x00E3o' para testar e gerar o log sem apagar nenhum arquivo.\r\n";
    return ss.str();
}

std::wstring build_cleanup_report_text(const CleanupReport& r) {
    std::wostringstream ss;
    ss << (r.simulation_mode
               ? L"=== RELAT\x00D3RIO DE SIMULA\x00C7\x00C3O (NENHUM ARQUIVO FOI APAGADO) ===\r\n"
               : L"=== RELAT\x00D3RIO FINAL DE LIMPEZA SEGURA ===\r\n");
    ss << L"In\x00ED" L"cio: " << r.started_at << L"  |  Fim: " << r.finished_at;
    if (r.cancelled) ss << L"  [CANCELADA]";
    ss << L"\r\n";

    if (r.blocked_by_active_threat) {
        ss << L"\r\n[BLOQUEIO DE SEGURAN\x00C7" L"A]\r\n";
        for (const auto& n : r.summary_notes) ss << n << L"\r\n";
        return ss.str();
    }

    ss << L"\r\nO que foi analisado: " << r.analyzed_items << L" item(ns)\r\n";
    ss << (r.simulation_mode ? L"O que seria removido (simulado): " : L"O que foi removido: ")
       << r.removed_or_simulated_items << L" item(ns) (" << format_bytes(r.removed_or_simulated_bytes) << L")\r\n";
    ss << L"O que foi mantido: " << r.kept_items << L" item(ns) (" << format_bytes(r.kept_bytes) << L")\r\n";

    if (r.permission_denied_count > 0) {
        ss << L"Itens com acesso negado: " << r.permission_denied_count
           << L" (alguns arquivos em Windows\\Temp exigem privil\x00E9gios de Administrador).\r\n";
    }
    if (!r.needs_permanent_confirm_items.empty()) {
        ss << L"Itens que n\x00E3o puderam ir para a Lixeira (mantidos aguardando confirma\x00E7\x00E3o): "
           << r.needs_permanent_confirm_items.size() << L"\r\n";
    }
    if (!r.log_file_path.empty()) {
        ss << L"Log local salvo em: " << r.log_file_path << L"\r\n";
    }

    ss << L"\r\nAmostra de registros (detalhes completos no arquivo de log):\r\n";
    const size_t max_show = 40;
    size_t shown = 0;
    for (const auto& rec : r.records) {
        if (shown >= max_show) {
            ss << L"  ... e mais " << (r.records.size() - max_show) << L" registro(s) salvos no log local.\r\n";
            break;
        }
        ss << L"  [" << outcome_display_name(rec.outcome) << L"] "
           << rec.path << L" (" << format_bytes(rec.size_bytes) << L") - " << rec.reason << L"\r\n";
        shown++;
    }

    ss << L"\r\n" << SystemDiagnosticsEngine::performance_disclaimer() << L"\r\n";
    return ss.str();
}

} // namespace

MainWindow::MainWindow()
    : guard_(PathGuard::create_system_default()),
      is_elevated_(is_process_elevated()) {}

MainWindow::~MainWindow() {
    cancel_flag_.store(true);
    if (worker_.joinable()) {
        worker_.join();
    }
    if (ui_font_) DeleteObject(ui_font_);
    if (bold_font_) DeleteObject(bold_font_);
    if (mono_font_) DeleteObject(mono_font_);
}

bool MainWindow::create(HINSTANCE instance, int cmd_show) {
    instance_ = instance;

    INITCOMMONCONTROLSEX icc{};
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_LISTVIEW_CLASSES | ICC_PROGRESS_CLASS | ICC_TAB_CLASSES | ICC_STANDARD_CLASSES;
    InitCommonControlsEx(&icc);

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = &MainWindow::wnd_proc_static;
    wc.hInstance = instance_;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
    wc.lpszClassName = kWindowClassName;
    wc.hIcon = LoadIconW(nullptr, IDI_SHIELD);
    wc.hIconSm = LoadIconW(nullptr, IDI_SHIELD);

    if (!RegisterClassExW(&wc)) {
        return false;
    }

    // Register downloads picker class once
    WNDCLASSEXW dp_wc{};
    dp_wc.cbSize = sizeof(dp_wc);
    dp_wc.lpfnWndProc = &downloads_picker_proc;
    dp_wc.hInstance = instance_;
    dp_wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    dp_wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
    dp_wc.lpszClassName = L"LimpezaSeguraDownloadsPickerClass";
    RegisterClassExW(&dp_wc);

    hwnd_ = CreateWindowExW(
        0,
        kWindowClassName,
        L"Limpeza Segura \x2014 Windows 11 (An\x00E1lise, Limpeza e Microsoft Defender)",
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 1020, 740,
        nullptr, nullptr, instance_, this);

    if (!hwnd_) return false;

    ShowWindow(hwnd_, cmd_show);
    UpdateWindow(hwnd_);

    // Load initial diagnostics and Microsoft Defender status automatically (strictly read-only!)
    start_diagnostics_refresh();
    return true;
}

int MainWindow::run_message_loop() {
    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return static_cast<int>(msg.wParam);
}

LRESULT CALLBACK MainWindow::wnd_proc_static(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam) {
    MainWindow* self = nullptr;
    if (msg == WM_NCCREATE) {
        auto* cs = reinterpret_cast<CREATESTRUCTW*>(lparam);
        self = reinterpret_cast<MainWindow*>(cs->lpCreateParams);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
        self->hwnd_ = hwnd;
    } else {
        self = reinterpret_cast<MainWindow*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    }

    if (self) {
        return self->wnd_proc(msg, wparam, lparam);
    }
    return DefWindowProcW(hwnd, msg, wparam, lparam);
}

void MainWindow::apply_font(HWND ctrl, HFONT font) {
    if (ctrl && font) {
        SendMessageW(ctrl, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
    }
}

void MainWindow::create_controls() {
    HDC hdc = GetDC(hwnd_);
    int dpi = GetDeviceCaps(hdc, LOGPIXELSY);
    ReleaseDC(hwnd_, hdc);

    auto pt = [dpi](int points) { return -MulDiv(points, dpi, 72); };

    ui_font_ = CreateFontW(pt(9), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                           DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                           CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
    bold_font_ = CreateFontW(pt(11), 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE,
                             DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                             CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
    mono_font_ = CreateFontW(pt(9), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                             DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                             CLEARTYPE_QUALITY, FIXED_PITCH | FF_MODERN, L"Consolas");

    // Header
    lbl_title_ = CreateWindowExW(
        0, L"STATIC",
        L"Limpeza Segura \x2014 Somente categorias seguras, valida\x00E7\x00E3o estrita de caminhos e Microsoft Defender oficial",
        WS_CHILD | WS_VISIBLE, 12, 10, 620, 24, hwnd_, nullptr, instance_, nullptr);
    apply_font(lbl_title_, bold_font_);

    lbl_elevation_ = CreateWindowExW(
        0, L"STATIC",
        is_elevated_ ? L"Privil\x00E9gio: Administrador" : L"Privil\x00E9gio: Usu\x00E1rio padr\x00E3o",
        WS_CHILD | WS_VISIBLE | SS_RIGHT, 640, 12, 160, 20, hwnd_, reinterpret_cast<HMENU>(IDC_LBL_ELEVATION_BADGE), instance_, nullptr);
    apply_font(lbl_elevation_, ui_font_);

    btn_elevate_ = CreateWindowExW(
        0, L"BUTTON", L"Modo Administrador",
        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 810, 8, 125, 26, hwnd_, reinterpret_cast<HMENU>(IDC_BTN_ELEVATE), instance_, nullptr);
    apply_font(btn_elevate_, ui_font_);
    if (is_elevated_) EnableWindow(btn_elevate_, FALSE);

    btn_open_logs_ = CreateWindowExW(
        0, L"BUTTON", L"Pasta de Logs",
        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 940, 8, 95, 26, hwnd_, reinterpret_cast<HMENU>(IDC_BTN_OPEN_LOGS), instance_, nullptr);
    apply_font(btn_open_logs_, ui_font_);

    // Tabs
    tab_ctrl_ = CreateWindowExW(
        0, WC_TABCONTROLW, L"",
        WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS,
        12, 42, 980, 380, hwnd_, reinterpret_cast<HMENU>(IDC_MAIN_TAB), instance_, nullptr);
    apply_font(tab_ctrl_, ui_font_);

    TCITEMW tie{};
    tie.mask = TCIF_TEXT;
    tie.pszText = const_cast<LPWSTR>(L"1. Limpeza Segura");
    TabCtrl_InsertItem(tab_ctrl_, 0, &tie);
    tie.pszText = const_cast<LPWSTR>(L"2. Diagn\x00F3stico dos Discos (C:, D:)");
    TabCtrl_InsertItem(tab_ctrl_, 1, &tie);
    tie.pszText = const_cast<LPWSTR>(L"3. Verifica\x00E7\x00E3o de Amea\x00E7" L"as (Microsoft Defender)");
    TabCtrl_InsertItem(tab_ctrl_, 2, &tie);

    // --- Tab 0: Cleanup controls ---
    btn_analyze_ = CreateWindowExW(
        0, L"BUTTON", L"Analisar computador",
        WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON, 24, 78, 150, 30, hwnd_, reinterpret_cast<HMENU>(IDC_BTN_ANALYZE), instance_, nullptr);
    btn_clean_ = CreateWindowExW(
        0, L"BUTTON", L"Limpar itens selecionados",
        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 182, 78, 175, 30, hwnd_, reinterpret_cast<HMENU>(IDC_BTN_CLEAN), instance_, nullptr);
    btn_cancel_ = CreateWindowExW(
        0, L"BUTTON", L"Cancelar",
        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 365, 78, 95, 30, hwnd_, reinterpret_cast<HMENU>(IDC_BTN_CANCEL), instance_, nullptr);
    chk_simulation_ = CreateWindowExW(
        0, L"BUTTON", L"Modo de simula\x00E7\x00E3o (listar sem apagar nada)",
        WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX, 472, 82, 270, 22, hwnd_, reinterpret_cast<HMENU>(IDC_CHK_SIMULATION), instance_, nullptr);
    btn_downloads_pick_ = CreateWindowExW(
        0, L"BUTTON", L"Revisar Downloads (opcional)...",
        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 750, 78, 195, 30, hwnd_, reinterpret_cast<HMENU>(IDC_BTN_DOWNLOADS_PICK), instance_, nullptr);

    // Start in safe Analysis Mode: Clean disabled until analysis finishes!
    EnableWindow(btn_clean_, FALSE);
    EnableWindow(btn_cancel_, FALSE);

    list_categories_ = CreateWindowExW(
        WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
        WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SHOWSELALWAYS,
        24, 118, 950, 250, hwnd_, reinterpret_cast<HMENU>(IDC_LIST_CATEGORIES), instance_, nullptr);
    ListView_SetExtendedListViewStyle(list_categories_,
                                      LVS_EX_CHECKBOXES | LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER);

    LVCOLUMNW col{};
    col.mask = LVCF_TEXT | LVCF_WIDTH;
    const std::pair<const wchar_t*, int> cat_cols[] = {
        {L"Categoria", 260},
        {L"Itens eleg\x00EDveis", 105},
        {L"Espa\x00E7o estimado", 120},
        {L"Mantidos", 85},
        {L"M\x00E9todo / Aviso", 365}
    };
    for (int i = 0; i < 5; ++i) {
        col.pszText = const_cast<LPWSTR>(cat_cols[i].first);
        col.cx = cat_cols[i].second;
        ListView_InsertColumn(list_categories_, i, &col);
    }

    lbl_category_note_ = CreateWindowExW(
        0, L"STATIC",
        L"Clique em 'Analisar computador' para examinar as categorias seguras antes de qualquer remo\x00E7\x00E3o.",
        WS_CHILD | WS_VISIBLE, 24, 374, 950, 36, hwnd_, reinterpret_cast<HMENU>(IDC_LBL_CATEGORY_NOTE), instance_, nullptr);

    for (HWND c : {btn_analyze_, btn_clean_, btn_cancel_, chk_simulation_, btn_downloads_pick_, list_categories_, lbl_category_note_}) {
        apply_font(c, ui_font_);
    }

    // --- Tab 1: Diagnostics controls ---
    btn_refresh_diag_ = CreateWindowExW(
        0, L"BUTTON", L"Atualizar diagn\x00F3stico dos discos",
        WS_CHILD | BS_PUSHBUTTON, 24, 78, 220, 30, hwnd_, reinterpret_cast<HMENU>(IDC_BTN_REFRESH_DIAG), instance_, nullptr);

    list_disks_ = CreateWindowExW(
        WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
        WS_CHILD | LVS_REPORT | LVS_SHOWSELALWAYS,
        24, 116, 950, 140, hwnd_, reinterpret_cast<HMENU>(IDC_LIST_DISKS), instance_, nullptr);
    ListView_SetExtendedListViewStyle(list_disks_, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER);

    const std::pair<const wchar_t*, int> disk_cols[] = {
        {L"Unidade", 75},
        {L"R\x00F3tulo", 130},
        {L"Tipo", 95},
        {L"Total", 95},
        {L"Livre", 95},
        {L"% Livre", 75},
        {L"Sa\x00FA" L"de (Windows)", 175},
        {L"Modelo / Estado", 190}
    };
    for (int i = 0; i < 8; ++i) {
        col.pszText = const_cast<LPWSTR>(disk_cols[i].first);
        col.cx = disk_cols[i].second;
        ListView_InsertColumn(list_disks_, i, &col);
    }

    edit_diag_summary_ = CreateWindowExW(
        WS_EX_CLIENTEDGE, L"EDIT", L"",
        WS_CHILD | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY | WS_VSCROLL,
        24, 264, 950, 145, hwnd_, reinterpret_cast<HMENU>(IDC_EDIT_DIAG_SUMMARY), instance_, nullptr);

    for (HWND c : {btn_refresh_diag_, list_disks_, edit_diag_summary_}) {
        apply_font(c, ui_font_);
    }

    // --- Tab 2: Defender controls ---
    radio_scan_quick_ = CreateWindowExW(
        0, L"BUTTON", L"Verifica\x00E7\x00E3o r\x00E1pida",
        WS_CHILD | BS_AUTORADIOBUTTON | WS_GROUP, 24, 82, 140, 22, hwnd_, reinterpret_cast<HMENU>(IDC_RADIO_SCAN_QUICK), instance_, nullptr);
    radio_scan_full_ = CreateWindowExW(
        0, L"BUTTON", L"Verifica\x00E7\x00E3o completa",
        WS_CHILD | BS_AUTORADIOBUTTON, 170, 82, 155, 22, hwnd_, reinterpret_cast<HMENU>(IDC_RADIO_SCAN_FULL), instance_, nullptr);
    SendMessageW(radio_scan_quick_, BM_SETCHECK, BST_CHECKED, 0);

    btn_defender_scan_ = CreateWindowExW(
        0, L"BUTTON", L"Verificar amea\x00E7" L"as",
        WS_CHILD | BS_DEFPUSHBUTTON, 330, 78, 140, 30, hwnd_, reinterpret_cast<HMENU>(IDC_BTN_DEFENDER_SCAN), instance_, nullptr);
    btn_defender_cancel_ = CreateWindowExW(
        0, L"BUTTON", L"Cancelar",
        WS_CHILD | BS_PUSHBUTTON, 476, 78, 85, 30, hwnd_, reinterpret_cast<HMENU>(IDC_BTN_DEFENDER_CANCEL), instance_, nullptr);
    btn_defender_refresh_ = CreateWindowExW(
        0, L"BUTTON", L"Atualizar status",
        WS_CHILD | BS_PUSHBUTTON, 567, 78, 110, 30, hwnd_, reinterpret_cast<HMENU>(IDC_BTN_DEFENDER_REFRESH), instance_, nullptr);
    btn_defender_history_ = CreateWindowExW(
        0, L"BUTTON", L"Hist\x00F3rico de Prote\x00E7\x00E3o",
        WS_CHILD | BS_PUSHBUTTON, 683, 78, 145, 30, hwnd_, reinterpret_cast<HMENU>(IDC_BTN_DEFENDER_HISTORY), instance_, nullptr);
    btn_defender_remed_ = CreateWindowExW(
        0, L"BUTTON", L"Quarentena (Defender)",
        WS_CHILD | BS_PUSHBUTTON, 834, 78, 145, 30, hwnd_, reinterpret_cast<HMENU>(IDC_BTN_DEFENDER_REMED), instance_, nullptr);

    EnableWindow(btn_defender_cancel_, FALSE);
    EnableWindow(btn_defender_remed_, FALSE);

    edit_defender_status_ = CreateWindowExW(
        WS_EX_CLIENTEDGE, L"EDIT", L"Consultando status oficial do Microsoft Defender...",
        WS_CHILD | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY | WS_VSCROLL,
        24, 116, 950, 120, hwnd_, reinterpret_cast<HMENU>(IDC_EDIT_DEFENDER_STATUS), instance_, nullptr);

    list_threats_ = CreateWindowExW(
        WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
        WS_CHILD | LVS_REPORT | LVS_SHOWSELALWAYS,
        24, 244, 950, 165, hwnd_, reinterpret_cast<HMENU>(IDC_LIST_THREATS), instance_, nullptr);
    ListView_SetExtendedListViewStyle(list_threats_, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER);

    const std::pair<const wchar_t*, int> threat_cols[] = {
        {L"Amea\x00E7" L"a", 210},
        {L"Gravidade", 95},
        {L"Status", 145},
        {L"Localiza\x00E7\x00E3o informada", 270},
        {L"A\x00E7\x00E3o recomendada", 215}
    };
    for (int i = 0; i < 5; ++i) {
        col.pszText = const_cast<LPWSTR>(threat_cols[i].first);
        col.cx = threat_cols[i].second;
        ListView_InsertColumn(list_threats_, i, &col);
    }

    for (HWND c : {radio_scan_quick_, radio_scan_full_, btn_defender_scan_, btn_defender_cancel_,
                   btn_defender_refresh_, btn_defender_history_, btn_defender_remed_,
                   edit_defender_status_, list_threats_}) {
        apply_font(c, ui_font_);
    }

    // --- Shared bottom panel (Progress + Final Report) ---
    lbl_status_ = CreateWindowExW(
        0, L"STATIC", L"Pronto. Modo de an\x00E1lise ativo (nenhum arquivo \x00E9 apagado sem sua sele\x00E7\x00E3o e confirma\x00E7\x00E3o).",
        WS_CHILD | WS_VISIBLE, 12, 430, 980, 20, hwnd_, reinterpret_cast<HMENU>(IDC_LBL_STATUS), instance_, nullptr);
    apply_font(lbl_status_, ui_font_);

    progress_bar_ = CreateWindowExW(
        0, PROGRESS_CLASSW, nullptr,
        WS_CHILD | WS_VISIBLE | PBS_SMOOTH,
        12, 452, 980, 18, hwnd_, reinterpret_cast<HMENU>(IDC_PROGRESS_BAR), instance_, nullptr);
    SendMessageW(progress_bar_, PBM_SETRANGE, 0, MAKELPARAM(0, 100));

    edit_report_ = CreateWindowExW(
        WS_EX_CLIENTEDGE, L"EDIT",
        L"Bem-vindo ao Limpeza Segura para Windows 11.\r\n\r\n"
        L"- Este aplicativo come\x00E7" L"a sempre em modo de an\x00E1lise e NUNCA apaga arquivos automaticamente.\r\n"
        L"- Documentos, Fotos, V\x00ED" L"deos, M\x00FA" L"sicas, OneDrive, projetos, jogos salvos, VMs e arquivos do sistema s\x00E3o sempre preservados.\r\n"
        L"- Clique em 'Analisar computador' para come\x00E7" L"ar, ou use as abas acima para Diagn\x00F3stico dos Discos e Microsoft Defender.\r\n",
        WS_CHILD | WS_VISIBLE | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY | WS_VSCROLL,
        12, 478, 980, 210, hwnd_, reinterpret_cast<HMENU>(IDC_EDIT_REPORT), instance_, nullptr);
    apply_font(edit_report_, mono_font_);

    switch_tab(0);
}

void MainWindow::layout_controls(int w, int h) {
    if (w < 640) w = 640;
    if (h < 520) h = 520;

    const int margin = 12;
    const int content_w = w - margin * 2;

    // Header
    MoveWindow(btn_open_logs_, w - margin - 105, 8, 105, 26, TRUE);
    MoveWindow(btn_elevate_, w - margin - 105 - 8 - 140, 8, 140, 26, TRUE);
    MoveWindow(lbl_elevation_, w - margin - 105 - 8 - 140 - 8 - 170, 12, 170, 20, TRUE);
    MoveWindow(lbl_title_, margin, 10, w - margin * 2 - 440, 24, TRUE);

    // Tab area takes ~56% height, bottom report takes rest
    const int bottom_report_h = std::max(150, (h - 110) * 36 / 100);
    const int tab_top = 42;
    const int tab_h = h - tab_top - bottom_report_h - 62;
    MoveWindow(tab_ctrl_, margin, tab_top, content_w, tab_h, TRUE);

    const int inner_x = margin + 12;
    const int inner_w = content_w - 24;
    const int inner_top = tab_top + 34;
    const int inner_h = tab_h - 46;

    // Tab 0: Cleanup
    MoveWindow(btn_analyze_, inner_x, inner_top, 150, 30, TRUE);
    MoveWindow(btn_clean_, inner_x + 158, inner_top, 175, 30, TRUE);
    MoveWindow(btn_cancel_, inner_x + 341, inner_top, 90, 30, TRUE);
    MoveWindow(chk_simulation_, inner_x + 442, inner_top + 4, 270, 22, TRUE);
    MoveWindow(btn_downloads_pick_, inner_x + inner_w - 200, inner_top, 200, 30, TRUE);

    const int note_h = 34;
    MoveWindow(list_categories_, inner_x, inner_top + 38, inner_w, std::max(100, inner_h - 38 - note_h - 6), TRUE);
    MoveWindow(lbl_category_note_, inner_x, inner_top + inner_h - note_h, inner_w, note_h, TRUE);

    // Tab 1: Diagnostics
    MoveWindow(btn_refresh_diag_, inner_x, inner_top, 220, 30, TRUE);
    const int disk_list_h = std::max(90, (inner_h - 44) * 48 / 100);
    MoveWindow(list_disks_, inner_x, inner_top + 38, inner_w, disk_list_h, TRUE);
    MoveWindow(edit_diag_summary_, inner_x, inner_top + 44 + disk_list_h, inner_w, std::max(70, inner_h - 44 - disk_list_h), TRUE);

    // Tab 2: Defender
    MoveWindow(radio_scan_quick_, inner_x, inner_top + 4, 130, 22, TRUE);
    MoveWindow(radio_scan_full_, inner_x + 136, inner_top + 4, 145, 22, TRUE);
    MoveWindow(btn_defender_scan_, inner_x + 286, inner_top, 135, 30, TRUE);
    MoveWindow(btn_defender_cancel_, inner_x + 427, inner_top, 82, 30, TRUE);
    MoveWindow(btn_defender_refresh_, inner_x + 515, inner_top, 108, 30, TRUE);
    MoveWindow(btn_defender_history_, inner_x + 629, inner_top, 150, 30, TRUE);
    MoveWindow(btn_defender_remed_, inner_x + 785, inner_top, std::max(135, inner_w - 785), 30, TRUE);

    const int def_status_h = std::max(85, (inner_h - 44) * 44 / 100);
    MoveWindow(edit_defender_status_, inner_x, inner_top + 38, inner_w, def_status_h, TRUE);
    MoveWindow(list_threats_, inner_x, inner_top + 44 + def_status_h, inner_w, std::max(80, inner_h - 44 - def_status_h), TRUE);

    // Shared bottom
    const int bottom_y = tab_top + tab_h + 8;
    MoveWindow(lbl_status_, margin, bottom_y, content_w, 20, TRUE);
    MoveWindow(progress_bar_, margin, bottom_y + 22, content_w, 18, TRUE);
    MoveWindow(edit_report_, margin, bottom_y + 46, content_w, h - (bottom_y + 46) - margin, TRUE);
}

void MainWindow::switch_tab(int tab_index) {
    current_tab_ = tab_index;
    const int s0 = (tab_index == 0) ? SW_SHOW : SW_HIDE;
    const int s1 = (tab_index == 1) ? SW_SHOW : SW_HIDE;
    const int s2 = (tab_index == 2) ? SW_SHOW : SW_HIDE;

    for (HWND c : {btn_analyze_, btn_clean_, btn_cancel_, chk_simulation_, btn_downloads_pick_, list_categories_, lbl_category_note_}) {
        ShowWindow(c, s0);
    }
    for (HWND c : {btn_refresh_diag_, list_disks_, edit_diag_summary_}) {
        ShowWindow(c, s1);
    }
    for (HWND c : {radio_scan_quick_, radio_scan_full_, btn_defender_scan_, btn_defender_cancel_,
                   btn_defender_refresh_, btn_defender_history_, btn_defender_remed_,
                   edit_defender_status_, list_threats_}) {
        ShowWindow(c, s2);
    }

    if (tab_index == 2 && last_defender_status_.checked_at.empty() && !busy_) {
        start_defender_status_refresh();
    }
}

void MainWindow::join_worker_if_finished() {
    if (worker_.joinable()) {
        worker_.join();
    }
}

void MainWindow::set_busy(bool busy, const std::wstring& status_text) {
    busy_ = busy;
    SetWindowTextW(lbl_status_, status_text.c_str());

    EnableWindow(btn_analyze_, !busy);
    EnableWindow(btn_clean_, !busy && has_analysis_);
    EnableWindow(btn_cancel_, busy);
    EnableWindow(btn_downloads_pick_, !busy);
    EnableWindow(btn_refresh_diag_, !busy);
    EnableWindow(btn_defender_scan_, !busy);
    EnableWindow(btn_defender_cancel_, busy);
    EnableWindow(btn_defender_refresh_, !busy);
    EnableWindow(btn_defender_remed_, !busy && !last_defender_status_.active_threats.empty());

    if (!busy) {
        SendMessageW(progress_bar_, PBM_SETPOS, 100, 0);
    } else {
        SendMessageW(progress_bar_, PBM_SETPOS, 0, 0);
    }
}

void MainWindow::set_report_text(const std::wstring& text) {
    SetWindowTextW(edit_report_, text.c_str());
}

void MainWindow::start_analysis() {
    if (busy_) return;
    join_worker_if_finished();
    cancel_flag_.store(false);
    set_busy(true, L"Analisando categorias seguras do computador (somente leitura)...");

    PathGuard guard_copy = guard_;
    HWND target_hwnd = hwnd_;
    worker_ = std::thread([guard_copy, target_hwnd, this]() {
        SafeScanner scanner(guard_copy);
        ScanOptions opts{};
        opts.protect_recent_hours = 24;
        opts.include_recycle_bin = true;
        opts.include_explicit_downloads = true;

        auto report = std::make_unique<AnalysisReport>(
            scanner.analyze(opts, cancel_flag_, [target_hwnd](int pct, const std::wstring& msg) {
                PostMessageW(target_hwnd, WM_APP_PROGRESS, static_cast<WPARAM>(pct),
                             reinterpret_cast<LPARAM>(new std::wstring(msg)));
            }));

        PostMessageW(target_hwnd, WM_APP_ANALYZE_DONE, 0, reinterpret_cast<LPARAM>(report.release()));
    });
}

void MainWindow::start_cleanup() {
    if (busy_ || !has_analysis_) return;

    const bool simulation = (SendMessageW(chk_simulation_, BM_GETCHECK, 0, 0) == BST_CHECKED);

    if (threat_compromise_lock_ && !simulation) {
        MessageBoxW(
            hwnd_,
            L"A limpeza real est\x00E1 bloqueada por seguran\x00E7" L"a porque o Microsoft Defender detectou ind\x00ED" L"cios de amea\x00E7" L"a cr\x00EDtica/comprometimento ativo.\r\n\r\n"
            L"Siga primeiro as orienta\x00E7\x00F5es da aba 'Verifica\x00E7\x00E3o de Amea\x00E7" L"as (Microsoft Defender)' (desconectar da rede e usar o Hist\x00F3rico de Prote\x00E7\x00E3o).",
            L"Limpeza bloqueada por seguran\x00E7" L"a",
            MB_OK | MB_ICONERROR);
        return;
    }

    std::set<CategoryId> selected;
    uint64_t est_items = 0;
    uint64_t est_bytes = 0;
    bool recycle_bin_selected = false;
    bool browser_cache_selected = false;

    for (int i = 0; i < static_cast<int>(last_analysis_.categories.size()); ++i) {
        if (ListView_GetCheckState(list_categories_, i)) {
            const auto& cat = last_analysis_.categories[i];
            selected.insert(cat.id);
            est_items += cat.eligible_count;
            est_bytes += cat.eligible_bytes;
            if (cat.id == CategoryId::RecycleBin && cat.eligible_count > 0) {
                recycle_bin_selected = true;
            }
            if (cat.id == CategoryId::BrowserCaches && cat.eligible_count > 0) {
                browser_cache_selected = true;
            }
        }
    }

    if (selected.empty()) {
        MessageBoxW(hwnd_, L"Selecione ao menos uma categoria na lista antes de limpar.",
                    L"Nenhuma categoria selecionada", MB_OK | MB_ICONINFORMATION);
        return;
    }

    // Confirmation dialog before real cleanup
    bool confirm_recycle_bin = false;
    if (!simulation) {
        std::wostringstream msg;
        msg << L"Voc\x00EA selecionou " << selected.size() << L" categoria(s), totalizando cerca de "
            << est_items << L" item(ns) (" << format_bytes(est_bytes) << L").\r\n\r\n"
            << L"- Sempre que poss\x00EDvel, os arquivos ser\x00E3o movidos para a Lixeira.\r\n"
            << L"- Itens em uso, recentes (< 24h) ou protegidos ser\x00E3o mantidos e registrados no log.\r\n";
        if (browser_cache_selected) {
            msg << L"- Aviso de navegadores: p\x00E1ginas podem carregar mais devagar no primeiro uso (senhas e favoritos s\x00E3o preservados).\r\n";
        }
        msg << L"\r\nDeseja prosseguir com a limpeza selecionada?";

        if (MessageBoxW(hwnd_, msg.str().c_str(), L"Confirmar limpeza segura", MB_YESNO | MB_ICONQUESTION) != IDYES) {
            return;
        }

        // Separate explicit confirmation for emptying the Recycle Bin (Requirement 3 & 6)
        if (recycle_bin_selected) {
            int rb_ans = MessageBoxW(
                hwnd_,
                L"CONFIRMA\x00C7\x00C3O EXPL\x00CDCITA \x2014 LIXEIRA DO WINDOWS:\r\n\r\n"
                L"Voc\x00EA marcou a categoria 'Lixeira do Windows'.\r\n"
                L"Esvaziar a Lixeira remove permanentemente os arquivos que j\x00E1 est\x00E3o nela e N\x00C3O pode ser desfeito.\r\n\r\n"
                L"Deseja realmente esvaziar a Lixeira do Windows? (Escolha 'N\x00E3o' para limpar as demais categorias e manter a Lixeira intacta.)",
                L"Confirmar esvaziamento permanente da Lixeira",
                MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2);
            confirm_recycle_bin = (rb_ans == IDYES);
        }
    }

    join_worker_if_finished();
    cancel_flag_.store(false);
    set_busy(true, simulation ? L"Executando simula\x00E7\x00E3o (nenhum arquivo ser\x00E1 apagado)..."
                              : L"Limpando categorias selecionadas com seguran\x00E7" L"a...");

    PathGuard guard_copy = guard_;
    AnalysisReport analysis_copy = last_analysis_;
    CleanOptions opts{};
    opts.simulation_mode = simulation;
    opts.allow_empty_recycle_bin_confirmed = confirm_recycle_bin;
    opts.allow_permanent_fallback_confirmed = false; // Ask explicit confirmation ONLY if needed!
    opts.block_due_to_active_threat = threat_compromise_lock_;
    opts.protect_recent_hours = 24;

    HWND target_hwnd = hwnd_;
    worker_ = std::thread([guard_copy, analysis_copy, selected, opts, target_hwnd, this]() {
        SafeCleaner cleaner(guard_copy);
        auto report = std::make_unique<CleanupReport>(
            cleaner.clean(analysis_copy, selected, opts, cancel_flag_, [target_hwnd](int pct, const std::wstring& msg) {
                PostMessageW(target_hwnd, WM_APP_PROGRESS, static_cast<WPARAM>(pct),
                             reinterpret_cast<LPARAM>(new std::wstring(msg)));
            }));
        PostMessageW(target_hwnd, WM_APP_CLEAN_DONE, 0, reinterpret_cast<LPARAM>(report.release()));
    });
}

void MainWindow::cancel_current_operation() {
    if (!busy_) return;
    cancel_flag_.store(true);
    SetWindowTextW(lbl_status_, L"Cancelando opera\x00E7\x00E3o em andamento, aguarde...");
}

void MainWindow::start_diagnostics_refresh() {
    if (busy_) return;
    join_worker_if_finished();
    set_busy(true, L"Consultando espa\x00E7o e sa\x00FA" L"de dos discos informados pelo Windows...");

    uint64_t cleanable_bytes = has_analysis_ ? last_analysis_.total_eligible_bytes : 0;
    HWND target_hwnd = hwnd_;
    worker_ = std::thread([cleanable_bytes, target_hwnd]() {
        auto diag = std::make_unique<SystemDiagnostics>(SystemDiagnosticsEngine::collect(cleanable_bytes));
        PostMessageW(target_hwnd, WM_APP_DIAG_DONE, 0, reinterpret_cast<LPARAM>(diag.release()));
    });
}

void MainWindow::start_defender_status_refresh() {
    if (busy_) return;
    join_worker_if_finished();
    set_busy(true, L"Consultando status oficial do Microsoft Defender...");

    HWND target_hwnd = hwnd_;
    worker_ = std::thread([target_hwnd]() {
        auto status = std::make_unique<DefenderStatus>(DefenderIntegration::query_status());
        PostMessageW(target_hwnd, WM_APP_DEFENDER_STATUS, 0, reinterpret_cast<LPARAM>(status.release()));
    });
}

void MainWindow::start_defender_scan() {
    if (busy_) return;
    join_worker_if_finished();
    cancel_flag_.store(false);

    const bool full_scan = (SendMessageW(radio_scan_full_, BM_GETCHECK, 0, 0) == BST_CHECKED);
    const DefenderScanType type = full_scan ? DefenderScanType::Full : DefenderScanType::Quick;

    if (full_scan) {
        int ans = MessageBoxW(
            hwnd_,
            L"A Verifica\x00E7\x00E3o Completa do Microsoft Defender analisa todos os arquivos nos discos e pode demorar bastante tempo.\r\n"
            L"Voc\x00EA poder\x00E1 cancelar a qualquer momento.\r\n\r\nDeseja iniciar a Verifica\x00E7\x00E3o Completa?",
            L"Confirmar Verifica\x00E7\x00E3o Completa",
            MB_YESNO | MB_ICONQUESTION);
        if (ans != IDYES) return;
    }

    set_busy(true, full_scan ? L"Executando verifica\x00E7\x00E3o completa via Microsoft Defender..."
                             : L"Executando verifica\x00E7\x00E3o r\x00E1pida via Microsoft Defender...");

    HWND target_hwnd = hwnd_;
    worker_ = std::thread([type, target_hwnd, this]() {
        auto res = std::make_unique<DefenderScanResult>(
            DefenderIntegration::run_scan(type, cancel_flag_, [target_hwnd](int pct, const std::wstring& msg) {
                PostMessageW(target_hwnd, WM_APP_PROGRESS, static_cast<WPARAM>(pct),
                             reinterpret_cast<LPARAM>(new std::wstring(msg)));
            }));
        PostMessageW(target_hwnd, WM_APP_DEFENDER_SCAN_DONE, 0, reinterpret_cast<LPARAM>(res.release()));
    });
}

void MainWindow::start_defender_remediation() {
    if (busy_) return;

    if (last_defender_status_.active_threats.empty()) {
        MessageBoxW(hwnd_, L"Nenhuma amea\x00E7" L"a ativa listada pelo Microsoft Defender no momento.",
                    L"Microsoft Defender", MB_OK | MB_ICONINFORMATION);
        return;
    }

    int confirm = MessageBoxW(
        hwnd_,
        L"CONFIRMAR REMEDIA\x00C7\x00C3O OFICIAL DO MICROSOFT DEFENDER:\r\n\r\n"
        L"Esta a\x00E7\x00E3o solicita ao pr\x00F3prio Microsoft Defender que aplique a quarentena/remedia\x00E7\x00E3o recomendada para as amea\x00E7" L"as identificadas.\r\n"
        L"Nenhum arquivo ou log de seguran\x00E7" L"a ser\x00E1 apagado manualmente fora do Defender.\r\n\r\n"
        L"Deseja continuar?",
        L"Confirmar quarentena/remedia\x00E7\x00E3o",
        MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2);
    if (confirm != IDYES) return;

    if (!is_elevated_) {
        int elev = MessageBoxW(
            hwnd_,
            L"A remedia\x00E7\x00E3o via WMI do Microsoft Defender exige privil\x00E9gios de Administrador.\r\n\r\n"
            L"Deseja reiniciar o Limpeza Segura como Administrador agora? (Ou clique em 'N\x00E3o' para abrir diretamente o Hist\x00F3rico de Prote\x00E7\x00E3o do Windows.)",
            L"Eleva\x00E7\x00E3o necess\x00E1ria",
            MB_YESNO | MB_ICONINFORMATION);
        if (elev == IDYES) {
            request_elevation();
        } else {
            DefenderIntegration::open_protection_history();
        }
        return;
    }

    join_worker_if_finished();
    set_busy(true, L"Executando remedia\x00E7\x00E3o oficial via Microsoft Defender...");

    HWND target_hwnd = hwnd_;
    worker_ = std::thread([target_hwnd]() {
        auto res = std::make_unique<DefenderRemediationResult>(DefenderIntegration::apply_official_remediation());
        PostMessageW(target_hwnd, WM_APP_DEFENDER_REMED_DONE, 0, reinterpret_cast<LPARAM>(res.release()));
    });
}

void MainWindow::open_downloads_picker() {
    if (busy_) return;

    DownloadsPickerState state{};
    state.files = SafeScanner::list_downloads_files();
    state.selected_lower = guard_.explicit_downloads();
    state.font = ui_font_;

    if (state.files.empty()) {
        MessageBoxW(hwnd_, L"Nenhum arquivo individual encontrado na raiz da pasta Downloads.",
                    L"Downloads", MB_OK | MB_ICONINFORMATION);
        return;
    }

    HWND dlg = CreateWindowExW(
        WS_EX_DLGMODALFRAME,
        L"LimpezaSeguraDownloadsPickerClass",
        L"Sele\x00E7\x00E3o individual expl\x00ED" L"cita \x2014 Downloads",
        WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
        CW_USEDEFAULT, CW_USEDEFAULT, 695, 458,
        hwnd_, nullptr, instance_, &state);

    if (!dlg) return;

    EnableWindow(hwnd_, FALSE);
    MSG msg{};
    while (IsWindow(dlg) && GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    EnableWindow(hwnd_, TRUE);
    SetForegroundWindow(hwnd_);

    if (state.confirmed) {
        guard_.clear_explicit_downloads();
        for (const auto& p : state.selected_lower) {
            guard_.add_explicit_download_file(p);
        }
        std::wstring info = L"Sele\x00E7\x00E3o manual de Downloads atualizada: " +
                            std::to_wstring(guard_.explicit_downloads().size()) +
                            L" arquivo(s) selecionado(s). Clique em 'Analisar computador' para inclu\x00ED-los na lista.";
        SetWindowTextW(lbl_status_, info.c_str());
    }
}

void MainWindow::request_elevation() {
    if (is_elevated_) return;

    int ans = MessageBoxW(
        hwnd_,
        L"Por que privil\x00E9gios de Administrador podem ser necess\x00E1rios?\r\n\r\n"
        L"1. Alguns arquivos tempor\x00E1rios em C:\\Windows\\Temp exigem permiss\x00E3o administrativa para remo\x00E7\x00E3o.\r\n"
        L"2. A remedia\x00E7\x00E3o oficial de amea\x00E7" L"as via Microsoft Defender pode exigir eleva\x00E7\x00E3o.\r\n\r\n"
        L"O aplicativo ser\x00E1 reaberto com solicita\x00E7\x00E3o do Controle de Conta de Usu\x00E1rio (UAC) do Windows.\r\n"
        L"Deseja reiniciar como Administrador?",
        L"Solicitar privil\x00E9gios de Administrador",
        MB_YESNO | MB_ICONQUESTION);
    if (ans != IDYES) return;

    std::wstring exe = get_executable_path();
    SHELLEXECUTEINFOW sei{};
    sei.cbSize = sizeof(sei);
    sei.lpVerb = L"runas";
    sei.lpFile = exe.c_str();
    sei.nShow = SW_SHOWNORMAL;

    if (ShellExecuteExW(&sei)) {
        PostMessageW(hwnd_, WM_CLOSE, 0, 0);
    } else {
        MessageBoxW(hwnd_, L"A eleva\x00E7\x00E3o administrativa foi cancelada ou n\x00E3o autorizada.",
                    L"Eleva\x00E7\x00E3o cancelada", MB_OK | MB_ICONINFORMATION);
    }
}

void MainWindow::open_logs_folder() {
    std::wstring dir = LocalLogger::default_logs_directory();
    CreateDirectoryW(dir.c_str(), nullptr);
    ShellExecuteW(hwnd_, L"open", dir.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
}

void MainWindow::populate_categories_list() {
    ListView_DeleteAllItems(list_categories_);
    for (int i = 0; i < static_cast<int>(last_analysis_.categories.size()); ++i) {
        const auto& cat = last_analysis_.categories[i];

        LVITEMW item{};
        item.mask = LVIF_TEXT;
        item.iItem = i;
        item.pszText = const_cast<LPWSTR>(cat.display_name.c_str());
        ListView_InsertItem(list_categories_, &item);

        std::wstring cnt = std::to_wstring(cat.eligible_count);
        std::wstring sz = format_bytes(cat.eligible_bytes);
        std::wstring kept = std::to_wstring(cat.kept_count);

        std::wstring method;
        if (cat.id == CategoryId::RecycleBin) {
            method = L"Esvaziamento permanente (confirma\x00E7\x00E3o obrigat\x00F3ria)";
        } else if (cat.id == CategoryId::BrowserCaches) {
            method = L"Lixeira | Aviso: 1\x00BA carregamento pode ficar mais lento";
        } else if (cat.id == CategoryId::WindowsTemp) {
            method = L"Lixeira | Pode exigir Admin para alguns itens";
        } else if (cat.id == CategoryId::ShaderCaches) {
            method = L"Lixeira | Recriado por jogos/apps gr\x00E1" L"ficos";
        } else {
            method = L"Lixeira (preferencial)";
        }

        ListView_SetItemText(list_categories_, i, 1, cnt.data());
        ListView_SetItemText(list_categories_, i, 2, sz.data());
        ListView_SetItemText(list_categories_, i, 3, kept.data());
        ListView_SetItemText(list_categories_, i, 4, method.data());

        // Safe defaults: Recycle Bin & Shader Caches unchecked by default!
        ListView_SetCheckState(list_categories_, i, cat.default_selected ? TRUE : FALSE);
    }
    update_category_note();
}

void MainWindow::update_category_note() {
    int sel = ListView_GetNextItem(list_categories_, -1, LVNI_SELECTED);
    if (sel >= 0 && sel < static_cast<int>(last_analysis_.categories.size())) {
        const auto& cat = last_analysis_.categories[sel];
        std::wstring note = cat.description + L"  " + cat.warning_note;
        SetWindowTextW(lbl_category_note_, note.c_str());
    } else if (has_analysis_) {
        SetWindowTextW(
            lbl_category_note_,
            L"Selecione uma categoria na lista para ver os detalhes e avisos. A Lixeira permanece desmarcada por padr\x00E3o.");
    }
}

void MainWindow::populate_disks_list() {
    ListView_DeleteAllItems(list_disks_);
    for (int i = 0; i < static_cast<int>(last_diag_.disks.size()); ++i) {
        const auto& d = last_diag_.disks[i];
        LVITEMW item{};
        item.mask = LVIF_TEXT;
        item.iItem = i;
        item.pszText = const_cast<LPWSTR>(d.drive_letter.c_str());
        ListView_InsertItem(list_disks_, &item);

        std::wstring total = format_bytes(d.total_bytes);
        std::wstring free_s = format_bytes(d.free_bytes);
        wchar_t pct_buf[32]{};
        std::swprintf(pct_buf, 32, L"%.1f%%", d.free_percent);
        std::wstring model_op = d.physical_model.empty() ? d.operational_status : (d.physical_model + L" (" + d.operational_status + L")");

        ListView_SetItemText(list_disks_, i, 1, const_cast<LPWSTR>(d.volume_label.c_str()));
        ListView_SetItemText(list_disks_, i, 2, const_cast<LPWSTR>(d.media_type.c_str()));
        ListView_SetItemText(list_disks_, i, 3, total.data());
        ListView_SetItemText(list_disks_, i, 4, free_s.data());
        ListView_SetItemText(list_disks_, i, 5, pct_buf);
        ListView_SetItemText(list_disks_, i, 6, const_cast<LPWSTR>(d.health_status.c_str()));
        ListView_SetItemText(list_disks_, i, 7, model_op.data());
    }

    std::wostringstream ss;
    ss << L"Diagn\x00F3stico atualizado em: " << last_diag_.checked_at << L"\r\n\r\n";
    for (const auto& f : last_diag_.findings) {
        ss << L"- " << f << L"\r\n";
    }
    ss << L"\r\n" << last_diag_.disclaimer;
    SetWindowTextW(edit_diag_summary_, ss.str().c_str());
}

void MainWindow::populate_threats_list(const std::vector<DefenderThreat>& threats) {
    ListView_DeleteAllItems(list_threats_);
    for (int i = 0; i < static_cast<int>(threats.size()); ++i) {
        const auto& t = threats[i];
        LVITEMW item{};
        item.mask = LVIF_TEXT;
        item.iItem = i;
        item.pszText = const_cast<LPWSTR>(t.name.c_str());
        ListView_InsertItem(list_threats_, &item);

        std::wstring locs;
        for (size_t k = 0; k < t.resources.size(); ++k) {
            if (k > 0) locs += L"; ";
            locs += t.resources[k];
        }
        if (locs.empty()) locs = L"Consulte o Hist\x00F3rico de Prote\x00E7\x00E3o";

        ListView_SetItemText(list_threats_, i, 1, const_cast<LPWSTR>(t.severity.c_str()));
        ListView_SetItemText(list_threats_, i, 2, const_cast<LPWSTR>(t.status.c_str()));
        ListView_SetItemText(list_threats_, i, 3, locs.data());
        ListView_SetItemText(list_threats_, i, 4, const_cast<LPWSTR>(t.recommended_action.c_str()));
    }
}

void MainWindow::handle_compromise_lock(bool suspected) {
    threat_compromise_lock_ = suspected;
    if (suspected) {
        MessageBoxW(hwnd_,
                    DefenderIntegration::compromise_emergency_guidance().c_str(),
                    L"ALERTA CR\x00CDTICO \x2014 Amea\x00E7" L"a Grave Detectada",
                    MB_OK | MB_ICONERROR);
    }
}

void MainWindow::on_progress(int percent, std::wstring* text) {
    SendMessageW(progress_bar_, PBM_SETPOS, static_cast<WPARAM>(percent), 0);
    if (text) {
        SetWindowTextW(lbl_status_, text->c_str());
        delete text;
    }
}

void MainWindow::on_analysis_done(std::unique_ptr<AnalysisReport> report) {
    join_worker_if_finished();
    last_analysis_ = *report;
    has_analysis_ = true;

    populate_categories_list();
    set_report_text(build_analysis_report_text(last_analysis_));

    std::wstring st = last_analysis_.cancelled
                          ? L"An\x00E1lise cancelada. Resultados parciais exibidos abaixo."
                          : L"An\x00E1lise conclu\x00ED" L"da: " + std::to_wstring(last_analysis_.total_eligible_items) +
                                L" item(ns) eleg\x00EDveis (" + format_bytes(last_analysis_.total_eligible_bytes) +
                                L"). Escolha as categorias e clique em 'Limpar itens selecionados'.";
    set_busy(false, st);

    // Refresh diagnostics findings with newly measured cache size
    last_diag_ = SystemDiagnosticsEngine::collect(last_analysis_.total_eligible_bytes);
    populate_disks_list();
}

void MainWindow::on_cleanup_done(std::unique_ptr<CleanupReport> report) {
    join_worker_if_finished();
    set_report_text(build_cleanup_report_text(*report));

    std::wstring st = report->simulation_mode
                          ? L"Simula\x00E7\x00E3o conclu\x00ED" L"da (nenhum arquivo apagado). Veja o relat\x00F3rio e o log local."
                          : L"Limpeza conclu\x00ED" L"da: " + std::to_wstring(report->removed_or_simulated_items) +
                                L" item(ns) removidos (" + format_bytes(report->removed_or_simulated_bytes) +
                                L"), " + std::to_wstring(report->kept_items) + L" mantido(s).";
    set_busy(false, st);

    // Requirement 6: For items that could NOT move to Recycle Bin, offer explicit confirmation
    if (!report->simulation_mode && !report->needs_permanent_confirm_items.empty()) {
        std::wostringstream q;
        q << report->needs_permanent_confirm_items.size()
          << L" item(ns) n\x00E3o puderam ser movidos para a Lixeira (por exemplo, tamanho excedente ou Lixeira desativada na unidade).\r\n\r\n"
          << L"Eles foram MANTIDOS por seguran\x00E7" L"a.\r\n"
          << L"Deseja remov\x00EA-los PERMANENTEMENTE agora? (Esta a\x00E7\x00E3o n\x00E3o pode ser desfeita.)";
        if (MessageBoxW(hwnd_, q.str().c_str(), L"Confirma\x00E7\x00E3o de exclus\x00E3o permanente",
                        MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) == IDYES) {
            auto items = report->needs_permanent_confirm_items;
            CleanOptions opts{};
            opts.simulation_mode = false;
            opts.allow_permanent_fallback_confirmed = true;
            opts.block_due_to_active_threat = threat_compromise_lock_;

            cancel_flag_.store(false);
            set_busy(true, L"Removendo permanentemente os itens confirmados...");
            PathGuard guard_copy = guard_;
            HWND target_hwnd = hwnd_;
            worker_ = std::thread([guard_copy, items, opts, target_hwnd, this]() {
                SafeCleaner cleaner(guard_copy);
                auto perm_report = std::make_unique<CleanupReport>(
                    cleaner.clean_confirmed_permanent_items(items, opts, cancel_flag_, [target_hwnd](int pct, const std::wstring& msg) {
                        PostMessageW(target_hwnd, WM_APP_PROGRESS, static_cast<WPARAM>(pct),
                                     reinterpret_cast<LPARAM>(new std::wstring(msg)));
                    }));
                PostMessageW(target_hwnd, WM_APP_CLEAN_DONE, 0, reinterpret_cast<LPARAM>(perm_report.release()));
            });
            return;
        }
    }

    // Refresh disk free space after real cleanup
    if (!report->simulation_mode && !report->blocked_by_active_threat) {
        has_analysis_ = false;
        EnableWindow(btn_clean_, FALSE);
        last_diag_ = SystemDiagnosticsEngine::collect(0);
        populate_disks_list();
    }
}

void MainWindow::on_diagnostics_done(std::unique_ptr<SystemDiagnostics> diag) {
    join_worker_if_finished();
    last_diag_ = *diag;
    populate_disks_list();
    set_busy(false, L"Diagn\x00F3stico dos discos atualizado. Clique em 'Analisar computador' para examinar tempor\x00E1rios.");
}

void MainWindow::on_defender_status_done(std::unique_ptr<DefenderStatus> status) {
    join_worker_if_finished();
    last_defender_status_ = *status;

    std::wostringstream ss;
    ss << L"Consulta oficial do Microsoft Defender (" << status->checked_at << L")\r\n";
    ss << L"- Servi\x00E7o WinDefend ativo: " << (status->service_running ? L"Sim" : L"N\x00E3o / Indispon\x00EDvel") << L"\r\n";
    ss << L"- Antiv\x00EDrus habilitado: " << (status->antivirus_enabled ? L"Sim" : L"N\x00E3o / N\x00E3o informado")
       << L"  |  Prote\x00E7\x00E3o em tempo real: " << (status->realtime_protection_enabled ? L"Ativa" : L"Inativa / N\x00E3o informada") << L"\r\n";
    ss << L"- Assinaturas: " << (status->signature_version.empty() ? L"N\x00E3o informada" : status->signature_version);
    if (status->signature_age_days >= 0) {
        ss << L" (idade: " << status->signature_age_days << L" dia(s))";
    }
    if (!status->signature_last_updated.empty()) {
        ss << L" | Atualizado em: " << status->signature_last_updated;
    }
    ss << L"\r\n";
    ss << L"- \x00DAltima verifica\x00E7\x00E3o r\x00E1pida: " << (status->quick_scan_end_time.empty() ? L"-" : status->quick_scan_end_time)
       << L"  |  Completa: " << (status->full_scan_end_time.empty() ? L"-" : status->full_scan_end_time) << L"\r\n";

    if (!status->warning_message.empty()) {
        ss << L"\r\n[AVISO] " << status->warning_message << L"\r\n";
    }
    if (status->compromise_suspected) {
        ss << L"\r\n" << DefenderIntegration::compromise_emergency_guidance() << L"\r\n";
    }

    SetWindowTextW(edit_defender_status_, ss.str().c_str());
    populate_threats_list(status->active_threats);
    set_busy(false, L"Status do Microsoft Defender atualizado.");

    if (status->compromise_suspected) {
        handle_compromise_lock(true);
    }
}

void MainWindow::on_defender_scan_done(std::unique_ptr<DefenderScanResult> result) {
    join_worker_if_finished();

    last_defender_status_.active_threats = result->threats;
    last_defender_status_.compromise_suspected = result->compromise_suspected;
    populate_threats_list(result->threats);

    std::wostringstream ss;
    ss << L"=== RESULTADO DA VERIFICA\x00C7\x00C3O DO MICROSOFT DEFENDER ===\r\n";
    ss << L"Tipo: " << (result->scan_type == DefenderScanType::Full ? L"Completa" : L"R\x00E1pida") << L"\r\n";
    ss << L"In\x00ED" L"cio: " << result->started_at << L"  |  Fim: " << result->finished_at << L"\r\n";
    ss << L"C\x00F3" L"digo de retorno oficial (MpCmdRun): " << result->exit_code << L"\r\n\r\n";
    ss << result->summary << L"\r\n";

    if (!result->threats.empty()) {
        ss << L"\r\nAmea\x00E7" L"as relatadas (" << result->threats.size() << L"):\r\n";
        for (const auto& t : result->threats) {
            ss << L"  * Nome: " << t.name << L" | Gravidade: " << t.severity
               << L" | A\x00E7\x00E3o recomendada: " << t.recommended_action << L"\r\n";
            for (const auto& loc : t.resources) {
                ss << L"    Localiza\x00E7\x00E3o: " << loc << L"\r\n";
            }
        }
        ss << L"\r\nComo abrir o Hist\x00F3rico de Prote\x00E7\x00E3o: clique no bot\x00E3o 'Hist\x00F3rico de Prote\x00E7\x00E3o' acima ou abra Seguran\x00E7" L"a do Windows > Prote\x00E7\x00E3o contra v\x00EDrus e amea\x00E7" L"as > Hist\x00F3rico de prote\x00E7\x00E3o.\r\n";
    }

    if (result->compromise_suspected) {
        ss << L"\r\n" << DefenderIntegration::compromise_emergency_guidance() << L"\r\n";
    }

    set_report_text(ss.str());
    set_busy(false, result->threats_found ? L"Aten\x00E7\x00E3o: amea\x00E7" L"a(s) detectada(s) pelo Microsoft Defender!"
                                          : L"Verifica\x00E7\x00E3o do Microsoft Defender conclu\x00ED" L"da.");

    if (result->compromise_suspected) {
        handle_compromise_lock(true);
    } else if (result->threats_found) {
        MessageBoxW(
            hwnd_,
            L"O Microsoft Defender identificou uma ou mais amea\x00E7" L"as!\r\n\r\n"
            L"Verifique os detalhes na lista (nome, gravidade, localiza\x00E7\x00E3o e a\x00E7\x00E3o recomendada).\r\n"
            L"Voc\x00EA pode abrir o 'Hist\x00F3rico de Prote\x00E7\x00E3o' ou clicar em 'Quarentena (Defender)' para aplicar a remedia\x00E7\x00E3o oficial recomendada.",
            L"Amea\x00E7" L"a detectada pelo Microsoft Defender",
            MB_OK | MB_ICONWARNING);
    }
}

void MainWindow::on_defender_remed_done(std::unique_ptr<DefenderRemediationResult> result) {
    join_worker_if_finished();

    std::wostringstream ss;
    ss << L"=== REMEDIA\x00C7\x00C3O OFICIAL DO MICROSOFT DEFENDER (" << result->executed_at << L") ===\r\n";
    ss << result->summary << L"\r\n" << result->details << L"\r\n";
    set_report_text(ss.str());
    set_busy(false, result->summary);

    if (result->succeeded) {
        int rescan = MessageBoxW(
            hwnd_,
            L"A remedia\x00E7\x00E3o oficial do Microsoft Defender foi executada.\r\n\r\n"
            L"Deseja iniciar uma nova verifica\x00E7\x00E3o agora para confirmar o resultado?",
            L"Confirmar com nova verifica\x00E7\x00E3o",
            MB_YESNO | MB_ICONQUESTION);
        if (rescan == IDYES) {
            start_defender_scan();
        }
    }
}

LRESULT MainWindow::wnd_proc(UINT msg, WPARAM wparam, LPARAM lparam) {
    switch (msg) {
        case WM_CREATE:
            create_controls();
            return 0;

        case WM_SIZE:
            layout_controls(LOWORD(lparam), HIWORD(lparam));
            return 0;

        case WM_GETMINMAXINFO: {
            auto* mmi = reinterpret_cast<MINMAXINFO*>(lparam);
            mmi->ptMinTrackSize.x = 860;
            mmi->ptMinTrackSize.y = 580;
            return 0;
        }

        case WM_NOTIFY: {
            auto* hdr = reinterpret_cast<NMHDR*>(lparam);
            if (hdr && hdr->idFrom == IDC_MAIN_TAB && hdr->code == TCN_SELCHANGE) {
                int sel = TabCtrl_GetCurSel(tab_ctrl_);
                switch_tab(sel);
                return 0;
            }
            if (hdr && hdr->idFrom == IDC_LIST_CATEGORIES && hdr->code == LVN_ITEMCHANGED) {
                update_category_note();
                return 0;
            }
            break;
        }

        case WM_COMMAND: {
            switch (LOWORD(wparam)) {
                case IDC_BTN_ANALYZE: start_analysis(); return 0;
                case IDC_BTN_CLEAN: start_cleanup(); return 0;
                case IDC_BTN_CANCEL:
                case IDC_BTN_DEFENDER_CANCEL: cancel_current_operation(); return 0;
                case IDC_BTN_DOWNLOADS_PICK: open_downloads_picker(); return 0;
                case IDC_BTN_ELEVATE: request_elevation(); return 0;
                case IDC_BTN_OPEN_LOGS: open_logs_folder(); return 0;
                case IDC_BTN_REFRESH_DIAG: start_diagnostics_refresh(); return 0;
                case IDC_BTN_DEFENDER_REFRESH: start_defender_status_refresh(); return 0;
                case IDC_BTN_DEFENDER_SCAN: start_defender_scan(); return 0;
                case IDC_BTN_DEFENDER_HISTORY:
                    if (!DefenderIntegration::open_protection_history()) {
                        MessageBoxW(hwnd_,
                                    L"N\x00E3o foi poss\x00EDvel abrir automaticamente. Abra o menu Iniciar > Seguran\x00E7" L"a do Windows > Prote\x00E7\x00E3o contra v\x00EDrus e amea\x00E7" L"as > Hist\x00F3rico de prote\x00E7\x00E3o.",
                                    L"Hist\x00F3rico de Prote\x00E7\x00E3o", MB_OK | MB_ICONINFORMATION);
                    }
                    return 0;
                case IDC_BTN_DEFENDER_REMED: start_defender_remediation(); return 0;
                default: break;
            }
            break;
        }

        case WM_APP_PROGRESS:
            on_progress(static_cast<int>(wparam), reinterpret_cast<std::wstring*>(lparam));
            return 0;
        case WM_APP_ANALYZE_DONE:
            on_analysis_done(std::unique_ptr<AnalysisReport>(reinterpret_cast<AnalysisReport*>(lparam)));
            return 0;
        case WM_APP_CLEAN_DONE:
            on_cleanup_done(std::unique_ptr<CleanupReport>(reinterpret_cast<CleanupReport*>(lparam)));
            return 0;
        case WM_APP_DIAG_DONE:
            on_diagnostics_done(std::unique_ptr<SystemDiagnostics>(reinterpret_cast<SystemDiagnostics*>(lparam)));
            return 0;
        case WM_APP_DEFENDER_STATUS:
            on_defender_status_done(std::unique_ptr<DefenderStatus>(reinterpret_cast<DefenderStatus*>(lparam)));
            return 0;
        case WM_APP_DEFENDER_SCAN_DONE:
            on_defender_scan_done(std::unique_ptr<DefenderScanResult>(reinterpret_cast<DefenderScanResult*>(lparam)));
            return 0;
        case WM_APP_DEFENDER_REMED_DONE:
            on_defender_remed_done(std::unique_ptr<DefenderRemediationResult>(reinterpret_cast<DefenderRemediationResult*>(lparam)));
            return 0;

        case WM_CLOSE:
            if (busy_) {
                cancel_flag_.store(true);
            }
            DestroyWindow(hwnd_);
            return 0;

        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;

        default:
            break;
    }
    return DefWindowProcW(hwnd_, msg, wparam, lparam);
}

} // namespace limpeza
