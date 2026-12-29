#pragma once

// Main Tabs
#define IDC_MAIN_TAB              1001

// Cleanup Tab Controls
#define IDC_BTN_ANALYZE           1101
#define IDC_BTN_CLEAN             1102
#define IDC_BTN_CANCEL            1103
#define IDC_CHK_SIMULATION        1104
#define IDC_BTN_DOWNLOADS_PICK    1105
#define IDC_BTN_ELEVATE           1106
#define IDC_BTN_OPEN_LOGS         1107
#define IDC_LIST_CATEGORIES       1108
#define IDC_LBL_CATEGORY_NOTE     1109

// Diagnostics Controls (integrated / tab)
#define IDC_LIST_DISKS            1201
#define IDC_EDIT_DIAG_SUMMARY     1202
#define IDC_BTN_REFRESH_DIAG      1203

// Defender Tab Controls
#define IDC_BTN_DEFENDER_SCAN     1301
#define IDC_RADIO_SCAN_QUICK      1302
#define IDC_RADIO_SCAN_FULL       1303
#define IDC_BTN_DEFENDER_REFRESH  1304
#define IDC_BTN_DEFENDER_HISTORY  1305
#define IDC_BTN_DEFENDER_REMED    1306
#define IDC_EDIT_DEFENDER_STATUS  1307
#define IDC_LIST_THREATS          1308
#define IDC_BTN_DEFENDER_CANCEL   1309

// Shared Bottom Controls (Progress + Final Report)
#define IDC_PROGRESS_BAR          1401
#define IDC_LBL_STATUS            1402
#define IDC_EDIT_REPORT           1403
#define IDC_LBL_ELEVATION_BADGE   1404

// Custom Window Messages (Worker -> UI thread)
#define WM_APP_PROGRESS           (WM_APP + 10)
#define WM_APP_ANALYZE_DONE       (WM_APP + 11)
#define WM_APP_CLEAN_DONE         (WM_APP + 12)
#define WM_APP_DIAG_DONE          (WM_APP + 13)
#define WM_APP_DEFENDER_STATUS    (WM_APP + 14)
#define WM_APP_DEFENDER_SCAN_DONE (WM_APP + 15)
#define WM_APP_DEFENDER_REMED_DONE (WM_APP + 16)
