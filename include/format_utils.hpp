#pragma once

#include <cstdint>
#include <string>

namespace limpeza {

std::wstring format_bytes(uint64_t bytes);
std::wstring current_timestamp();
std::wstring current_filename_timestamp();
std::string wide_to_utf8(const std::wstring& w);
std::wstring utf8_to_wide(const std::string& s);
std::wstring to_lower_ascii_and_unicode(const std::wstring& input);
bool is_process_elevated();
std::wstring get_known_env_dir(const wchar_t* env_name);
std::wstring get_windows_dir();
std::wstring get_user_downloads_dir();
std::wstring get_local_app_data_dir();
std::wstring get_executable_path();

} // namespace limpeza
