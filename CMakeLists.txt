cmake_minimum_required(VERSION 3.25)
project(LimpezaSegura VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Static runtime linking so the final .exe depends ONLY on native Windows DLLs
set(STANDALONE_LINK_OPTIONS
    -static
    -static-libgcc
    -static-libstdc++
)

# Core library shared between the GUI app and automated security tests
add_library(limpeza_core STATIC
    src/format_utils.cpp
    src/path_guard.cpp
    src/logger.cpp
    src/scanner.cpp
    src/cleaner.cpp
    src/diagnostics.cpp
    src/defender.cpp
)

target_include_directories(limpeza_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/resources
)

target_compile_definitions(limpeza_core PUBLIC
    UNICODE
    _UNICODE
    NOMINMAX
    WIN32_LEAN_AND_MEAN
    _WIN32_WINNT=0x0A00
    NTDDI_VERSION=0x0A000000
)

target_compile_options(limpeza_core PRIVATE
    -Wall
    -Wextra
    -Wpedantic
    -Wno-missing-field-initializers
)

target_link_libraries(limpeza_core PUBLIC
    ole32
    oleaut32
    uuid
    wbemuuid
    shell32
    shlwapi
    advapi32
    bcrypt
)

# Compile Windows resources (manifest + version info) safely even when workspace path has spaces
find_program(WINDRES_EXECUTABLE windres REQUIRED)
set(APP_RC_OBJ "${CMAKE_CURRENT_BINARY_DIR}/app_rc.obj")
add_custom_command(
    OUTPUT "${APP_RC_OBJ}"
    COMMAND "${WINDRES_EXECUTABLE}" -O coff -i app.rc -o "${APP_RC_OBJ}"
    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/resources"
    DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/resources/app.rc"
        "${CMAKE_CURRENT_SOURCE_DIR}/resources/app.manifest"
    COMMENT "Compilando recursos Windows (manifesto e versao)"
)

add_executable(LimpezaSegura WIN32
    src/main.cpp
    src/main_window.cpp
    "${APP_RC_OBJ}"
)

target_compile_options(LimpezaSegura PRIVATE
    -Wall
    -Wextra
    -Wpedantic
    -Wno-missing-field-initializers
)

target_link_options(LimpezaSegura PRIVATE
    -municode
    ${STANDALONE_LINK_OPTIONS}
    "-specs=${CMAKE_CURRENT_SOURCE_DIR}/resources/mingw-no-default-manifest.specs"
)

target_link_libraries(LimpezaSegura PRIVATE
    limpeza_core
    comctl32
    uxtheme
    gdi32
    user32
    kernel32
    dwmapi
)

# Copy final binary to dist\LimpezaSegura.exe
add_custom_command(TARGET LimpezaSegura POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E make_directory "${CMAKE_SOURCE_DIR}/dist"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "$<TARGET_FILE:LimpezaSegura>"
        "${CMAKE_SOURCE_DIR}/dist/LimpezaSegura.exe"
    COMMENT "Copiando LimpezaSegura.exe para dist/"
)

# Automated security and functional test suite (console app)
add_executable(LimpezaSeguraTests
    tests/security_tests.cpp
)

target_compile_options(LimpezaSeguraTests PRIVATE
    -Wall
    -Wextra
    -Wpedantic
    -Wno-missing-field-initializers
)

target_link_options(LimpezaSeguraTests PRIVATE
    ${STANDALONE_LINK_OPTIONS}
)

target_link_libraries(LimpezaSeguraTests PRIVATE
    limpeza_core
)
