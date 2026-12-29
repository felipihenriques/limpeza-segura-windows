#pragma once

#include "app_types.hpp"

#include <cstdint>

namespace limpeza {

class SystemDiagnosticsEngine {
public:
    // Inspects fixed disks (C:, D:, etc.), free space, Windows storage health,
    // and differentiates low space, large caches, and disk health alerts.
    static SystemDiagnostics collect(uint64_t analyzed_cleanable_bytes = 0);

    static std::wstring performance_disclaimer();
};

} // namespace limpeza
