#pragma once

#include <string>

namespace ModuleScan
{
    bool CheckLoadedModules();
    bool IsAddressInWhitelistedModule(void* addr);
    const std::wstring& GetLastUnexpectedModulePath();
}
