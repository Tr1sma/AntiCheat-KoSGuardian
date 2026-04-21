#pragma once

#include <string>

namespace TrustCatalog
{
    bool LoadCurrentDirectory();
    void Reset();
    bool IsLoaded();
    bool IsRelaxedProfile();
    const std::wstring& GetBaseDirectory();
    bool IsPathInsideBaseDirectory(const std::wstring& absolutePath);
    bool ValidateExpectedFile(const wchar_t* relativePath);
    bool ValidateAbsolutePath(const std::wstring& absolutePath);
}
