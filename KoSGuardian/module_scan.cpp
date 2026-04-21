#include "framework.h"
#include "module_scan.h"
#include "dynapi.h"
#include "trust_catalog.h"
#include <string>
#include <algorithm>

namespace ModuleScan
{
    static std::wstring s_LastUnexpectedModulePath;

    static std::wstring ToLower(std::wstring str)
    {
        std::transform(str.begin(), str.end(), str.begin(), ::towlower);
        return str;
    }

    const std::wstring& GetLastUnexpectedModulePath()
    {
        return s_LastUnexpectedModulePath;
    }

    static const std::wstring& GetWindowsDirectoryLower()
    {
        static std::wstring windowsDir;
        if (!windowsDir.empty()) return windowsDir;

        wchar_t buf[MAX_PATH] = {};
        GetWindowsDirectoryW(buf, MAX_PATH);
        windowsDir = ToLower(buf);
        if (!windowsDir.empty() && windowsDir.back() != L'\\')
            windowsDir.push_back(L'\\');

        return windowsDir;
    }

    static bool IsModuleWhitelisted(const std::wstring& rawPath)
    {
        if (rawPath.empty()) return true;   // empty = system pseudo-entry, skip

        // Canonicalise to prevent "c:\windows_hack\" substring-bypass tricks
        wchar_t normalized[MAX_PATH] = {};
        if (!GetFullPathNameW(rawPath.c_str(), MAX_PATH, normalized, nullptr))
            wcscpy_s(normalized, MAX_PATH, rawPath.c_str());

        std::wstring p = ToLower(normalized);

        // Strict directory-prefix check (prefix must be followed by '\')
        auto hasDir = [&](const wchar_t* prefix) -> bool {
            size_t n = wcslen(prefix);
            return p.size() > n && p.compare(0, n, prefix) == 0;
        };

        const std::wstring& wd = GetWindowsDirectoryLower();
        if (!wd.empty() && hasDir(wd.c_str()))    return true;

        if (TrustCatalog::IsPathInsideBaseDirectory(p))
            return TrustCatalog::ValidateAbsolutePath(p);

        return false;
    }

    bool IsAddressInWhitelistedModule(void* addr)
    {
        auto& api = DynAPI::Get();
        if (!api.pCreateToolhelp32Snapshot || !api.pModule32FirstW || !api.pModule32NextW)
            return false;

        HANDLE snap = api.pCreateToolhelp32Snapshot(
            TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, GetCurrentProcessId());
        if (snap == INVALID_HANDLE_VALUE) return false;

        MODULEENTRY32W me = {};
        me.dwSize = sizeof(MODULEENTRY32W);

        if (!api.pModule32FirstW(snap, &me))
        {
            CloseHandle(snap);
            return false;
        }

        BYTE* pAddr = static_cast<BYTE*>(addr);
        bool  found = false;
        do
        {
            BYTE* base = me.modBaseAddr;
            BYTE* end  = base + me.modBaseSize;
            if (pAddr >= base && pAddr < end)
            {
                found = IsModuleWhitelisted(me.szExePath);
                break;
            }
        }
        while (api.pModule32NextW(snap, &me));

        CloseHandle(snap);
        return found;
    }

    bool CheckLoadedModules()
    {
        s_LastUnexpectedModulePath.clear();

        auto& api = DynAPI::Get();
        if (!api.pCreateToolhelp32Snapshot || !api.pModule32FirstW || !api.pModule32NextW)
            return false;

        HANDLE snap = api.pCreateToolhelp32Snapshot(
            TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, GetCurrentProcessId());
        if (snap == INVALID_HANDLE_VALUE) return false;

        MODULEENTRY32W me = {};
        me.dwSize = sizeof(MODULEENTRY32W);

        if (!api.pModule32FirstW(snap, &me))
        {
            CloseHandle(snap);
            return false;
        }

        do
        {
            if (!IsModuleWhitelisted(me.szExePath))
            {
                s_LastUnexpectedModulePath = me.szExePath;
                CloseHandle(snap);
                return true;
            }
        } while (api.pModule32NextW(snap, &me));

        CloseHandle(snap);
        return false;
    }
}
