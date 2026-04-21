#include "framework.h"
#include "blacklist.h"
#include "dynapi.h"
#include "obfuscation.h"
#include <string>
#include <algorithm>

namespace Blacklist
{
    static std::wstring ToLower(std::wstring str)
    {
        std::transform(str.begin(), str.end(), str.begin(), ::towlower);
        return str;
    }

    // Compile-time DJB2 hash for wchar_t strings
    constexpr unsigned long djb2w(const wchar_t* s)
    {
        unsigned long h = 5381;
        while (*s)
            h = ((h << 5) + h) + static_cast<unsigned long>(*s++);
        return h;
    }

    // Pre-hashed list of exact (lowercase) process names to block.
    // Using hashes makes the list opaque in the binary – an attacker
    // cannot read the plaintext names without knowing the algorithm.
    static constexpr unsigned long PROCESS_HASHES[] = {
        djb2w(L"cheatengine.exe"),
        djb2w(L"cheatengine-x86_64.exe"),
        djb2w(L"cheatengine-i386.exe"),
        djb2w(L"artmoney.exe"),
        djb2w(L"artmoney64.exe"),
        djb2w(L"wemod.exe"),
        djb2w(L"squalr.exe"),
        djb2w(L"x64dbg.exe"),
        djb2w(L"x32dbg.exe"),
        djb2w(L"ollydbg.exe"),
        djb2w(L"processhacker.exe"),
        djb2w(L"processhacker2.exe"),
        djb2w(L"systeminformer.exe"),
        djb2w(L"httpdebugger.exe"),
        djb2w(L"httpdebuggerui.exe"),
        djb2w(L"scylla.exe"),
        djb2w(L"scylla_x64.exe"),
        djb2w(L"scylla_x86.exe"),
        djb2w(L"fiddler.exe"),
        djb2w(L"fiddler4.exe"),
        // Additional memory/debug tools
        djb2w(L"reclass.exe"),
        djb2w(L"reclass64.exe"),
        djb2w(L"titanhide.exe"),
        djb2w(L"hollowshunter.exe"),
        djb2w(L"hxd.exe"),
        djb2w(L"pointr64.exe"),
        djb2w(L"dnspy.exe"),
        djb2w(L"ilspy.exe"),
        djb2w(L"dotpeek.exe"),
    };

    static bool IsProcessBlacklisted(const std::wstring& exeName)
    {
        unsigned long h = 5381;
        for (wchar_t c : exeName)
            h = ((h << 5) + h) + static_cast<unsigned long>(c);

        for (unsigned long bh : PROCESS_HASHES)
            if (h == bh) return true;
        return false;
    }

    bool CheckBlacklistedProcesses()
    {
        auto& api = DynAPI::Get();
        if (!api.pCreateToolhelp32Snapshot || !api.pProcess32FirstW || !api.pProcess32NextW)
            return false;

        HANDLE snap = api.pCreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == INVALID_HANDLE_VALUE) return false;

        PROCESSENTRY32W pe = {};
        pe.dwSize = sizeof(PROCESSENTRY32W);

        if (!api.pProcess32FirstW(snap, &pe))
        {
            CloseHandle(snap);
            return false;
        }

        do
        {
            std::wstring name = ToLower(pe.szExeFile);
            if (IsProcessBlacklisted(name))
            {
                CloseHandle(snap);
                return true;
            }
        } while (api.pProcess32NextW(snap, &pe));

        CloseHandle(snap);
        return false;
    }

    static BOOL CALLBACK EnumWindowsProc(HWND hwnd, LPARAM lParam)
    {
        auto& api = DynAPI::Get();
        if (!api.pGetWindowTextW) return TRUE;

        WCHAR title[1024] = {};
        api.pGetWindowTextW(hwnd, title, 1024);

        std::wstring t = ToLower(title);
        if (t.empty()) return TRUE;

        // Window titles can contain the tool name anywhere, so we keep
        // keyword-substring matching here (unlike process names).
        auto keywords = Obfuscation::GetBlacklistKeywords();
        for (const auto& kw : keywords)
        {
            if (t.find(kw) != std::wstring::npos)
            {
                *(bool*)lParam = true;
                return FALSE;
            }
        }
        return TRUE;
    }

    bool CheckBlacklistedWindows()
    {
        auto& api = DynAPI::Get();
        if (!api.pEnumWindows) return false;

        bool found = false;
        api.pEnumWindows(EnumWindowsProc, (LPARAM)&found);
        return found;
    }
}
