#include "launcher_bootstrap.h"
#include <bcrypt.h>
#include <TlHelp32.h>
#include <cwctype>
#include <string>
#include <algorithm>
#include <vector>

#pragma comment(lib, "bcrypt.lib")

namespace LauncherBootstrap
{
    static bool HasText(const wchar_t* value)
    {
        return value && value[0] != L'\0';
    }

    static unsigned long long NowUnixTimeMs()
    {
        FILETIME fileTime;
        GetSystemTimeAsFileTime(&fileTime);

        ULARGE_INTEGER ticks;
        ticks.LowPart = fileTime.dwLowDateTime;
        ticks.HighPart = fileTime.dwHighDateTime;

        return (ticks.QuadPart - 116444736000000000ULL) / 10'000ULL;
    }

    static DWORD GetParentProcessId(DWORD pid)
    {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == INVALID_HANDLE_VALUE)
            return 0;

        PROCESSENTRY32W entry = {};
        entry.dwSize = sizeof(entry);

        if (!Process32FirstW(snap, &entry))
        {
            CloseHandle(snap);
            return 0;
        }

        DWORD parentPid = 0;
        do
        {
            if (entry.th32ProcessID == pid)
            {
                parentPid = entry.th32ParentProcessID;
                break;
            }
        } while (Process32NextW(snap, &entry));

        CloseHandle(snap);
        return parentPid;
    }

    static std::wstring NormalizePath(const std::wstring& rawPath)
    {
        wchar_t fullPath[MAX_PATH] = {};
        if (!GetFullPathNameW(rawPath.c_str(), MAX_PATH, fullPath, nullptr))
            return rawPath;

        std::wstring normalized = fullPath;
        std::transform(normalized.begin(), normalized.end(), normalized.begin(), ::towlower);
        return normalized;
    }

    static std::wstring ToUpper(std::wstring value)
    {
        std::transform(value.begin(), value.end(), value.begin(), ::towupper);
        return value;
    }

    static bool GetProcessImagePath(DWORD pid, std::wstring& outPath)
    {
        HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (!process)
            return false;

        wchar_t pathBuffer[1024] = {};
        DWORD bufferSize = static_cast<DWORD>(sizeof(pathBuffer) / sizeof(pathBuffer[0]));
        BOOL ok = QueryFullProcessImageNameW(process, 0, pathBuffer, &bufferSize);
        CloseHandle(process);

        if (!ok)
            return false;

        outPath.assign(pathBuffer, bufferSize);
        return true;
    }

    static std::wstring GetExpectedLauncherPath()
    {
        wchar_t currentExe[MAX_PATH] = {};
        GetModuleFileNameW(nullptr, currentExe, MAX_PATH);

        std::wstring path = currentExe;
        size_t slash = path.find_last_of(L'\\');
        if (slash != std::wstring::npos)
            path.resize(slash + 1);

        path += L"KoSLauncher.exe";
        return NormalizePath(path);
    }

    ValidationResult Validate(const GuardianBootstrap* bootstrap)
    {
        if (!bootstrap || bootstrap->Size < sizeof(GuardianBootstrap))
            return ValidationResult::MissingBootstrap;

        if (bootstrap->Version != CurrentVersion)
            return ValidationResult::InvalidBootstrapVersion;

        if (bootstrap->LauncherPid == 0)
            return ValidationResult::InvalidLauncherPid;

        if (!HasText(bootstrap->Nonce) || !HasText(bootstrap->LauncherPipeName))
            return ValidationResult::MissingBootstrapFields;

        unsigned long long nowMs = NowUnixTimeMs();
        if (bootstrap->LaunchUnixTimeMs == 0 || bootstrap->LaunchUnixTimeMs > nowMs ||
            (nowMs - bootstrap->LaunchUnixTimeMs) > MaxBootstrapAgeMs)
        {
            return ValidationResult::BootstrapExpired;
        }

        DWORD parentPid = GetParentProcessId(GetCurrentProcessId());
        if (parentPid != bootstrap->LauncherPid)
            return ValidationResult::ParentMismatch;

        std::wstring launcherPath;
        if (!GetProcessImagePath(bootstrap->LauncherPid, launcherPath))
            return ValidationResult::LauncherImageMismatch;

        if (NormalizePath(launcherPath) != GetExpectedLauncherPath())
            return ValidationResult::LauncherImageMismatch;

        return ValidationResult::Ok;
    }
}
