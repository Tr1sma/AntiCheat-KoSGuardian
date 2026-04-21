#pragma once

#include <windows.h>

namespace LauncherBootstrap
{
    constexpr DWORD CurrentVersion = 3;
    constexpr unsigned long long MaxBootstrapAgeMs = 30'000ULL;

    struct GuardianBootstrap
    {
        DWORD Size;
        DWORD Version;
        DWORD LauncherPid;
        unsigned long long LaunchUnixTimeMs;
        wchar_t Nonce[64];
        wchar_t LauncherPipeName[128];
    };

    enum class ValidationResult : int
    {
        Ok = 0,
        ResolveFailed = 1,
        ExeHashInitFailed = 2,
        StartupScanFailed = 3,
        MissingBootstrap = 4,
        InvalidBootstrapVersion = 5,
        InvalidLauncherPid = 6,
        ParentMismatch = 7,
        LauncherImageMismatch = 8,
        BootstrapExpired = 9,
        MissingBootstrapFields = 10,
        DllHashInitFailed = 11,
        CatalogLoadFailed = 12,
        SignedFileMismatch = 13,
        LauncherSessionFailed = 14,
    };

    ValidationResult Validate(const GuardianBootstrap* bootstrap);
}
