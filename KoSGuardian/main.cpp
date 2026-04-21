#include "framework.h"
#include "dynapi.h"
#include "launcher_bootstrap.h"
#include "launcher_session.h"
#include "scanner.h"
#include "trust_catalog.h"
#include "watchdog.h"
#include <thread>
#include <chrono>
#include <atomic>
#include <random>
#include "code_integrity.h"
#include <windows.h>
#include <winternl.h>

typedef NTSTATUS(WINAPI* pNtSetInformationThread)(HANDLE, ULONG, PVOID, ULONG);
const ULONG ThreadHideFromDebugger = 0x11;

std::atomic<bool> g_Running{ false };
std::thread g_MonitorThread;

void HideCurrentThread()
{
    HMODULE hNtDll = GetModuleHandleA("ntdll.dll");
    if (hNtDll)
    {
        pNtSetInformationThread NtSetInfo =
            (pNtSetInformationThread)GetProcAddress(hNtDll, "NtSetInformationThread");
        if (NtSetInfo)
            NtSetInfo(GetCurrentThread(), ThreadHideFromDebugger, NULL, 0);
    }
}

void MonitorLoop()
{
    HideCurrentThread();
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);

    std::mt19937 rng(std::random_device{}());
        std::uniform_int_distribution<int> sleepDist(180, 320);

        while (g_Running)
        {
            if (!LauncherSession::Ping())
            {
                Scanner::TriggerKillSwitch(Scanner::ViolationCode::LauncherHeartbeatLost);
                return;
            }

            if (Scanner::RunBasicScans())
                Watchdog::Heartbeat();

            std::this_thread::sleep_for(std::chrono::milliseconds(sleepDist(rng)));
        }
    }

extern "C" __declspec(dllexport) int StartAC(const LauncherBootstrap::GuardianBootstrap* bootstrap)
{
    if (g_Running)
        return 0;

    LauncherBootstrap::ValidationResult bootstrapResult = LauncherBootstrap::Validate(bootstrap);
    if (bootstrapResult != LauncherBootstrap::ValidationResult::Ok)
        return static_cast<int>(bootstrapResult);

    if (!DynAPI::Resolve())
        return static_cast<int>(LauncherBootstrap::ValidationResult::ResolveFailed);

    if (!TrustCatalog::LoadCurrentDirectory())
        return static_cast<int>(LauncherBootstrap::ValidationResult::CatalogLoadFailed);

    if (!TrustCatalog::ValidateExpectedFile(L"KoSLauncher.exe") ||
        !TrustCatalog::ValidateExpectedFile(L"KoS.exe") ||
        !TrustCatalog::ValidateExpectedFile(L"KoSGuardian.dll"))
    {
        return static_cast<int>(LauncherBootstrap::ValidationResult::SignedFileMismatch);
    }

    if (!CodeIntegrity::InitializeTextHash(GetModuleHandleW(L"KoSGuardian.dll")))
        return static_cast<int>(LauncherBootstrap::ValidationResult::DllHashInitFailed);

    if (!CodeIntegrity::InitializeExeHash())
        return static_cast<int>(LauncherBootstrap::ValidationResult::ExeHashInitFailed);

    if (!LauncherSession::Initialize(bootstrap->LauncherPipeName, bootstrap->Nonce, bootstrap->LauncherPid))
        return static_cast<int>(LauncherBootstrap::ValidationResult::LauncherSessionFailed);

    if (!Scanner::RunStartupScans())
        return static_cast<int>(LauncherBootstrap::ValidationResult::StartupScanFailed);

    g_Running = true;
    Watchdog::Start();
    Watchdog::Heartbeat();
    g_MonitorThread = std::thread(MonitorLoop);
    return 0;
}

extern "C" __declspec(dllexport) void StopAC()
{
    g_Running = false;
    LauncherSession::Shutdown();
    Watchdog::Stop();

    if (g_MonitorThread.joinable())
        g_MonitorThread.join();
}

extern "C" __declspec(dllexport) int GetLastDetectorId()
{
    return static_cast<int>(Scanner::GetLastViolationCode());
}

extern "C" __declspec(dllexport) int GetLastViolationCode()
{
    return static_cast<int>(Scanner::GetLastViolationCode());
}

extern "C" __declspec(dllexport) void ReportManagedViolation(int violationCode, int hard)
{
    if (violationCode <= 0 || violationCode >= static_cast<int>(Scanner::ViolationCode::Count))
        return;

    Scanner::ReportManagedViolation(static_cast<Scanner::ViolationCode>(violationCode), hard != 0);
}

extern "C" __declspec(dllexport) int GetLastDllIntegrityIssue()
{
    return CodeIntegrity::GetLastDllIntegrityIssue();
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved)
{
    switch (ul_reason_for_call)
    {
    case DLL_PROCESS_ATTACH:
        DisableThreadLibraryCalls(hModule);
        break;
    case DLL_THREAD_ATTACH:
    case DLL_THREAD_DETACH:
    case DLL_PROCESS_DETACH:
        break;
    }
    return TRUE;
}
