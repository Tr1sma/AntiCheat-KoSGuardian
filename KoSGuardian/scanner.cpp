#include "scanner.h"
#include "dynapi.h"
#include "anti_debug.h"
#include "blacklist.h"
#include "hook_scan.h"
#include "code_integrity.h"
#include "iat_scan.h"
#include "memory_scan.h"
#include "module_scan.h"
#include "thread_scan.h"
#include "trust_catalog.h"
#include <windows.h>
#include <intrin.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <mutex>
#include <random>
#include <string>
#include <thread>

namespace Scanner
{
    using CheckFn = bool (*)();

    struct DetectorSpec
    {
        ViolationCode Id;
        ViolationClass Class;
        CheckFn Fn;
        int RuntimeIntervalMs;
    };

    static constexpr int kHeuristicConfirmWindowMs = 10'000;
    static constexpr size_t kDetectorSlotCount = static_cast<size_t>(ViolationCode::Count);
    static constexpr std::array<DetectorSpec, 20> kDetectors{ {
        { ViolationCode::DllTextPatch,         ViolationClass::Hard,      &CodeIntegrity::IsCodePatched,                3'000 },
        { ViolationCode::ExeTextPatch,         ViolationClass::Hard,      &CodeIntegrity::IsExePatched,                 3'000 },
        { ViolationCode::ApiHook,              ViolationClass::Hard,      &HookScan::CheckCriticalApis,                 2'500 },
        { ViolationCode::IatHook,              ViolationClass::Hard,      &IatScan::CheckIAT,                           4'000 },
        { ViolationCode::ManualMap,            ViolationClass::Hard,      &MemoryScan::CheckManualMapping,             15'000 },
        { ViolationCode::UnknownModule,        ViolationClass::Hard,      &ModuleScan::CheckLoadedModules,             12'000 },
        { ViolationCode::InjectedThread,       ViolationClass::Hard,      &ThreadScan::CheckInjectedThreads,           12'000 },
        { ViolationCode::Debugger,             ViolationClass::Hard,      &AntiDebug::CheckDebuggers,                   1'500 },
        { ViolationCode::PebDebug,             ViolationClass::Hard,      &AntiDebug::CheckPEB,                         1'500 },
        { ViolationCode::HardwareBreakpoint,   ViolationClass::Hard,      &AntiDebug::CheckHardwareBreakpoints,         2'000 },
        { ViolationCode::KernelDebugger,       ViolationClass::Hard,      &AntiDebug::CheckKernelDebugger,              5'000 },
        { ViolationCode::RdtscTiming,          ViolationClass::Heuristic, &AntiDebug::CheckRDTSCTiming,                 4'000 },
        { ViolationCode::SpeedHack,            ViolationClass::Heuristic, &AntiDebug::CheckSpeedHack,                   3'000 },
        { ViolationCode::VirtualMachine,       ViolationClass::Heuristic, &AntiDebug::CheckVirtualMachine,             30'000 },
        { ViolationCode::CloseHandleException, ViolationClass::Heuristic, &AntiDebug::CheckCloseHandleException,         5'000 },
        { ViolationCode::HeapFlags,            ViolationClass::Heuristic, &AntiDebug::CheckHeapFlags,                   5'000 },
        { ViolationCode::BlacklistedProcess,   ViolationClass::Heuristic, &Blacklist::CheckBlacklistedProcesses,        6'000 },
        { ViolationCode::BlacklistedWindow,    ViolationClass::Heuristic, &Blacklist::CheckBlacklistedWindows,          3'000 },
        { ViolationCode::RwxPage,              ViolationClass::Hard,      &MemoryScan::CheckRwxPages,                   7'000 },
        { ViolationCode::CleanImageMismatch,   ViolationClass::Hard,      &HookScan::CheckCriticalApisAgainstCleanImage, 6'000 },
    } };

    static std::mt19937 s_Rng(std::random_device{}());
    static std::atomic<bool> s_KillScheduled{ false };
    static std::atomic<ViolationCode> s_LastViolation{ ViolationCode::None };
    static std::array<long long, kDetectorSlotCount> s_LastHeuristicHitMs{};
    static std::array<long long, kDetectorSlotCount> s_NextRuntimeScanMs{};
    static size_t s_RuntimeCursor = 0;
    static bool s_RuntimeScheduleInitialized = false;
    static std::mutex s_LogMutex;
    static long long NowMs()
    {
        using clock = std::chrono::steady_clock;
        return std::chrono::duration_cast<std::chrono::milliseconds>(
            clock::now().time_since_epoch()).count();
    }

    static bool IsSuppressedInRelaxedProfile(ViolationCode violationCode)
    {
        if (!TrustCatalog::IsRelaxedProfile())
            return false;

        return violationCode == ViolationCode::ApiHook ||
               violationCode == ViolationCode::CleanImageMismatch ||
               violationCode == ViolationCode::RwxPage;
    }

    static DWORD ComputeLogHash(const std::string& value)
    {
        DWORD crc = 0xFFFFFFFF;
        for (unsigned char ch : value)
            crc = _mm_crc32_u8(crc, ch);

        return crc ^ 0xFFFFFFFF;
    }

    static std::string NarrowForLog(const std::wstring& value)
    {
        std::string result;
        result.reserve(value.size());
        for (wchar_t ch : value)
            result.push_back((ch >= 0x20 && ch <= 0x7E) ? static_cast<char>(ch) : '?');

        return result;
    }

    static const char* GetViolationName(ViolationCode violationCode)
    {
        switch (violationCode)
        {
        case ViolationCode::DllTextPatch: return "DllTextPatch";
        case ViolationCode::ExeTextPatch: return "ExeTextPatch";
        case ViolationCode::ApiHook: return "ApiHook";
        case ViolationCode::IatHook: return "IatHook";
        case ViolationCode::ManualMap: return "ManualMap";
        case ViolationCode::UnknownModule: return "UnknownModule";
        case ViolationCode::InjectedThread: return "InjectedThread";
        case ViolationCode::Debugger: return "Debugger";
        case ViolationCode::PebDebug: return "PebDebug";
        case ViolationCode::HardwareBreakpoint: return "HardwareBreakpoint";
        case ViolationCode::KernelDebugger: return "KernelDebugger";
        case ViolationCode::ManagedDebugger: return "ManagedDebugger";
        case ViolationCode::ClrProfiler: return "ClrProfiler";
        case ViolationCode::RdtscTiming: return "RdtscTiming";
        case ViolationCode::SpeedHack: return "SpeedHack";
        case ViolationCode::VirtualMachine: return "VirtualMachine";
        case ViolationCode::CloseHandleException: return "CloseHandleException";
        case ViolationCode::HeapFlags: return "HeapFlags";
        case ViolationCode::BlacklistedProcess: return "BlacklistedProcess";
        case ViolationCode::BlacklistedWindow: return "BlacklistedWindow";
        case ViolationCode::UnexpectedAssembly: return "UnexpectedAssembly";
        case ViolationCode::RwxPage: return "RwxPage";
        case ViolationCode::CleanImageMismatch: return "CleanImageMismatch";
        case ViolationCode::MonitorSuspended: return "MonitorSuspended";
        case ViolationCode::LauncherHeartbeatLost: return "LauncherHeartbeatLost";
        case ViolationCode::GameInvariantMismatch: return "GameInvariantMismatch";
        default: return "Unknown";
        }
    }

    static std::wstring GetIncidentLogPath()
    {
        wchar_t currentExe[MAX_PATH] = {};
        GetModuleFileNameW(nullptr, currentExe, MAX_PATH);

        std::wstring path = currentExe;
        size_t slash = path.find_last_of(L'\\');
        if (slash != std::wstring::npos)
            path.resize(slash + 1);

        path += L"anti-cheat.log";
        return path;
    }

    static DWORD ExtractPreviousChain(const std::string& existingLog)
    {
        size_t chainPos = existingLog.rfind("chain=");
        if (chainPos == std::string::npos || (chainPos + 14) > existingLog.size())
            return 0;

        std::string hexValue = existingLog.substr(chainPos + 6, 8);
        char* end = nullptr;
        return static_cast<DWORD>(strtoul(hexValue.c_str(), &end, 16));
    }

    static void AppendIncidentLog(ViolationCode violationCode)
    {
        std::lock_guard<std::mutex> lock(s_LogMutex);

        std::wstring logPath = GetIncidentLogPath();
        std::string existingLog;

        HANDLE readHandle = CreateFileW(logPath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (readHandle != INVALID_HANDLE_VALUE)
        {
            LARGE_INTEGER fileSize = {};
            if (GetFileSizeEx(readHandle, &fileSize) && fileSize.QuadPart > 0 && fileSize.QuadPart <= 1'048'576)
            {
                existingLog.resize(static_cast<size_t>(fileSize.QuadPart));
                DWORD bytesRead = 0;
                ReadFile(readHandle, existingLog.data(), static_cast<DWORD>(existingLog.size()), &bytesRead, nullptr);
                existingLog.resize(bytesRead);
            }

            CloseHandle(readHandle);
        }

        DWORD previousChain = ExtractPreviousChain(existingLog);

        SYSTEMTIME utc = {};
        GetSystemTime(&utc);

        char timestamp[32] = {};
        sprintf_s(timestamp, "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ",
            utc.wYear, utc.wMonth, utc.wDay,
            utc.wHour, utc.wMinute, utc.wSecond, utc.wMilliseconds);

        char previousChainHex[9] = {};
        sprintf_s(previousChainHex, "%08X", previousChain);

        std::string seed = std::string(timestamp) +
            " code=" + std::to_string(static_cast<int>(violationCode)) +
            " name=" + GetViolationName(violationCode) +
            " prev=" + previousChainHex;

        if (violationCode == ViolationCode::UnknownModule)
        {
            const std::wstring& modulePath = ModuleScan::GetLastUnexpectedModulePath();
            if (!modulePath.empty())
                seed += " module=" + NarrowForLog(modulePath);
        }

        DWORD currentChain = ComputeLogHash(seed);
        char currentChainHex[9] = {};
        sprintf_s(currentChainHex, "%08X", currentChain);

        std::string line = seed + " chain=" + currentChainHex + "\r\n";

        HANDLE writeHandle = CreateFileW(logPath.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (writeHandle == INVALID_HANDLE_VALUE)
            return;

        DWORD bytesWritten = 0;
        WriteFile(writeHandle, line.data(), static_cast<DWORD>(line.size()), &bytesWritten, nullptr);
        CloseHandle(writeHandle);
    }

    static bool ConfirmHeuristicHit(ViolationCode violationCode)
    {
        size_t slot = static_cast<size_t>(violationCode);
        long long nowMs = NowMs();
        long long lastHit = s_LastHeuristicHitMs[slot];
        s_LastHeuristicHitMs[slot] = nowMs;

        return lastHit != 0 && (nowMs - lastHit) <= kHeuristicConfirmWindowMs;
    }

    static void InitializeRuntimeSchedule(long long nowMs)
    {
        for (const auto& detector : kDetectors)
        {
            int minDelay = (std::max)(250, detector.RuntimeIntervalMs / 2);
            std::uniform_int_distribution<int> delayDist(minDelay, detector.RuntimeIntervalMs);
            s_NextRuntimeScanMs[static_cast<size_t>(detector.Id)] = nowMs + delayDist(s_Rng);
        }

        s_RuntimeScheduleInitialized = true;
    }

    static bool TryRunDetector(const DetectorSpec& detector, long long nowMs)
    {
        size_t slot = static_cast<size_t>(detector.Id);
        if (nowMs < s_NextRuntimeScanMs[slot])
            return false;

        s_NextRuntimeScanMs[slot] = nowMs + detector.RuntimeIntervalMs;

        if (IsSuppressedInRelaxedProfile(detector.Id))
            return true;

        if (!detector.Fn())
            return true;

        if (detector.Class == ViolationClass::Hard)
        {
            TriggerKillSwitch(detector.Id);
            return true;
        }

        if (ConfirmHeuristicHit(detector.Id))
            ScheduleKill(detector.Id);

        return true;
    }

    void SetLastViolationCode(ViolationCode violationCode)
    {
        s_LastViolation.store(violationCode, std::memory_order_relaxed);
        AppendIncidentLog(violationCode);
    }

    void ScheduleKill(ViolationCode violationCode)
    {
        SetLastViolationCode(violationCode);

        bool expected = false;
        if (!s_KillScheduled.compare_exchange_strong(expected, true))
            return;

        std::uniform_int_distribution<int> delayDist(3000, 25000);
        int delayMs = delayDist(s_Rng);

        std::thread([delayMs]()
        {
            Sleep(delayMs);
            auto& api = DynAPI::Get();
            if (api.pTerminateProcess)
                api.pTerminateProcess(GetCurrentProcess(), 0);
            __fastfail(FAST_FAIL_FATAL_APP_EXIT);
        }).detach();
    }

    void TriggerKillSwitch(ViolationCode violationCode)
    {
        SetLastViolationCode(violationCode);

        auto& api = DynAPI::Get();
        if (api.pTerminateProcess)
            api.pTerminateProcess(GetCurrentProcess(), 0);
        else
            *(volatile int*)nullptr = 0;
        __fastfail(FAST_FAIL_FATAL_APP_EXIT);
    }

    void ReportManagedViolation(ViolationCode violationCode, bool hard)
    {
        if (hard)
        {
            TriggerKillSwitch(violationCode);
            return;
        }

        ScheduleKill(violationCode);
    }

    bool RunStartupScans()
    {
        for (const auto& detector : kDetectors)
        {
            if (detector.Class != ViolationClass::Hard)
                continue;

            if (IsSuppressedInRelaxedProfile(detector.Id))
                continue;

            if (!detector.Fn())
                continue;

            SetLastViolationCode(detector.Id);
            return false;
        }

        return true;
    }

    bool RunBasicScans()
    {
        static bool apiResolved = DynAPI::Resolve();
        if (!apiResolved)
            return false;

        long long nowMs = NowMs();
        if (!s_RuntimeScheduleInitialized)
        {
            InitializeRuntimeSchedule(nowMs);
            return true;
        }

        for (size_t attempt = 0; attempt < kDetectors.size(); ++attempt)
        {
            size_t index = (s_RuntimeCursor + attempt) % kDetectors.size();
            const DetectorSpec& detector = kDetectors[index];

            if (!TryRunDetector(detector, nowMs))
                continue;

            s_RuntimeCursor = (index + 1) % kDetectors.size();
            return true;
        }

        return true;
    }

    ViolationCode GetLastViolationCode()
    {
        return s_LastViolation.load(std::memory_order_relaxed);
    }
}
