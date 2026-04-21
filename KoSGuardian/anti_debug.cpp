#include "framework.h"
#include "anti_debug.h"
#include "dynapi.h"
#include <intrin.h>
#include <limits>
#include <winternl.h>

namespace AntiDebug
{
    bool CheckHardwareBreakpoints()
    {
        CONTEXT ctx = {};
        ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        if (GetThreadContext(GetCurrentThread(), &ctx))
        {
            if (ctx.Dr0 || ctx.Dr1 || ctx.Dr2 || ctx.Dr3)
                return true;
        }
        return false;
    }

    bool CheckCloseHandleException()
    {
        __try { CloseHandle((HANDLE)0x12345678); }
        __except (EXCEPTION_EXECUTE_HANDLER) { return true; }
        return false;
    }

    bool CheckDebuggers()
    {
        auto& api = DynAPI::Get();

        if (api.pIsDebuggerPresent && api.pIsDebuggerPresent())
            return true;

        if (api.pCheckRemoteDebuggerPresent)
        {
            BOOL remote = FALSE;
            if (api.pCheckRemoteDebuggerPresent(GetCurrentProcess(), &remote) && remote)
                return true;
        }
        return false;
    }

    bool CheckPEB()
    {
#ifdef _WIN64
        auto beingDebugged = *(BYTE*)(__readgsqword(0x60) + 2);
        auto pNtGlobal     = (DWORD*)(__readgsqword(0x60) + 0xBC);
#else
        auto beingDebugged = *(BYTE*)(__readfsdword(0x30) + 2);
        auto pNtGlobal     = (DWORD*)(__readfsdword(0x30) + 0x68);
#endif
        if (beingDebugged)    return true;
        if (*pNtGlobal & 0x70) return true;
        return false;
    }

    // Timing attack: a debugger single-stepping takes orders of magnitude
    // more CPU cycles per instruction than native execution.
    bool CheckRDTSCTiming()
    {
        // Take 3 runs and use the minimum to filter out OS-scheduler preemptions.
        // A single preempt of 15 ms at 3 GHz = ~45M cycles, easily exceeding the
        // threshold – the minimum run will not be the preempted one.
        unsigned long long minDelta = (std::numeric_limits<unsigned long long>::max)();
        for (int run = 0; run < 3; run++)
        {
            unsigned long long t1 = __rdtsc();
            volatile int x = 0;
            for (int i = 0; i < 1000; i++) x += i;
            unsigned long long t2 = __rdtsc();
            unsigned long long delta = t2 - t1;
            if (delta < minDelta) minDelta = delta;
        }
        // Normal: well under 1 million cycles; single-step: many millions per instruction
        return minDelta > 8000000ULL;
    }

    // Detects kernel-mode debuggers such as WinDbg KD or LiveKD
    bool CheckKernelDebugger()
    {
        HMODULE hNtDll = GetModuleHandleA("ntdll.dll");
        if (!hNtDll) return false;

        typedef NTSTATUS(WINAPI* pfnNtQSI)(ULONG, PVOID, ULONG, PULONG);
        auto pNtQSI = (pfnNtQSI)GetProcAddress(hNtDll, "NtQuerySystemInformation");
        if (!pNtQSI) return false;

        struct KernelDbgInfo { BOOLEAN Enabled; BOOLEAN NotPresent; } kdi = {};
        constexpr ULONG SystemKernelDebuggerInformation = 0x23;
        NTSTATUS s = pNtQSI(SystemKernelDebuggerInformation, &kdi, sizeof(kdi), nullptr);
        return (s == 0 && kdi.Enabled && !kdi.NotPresent);
    }

    // A debug heap sets ForceFlags to non-zero; normal heaps have ForceFlags == 0
    bool CheckHeapFlags()
    {
        __try
        {
#ifdef _WIN64
            PVOID pHeap = *(PVOID*)(__readgsqword(0x60) + 0x30);
            if (!pHeap) return false;
            DWORD forceFlags = *(DWORD*)((BYTE*)pHeap + 0x74);
#else
            PVOID pHeap = *(PVOID*)(__readfsdword(0x30) + 0x18);
            if (!pHeap) return false;
            DWORD forceFlags = *(DWORD*)((BYTE*)pHeap + 0x44);
#endif
            return forceFlags != 0;
        }
        __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
    }

    // Detects VMware and VirtualBox (not Hyper-V – Windows 11 uses it legitimately).
    // Cheaters sometimes run game processes inside a VM to use external memory editors.
    bool CheckVirtualMachine()
    {
        __try
        {
            int cpuInfo[4] = {};
            __cpuid(cpuInfo, 0x40000000); // hypervisor CPUID leaf
            char vendor[13] = {};
            memcpy(vendor,     &cpuInfo[1], 4);
            memcpy(vendor + 4, &cpuInfo[2], 4);
            memcpy(vendor + 8, &cpuInfo[3], 4);
            vendor[12] = '\0';
            if (memcmp(vendor, "VMwareVMware", 12) == 0) return true;
            if (memcmp(vendor, "VBoxVBoxVBox", 12) == 0) return true;
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {}
        return false;
    }

    // Speed-hack detection: compare QueryPerformanceCounter elapsed time against
    // RDTSC elapsed cycles.  Speed-hack tools can hook/manipulate QPC but cannot
    // alter the hardware TSC register, so a large ratio deviation indicates tampering.
    bool CheckSpeedHack()
    {
        static LARGE_INTEGER       s_LastQPC   = {};
        static unsigned long long  s_LastRDTSC = 0;
        static double              s_CpuFreqHz = 0.0;

        LARGE_INTEGER freqQPC, nowQPC;
        QueryPerformanceFrequency(&freqQPC);
        QueryPerformanceCounter(&nowQPC);
        unsigned long long nowRDTSC = __rdtsc();

        // First call: record baseline, no comparison yet
        if (s_LastQPC.QuadPart == 0)
        {
            s_LastQPC   = nowQPC;
            s_LastRDTSC = nowRDTSC;
            return false;
        }

        double             qpcElapsed  = (double)(nowQPC.QuadPart - s_LastQPC.QuadPart) / freqQPC.QuadPart;
        unsigned long long rdtscDelta  = nowRDTSC - s_LastRDTSC;

        s_LastQPC   = nowQPC;
        s_LastRDTSC = nowRDTSC;

        // Need at least 0.5 s of elapsed time for a reliable ratio
        if (qpcElapsed < 0.5) return false;

        // Second call: calibrate CPU frequency estimate, then start checking
        if (s_CpuFreqHz < 1.0)
        {
            s_CpuFreqHz = (double)rdtscDelta / qpcElapsed;
            return false;
        }

        double rdtscElapsed = (double)rdtscDelta / s_CpuFreqHz;

        // Flag if QPC elapsed is more than 2.5x or less than 0.4x the RDTSC elapsed
        double ratio = qpcElapsed / rdtscElapsed;
        return (ratio > 2.5 || ratio < 0.4);
    }
}
