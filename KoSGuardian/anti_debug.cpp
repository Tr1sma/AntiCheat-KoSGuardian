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

    // Single-stepping debuggers burn far more cycles per instruction than native exec.
    bool CheckRDTSCTiming()
    {
        // Min of 3 runs filters out OS-scheduler preemptions.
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
        // Normal: <1M cycles; single-step: many millions
        return minDelta > 8000000ULL;
    }

    // Kernel-mode debugger (WinDbg KD, LiveKD)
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

    // Debug heaps set ForceFlags != 0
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

    // VMware/VirtualBox (not Hyper-V — Win11 uses it). VMs hide external memory editors.
    bool CheckVirtualMachine()
    {
        __try
        {
            int cpuInfo[4] = {};
            __cpuid(cpuInfo, 0x40000000); // hypervisor leaf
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

    // Speed-hacks can fake QPC but not the hardware TSC; large QPC/RDTSC ratio = tampering.
    bool CheckSpeedHack()
    {
        static LARGE_INTEGER       s_LastQPC   = {};
        static unsigned long long  s_LastRDTSC = 0;
        static double              s_CpuFreqHz = 0.0;

        LARGE_INTEGER freqQPC, nowQPC;
        QueryPerformanceFrequency(&freqQPC);
        QueryPerformanceCounter(&nowQPC);
        unsigned long long nowRDTSC = __rdtsc();

        // First call: baseline only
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

        // Need >=0.5s elapsed for a reliable ratio
        if (qpcElapsed < 0.5) return false;

        // Second call: calibrate CPU freq
        if (s_CpuFreqHz < 1.0)
        {
            s_CpuFreqHz = (double)rdtscDelta / qpcElapsed;
            return false;
        }

        double rdtscElapsed = (double)rdtscDelta / s_CpuFreqHz;

        // Flag large QPC/RDTSC deviation
        double ratio = qpcElapsed / rdtscElapsed;
        return (ratio > 2.5 || ratio < 0.4);
    }
}
