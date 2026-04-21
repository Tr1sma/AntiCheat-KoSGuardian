#include "framework.h"
#include "thread_scan.h"
#include "module_scan.h"
#include <TlHelp32.h>

namespace ThreadScan
{
    // NTSTATUS = LONG to avoid winternl.h / windows.h redefinition conflicts
    typedef LONG(WINAPI* pfnNtQueryInformationThread)(
        HANDLE, ULONG, PVOID, ULONG, PULONG);

    bool CheckInjectedThreads()
    {
        HMODULE hNtDll = GetModuleHandleA("ntdll.dll");
        if (!hNtDll) return false;

        // Resolve NtQueryInformationThread without importing it statically
        auto NtQueryInfoThread = (pfnNtQueryInformationThread)
            GetProcAddress(hNtDll, "NtQueryInformationThread");
        if (!NtQueryInfoThread) return false;

        DWORD pid  = GetCurrentProcessId();
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (snap == INVALID_HANDLE_VALUE) return false;

        THREADENTRY32 te = {};
        te.dwSize = sizeof(THREADENTRY32);
        if (!Thread32First(snap, &te))
        {
            CloseHandle(snap);
            return false;
        }

        bool detected = false;
        do
        {
            if (te.th32OwnerProcessID != pid) continue;

            HANDLE hThread = OpenThread(THREAD_QUERY_INFORMATION, FALSE, te.th32ThreadID);
            if (!hThread) continue;

            PVOID startAddr = nullptr;
            constexpr ULONG ThreadQuerySetWin32StartAddress = 9;
            NtQueryInfoThread(hThread, ThreadQuerySetWin32StartAddress,
                              &startAddr, sizeof(startAddr), nullptr);
            CloseHandle(hThread);

            // A null start address can happen for system/pseudo-threads; skip those.
            if (!startAddr) continue;

            if (!ModuleScan::IsAddressInWhitelistedModule(static_cast<void*>(startAddr)))
            {
                detected = true;
                break;
            }
        }
        while (Thread32Next(snap, &te));

        CloseHandle(snap);
        return detected;
    }
}
