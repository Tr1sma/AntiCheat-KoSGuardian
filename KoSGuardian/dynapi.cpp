#include "dynapi.h"
#include "obfuscation.h"

namespace DynAPI
{
    static API g_api;

    API& Get() { return g_api; }

    bool Resolve()
    {
        if (g_api.loaded) return true;

        std::string k32name = Obfuscation::XorDecryptKey(Obfuscation::ENC_KERNEL32, 12, Obfuscation::KEY_KERNEL32);
        HMODULE hK32 = GetModuleHandleA(k32name.c_str());
        if (!hK32) return false;

        std::string sUser32 = Obfuscation::XorDecryptKey(Obfuscation::ENC_USER32, 10, Obfuscation::KEY_USER32);
        HMODULE hUser32 = GetModuleHandleA(sUser32.c_str());

        std::string fnIsDbg     = Obfuscation::XorDecryptKey(Obfuscation::ENC_ISDBGPRESENT,  17, Obfuscation::KEY_ISDBG);
        std::string fnChkRem    = Obfuscation::XorDecryptKey(Obfuscation::ENC_CHKREMDBG,      26, Obfuscation::KEY_CHKREMDBG);
        std::string fnTerminate = Obfuscation::XorDecryptKey(Obfuscation::ENC_TERMINATEPROC,  16, Obfuscation::KEY_TERMINATE);

        g_api.pIsDebuggerPresent          = (pfnIsDebuggerPresent)         GetProcAddress(hK32, fnIsDbg.c_str());
        g_api.pCheckRemoteDebuggerPresent = (pfnCheckRemoteDebuggerPresent)GetProcAddress(hK32, fnChkRem.c_str());
        g_api.pTerminateProcess           = (pfnTerminateProcess)          GetProcAddress(hK32, fnTerminate.c_str());

        g_api.pCreateToolhelp32Snapshot = (pfnCreateToolhelp32Snapshot)GetProcAddress(hK32, "CreateToolhelp32Snapshot");
        g_api.pProcess32FirstW          = (pfnProcess32FirstW)          GetProcAddress(hK32, "Process32FirstW");
        g_api.pProcess32NextW           = (pfnProcess32NextW)           GetProcAddress(hK32, "Process32NextW");
        g_api.pModule32FirstW           = (pfnModule32FirstW)           GetProcAddress(hK32, "Module32FirstW");
        g_api.pModule32NextW            = (pfnModule32NextW)            GetProcAddress(hK32, "Module32NextW");

        if (hUser32)
        {
            g_api.pEnumWindows    = (pfnEnumWindows)   GetProcAddress(hUser32, "EnumWindows");
            g_api.pGetWindowTextW = (pfnGetWindowTextW)GetProcAddress(hUser32, "GetWindowTextW");
        }

        g_api.loaded = true;
        return true;
    }
}
