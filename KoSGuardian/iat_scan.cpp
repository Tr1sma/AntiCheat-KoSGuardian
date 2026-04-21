#include "framework.h"
#include "iat_scan.h"
#include "module_scan.h"

namespace IatScan
{
    bool CheckIAT()
    {
        HMODULE hSelf = GetModuleHandleW(L"KoSGuardian.dll");
        if (!hSelf) return false;

        auto dos = (PIMAGE_DOS_HEADER)hSelf;
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;

        auto nt = (PIMAGE_NT_HEADERS)((BYTE*)hSelf + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE) return false;

        auto& importDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
        if (!importDir.VirtualAddress) return false;

        auto desc = (PIMAGE_IMPORT_DESCRIPTOR)((BYTE*)hSelf + importDir.VirtualAddress);
        for (; desc->Name; desc++)
        {
            auto thunk = (PIMAGE_THUNK_DATA)((BYTE*)hSelf + desc->FirstThunk);
            for (; thunk->u1.Function; thunk++)
            {
                void* addr = (void*)thunk->u1.Function;
                if (!ModuleScan::IsAddressInWhitelistedModule(static_cast<void*>(addr)))
                    return true;
            }
        }
        return false;
    }
}
