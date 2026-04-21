#include "framework.h"
#include "hook_scan.h"
#include "module_scan.h"
#include <cstring>

namespace HookScan
{
    static bool TryGetModuleBounds(HMODULE module, const BYTE*& base, size_t& size)
    {
        if (!module)
            return false;

        auto* dos = reinterpret_cast<PIMAGE_DOS_HEADER>(module);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE)
            return false;

        auto* nt = reinterpret_cast<PIMAGE_NT_HEADERS>(reinterpret_cast<BYTE*>(module) + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE)
            return false;

        base = reinterpret_cast<const BYTE*>(module);
        size = nt->OptionalHeader.SizeOfImage;
        return true;
    }

    static bool IsAddressInsideModule(const void* address, HMODULE module)
    {
        const BYTE* base = nullptr;
        size_t size = 0;
        if (!TryGetModuleBounds(module, base, size))
            return false;

        const BYTE* ptr = reinterpret_cast<const BYTE*>(address);
        return ptr >= base && ptr < (base + size);
    }

    static bool TryReadAbsoluteTarget(const BYTE* pointerLocation, void*& target)
    {
        __try
        {
            target = *reinterpret_cast<void* const*>(pointerLocation);
            return target != nullptr;
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            target = nullptr;
            return false;
        }
    }

    static bool HasRedirectionPrefix(const BYTE* entry)
    {
        return entry[0] == 0xE9 ||
               entry[0] == 0xE8 ||
               (entry[0] == 0xFF && entry[1] == 0x25) ||
               (entry[0] == 0x48 && entry[1] == 0xFF && entry[2] == 0x25) ||
               (entry[0] == 0x48 && entry[1] == 0xB8 && entry[10] == 0xFF && entry[11] == 0xE0);
    }

    static bool TryResolveThunkTarget(const BYTE* entry, void*& target)
    {
        __try
        {
            if (entry[0] == 0xE9 || entry[0] == 0xE8)
            {
                INT32 displacement = *reinterpret_cast<const INT32*>(entry + 1);
                target = const_cast<BYTE*>(entry + 5 + displacement);
                return true;
            }

            if (entry[0] == 0xFF && entry[1] == 0x25)
            {
                INT32 displacement = *reinterpret_cast<const INT32*>(entry + 2);
                return TryReadAbsoluteTarget(entry + 6 + displacement, target);
            }

            if (entry[0] == 0x48 && entry[1] == 0xFF && entry[2] == 0x25)
            {
                INT32 displacement = *reinterpret_cast<const INT32*>(entry + 3);
                return TryReadAbsoluteTarget(entry + 7 + displacement, target);
            }

            if (entry[0] == 0x48 && entry[1] == 0xB8 && entry[10] == 0xFF && entry[11] == 0xE0)
            {
                target = *reinterpret_cast<void* const*>(entry + 2);
                return target != nullptr;
            }
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            target = nullptr;
            return false;
        }

        target = nullptr;
        return false;
    }

    // Legitimate Windows exports often begin with jump thunks into kernelbase/ntdll.
    // We only treat a redirection as a hook when the target escapes trusted modules.
    static bool IsApiHooked(const char* moduleName, const char* apiName)
    {
        HMODULE module = GetModuleHandleA(moduleName);
        if (!module)
            return false;

        FARPROC proc = GetProcAddress(module, apiName);
        if (!proc)
            return false;

        const BYTE* entry = reinterpret_cast<const BYTE*>(proc);
        if (entry[0] == 0xCC)
            return true;

        if (!HasRedirectionPrefix(entry))
            return false;

        void* target = nullptr;
        if (!TryResolveThunkTarget(entry, target))
            return true;

        if (IsAddressInsideModule(target, module))
            return false;

        return !ModuleScan::IsAddressInWhitelistedModule(target);
    }

    static const BYTE* RvaToRawPointer(const BYTE* imageBase, PIMAGE_NT_HEADERS nt, DWORD rva)
    {
        auto* sections = IMAGE_FIRST_SECTION(nt);
        for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i)
        {
            DWORD sectionStart = sections[i].VirtualAddress;
            DWORD sectionSize = sections[i].Misc.VirtualSize ? sections[i].Misc.VirtualSize : sections[i].SizeOfRawData;
            if (rva >= sectionStart && rva < sectionStart + sectionSize)
            {
                DWORD delta = rva - sectionStart;
                return imageBase + sections[i].PointerToRawData + delta;
            }
        }

        return nullptr;
    }

    static bool TryGetDiskExportPointer(HMODULE module, const char* apiName, const BYTE*& outPointer)
    {
        outPointer = nullptr;

        wchar_t modulePath[MAX_PATH] = {};
        if (!GetModuleFileNameW(module, modulePath, MAX_PATH))
            return false;

        HANDLE file = CreateFileW(modulePath, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file == INVALID_HANDLE_VALUE)
            return false;

        HANDLE mapping = CreateFileMappingW(file, nullptr, PAGE_READONLY, 0, 0, nullptr);
        if (!mapping)
        {
            CloseHandle(file);
            return false;
        }

        const BYTE* mapped = static_cast<const BYTE*>(MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0));
        if (!mapped)
        {
            CloseHandle(mapping);
            CloseHandle(file);
            return false;
        }

        auto* dos = reinterpret_cast<PIMAGE_DOS_HEADER>(const_cast<BYTE*>(mapped));
        auto* nt = static_cast<PIMAGE_NT_HEADERS>(nullptr);
        auto exportDirectory = IMAGE_DATA_DIRECTORY{};
        auto* exportDir = static_cast<PIMAGE_EXPORT_DIRECTORY>(nullptr);
        auto* nameRvas = static_cast<const DWORD*>(nullptr);
        auto* ordinalTable = static_cast<const WORD*>(nullptr);
        auto* functionRvas = static_cast<const DWORD*>(nullptr);

        do
        {
            if (dos->e_magic != IMAGE_DOS_SIGNATURE)
                break;

            nt = reinterpret_cast<PIMAGE_NT_HEADERS>(const_cast<BYTE*>(mapped) + dos->e_lfanew);
            if (nt->Signature != IMAGE_NT_SIGNATURE)
                break;

            exportDirectory = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
            if (!exportDirectory.VirtualAddress || !exportDirectory.Size)
                break;

            exportDir = reinterpret_cast<PIMAGE_EXPORT_DIRECTORY>(const_cast<BYTE*>(RvaToRawPointer(mapped, nt, exportDirectory.VirtualAddress)));
            if (!exportDir)
                break;

            nameRvas = reinterpret_cast<const DWORD*>(RvaToRawPointer(mapped, nt, exportDir->AddressOfNames));
            ordinalTable = reinterpret_cast<const WORD*>(RvaToRawPointer(mapped, nt, exportDir->AddressOfNameOrdinals));
            functionRvas = reinterpret_cast<const DWORD*>(RvaToRawPointer(mapped, nt, exportDir->AddressOfFunctions));
            if (!nameRvas || !ordinalTable || !functionRvas)
                break;

            for (DWORD i = 0; i < exportDir->NumberOfNames; ++i)
            {
                const char* exportName = reinterpret_cast<const char*>(RvaToRawPointer(mapped, nt, nameRvas[i]));
                if (!exportName || strcmp(exportName, apiName) != 0)
                    continue;

                WORD ordinal = ordinalTable[i];
                DWORD functionRva = functionRvas[ordinal];
                if (functionRva >= exportDirectory.VirtualAddress &&
                    functionRva < exportDirectory.VirtualAddress + exportDirectory.Size)
                {
                    break;
                }

                outPointer = RvaToRawPointer(mapped, nt, functionRva);
                break;
            }
        }
        while (false);

        if (!outPointer)
        {
            UnmapViewOfFile(mapped);
            CloseHandle(mapping);
            CloseHandle(file);
            return false;
        }

        // The caller copies the bytes immediately, so the mapped view can be released.
        static BYTE scratch[32] = {};
        memcpy(scratch, outPointer, sizeof(scratch));
        outPointer = scratch;

        UnmapViewOfFile(mapped);
        CloseHandle(mapping);
        CloseHandle(file);
        return true;
    }

    static bool DoesExportDifferFromDisk(const wchar_t* moduleName, const char* apiName, size_t compareLength)
    {
        HMODULE liveModule = GetModuleHandleW(moduleName);
        if (!liveModule)
            return false;

        FARPROC liveProc = GetProcAddress(liveModule, apiName);
        if (!liveProc)
            return false;

        const BYTE* cleanBytes = nullptr;
        if (!TryGetDiskExportPointer(liveModule, apiName, cleanBytes))
            return false;

        __try
        {
            return memcmp(liveProc, cleanBytes, compareLength) != 0;
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            return true;
        }
    }

    bool CheckCriticalApis()
    {
        // kernel32 / kernelbase – memory read/write and process access
        if (IsApiHooked("kernel32.dll",   "ReadProcessMemory"))  return true;
        if (IsApiHooked("kernel32.dll",   "WriteProcessMemory")) return true;
        if (IsApiHooked("kernel32.dll",   "OpenProcess"))        return true;
        if (IsApiHooked("kernel32.dll",   "VirtualProtect"))     return true;
        if (IsApiHooked("kernel32.dll",   "VirtualAlloc"))       return true;
        if (IsApiHooked("kernelbase.dll", "ReadProcessMemory"))  return true;
        if (IsApiHooked("kernelbase.dll", "WriteProcessMemory")) return true;
        if (IsApiHooked("kernelbase.dll", "VirtualProtect"))     return true;

        // ntdll – lower-level NT virtual memory functions
        if (IsApiHooked("ntdll.dll", "NtReadVirtualMemory"))     return true;
        if (IsApiHooked("ntdll.dll", "NtWriteVirtualMemory"))    return true;
        if (IsApiHooked("ntdll.dll", "NtQueryVirtualMemory"))    return true;

        return false;
    }

    bool CheckCriticalApisAgainstCleanImage()
    {
        if (DoesExportDifferFromDisk(L"kernelbase.dll", "ReadProcessMemory", 16))  return true;
        if (DoesExportDifferFromDisk(L"kernelbase.dll", "WriteProcessMemory", 16)) return true;
        if (DoesExportDifferFromDisk(L"kernelbase.dll", "VirtualProtect", 16))    return true;
        if (DoesExportDifferFromDisk(L"ntdll.dll", "NtReadVirtualMemory", 16))    return true;
        if (DoesExportDifferFromDisk(L"ntdll.dll", "NtWriteVirtualMemory", 16))   return true;
        if (DoesExportDifferFromDisk(L"ntdll.dll", "NtQueryVirtualMemory", 16))   return true;

        return false;
    }
}
