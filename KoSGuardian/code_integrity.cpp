#include <windows.h>
#include <intrin.h>

namespace CodeIntegrity
{
    enum class DllIntegrityIssue : int
    {
        None = 0,
        WritableTextSection = 1,
        HashMismatch = 2,
        IatMismatch = 3
    };

    // Hash is stored on a dedicated read-only page so it cannot be trivially overwritten
    struct HashedRegion
    {
        LPVOID HashPage = nullptr;
        DWORD* OriginalHash = nullptr;
        unsigned char* Start = nullptr;
        size_t Size = 0;
    };

    struct ModuleState
    {
        HashedRegion Text;
        HashedRegion Iat;
    };

    static ModuleState g_DllState;
    static DllIntegrityIssue g_LastDllIntegrityIssue = DllIntegrityIssue::None;

    // Hardware-accelerated CRC32 via SSE4.2 – much stronger than DJB2
    static DWORD ComputeCRC32(const unsigned char* data, size_t length)
    {
        DWORD crc = 0xFFFFFFFF;
        for (size_t i = 0; i < length; ++i)
            crc = _mm_crc32_u8(crc, data[i]);
        return crc ^ 0xFFFFFFFF;
    }

    static bool IsWritableProtection(DWORD protect)
    {
        switch (protect & 0xFF)
        {
        case PAGE_READWRITE:
        case PAGE_WRITECOPY:
        case PAGE_EXECUTE_READWRITE:
        case PAGE_EXECUTE_WRITECOPY:
            return true;
        default:
            return false;
        }
    }

    static bool InitializeRegion(HashedRegion& region, unsigned char* start, size_t size)
    {
        if (!start || size == 0)
            return false;

        region.Start = start;
        region.Size = size;

        DWORD hash = ComputeCRC32(region.Start, region.Size);
        region.HashPage = VirtualAlloc(nullptr, sizeof(DWORD), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!region.HashPage)
            return false;

        region.OriginalHash = static_cast<DWORD*>(region.HashPage);
        *region.OriginalHash = hash;

        DWORD oldProtect = 0;
        VirtualProtect(region.HashPage, sizeof(DWORD), PAGE_READONLY, &oldProtect);
        return true;
    }

    static bool InitializeModuleState(HMODULE hModule, ModuleState& state)
    {
        if (state.Text.OriginalHash && state.Iat.OriginalHash)
            return true;

        if (!hModule)
            return false;

        auto* dos = reinterpret_cast<PIMAGE_DOS_HEADER>(hModule);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE)
            return false;

        auto* nt = reinterpret_cast<PIMAGE_NT_HEADERS>(reinterpret_cast<BYTE*>(hModule) + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE)
            return false;

        auto* sections = IMAGE_FIRST_SECTION(nt);
        unsigned char* textStart = nullptr;
        size_t textSize = 0;

        for (int i = 0; i < nt->FileHeader.NumberOfSections; ++i)
        {
            if (memcmp(sections[i].Name, ".text", 5) == 0)
            {
                textStart = reinterpret_cast<unsigned char*>(hModule) + sections[i].VirtualAddress;
                textSize = sections[i].Misc.VirtualSize;
                break;
            }
        }

        auto& iatDirectory = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT];
        if (!textStart || textSize == 0 || !iatDirectory.VirtualAddress || !iatDirectory.Size)
            return false;

        unsigned char* iatStart = reinterpret_cast<unsigned char*>(hModule) + iatDirectory.VirtualAddress;
        size_t iatSize = iatDirectory.Size;

        return InitializeRegion(state.Text, textStart, textSize) &&
               InitializeRegion(state.Iat, iatStart, iatSize);
    }

    static bool IsRegionPatched(const HashedRegion& region)
    {
        if (!region.OriginalHash || !region.Start || region.Size == 0)
            return false;

        return ComputeCRC32(region.Start, region.Size) != *region.OriginalHash;
    }

    // Called once in DllMain under DLL_PROCESS_ATTACH
    bool InitializeTextHash(HMODULE hModule)
    {
        return InitializeModuleState(hModule, g_DllState);
    }

    bool IsCodePatched()
    {
        g_LastDllIntegrityIssue = DllIntegrityIssue::None;

        if (!g_DllState.Text.OriginalHash || !g_DllState.Text.Start)
            return false;

        MEMORY_BASIC_INFORMATION mbi = {};
        if (VirtualQuery(g_DllState.Text.Start, &mbi, sizeof(mbi)) != 0 && IsWritableProtection(mbi.Protect))
        {
            g_LastDllIntegrityIssue = DllIntegrityIssue::WritableTextSection;
            return true;
        }

        if (IsRegionPatched(g_DllState.Text))
        {
            g_LastDllIntegrityIssue = DllIntegrityIssue::HashMismatch;
            return true;
        }

        if (IsRegionPatched(g_DllState.Iat))
        {
            g_LastDllIntegrityIssue = DllIntegrityIssue::IatMismatch;
            return true;
        }

        return false;
    }

    // ── Game-EXE integrity ────────────────────────────────────────────────
    // Separate set of globals so the DLL (already hashed above) and the
    // native EXE are tracked independently.
    static ModuleState g_ExeState;

    // Called from StartAC() after the DLL is fully loaded.
    bool InitializeExeHash()
    {
        HMODULE hExe = GetModuleHandleW(nullptr); // main EXE, not the DLL
        return InitializeModuleState(hExe, g_ExeState);
    }

    bool IsExePatched()
    {
        if (!g_ExeState.Text.OriginalHash || !g_ExeState.Text.Start)
            return false;

        return IsRegionPatched(g_ExeState.Text) || IsRegionPatched(g_ExeState.Iat);
    }

    int GetLastDllIntegrityIssue()
    {
        return static_cast<int>(g_LastDllIntegrityIssue);
    }
}
