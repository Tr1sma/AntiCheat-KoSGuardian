#include <windows.h>

namespace MemoryScan
{
    static bool IsExecutableProtection(DWORD protect)
    {
        switch (protect & 0xFF)
        {
        case PAGE_EXECUTE:
        case PAGE_EXECUTE_READ:
        case PAGE_EXECUTE_READWRITE:
        case PAGE_EXECUTE_WRITECOPY:
            return true;
        default:
            return false;
        }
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

    bool CheckManualMapping()
    {
        SYSTEM_INFO sysInfo;
        GetSystemInfo(&sysInfo);

        MEMORY_BASIC_INFORMATION mbi = {};
        auto* cur = (unsigned char*)sysInfo.lpMinimumApplicationAddress;

        while (cur < (unsigned char*)sysInfo.lpMaximumApplicationAddress)
        {
            if (VirtualQuery(cur, &mbi, sizeof(mbi)) == 0) break;

            if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE)
            {
                bool isExec = IsExecutableProtection(mbi.Protect);

                if (isExec)
                {
                    __try
                    {
                        auto* bytes = (BYTE*)mbi.BaseAddress;

                        // MZ header present?
                        if (bytes[0] == 'M' && bytes[1] == 'Z')
                        {
                            PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)bytes;
                            LONG off = dos->e_lfanew;

                            if (off > 0 && off < (LONG)(mbi.RegionSize - sizeof(DWORD)))
                            {
                                DWORD sig = *(DWORD*)(bytes + off);
                                if (sig == IMAGE_NT_SIGNATURE)  // "PE\0\0"
                                {
                                    cur += mbi.RegionSize;
                                    return true;
                                }
                            }
                        }
                    }
                    __except (EXCEPTION_EXECUTE_HANDLER) {}
                }
            }
            cur += mbi.RegionSize;
        }
        return false;
    }

    bool CheckRwxPages()
    {
        SYSTEM_INFO sysInfo;
        GetSystemInfo(&sysInfo);

        MEMORY_BASIC_INFORMATION mbi = {};
        auto* cur = static_cast<unsigned char*>(sysInfo.lpMinimumApplicationAddress);

        while (cur < static_cast<unsigned char*>(sysInfo.lpMaximumApplicationAddress))
        {
            if (VirtualQuery(cur, &mbi, sizeof(mbi)) == 0)
                break;

            if (mbi.State == MEM_COMMIT &&
                mbi.Type == MEM_PRIVATE &&
                IsExecutableProtection(mbi.Protect) &&
                IsWritableProtection(mbi.Protect))
            {
                return true;
            }

            cur += mbi.RegionSize;
        }

        return false;
    }
}
