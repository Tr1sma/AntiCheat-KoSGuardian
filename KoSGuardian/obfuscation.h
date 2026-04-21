#pragma once
#include <string>
#include <vector>

namespace Obfuscation
{
    // Per-string compile-time keys – every category uses a different value
    // so that a single discovered key cannot decrypt all strings at once.
    constexpr char    KEY_KERNEL32   = 0x3F;
    constexpr char    KEY_USER32     = 0x71;
    constexpr char    KEY_ISDBG      = 0x2C;
    constexpr char    KEY_CHKREMDBG  = static_cast<char>(0x8E);
    constexpr char    KEY_TERMINATE  = static_cast<char>(0xA4);
    constexpr wchar_t KEY_BL_WIN     = 0x6B;  // window-title keyword strings

    inline std::string XorDecryptKey(const char* data, size_t len, char key)
    {
        std::string r(len, '\0');
        for (size_t i = 0; i < len; i++)
            r[i] = data[i] ^ key;
        return r;
    }

    inline std::wstring XorDecryptWKey(const wchar_t* data, size_t len, wchar_t key)
    {
        std::wstring r(len, L'\0');
        for (size_t i = 0; i < len; i++)
            r[i] = data[i] ^ key;
        return r;
    }

    // "kernel32.dll"
    constexpr char ENC_KERNEL32[] = {
        'k'^KEY_KERNEL32, 'e'^KEY_KERNEL32, 'r'^KEY_KERNEL32, 'n'^KEY_KERNEL32,
        'e'^KEY_KERNEL32, 'l'^KEY_KERNEL32, '3'^KEY_KERNEL32, '2'^KEY_KERNEL32,
        '.'^KEY_KERNEL32, 'd'^KEY_KERNEL32, 'l'^KEY_KERNEL32, 'l'^KEY_KERNEL32,
        '\0'^KEY_KERNEL32
    };

    // "user32.dll"
    constexpr char ENC_USER32[] = {
        'u'^KEY_USER32, 's'^KEY_USER32, 'e'^KEY_USER32, 'r'^KEY_USER32,
        '3'^KEY_USER32, '2'^KEY_USER32, '.'^KEY_USER32, 'd'^KEY_USER32,
        'l'^KEY_USER32, 'l'^KEY_USER32, '\0'^KEY_USER32
    };

    // "IsDebuggerPresent"
    constexpr char ENC_ISDBGPRESENT[] = {
        'I'^KEY_ISDBG, 's'^KEY_ISDBG, 'D'^KEY_ISDBG, 'e'^KEY_ISDBG,
        'b'^KEY_ISDBG, 'u'^KEY_ISDBG, 'g'^KEY_ISDBG, 'g'^KEY_ISDBG,
        'e'^KEY_ISDBG, 'r'^KEY_ISDBG, 'P'^KEY_ISDBG, 'r'^KEY_ISDBG,
        'e'^KEY_ISDBG, 's'^KEY_ISDBG, 'e'^KEY_ISDBG, 'n'^KEY_ISDBG,
        't'^KEY_ISDBG, '\0'^KEY_ISDBG
    };

    // "CheckRemoteDebuggerPresent"
    constexpr char ENC_CHKREMDBG[] = {
        'C'^KEY_CHKREMDBG, 'h'^KEY_CHKREMDBG, 'e'^KEY_CHKREMDBG, 'c'^KEY_CHKREMDBG,
        'k'^KEY_CHKREMDBG, 'R'^KEY_CHKREMDBG, 'e'^KEY_CHKREMDBG, 'm'^KEY_CHKREMDBG,
        'o'^KEY_CHKREMDBG, 't'^KEY_CHKREMDBG, 'e'^KEY_CHKREMDBG, 'D'^KEY_CHKREMDBG,
        'e'^KEY_CHKREMDBG, 'b'^KEY_CHKREMDBG, 'u'^KEY_CHKREMDBG, 'g'^KEY_CHKREMDBG,
        'g'^KEY_CHKREMDBG, 'e'^KEY_CHKREMDBG, 'r'^KEY_CHKREMDBG, 'P'^KEY_CHKREMDBG,
        'r'^KEY_CHKREMDBG, 'e'^KEY_CHKREMDBG, 's'^KEY_CHKREMDBG, 'e'^KEY_CHKREMDBG,
        'n'^KEY_CHKREMDBG, 't'^KEY_CHKREMDBG, '\0'^KEY_CHKREMDBG
    };

    // "TerminateProcess"
    constexpr char ENC_TERMINATEPROC[] = {
        'T'^KEY_TERMINATE, 'e'^KEY_TERMINATE, 'r'^KEY_TERMINATE, 'm'^KEY_TERMINATE,
        'i'^KEY_TERMINATE, 'n'^KEY_TERMINATE, 'a'^KEY_TERMINATE, 't'^KEY_TERMINATE,
        'e'^KEY_TERMINATE, 'P'^KEY_TERMINATE, 'r'^KEY_TERMINATE, 'o'^KEY_TERMINATE,
        'c'^KEY_TERMINATE, 'e'^KEY_TERMINATE, 's'^KEY_TERMINATE, 's'^KEY_TERMINATE,
        '\0'^KEY_TERMINATE
    };

    // Window-title blacklist keywords (wchar_t, KEY_BL_WIN)
    constexpr wchar_t ENC_BL_CHEATENGINE[] = {
        L'c'^KEY_BL_WIN, L'h'^KEY_BL_WIN, L'e'^KEY_BL_WIN, L'a'^KEY_BL_WIN,
        L't'^KEY_BL_WIN, L'e'^KEY_BL_WIN, L'n'^KEY_BL_WIN, L'g'^KEY_BL_WIN,
        L'i'^KEY_BL_WIN, L'n'^KEY_BL_WIN, L'e'^KEY_BL_WIN, L'\0'^KEY_BL_WIN
    };
    constexpr wchar_t ENC_BL_ARTMONEY[] = {
        L'a'^KEY_BL_WIN, L'r'^KEY_BL_WIN, L't'^KEY_BL_WIN, L'm'^KEY_BL_WIN,
        L'o'^KEY_BL_WIN, L'n'^KEY_BL_WIN, L'e'^KEY_BL_WIN, L'y'^KEY_BL_WIN,
        L'\0'^KEY_BL_WIN
    };
    constexpr wchar_t ENC_BL_WEMOD[] = {
        L'w'^KEY_BL_WIN, L'e'^KEY_BL_WIN, L'm'^KEY_BL_WIN, L'o'^KEY_BL_WIN,
        L'd'^KEY_BL_WIN, L'\0'^KEY_BL_WIN
    };
    constexpr wchar_t ENC_BL_SQUALR[] = {
        L's'^KEY_BL_WIN, L'q'^KEY_BL_WIN, L'u'^KEY_BL_WIN, L'a'^KEY_BL_WIN,
        L'l'^KEY_BL_WIN, L'r'^KEY_BL_WIN, L'\0'^KEY_BL_WIN
    };
    constexpr wchar_t ENC_BL_X64DBG[] = {
        L'x'^KEY_BL_WIN, L'6'^KEY_BL_WIN, L'4'^KEY_BL_WIN, L'd'^KEY_BL_WIN,
        L'b'^KEY_BL_WIN, L'g'^KEY_BL_WIN, L'\0'^KEY_BL_WIN
    };
    constexpr wchar_t ENC_BL_X32DBG[] = {
        L'x'^KEY_BL_WIN, L'3'^KEY_BL_WIN, L'2'^KEY_BL_WIN, L'd'^KEY_BL_WIN,
        L'b'^KEY_BL_WIN, L'g'^KEY_BL_WIN, L'\0'^KEY_BL_WIN
    };
    constexpr wchar_t ENC_BL_OLLYDBG[] = {
        L'o'^KEY_BL_WIN, L'l'^KEY_BL_WIN, L'l'^KEY_BL_WIN, L'y'^KEY_BL_WIN,
        L'd'^KEY_BL_WIN, L'b'^KEY_BL_WIN, L'g'^KEY_BL_WIN, L'\0'^KEY_BL_WIN
    };
    constexpr wchar_t ENC_BL_PROCESSHACKER[] = {
        L'p'^KEY_BL_WIN, L'r'^KEY_BL_WIN, L'o'^KEY_BL_WIN, L'c'^KEY_BL_WIN,
        L'e'^KEY_BL_WIN, L's'^KEY_BL_WIN, L's'^KEY_BL_WIN, L'h'^KEY_BL_WIN,
        L'a'^KEY_BL_WIN, L'c'^KEY_BL_WIN, L'k'^KEY_BL_WIN, L'e'^KEY_BL_WIN,
        L'r'^KEY_BL_WIN, L'\0'^KEY_BL_WIN
    };
    constexpr wchar_t ENC_BL_SCYLLA[] = {
        L's'^KEY_BL_WIN, L'c'^KEY_BL_WIN, L'y'^KEY_BL_WIN, L'l'^KEY_BL_WIN,
        L'l'^KEY_BL_WIN, L'a'^KEY_BL_WIN, L'\0'^KEY_BL_WIN
    };
    // "reclass"
    constexpr wchar_t ENC_BL_RECLASS[] = {
        L'r'^KEY_BL_WIN, L'e'^KEY_BL_WIN, L'c'^KEY_BL_WIN, L'l'^KEY_BL_WIN,
        L'a'^KEY_BL_WIN, L's'^KEY_BL_WIN, L's'^KEY_BL_WIN, L'\0'^KEY_BL_WIN
    };
    // "hxd"
    constexpr wchar_t ENC_BL_HXD[] = {
        L'h'^KEY_BL_WIN, L'x'^KEY_BL_WIN, L'd'^KEY_BL_WIN, L'\0'^KEY_BL_WIN
    };
    // "hollowshunter"
    constexpr wchar_t ENC_BL_HOLLOWSHUNTER[] = {
        L'h'^KEY_BL_WIN, L'o'^KEY_BL_WIN, L'l'^KEY_BL_WIN, L'l'^KEY_BL_WIN,
        L'o'^KEY_BL_WIN, L'w'^KEY_BL_WIN, L's'^KEY_BL_WIN, L'h'^KEY_BL_WIN,
        L'u'^KEY_BL_WIN, L'n'^KEY_BL_WIN, L't'^KEY_BL_WIN, L'e'^KEY_BL_WIN,
        L'r'^KEY_BL_WIN, L'\0'^KEY_BL_WIN
    };
    // "dnspy"
    constexpr wchar_t ENC_BL_DNSPY[] = {
        L'd'^KEY_BL_WIN, L'n'^KEY_BL_WIN, L's'^KEY_BL_WIN, L'p'^KEY_BL_WIN,
        L'y'^KEY_BL_WIN, L'\0'^KEY_BL_WIN
    };

    // Returns decrypted window-title keywords for substring matching
    std::vector<std::wstring> GetBlacklistKeywords();
}
