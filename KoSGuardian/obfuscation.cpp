#include "obfuscation.h"

namespace Obfuscation
{
    std::vector<std::wstring> GetBlacklistKeywords()
    {
        return {
            XorDecryptWKey(ENC_BL_CHEATENGINE,    11, KEY_BL_WIN),
            XorDecryptWKey(ENC_BL_ARTMONEY,         8, KEY_BL_WIN),
            XorDecryptWKey(ENC_BL_WEMOD,            5, KEY_BL_WIN),
            XorDecryptWKey(ENC_BL_SQUALR,           6, KEY_BL_WIN),
            XorDecryptWKey(ENC_BL_X64DBG,           6, KEY_BL_WIN),
            XorDecryptWKey(ENC_BL_X32DBG,           6, KEY_BL_WIN),
            XorDecryptWKey(ENC_BL_OLLYDBG,          7, KEY_BL_WIN),
            XorDecryptWKey(ENC_BL_PROCESSHACKER,   13, KEY_BL_WIN),
            XorDecryptWKey(ENC_BL_SCYLLA,           6, KEY_BL_WIN),
            XorDecryptWKey(ENC_BL_RECLASS,          7, KEY_BL_WIN),
            XorDecryptWKey(ENC_BL_HXD,              3, KEY_BL_WIN),
            XorDecryptWKey(ENC_BL_HOLLOWSHUNTER,   13, KEY_BL_WIN),
            XorDecryptWKey(ENC_BL_DNSPY,            5, KEY_BL_WIN),
        };
    }
}
