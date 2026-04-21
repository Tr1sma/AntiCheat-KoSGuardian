#pragma once

namespace LauncherSession
{
    bool Initialize(const wchar_t* pipeName, const wchar_t* nonce, unsigned long expectedLauncherPid);
    bool Ping();
    void Shutdown();
}
