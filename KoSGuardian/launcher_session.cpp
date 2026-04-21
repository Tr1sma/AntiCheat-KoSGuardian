#include "framework.h"
#include "launcher_session.h"
#include <mutex>
#include <string>

namespace LauncherSession
{
    namespace
    {
        HANDLE g_Pipe = INVALID_HANDLE_VALUE;
        std::wstring g_Nonce;
        std::mutex g_Mutex;

        std::string NarrowAscii(const std::wstring& value)
        {
            std::string result;
            result.reserve(value.size());
            for (wchar_t ch : value)
                result.push_back((ch >= 0x20 && ch <= 0x7E) ? static_cast<char>(ch) : '?');

            return result;
        }

        bool WriteAsciiLine(HANDLE pipe, const std::string& line)
        {
            std::string payload = line + "\n";
            DWORD written = 0;
            return WriteFile(pipe, payload.data(), static_cast<DWORD>(payload.size()), &written, nullptr) == TRUE &&
                   written == payload.size();
        }

        bool ReadAsciiLine(HANDLE pipe, std::string& outLine)
        {
            outLine.clear();
            char ch = '\0';
            DWORD read = 0;
            while (ReadFile(pipe, &ch, 1, &read, nullptr) == TRUE && read == 1)
            {
                if (ch == '\n')
                    return true;

                if (ch != '\r')
                    outLine.push_back(ch);
            }

            return false;
        }

        bool GetPipeServerProcessId(HANDLE pipe, unsigned long& processId)
        {
            using Fn = BOOL(WINAPI*)(HANDLE, PULONG);
            HMODULE kernel32 = GetModuleHandleW(L"kernel32.dll");
            if (!kernel32)
                return false;

            auto fn = reinterpret_cast<Fn>(GetProcAddress(kernel32, "GetNamedPipeServerProcessId"));
            if (!fn)
                return false;

            return fn(pipe, &processId) == TRUE;
        }
    }

    void Shutdown()
    {
        std::lock_guard<std::mutex> lock(g_Mutex);
        if (g_Pipe != INVALID_HANDLE_VALUE)
        {
            CloseHandle(g_Pipe);
            g_Pipe = INVALID_HANDLE_VALUE;
        }

        g_Nonce.clear();
    }

    bool Initialize(const wchar_t* pipeName, const wchar_t* nonce, unsigned long expectedLauncherPid)
    {
        if (!pipeName || !nonce || !pipeName[0] || !nonce[0])
            return false;

        Shutdown();

        if (!WaitNamedPipeW(pipeName, 5000))
            return false;

        HANDLE pipe = CreateFileW(pipeName, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (pipe == INVALID_HANDLE_VALUE)
            return false;

        unsigned long actualServerPid = 0;
        if (!GetPipeServerProcessId(pipe, actualServerPid) || actualServerPid != expectedLauncherPid)
        {
            CloseHandle(pipe);
            return false;
        }

        std::wstring nonceValue = nonce;
        std::string nonceAscii = NarrowAscii(nonceValue);
        if (!WriteAsciiLine(pipe, "HELLO " + nonceAscii))
        {
            CloseHandle(pipe);
            return false;
        }

        std::string response;
        if (!ReadAsciiLine(pipe, response) || response != "OK")
        {
            CloseHandle(pipe);
            return false;
        }

        std::lock_guard<std::mutex> lock(g_Mutex);
        g_Pipe = pipe;
        g_Nonce = nonceValue;
        return true;
    }

    bool Ping()
    {
        std::lock_guard<std::mutex> lock(g_Mutex);
        if (g_Pipe == INVALID_HANDLE_VALUE || g_Nonce.empty())
            return false;

        std::string nonceAscii = NarrowAscii(g_Nonce);
        if (!WriteAsciiLine(g_Pipe, "PING " + nonceAscii))
            return false;

        std::string response;
        return ReadAsciiLine(g_Pipe, response) && response == "PONG";
    }
}
