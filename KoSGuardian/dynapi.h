#pragma once
#include "framework.h"
#include <TlHelp32.h>

namespace DynAPI
{
    typedef BOOL(WINAPI* pfnIsDebuggerPresent)();
    typedef BOOL(WINAPI* pfnCheckRemoteDebuggerPresent)(HANDLE, PBOOL);
    typedef BOOL(WINAPI* pfnTerminateProcess)(HANDLE, UINT);
    typedef HANDLE(WINAPI* pfnCreateToolhelp32Snapshot)(DWORD, DWORD);
    typedef BOOL(WINAPI* pfnProcess32FirstW)(HANDLE, LPPROCESSENTRY32W);
    typedef BOOL(WINAPI* pfnProcess32NextW)(HANDLE, LPPROCESSENTRY32W);
    typedef BOOL(WINAPI* pfnModule32FirstW)(HANDLE, LPMODULEENTRY32W);
    typedef BOOL(WINAPI* pfnModule32NextW)(HANDLE, LPMODULEENTRY32W);
    typedef BOOL(WINAPI* pfnEnumWindows)(WNDENUMPROC, LPARAM);
    typedef int (WINAPI* pfnGetWindowTextW)(HWND, LPWSTR, int);

    struct API
    {
        pfnIsDebuggerPresent pIsDebuggerPresent = nullptr;
        pfnCheckRemoteDebuggerPresent pCheckRemoteDebuggerPresent = nullptr;
        pfnTerminateProcess pTerminateProcess = nullptr;
        pfnCreateToolhelp32Snapshot pCreateToolhelp32Snapshot = nullptr;
        pfnProcess32FirstW pProcess32FirstW = nullptr;
        pfnProcess32NextW pProcess32NextW = nullptr;
        pfnModule32FirstW pModule32FirstW = nullptr;
        pfnModule32NextW pModule32NextW = nullptr;
        pfnEnumWindows pEnumWindows = nullptr;
        pfnGetWindowTextW pGetWindowTextW = nullptr;
        bool loaded = false;
    };

    API& Get();
    bool Resolve();
}
