#pragma once

namespace Scanner
{
    enum class ViolationCode : int
    {
        None = 0,
        DllTextPatch,
        ExeTextPatch,
        ApiHook,
        IatHook,
        ManualMap,
        UnknownModule,
        InjectedThread,
        Debugger,
        PebDebug,
        HardwareBreakpoint,
        KernelDebugger,
        ManagedDebugger,
        ClrProfiler,
        RdtscTiming,
        SpeedHack,
        VirtualMachine,
        CloseHandleException,
        HeapFlags,
        BlacklistedProcess,
        BlacklistedWindow,
        UnexpectedAssembly,
        RwxPage,
        CleanImageMismatch,
        MonitorSuspended,
        LauncherHeartbeatLost,
        GameInvariantMismatch,
        Count
    };

    enum class ViolationClass : int
    {
        Hard,
        Heuristic
    };

	bool RunStartupScans();
	bool RunBasicScans();
    ViolationCode GetLastViolationCode();
    void SetLastViolationCode(ViolationCode violationCode);
	void TriggerKillSwitch(ViolationCode violationCode);
	void ScheduleKill(ViolationCode violationCode);
    void ReportManagedViolation(ViolationCode violationCode, bool hard);
}
