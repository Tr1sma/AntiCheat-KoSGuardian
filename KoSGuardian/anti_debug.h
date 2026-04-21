#pragma once

namespace AntiDebug
{
    bool CheckDebuggers();
    bool CheckPEB();
    bool CheckHardwareBreakpoints();
    bool CheckCloseHandleException();
    bool CheckRDTSCTiming();
    bool CheckKernelDebugger();
    bool CheckHeapFlags();
    bool CheckVirtualMachine();
    bool CheckSpeedHack();
}
