#pragma once

namespace ThreadScan
{
    // Returns true if any thread in the current process starts at an address
    // that does not belong to a whitelisted module (indicates thread injection).
    bool CheckInjectedThreads();
}
