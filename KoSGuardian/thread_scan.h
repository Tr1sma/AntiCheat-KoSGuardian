#pragma once

namespace ThreadScan
{
    // True if any thread starts outside a whitelisted module (thread injection)
    bool CheckInjectedThreads();
}
