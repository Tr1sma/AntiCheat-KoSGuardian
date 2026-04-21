#pragma once

namespace Watchdog
{
    void Start();
    void Stop();
    void Heartbeat();  // Called by the monitor thread to signal it is still alive
}
