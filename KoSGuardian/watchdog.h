#pragma once

namespace Watchdog
{
    void Start();
    void Stop();
    void Heartbeat();  // Monitor thread signals it is alive
}
