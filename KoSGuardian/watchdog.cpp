#include "watchdog.h"
#include "scanner.h"
#include <windows.h>
#include <atomic>
#include <thread>
#include <chrono>
#include <intrin.h>

namespace Watchdog
{
    static std::atomic<bool>      g_Running      { false };
    static std::atomic<long long> g_LastHeartbeat{ 0 };
    static std::thread            g_WatchdogThread;

    static long long NowMs()
    {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count();
    }

    void Heartbeat()
    {
        g_LastHeartbeat.store(NowMs(), std::memory_order_relaxed);
    }

    static void WatchdogLoop()
    {
        std::this_thread::sleep_for(std::chrono::seconds(4));

        constexpr long long TIMEOUT_MS     = 5000;
        constexpr long long CHECK_INTERVAL = 2000;

        while (g_Running.load(std::memory_order_relaxed))
        {
            long long last = g_LastHeartbeat.load(std::memory_order_relaxed);
            long long now  = NowMs();

            if (last > 0 && (now - last) > TIMEOUT_MS)
            {
                Scanner::TriggerKillSwitch(Scanner::ViolationCode::MonitorSuspended);
                return;
            }

            std::this_thread::sleep_for(std::chrono::milliseconds(CHECK_INTERVAL));
        }
    }

    void Start()
    {
        if (!g_Running)
        {
            g_Running = true;
            g_LastHeartbeat.store(NowMs());
            g_WatchdogThread = std::thread(WatchdogLoop);
        }
    }

    void Stop()
    {
        g_Running = false;
        if (g_WatchdogThread.joinable())
            g_WatchdogThread.join();
    }
}
