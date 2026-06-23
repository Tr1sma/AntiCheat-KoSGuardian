#pragma once

namespace IatScan
{
    // Verifies every IAT entry points inside a whitelisted module; an IAT hook redirects elsewhere
    bool CheckIAT();
}
