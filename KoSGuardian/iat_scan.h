#pragma once

namespace IatScan
{
    // Walks KoSGuardian.dll's Import Address Table and verifies every resolved
    // function pointer lies inside a whitelisted module.  An IAT hook redirects
    // entries to attacker-controlled code outside those modules.
    bool CheckIAT();
}
