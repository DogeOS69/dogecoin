// Copyright (c) 2024 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_SCRIPT_SENTINEL_H
#define BITCOIN_SCRIPT_SENTINEL_H

// Shadow fork test mode only. Included solely from code built with
// --enable-shadowfork (ENABLE_SHADOWFORK); never part of the consensus library.

#include "script/interpreter.h"

#include <vector>

/**
 * SentinelSignatureChecker wraps another checker and allows a magic "sentinel"
 * signature to bypass signature verification. Used for shadow fork testing mode.
 * The sentinel signature is exactly the minimal DER-encoded signature with
 * r=1, s=1 followed by one hash-type byte (9 bytes total):
 * 30 06 02 01 01 02 01 01 [hash_type]
 *
 * With the bypass enabled, every output whose script is satisfied by
 * signatures alone is spendable by anyone. Never enable it on a node that
 * holds real keys or is connected to a real network.
 *
 * Lifetime: the wrapper holds a reference to `checkerIn`, which must outlive
 * it (in CScriptCheck both are locals of the same scope).
 */
class SentinelSignatureChecker : public BaseSignatureChecker
{
private:
    const BaseSignatureChecker& wrapped;
    bool fEnabled;

    // Sentinel format: 30 06 02 01 01 02 01 01 [hashtype], exactly 9 bytes.
    bool IsSentinelSignature(const std::vector<unsigned char>& vchSig) const
    {
        if (vchSig.size() != 9) {
            return false;
        }
        return vchSig[0] == 0x30 && vchSig[1] == 0x06 &&
               vchSig[2] == 0x02 && vchSig[3] == 0x01 && vchSig[4] == 0x01 &&
               vchSig[5] == 0x02 && vchSig[6] == 0x01 && vchSig[7] == 0x01;
    }

public:
    SentinelSignatureChecker(const BaseSignatureChecker& checkerIn, bool fEnabledIn)
        : wrapped(checkerIn), fEnabled(fEnabledIn) {}

    bool CheckSig(const std::vector<unsigned char>& scriptSig, const std::vector<unsigned char>& vchPubKey, const CScript& scriptCode, SigVersion sigversion) const override
    {
        if (fEnabled && IsSentinelSignature(scriptSig)) {
            return true; // Sentinel signature bypasses verification
        }
        return wrapped.CheckSig(scriptSig, vchPubKey, scriptCode, sigversion);
    }

    bool CheckLockTime(const CScriptNum& nLockTime) const override
    {
        return wrapped.CheckLockTime(nLockTime);
    }

    bool CheckSequence(const CScriptNum& nSequence) const override
    {
        return wrapped.CheckSequence(nSequence);
    }
};

#endif // BITCOIN_SCRIPT_SENTINEL_H
