// Copyright (c) 2010 Satoshi Nakamoto
// Copyright (c) 2009-2015 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "chainparamsbase.h"

#include "tinyformat.h"
#include "util.h"
#include "utilstrencodings.h"

#include <assert.h>
#include <limits>
#include <stdexcept>

const std::string CBaseChainParams::MAIN = "main";
const std::string CBaseChainParams::TESTNET = "test";
const std::string CBaseChainParams::REGTEST = "regtest";
const std::string CBaseChainParams::SHADOWFORK = "shadowfork";

void AppendParamsHelpMessages(std::string& strUsage, bool debugHelp)
{
    strUsage += HelpMessageGroup(_("Chain selection options:"));
    strUsage += HelpMessageOpt("-testnet", _("Use the test chain"));
    if (debugHelp) {
        strUsage += HelpMessageOpt("-regtest", "Enter regression test mode, which uses a special chain in which blocks can be solved instantly. "
                                   "This is intended for regression testing tools and app development.");
    }
}

/**
 * Main network
 */
class CBaseMainParams : public CBaseChainParams
{
public:
    CBaseMainParams()
    {
        nRPCPort = 22555;
    }
};
static CBaseMainParams mainParams;

/**
 * Testnet (v3)
 */
class CBaseTestNetParams : public CBaseChainParams
{
public:
    CBaseTestNetParams()
    {
        nRPCPort = 44555;
        strDataDir = "testnet3";
    }
};
static CBaseTestNetParams testNetParams;

/*
 * Regression test
 */
class CBaseRegTestParams : public CBaseChainParams
{
public:
    CBaseRegTestParams()
    {
        nRPCPort = 18332;
        strDataDir = "regtest";
    }
};
static CBaseRegTestParams regTestParams;

/*
 * Shadow fork (dev/testing mode forked from mainnet/testnet)
 */
class CBaseShadowForkParams : public CBaseChainParams
{
public:
    CBaseShadowForkParams()
    {
        nRPCPort = 32555;
        strDataDir = "shadowfork";
    }
};
static CBaseShadowForkParams shadowForkParams;

static CBaseChainParams* pCurrentBaseParams = 0;

const CBaseChainParams& BaseParams()
{
    assert(pCurrentBaseParams);
    return *pCurrentBaseParams;
}

CBaseChainParams& BaseParams(const std::string& chain)
{
    if (chain == CBaseChainParams::MAIN)
        return mainParams;
    else if (chain == CBaseChainParams::TESTNET)
        return testNetParams;
    else if (chain == CBaseChainParams::REGTEST)
        return regTestParams;
    else if (chain == CBaseChainParams::SHADOWFORK)
        return shadowForkParams;
    else
        throw std::runtime_error(strprintf("%s: Unknown chain %s.", __func__, chain));
}

void SelectBaseParams(const std::string& chain)
{
    pCurrentBaseParams = &BaseParams(chain);
}

std::string ChainNameFromCommandLine()
{
    bool fRegTest = GetBoolArg("-regtest", false);
    bool fTestNet = GetBoolArg("-testnet", false);
    bool fShadowFork = ShadowForkEnabledFromCommandLine();
#ifndef ENABLE_SHADOWFORK
    if (fShadowFork)
        throw std::runtime_error("-shadowfork is not available: this binary was built without --enable-shadowfork.");
#endif

    if (fTestNet && fRegTest)
        throw std::runtime_error("Invalid combination of -regtest and -testnet.");
    if (fShadowFork && (fTestNet || fRegTest))
        throw std::runtime_error("-shadowfork cannot be combined with -regtest or -testnet; use -shadowforkchain to select the source chain.");

    if (fShadowFork)
        return CBaseChainParams::SHADOWFORK;
    if (fRegTest)
        return CBaseChainParams::REGTEST;
    if (fTestNet)
        return CBaseChainParams::TESTNET;
    return CBaseChainParams::MAIN;
}

const char* const SHADOWFORK_CAPABILITIES = "shadowfork-flags-v2 shadowfork-cut-v1 shadowfork-snapshot-v3 shadowfork-cut-tip-v1";

bool ShadowForkEnabledFromCommandLine()
{
    if (!IsArgSet("-shadowfork"))
        return false;
    // -noshadowfork is stored as "0" by ParseParameters; a bare -shadowfork as "".
    const std::string value = GetArg("-shadowfork", "");
    if (value.empty() || value == "1")
        return true;
    if (value == "0")
        return false;
    int32_t legacy_height;
    if (ParseInt32(value, &legacy_height) && legacy_height > 0) {
        throw std::runtime_error(strprintf(
            "-shadowfork no longer takes a height. Use -shadowfork -shadowforkheight=%d instead "
            "(or -shadowfork alone to fork at the loaded tip).", legacy_height));
    }
    throw std::runtime_error(strprintf("Invalid value for -shadowfork: '%s' (expected 0 or 1).", value));
}

static int ParseNonNegativeIntArg(const std::string& name, const std::string& value)
{
    int32_t parsed;
    if (!ParseInt32(value, &parsed) || parsed < 0) {
        throw std::runtime_error(strprintf(
            "Invalid value for %s: '%s' (expected an integer from 0 to %d).", name, value, std::numeric_limits<int32_t>::max()));
    }
    return parsed;
}

int ShadowForkHeightFromCommandLine()
{
    if (!IsArgSet("-shadowforkheight"))
        return -1;
    if (GetArg("-shadowforkheight", "") == "tip")
        return SHADOWFORK_HEIGHT_TIP;
    return ParseNonNegativeIntArg("-shadowforkheight", GetArg("-shadowforkheight", ""));
}

int ShadowForkMaturityFromCommandLine()
{
    if (!IsArgSet("-shadowforkmaturity"))
        return 1;
    return ParseNonNegativeIntArg("-shadowforkmaturity", GetArg("-shadowforkmaturity", ""));
}

bool AreBaseParamsConfigured()
{
    return pCurrentBaseParams != NULL;
}
