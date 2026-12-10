// Copyright (c) 2014-2015 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CHAINPARAMSBASE_H
#define BITCOIN_CHAINPARAMSBASE_H

#include <string>
#include <vector>

/**
 * CBaseChainParams defines the base parameters (shared between bitcoin-cli and bitcoind)
 * of a given instance of the Bitcoin system.
 */
class CBaseChainParams
{
public:
    /** BIP70 chain name strings (main, test or regtest) */
    static const std::string MAIN;
    static const std::string TESTNET;
    static const std::string REGTEST;
    static const std::string SHADOWFORK;

    const std::string& DataDir() const { return strDataDir; }
    int RPCPort() const { return nRPCPort; }

protected:
    CBaseChainParams() {}

    int nRPCPort;
    std::string strDataDir;
};

/**
 * Append the help messages for the chainparams options to the
 * parameter string.
 */
void AppendParamsHelpMessages(std::string& strUsage, bool debugHelp=true);

/**
 * Return the currently selected parameters. This won't change after app
 * startup, except for unit tests.
 */
const CBaseChainParams& BaseParams();

CBaseChainParams& BaseParams(const std::string& chain);

/** Sets the params returned by Params() to those for the given network. */
void SelectBaseParams(const std::string& chain);

/**
 * Looks for -regtest, -testnet and returns the appropriate BIP70 chain name.
 * @return CBaseChainParams::MAX_NETWORK_TYPES if an invalid combination is given. CBaseChainParams::MAIN by default.
 */
std::string ChainNameFromCommandLine();

/** Space-separated capability tokens (see doc/shadowfork.md):
 *  shadowfork-flags-v2: strict -shadowfork / -shadowforkheight flag pair;
 *  shadowfork-cut-v1: the startup cut is recorded and kept across restarts;
 *  shadowfork-cut-tip-v1: -shadowforkheight=tip records the loaded tip;
 *  shadowfork-snapshot-v3: builds and reads block-index snapshot format 3. */
extern const char* const SHADOWFORK_CAPABILITIES;

/**
 * Strict parse of -shadowfork. Returns false when the flag is absent or
 * disabled (-noshadowfork / -shadowfork=0); true for -shadowfork or
 * -shadowfork=1. Throws std::runtime_error for any other value, including the
 * legacy -shadowfork=<height> form.
 */
bool ShadowForkEnabledFromCommandLine();

/**
 * Strict parse of -shadowforkheight. Returns -1 when the flag is absent
 * (no startup cut: fork at the loaded tip), SHADOWFORK_HEIGHT_TIP for the exact
 * value "tip" (resolve once after loading), otherwise the requested height
 * (0 = genesis). Throws std::runtime_error for malformed or out-of-range
 * values.
 */
static const int SHADOWFORK_HEIGHT_TIP = -2;
int ShadowForkHeightFromCommandLine();

/**
 * Strict parse of -shadowforkmaturity (default 1). Throws std::runtime_error
 * for malformed or out-of-range values.
 */
int ShadowForkMaturityFromCommandLine();

/**
 * Return true if SelectBaseParamsFromCommandLine() has been called to select
 * a network.
 */
bool AreBaseParamsConfigured();

#endif // BITCOIN_CHAINPARAMSBASE_H
