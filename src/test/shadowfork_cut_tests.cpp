// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "chainparams.h"
#include "txdb.h"
#include "util.h"
#include "validation.h"

#include "test/test_bitcoin.h"

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(shadowfork_cut_tests, TestingSetup)

static bool Prepare(const CChainParams& params)
{
    bool fHaveRecord = false;
    return PrepareShadowForkCutBeforeLoad(params, fHaveRecord);
}

static void SetArgs(const std::vector<std::string>& args)
{
    std::vector<const char*> argv = {"test_dogecoin"};
    for (const std::string& arg : args)
        argv.push_back(arg.c_str());
    ParseParameters(argv.size(), argv.data());
}

BOOST_AUTO_TEST_CASE(refuses_unusable_block_databases)
{
    SetArgs({"-shadowforkchain=regtest"});
    SelectParams(CBaseChainParams::SHADOWFORK);
    const CChainParams& shadow = Params();
    const CChainParams& plain = Params(CBaseChainParams::REGTEST);
    BOOST_CHECK(shadow.GetConsensus(0).fShadowForkMode);
    BOOST_CHECK(Prepare(shadow));
    BOOST_CHECK(Prepare(plain));

    // Legacy trusted-cut markers written by older binaries.
    BOOST_CHECK(pblocktree->WriteFlag("shadowforktruststartupcut", true, true));
    BOOST_CHECK(!Prepare(shadow));
    BOOST_CHECK(!Prepare(plain));
    BOOST_CHECK(pblocktree->EraseFlag("shadowforktruststartupcut", true));
    BOOST_CHECK(pblocktree->WriteFlagInt("shadowforktruststartupcutheight", 5, true));
    BOOST_CHECK(!Prepare(shadow));
    BOOST_CHECK(!Prepare(plain));
    BOOST_CHECK(pblocktree->EraseFlag("shadowforktruststartupcutheight", true));
    BOOST_CHECK(Prepare(shadow));

    // An interrupted reindex is refused in shadow mode only.
    BOOST_CHECK(pblocktree->WriteReindexing(true));
    BOOST_CHECK(!Prepare(shadow));
    BOOST_CHECK(Prepare(plain));
    BOOST_CHECK(pblocktree->WriteReindexing(false));

    // An applied ordinary cut at height 4.
    ShadowForkCutRecord record;
    record.nState = ShadowForkCutRecord::APPLIED;
    record.nMode = ShadowForkCutRecord::ORDINARY;
    record.nHeight = 4;
    BOOST_CHECK(pblocktree->WriteShadowForkCut(record));
    BOOST_CHECK(!Prepare(plain));
    BOOST_CHECK(Prepare(shadow));
    SetArgs({"-shadowforkchain=regtest", "-shadowforkheight=4"});
    BOOST_CHECK(Prepare(shadow));
    SetArgs({"-shadowforkchain=regtest", "-shadowforkheight=tip"});
    BOOST_CHECK(Prepare(shadow));
    ShadowForkCutRecord saved;
    BOOST_CHECK(pblocktree->ReadShadowForkCut(saved));
    BOOST_CHECK_EQUAL(saved.nHeight, 4);
    SetArgs({"-shadowforkchain=regtest", "-shadowforkheight=3"});
    BOOST_CHECK(!Prepare(shadow));
    SetArgs({"-shadowforkchain=regtest", "-shadowforktruststartupcut"});
    BOOST_CHECK(!Prepare(shadow));

    // A trusted cut must be restarted in trusted mode; the height may be omitted.
    record.nMode = ShadowForkCutRecord::TRUSTED;
    BOOST_CHECK(pblocktree->WriteShadowForkCut(record));
    BOOST_CHECK(Prepare(shadow));
    SetArgs({"-shadowforkchain=regtest"});
    BOOST_CHECK(!Prepare(shadow));

    // Unreadable records are refused.
    record.nVersion = 2;
    BOOST_CHECK(pblocktree->WriteShadowForkCut(record));
    BOOST_CHECK(!Prepare(shadow));

    SetArgs({});
    SelectParams(CBaseChainParams::MAIN);
}

BOOST_AUTO_TEST_SUITE_END()
