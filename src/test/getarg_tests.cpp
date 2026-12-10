// Copyright (c) 2012-2015 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "chainparams.h"
#include "util.h"
#include "test/test_bitcoin.h"

#include <cstring>
#include <string>
#include <vector>

#include <boost/algorithm/string.hpp>
#include <boost/foreach.hpp>
#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(getarg_tests, BasicTestingSetup)

static void ResetArgs(const std::string& strArg)
{
    std::vector<std::string> vecArg;
    if (strArg.size())
      boost::split(vecArg, strArg, boost::is_space(), boost::token_compress_on);

    // Insert dummy executable name:
    vecArg.insert(vecArg.begin(), "testbitcoin");

    // Convert to char*:
    std::vector<const char*> vecChar;
    BOOST_FOREACH(std::string& s, vecArg)
        vecChar.push_back(s.c_str());

    ParseParameters(vecChar.size(), &vecChar[0]);
}

BOOST_AUTO_TEST_CASE(boolarg)
{
    ResetArgs("-foo");
    BOOST_CHECK(GetBoolArg("-foo", false));
    BOOST_CHECK(GetBoolArg("-foo", true));

    BOOST_CHECK(!GetBoolArg("-fo", false));
    BOOST_CHECK(GetBoolArg("-fo", true));

    BOOST_CHECK(!GetBoolArg("-fooo", false));
    BOOST_CHECK(GetBoolArg("-fooo", true));

    ResetArgs("-foo=0");
    BOOST_CHECK(!GetBoolArg("-foo", false));
    BOOST_CHECK(!GetBoolArg("-foo", true));

    ResetArgs("-foo=1");
    BOOST_CHECK(GetBoolArg("-foo", false));
    BOOST_CHECK(GetBoolArg("-foo", true));

    // New 0.6 feature: auto-map -nosomething to !-something:
    ResetArgs("-nofoo");
    BOOST_CHECK(!GetBoolArg("-foo", false));
    BOOST_CHECK(!GetBoolArg("-foo", true));

    ResetArgs("-nofoo=1");
    BOOST_CHECK(!GetBoolArg("-foo", false));
    BOOST_CHECK(!GetBoolArg("-foo", true));

    ResetArgs("-foo -nofoo");  // -nofoo should win
    BOOST_CHECK(!GetBoolArg("-foo", false));
    BOOST_CHECK(!GetBoolArg("-foo", true));

    ResetArgs("-foo=1 -nofoo=1");  // -nofoo should win
    BOOST_CHECK(!GetBoolArg("-foo", false));
    BOOST_CHECK(!GetBoolArg("-foo", true));

    ResetArgs("-foo=0 -nofoo=0");  // -nofoo=0 should win
    BOOST_CHECK(GetBoolArg("-foo", false));
    BOOST_CHECK(GetBoolArg("-foo", true));

    // New 0.6 feature: treat -- same as -:
    ResetArgs("--foo=1");
    BOOST_CHECK(GetBoolArg("-foo", false));
    BOOST_CHECK(GetBoolArg("-foo", true));

    ResetArgs("--nofoo=1");
    BOOST_CHECK(!GetBoolArg("-foo", false));
    BOOST_CHECK(!GetBoolArg("-foo", true));

}

BOOST_AUTO_TEST_CASE(shadowfork_regtest_uses_unique_p2p_magic_and_regtest_disk_magic)
{
    static const unsigned char shadowforkMessageStart[CMessageHeader::MESSAGE_START_SIZE] = {
        0xfd, 0xfd, 0xfd, 0xfd,
    };

    ResetArgs("-shadowforkchain=regtest");
    SelectParams(CBaseChainParams::SHADOWFORK);

    const CChainParams& shadowParams = Params();
    const CChainParams& regtestParams = Params(CBaseChainParams::REGTEST);

    BOOST_CHECK_EQUAL(shadowParams.NetworkIDString(), CBaseChainParams::SHADOWFORK);
    BOOST_CHECK(std::memcmp(shadowParams.MessageStart(), shadowforkMessageStart,
                            CMessageHeader::MESSAGE_START_SIZE) == 0);
    BOOST_CHECK(std::memcmp(shadowParams.DiskMagic(), regtestParams.MessageStart(),
                            CMessageHeader::MESSAGE_START_SIZE) == 0);
    BOOST_CHECK(shadowParams.GenesisBlock().GetHash() == regtestParams.GenesisBlock().GetHash());

    ResetArgs("");
    SelectParams(CBaseChainParams::MAIN);
}

BOOST_AUTO_TEST_CASE(shadowfork_flag_parsing)
{
    ResetArgs("");
    BOOST_CHECK(!ShadowForkEnabledFromCommandLine());
    BOOST_CHECK_EQUAL(ShadowForkHeightFromCommandLine(), -1);
    BOOST_CHECK_EQUAL(ShadowForkMaturityFromCommandLine(), 1);
    BOOST_CHECK_EQUAL(ChainNameFromCommandLine(), CBaseChainParams::MAIN);

    ResetArgs("-shadowfork");
    BOOST_CHECK(ShadowForkEnabledFromCommandLine());
    ResetArgs("-shadowfork=1");
    BOOST_CHECK(ShadowForkEnabledFromCommandLine());
    ResetArgs("-shadowfork=0");
    BOOST_CHECK(!ShadowForkEnabledFromCommandLine());
    ResetArgs("-noshadowfork");
    BOOST_CHECK(!ShadowForkEnabledFromCommandLine());
    ResetArgs("-noshadowfork -testnet");
    BOOST_CHECK_EQUAL(ChainNameFromCommandLine(), CBaseChainParams::TESTNET);
    ResetArgs("-shadowfork -testnet");
    BOOST_CHECK_THROW(ChainNameFromCommandLine(), std::runtime_error);

    // Legacy -shadowfork=<height> and junk are rejected, not reinterpreted.
    ResetArgs("-shadowfork=200");
    BOOST_CHECK_THROW(ShadowForkEnabledFromCommandLine(), std::runtime_error);
    ResetArgs("-shadowfork=yes");
    BOOST_CHECK_THROW(ShadowForkEnabledFromCommandLine(), std::runtime_error);
    ResetArgs("-shadowfork=-1");
    BOOST_CHECK_THROW(ShadowForkEnabledFromCommandLine(), std::runtime_error);

    ResetArgs("-shadowfork -shadowforkheight=0");
    BOOST_CHECK_EQUAL(ShadowForkHeightFromCommandLine(), 0);
    ResetArgs("-shadowfork -shadowforkheight=5000000");
    BOOST_CHECK_EQUAL(ShadowForkHeightFromCommandLine(), 5000000);
    ResetArgs("-shadowforkheight=tip");
    BOOST_CHECK_EQUAL(ShadowForkHeightFromCommandLine(), SHADOWFORK_HEIGHT_TIP);
    for (const char* value : {"TIP", "tip1", "-2"}) {
        ResetArgs(std::string("-shadowforkheight=") + value);
        BOOST_CHECK_THROW(ShadowForkHeightFromCommandLine(), std::runtime_error);
    }
    for (const char* value : {" tip", "tip "}) {
        const std::string arg = std::string("-shadowforkheight=") + value;
        const char* argv[] = {"test_dogecoin", arg.c_str()};
        ParseParameters(2, argv);
        BOOST_CHECK_THROW(ShadowForkHeightFromCommandLine(), std::runtime_error);
    }
    ResetArgs("-shadowforkheight=-1");
    BOOST_CHECK_THROW(ShadowForkHeightFromCommandLine(), std::runtime_error);
    ResetArgs("-shadowforkheight=12abc");
    BOOST_CHECK_THROW(ShadowForkHeightFromCommandLine(), std::runtime_error);
    ResetArgs("-shadowforkheight=");
    BOOST_CHECK_THROW(ShadowForkHeightFromCommandLine(), std::runtime_error);
    ResetArgs("-shadowforkheight=99999999999");
    BOOST_CHECK_THROW(ShadowForkHeightFromCommandLine(), std::runtime_error);

    ResetArgs("-shadowforkmaturity=0");
    BOOST_CHECK_EQUAL(ShadowForkMaturityFromCommandLine(), 0);
    ResetArgs("-shadowforkmaturity=-5");
    BOOST_CHECK_THROW(ShadowForkMaturityFromCommandLine(), std::runtime_error);
    ResetArgs("-shadowforkmaturity=4294967297");
    BOOST_CHECK_THROW(ShadowForkMaturityFromCommandLine(), std::runtime_error);

    ResetArgs("-shadowforkchain=mainnet");
    BOOST_CHECK_THROW(SelectParams(CBaseChainParams::SHADOWFORK), std::runtime_error);

    ResetArgs("");
    SelectParams(CBaseChainParams::MAIN);
}

BOOST_AUTO_TEST_CASE(stringarg)
{
    ResetArgs("");
    BOOST_CHECK_EQUAL(GetArg("-foo", ""), "");
    BOOST_CHECK_EQUAL(GetArg("-foo", "eleven"), "eleven");

    ResetArgs("-foo -bar");
    BOOST_CHECK_EQUAL(GetArg("-foo", ""), "");
    BOOST_CHECK_EQUAL(GetArg("-foo", "eleven"), "");

    ResetArgs("-foo=");
    BOOST_CHECK_EQUAL(GetArg("-foo", ""), "");
    BOOST_CHECK_EQUAL(GetArg("-foo", "eleven"), "");

    ResetArgs("-foo=11");
    BOOST_CHECK_EQUAL(GetArg("-foo", ""), "11");
    BOOST_CHECK_EQUAL(GetArg("-foo", "eleven"), "11");

    ResetArgs("-foo=eleven");
    BOOST_CHECK_EQUAL(GetArg("-foo", ""), "eleven");
    BOOST_CHECK_EQUAL(GetArg("-foo", "eleven"), "eleven");

}

BOOST_AUTO_TEST_CASE(intarg)
{
    ResetArgs("");
    BOOST_CHECK_EQUAL(GetArg("-foo", 11), 11);
    BOOST_CHECK_EQUAL(GetArg("-foo", 0), 0);

    ResetArgs("-foo -bar");
    BOOST_CHECK_EQUAL(GetArg("-foo", 11), 0);
    BOOST_CHECK_EQUAL(GetArg("-bar", 11), 0);

    ResetArgs("-foo=11 -bar=12");
    BOOST_CHECK_EQUAL(GetArg("-foo", 0), 11);
    BOOST_CHECK_EQUAL(GetArg("-bar", 11), 12);

    ResetArgs("-foo=NaN -bar=NotANumber");
    BOOST_CHECK_EQUAL(GetArg("-foo", 1), 0);
    BOOST_CHECK_EQUAL(GetArg("-bar", 11), 0);
}

BOOST_AUTO_TEST_CASE(doubledash)
{
    ResetArgs("--foo");
    BOOST_CHECK_EQUAL(GetBoolArg("-foo", false), true);

    ResetArgs("--foo=verbose --bar=1");
    BOOST_CHECK_EQUAL(GetArg("-foo", ""), "verbose");
    BOOST_CHECK_EQUAL(GetArg("-bar", 0), 1);
}

BOOST_AUTO_TEST_CASE(boolargno)
{
    ResetArgs("-nofoo");
    BOOST_CHECK(!GetBoolArg("-foo", true));
    BOOST_CHECK(!GetBoolArg("-foo", false));

    ResetArgs("-nofoo=1");
    BOOST_CHECK(!GetBoolArg("-foo", true));
    BOOST_CHECK(!GetBoolArg("-foo", false));

    ResetArgs("-nofoo=0");
    BOOST_CHECK(GetBoolArg("-foo", true));
    BOOST_CHECK(GetBoolArg("-foo", false));

    ResetArgs("-foo --nofoo"); // --nofoo should win
    BOOST_CHECK(!GetBoolArg("-foo", true));
    BOOST_CHECK(!GetBoolArg("-foo", false));

    ResetArgs("-nofoo -foo"); // foo always wins:
    BOOST_CHECK(GetBoolArg("-foo", true));
    BOOST_CHECK(GetBoolArg("-foo", false));
}

BOOST_AUTO_TEST_CASE(help_requested)
{
    ResetArgs("");
    BOOST_CHECK(!HelpRequested());

    ResetArgs("-?");
    BOOST_CHECK(HelpRequested());

    ResetArgs("-h");
    BOOST_CHECK(HelpRequested());

    ResetArgs("-help");
    BOOST_CHECK(HelpRequested());

    // Regression test: -help-debug must also trigger the "print usage and
    // exit" path in bitcoind.cpp, not just be read afterward to decide which
    // options HelpMessage() includes.
    ResetArgs("-help-debug");
    BOOST_CHECK(HelpRequested());

    ResetArgs("-version");
    BOOST_CHECK(HelpRequested());

    ResetArgs("-foo");
    BOOST_CHECK(!HelpRequested());
}

BOOST_AUTO_TEST_SUITE_END()
