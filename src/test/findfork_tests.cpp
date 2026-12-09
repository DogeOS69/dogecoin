// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "chain.h"
#include "validation.h"
#include "test/test_bitcoin.h"

#include <vector>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(findfork_tests, BasicTestingSetup)

// FindForkInGlobalIndex must keep upstream semantics on non-shadow nodes:
// a locator whose first known entry descends from our tip (the peer is
// ahead of us) resolves to our tip, not to an older locator entry.
BOOST_AUTO_TEST_CASE(descendant_locator_returns_tip)
{
    LOCK(cs_main);
    const int nActive = 4;
    const int nTotal = 6; // two blocks past the active tip
    std::vector<uint256> hashes(nTotal);
    std::vector<CBlockIndex> blocks(nTotal);
    for (int i = 0; i < nTotal; i++) {
        hashes[i] = ArithToUint256(arith_uint256(1000 + i));
        blocks[i].nHeight = i;
        blocks[i].pprev = i ? &blocks[i - 1] : NULL;
        blocks[i].phashBlock = &hashes[i];
        blocks[i].BuildSkip();
        BOOST_CHECK(mapBlockIndex.insert(std::make_pair(hashes[i], &blocks[i])).second);
    }

    CChain chain;
    chain.SetTip(&blocks[nActive - 1]);

    // Peer is two blocks ahead: locator starts at a descendant of our tip.
    CBlockLocator ahead;
    ahead.vHave = {hashes[nTotal - 1], hashes[1], hashes[0]};
    BOOST_CHECK(FindForkInGlobalIndex(chain, ahead) == chain.Tip());

    // Locator entry on the active chain is returned as-is.
    CBlockLocator onchain;
    onchain.vHave = {hashes[2], hashes[0]};
    BOOST_CHECK(FindForkInGlobalIndex(chain, onchain) == &blocks[2]);

    // Nothing known: genesis.
    CBlockLocator unknown;
    unknown.vHave = {ArithToUint256(arith_uint256(1))};
    BOOST_CHECK(FindForkInGlobalIndex(chain, unknown) == chain.Genesis());

    for (int i = 0; i < nTotal; i++) {
        mapBlockIndex.erase(hashes[i]);
    }
}

BOOST_AUTO_TEST_SUITE_END()
