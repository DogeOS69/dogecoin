#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Test the shadow fork startup cut (-shadowforkheight).

A plain regtest node is the source chain. Each shadow fork instance starts
from a copy of its blocks/ and chainstate/ and cuts back to CUT_HEIGHT.

Covers: the cut erases every inherited block above the cut (including a side
branch), restarts keep blocks mined after the cut, mismatched restarts are
refused, source blocks can be stepped in with submitblock, crashes at every
step of the cut recover, the trusted cut passes VerifyDB on restart, and
txindex entries for erased blocks.

With --usesnapshot every instance loads its block index through a
block-index snapshot of the source chain (-shadowforkusesnapshot).
"""

import logging
import os
import shutil
import subprocess

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_message,
    JSONRPCException,
    rpc_auth_pair,
    rpc_port,
    p2p_port,
    start_node,
    stop_node,
)

CUT_HEIGHT = 100
SOURCE_HEIGHT = 110
INSTANCE = 1  # node index used for every instance (one runs at a time)
FAILPOINTS = ["after-pending", "mid-disconnect", "after-flush", "after-sync", "mid-purge", "before-applied", "after-applied"]


class ShadowForkCutTest(BitcoinTestFramework):

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.log = logging.getLogger("ShadowForkCutTest")

    def add_options(self, parser):
        parser.add_option("--usesnapshot", dest="usesnapshot", default=False, action="store_true",
                          help="Load every instance's block index with the block-index snapshot")

    def setup_network(self, split=False):
        self.nodes = [start_node(0, self.options.tmpdir, ["-txindex=1"])]
        self.is_network_split = False

    # ------------------------------------------------------------------ helpers

    def build_source_chain(self):
        node = self.nodes[0]
        addr = node.getnewaddress()
        node.generatetoaddress(CUT_HEIGHT - 2, addr)
        # A wallet output created just below the cut and spent just above it:
        # a trusted cut keeps the spent UTXO state, which undo-replay checks
        # (VerifyDB level 3) would reject without the trusted-cut level cap.
        self.below_cut_txid = node.sendtoaddress(node.getnewaddress(), 1000)
        node.generatetoaddress(2, addr)  # heights CUT_HEIGHT-1, CUT_HEIGHT
        assert_equal(node.getblockcount(), CUT_HEIGHT)
        vout = [o['n'] for o in node.getrawtransaction(self.below_cut_txid, 1)['vout'] if o['value'] == 1000][0]
        raw = node.createrawtransaction([{"txid": self.below_cut_txid, "vout": vout}], {node.getnewaddress(): 999})
        node.sendrawtransaction(node.signrawtransaction(raw)['hex'])
        node.generatetoaddress(SOURCE_HEIGHT - CUT_HEIGHT, addr)
        # A side branch above the cut: 2 blocks forking off at height CUT_HEIGHT+3.
        fork_block = node.getblockhash(CUT_HEIGHT + 3)
        node.invalidateblock(fork_block)
        self.side_branch = node.generatetoaddress(2, node.getnewaddress())  # differs from the invalidated block
        node.reconsiderblock(fork_block)
        assert_equal(node.getblockcount(), SOURCE_HEIGHT)
        assert_equal(len(node.getchaintips()), 2)

        self.hashes = {h: node.getblockhash(h) for h in range(SOURCE_HEIGHT + 1)}
        self.block_hex = {h: node.getblock(self.hashes[h], False) for h in range(CUT_HEIGHT + 1, SOURCE_HEIGHT + 1)}
        self.above_cut_coinbase = node.getblock(self.hashes[CUT_HEIGHT + 5])['tx'][0]
        stop_node(node, 0)
        self.nodes = []  # the source stays stopped; instances are managed here
        self.source_dir = os.path.join(self.options.tmpdir, "node0", "regtest")
        self.snapshot_root = os.path.join(self.options.tmpdir, "snaps")
        if self.options.usesnapshot:
            binary = os.getenv("DOGECOIND", os.path.join(self.options.srcdir, "dogecoind"))
            subprocess.run([binary, "-datadir=" + os.path.join(self.options.tmpdir, "node0"), "-regtest",
                            "-buildshadowforksnapshot", "-shadowforksnapshotroot=" + self.snapshot_root,
                            "-server=0", "-listen=0", "-txindex=1"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=120)

    def make_instance(self, name):
        """Create a shadow fork datadir seeded from the stopped source node."""
        base = os.path.join(self.options.tmpdir, "inst-" + name)
        datadir = os.path.join(base, "node%d" % INSTANCE)
        os.makedirs(os.path.join(datadir, "shadowfork"))
        for sub in ("blocks", "chainstate"):
            shutil.copytree(os.path.join(self.source_dir, sub), os.path.join(datadir, "shadowfork", sub))
        user, password = rpc_auth_pair(INSTANCE)
        with open(os.path.join(datadir, "dogecoin.conf"), "w", encoding="utf8") as f:
            f.write("shadowfork=1\nshadowforkchain=regtest\ntxindex=1\n")
            if self.options.usesnapshot:
                f.write("shadowforkusesnapshot=1\nshadowforksnapshotroot=%s\n" % self.snapshot_root)
            f.write("rpcuser=%s\nrpcpassword=%s\n" % (user, password))
            f.write("port=%d\nrpcport=%d\nlistenonion=0\n" % (p2p_port(INSTANCE), rpc_port(INSTANCE)))
        return base

    def start(self, base, args):
        return start_node(INSTANCE, base, args, stderr=subprocess.DEVNULL)

    def run_until_exit(self, base, args, expect_text=None):
        """Run dogecoind in the foreground; it must exit with an error."""
        datadir = os.path.join(base, "node%d" % INSTANCE)
        binary = os.getenv("DOGECOIND", os.path.join(self.options.srcdir, "dogecoind"))
        proc = subprocess.run([binary, "-datadir=" + datadir, "-server", "-keypool=1"] + args,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              universal_newlines=True, timeout=120)
        assert proc.returncode != 0, "dogecoind unexpectedly exited cleanly"
        if expect_text is not None:
            with open(os.path.join(datadir, "shadowfork", "debug.log"), encoding="utf8", errors="replace") as f:
                logs = proc.stdout + proc.stderr + f.read()
            assert expect_text in logs, "missing %r in:\n%s" % (expect_text, logs[-3000:])

    def assert_cut_state(self, node, tip_height=CUT_HEIGHT):
        """The node is at/above the cut and knows nothing about inherited blocks above it."""
        assert_equal(node.getblockchaininfo()['chain'], 'shadowfork')
        assert_equal(node.getblockhash(CUT_HEIGHT), self.hashes[CUT_HEIGHT])
        assert_equal(node.getblockcount(), tip_height)
        assert_equal(len(node.getchaintips()), 1)
        for erased in (self.hashes[CUT_HEIGHT + 1], self.hashes[SOURCE_HEIGHT], self.side_branch[-1]):
            if tip_height == CUT_HEIGHT or node.getblockhash(CUT_HEIGHT + 1) != erased:
                assert_raises_message(JSONRPCException, "Block not found", node.getblockheader, erased)

    # ------------------------------------------------------------------ tests

    def run_test(self):
        self.build_source_chain()

        self.log.info("Ordinary cut erases inherited blocks; restarts keep mined blocks")
        self.test_ordinary_cut_and_restart()

        self.log.info("Source blocks can be stepped in with submitblock after the cut")
        self.test_step_source_blocks()

        self.log.info("txindex entries for erased blocks")
        self.test_txindex_after_cut()

        self.log.info("Crash at each step of the cut recovers on restart")
        for failpoint in FAILPOINTS:
            self.test_crash_recovery(failpoint, trusted=False)

        self.log.info("Trusted cut: restart passes VerifyDB, crash recovery, mode mismatch")
        self.test_trusted_cut()
        for failpoint in ("after-pending", "after-flush", "after-sync", "mid-purge", "after-applied"):
            self.test_crash_recovery(failpoint, trusted=True)

    def test_ordinary_cut_and_restart(self):
        base = self.make_instance("ordinary")
        node = self.start(base, ["-shadowforkheight=%d" % CUT_HEIGHT])
        self.assert_cut_state(node)
        assert_equal(node.verifychain(4, 6), True)
        mined = node.generatetoaddress(5, node.getnewaddress())
        stop_node(node, INSTANCE)

        # Same height: the cut is not applied again.
        node = self.start(base, ["-shadowforkheight=%d" % CUT_HEIGHT])
        assert_equal(node.getbestblockhash(), mined[-1])
        self.assert_cut_state(node, CUT_HEIGHT + 5)
        stop_node(node, INSTANCE)

        # Height omitted: same.
        node = self.start(base, [])
        assert_equal(node.getbestblockhash(), mined[-1])
        stop_node(node, INSTANCE)

        self.run_until_exit(base, ["-shadowforkheight=%d" % (CUT_HEIGHT - 1)],
                            "was cut at height %d" % CUT_HEIGHT)
        self.run_until_exit(base, ["-shadowforkheight=%d" % CUT_HEIGHT, "-shadowforktruststartupcut=1"],
                            "cut without -shadowforktruststartupcut")

        with open(os.path.join(base, "node%d" % INSTANCE, "shadowfork", "debug.log"), encoding="utf8") as f:
            log = f.read()
        # The cut start finished the cut in memory, without reloading the index.
        assert "finished the cut in memory" in log
        assert "unloaded the block index" not in log
        if self.options.usesnapshot:
            # Cut start (one load) and both restarts.
            assert log.count("LoadBlockIndexDBWithSnapshot: loaded") >= 3
            assert "not using the block-index snapshot" not in log
        else:
            assert "LoadBlockIndexDBWithSnapshot" not in log

    def test_step_source_blocks(self):
        base = self.make_instance("step")
        node = self.start(base, ["-shadowforkheight=%d" % CUT_HEIGHT])
        for h in range(CUT_HEIGHT + 1, CUT_HEIGHT + 4):
            assert_equal(node.submitblock(self.block_hex[h]), None)
        assert_equal(node.getbestblockhash(), self.hashes[CUT_HEIGHT + 3])
        stop_node(node, INSTANCE)
        node = self.start(base, ["-shadowforkheight=%d" % CUT_HEIGHT])
        assert_equal(node.getbestblockhash(), self.hashes[CUT_HEIGHT + 3])
        assert_equal(len(node.getchaintips()), 1)
        stop_node(node, INSTANCE)

    def test_txindex_after_cut(self):
        base = self.make_instance("txindex")
        node = self.start(base, ["-shadowforkheight=%d" % CUT_HEIGHT])
        # The txindex still points at the erased block: the transaction is
        # returned with its (erased) blockhash but without confirmations.
        tx = node.getrawtransaction(self.above_cut_coinbase, 1)
        assert_equal(tx['blockhash'], self.hashes[CUT_HEIGHT + 5])
        assert 'confirmations' not in tx
        assert_raises_message(JSONRPCException, "Block not found", node.getblock, self.hashes[CUT_HEIGHT + 5])
        stop_node(node, INSTANCE)

    def test_crash_recovery(self, failpoint, trusted):
        self.log.info("  failpoint %s (%s)", failpoint, "trusted" if trusted else "ordinary")
        base = self.make_instance(("trusted-" if trusted else "") + failpoint)
        args = ["-shadowforkheight=%d" % CUT_HEIGHT]
        if trusted:
            args.append("-shadowforktruststartupcut=1")
        self.run_until_exit(base, args + ["-shadowforktestfailpoint=" + failpoint, "-shadowforkcutpurgebatch=1"],
                            "Shadow fork test failpoint %s reached" % failpoint)
        node = self.start(base, args)
        self.assert_cut_state(node)
        node.generatetoaddress(2, node.getnewaddress())
        stop_node(node, INSTANCE)
        node = self.start(base, args)
        self.assert_cut_state(node, CUT_HEIGHT + 2)
        stop_node(node, INSTANCE)

    def test_trusted_cut(self):
        base = self.make_instance("trusted")
        args = ["-shadowforkheight=%d" % CUT_HEIGHT, "-shadowforktruststartupcut=1"]
        node = self.start(base, args)
        self.assert_cut_state(node)
        mined = node.generatetoaddress(3, node.getnewaddress())
        stop_node(node, INSTANCE)
        # Default -checklevel=3 would undo-replay blocks below the cut against
        # the trusted (source-tip) UTXO set and fail without the level cap.
        node = self.start(base, args)
        assert_equal(node.getbestblockhash(), mined[-1])
        # Undo-replay down past the cut fails against the trusted UTXO set,
        # which is why startup caps the level.
        assert_equal(node.verifychain(3, 6), False)
        assert_equal(node.verifychain(2, 6), True)
        stop_node(node, INSTANCE)
        with open(os.path.join(base, "node%d" % INSTANCE, "shadowfork", "debug.log"), encoding="utf8") as f:
            assert "Shadow fork trusted cut: limiting -checklevel to 2" in f.read()
        self.run_until_exit(base, ["-shadowforkheight=%d" % CUT_HEIGHT], "cut with -shadowforktruststartupcut")
        # The height may be omitted on restart; the record supplies it.
        node = self.start(base, ["-shadowforktruststartupcut=1"])
        assert_equal(node.getbestblockhash(), mined[-1])
        stop_node(node, INSTANCE)
        # A new trusted cut still needs an explicit positive height.
        fresh = self.make_instance("trusted-noheight")
        self.run_until_exit(fresh, ["-shadowforktruststartupcut=1"], "a new trusted shadow fork cut needs a positive -shadowforkheight")


if __name__ == '__main__':
    ShadowForkCutTest().main()
