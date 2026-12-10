#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Test the shadow fork block-index snapshot (-shadowforkusesnapshot).

A plain regtest node is the source chain: a main chain, a side branch and a
header-only branch (headers sent over P2P without their blocks). Its snapshot
is built with -buildshadowforksnapshot. Every shadow fork instance starts from
a copy of the source's blocks/ and chainstate/.

The snapshot is only an ordering hint, so every load is compared with a load
of the same datadir without it: same tip, chain tips and block headers
(chain work, status, links). Covers loads with and without a startup cut,
restarts after mining and invalidateblock, stale, newer, foreign, damaged and
missing snapshots, the extras budget fallback, a scan abort, and RPCs that
walk the inherited history (getblockhash, getblockheader, getchaintips,
gettxout, rescan). Every start runs with -checkblockindex.
"""

import logging
import os
import shutil
import subprocess
import time

from test_framework.blocktools import create_block, create_coinbase
from test_framework.mininode import (
    CBlockHeader,
    msg_headers,
    msg_ping,
    mininode_lock,
    NetworkThread,
    NodeConn,
    NodeConnCB,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    initialize_datadir,
    p2p_port,
    rpc_auth_pair,
    rpc_port,
    start_node,
    stop_node,
)

SOURCE_HEIGHT = 160
EARLY_HEIGHT = 140     # height of the early source copy (stale snapshot cases)
CUT_HEIGHT = 120
SIDE_FORK = 150        # side branch of 2 blocks on top of this height
HEADERS_FORK = 155     # 3 header-only blocks on top of this height (less work than the tip)
INSTANCE = 1
LOADED = "LoadBlockIndexDBWithSnapshot: loaded"
NOT_USED = "not using the block-index snapshot"


class HeaderSender(NodeConnCB):
    def __init__(self):
        NodeConnCB.__init__(self)
        self.connection = None
        self.ping_counter = 1
        self.last_pong_nonce = 0

    def on_pong(self, conn, message):
        self.last_pong_nonce = message.nonce

    def sync_with_ping(self, timeout=30):
        self.connection.send_message(msg_ping(nonce=self.ping_counter))
        deadline = time.time() + timeout
        while time.time() < deadline:
            with mininode_lock:
                if self.last_pong_nonce == self.ping_counter:
                    self.ping_counter += 1
                    return True
            time.sleep(0.05)
        return False


class ShadowForkSnapshotTest(BitcoinTestFramework):

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.log = logging.getLogger("ShadowForkSnapshotTest")

    def setup_network(self, split=False):
        self.nodes = [start_node(0, self.options.tmpdir, ["-txindex=1"])]
        self.is_network_split = False

    # ------------------------------------------------------------------ helpers

    def binary(self):
        return os.getenv("DOGECOIND", os.path.join(self.options.srcdir, "dogecoind"))

    def build_snapshot(self, datadir, root):
        proc = subprocess.run([self.binary(), "-datadir=" + datadir, "-regtest", "-buildshadowforksnapshot",
                               "-shadowforksnapshotroot=" + root, "-server=0", "-listen=0", "-txindex=1"],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=120)
        assert_equal(proc.returncode, 0)
        assert os.path.isfile(os.path.join(root, "regtest", "blockindex.dat"))

    def send_headers_only(self, node, parent_hash, count):
        """Send headers (no blocks) for count blocks on top of parent_hash."""
        sender = HeaderSender()
        conn = NodeConn('127.0.0.1', p2p_port(0), node, sender)
        sender.connection = conn
        NetworkThread().start()
        sender.wait_for_verack()
        parent = node.getblockheader(parent_hash)
        prev, ntime, height = int(parent_hash, 16), parent['time'], parent['height']
        message = msg_headers()
        hashes = []
        for i in range(count):
            block = create_block(prev, create_coinbase(height + 1 + i), ntime + 1 + i)
            block.solve()
            message.headers.append(CBlockHeader(block))
            hashes.append(block.hash)
            prev = block.sha256
        sender.connection.send_message(message)
        assert sender.sync_with_ping()
        conn.disconnect_node()
        time.sleep(1)
        return hashes

    def build_source(self):
        node = self.nodes[0]
        addr = node.getnewaddress()
        node.generatetoaddress(EARLY_HEIGHT - 1, addr)
        # A wallet payment the rescan test finds again.
        self.rescan_addr = node.getnewaddress()
        self.rescan_txid = node.sendtoaddress(self.rescan_addr, 123)
        node.generatetoaddress(1, addr)
        assert_equal(node.getblockcount(), EARLY_HEIGHT)
        # An unspent coinbase output deep in the inherited chain.
        self.low_coinbase = node.getblock(node.getblockhash(5))['tx'][0]
        assert node.gettxout(self.low_coinbase, 0) is not None
        stop_node(node, 0)
        self.early_node_dir = os.path.join(self.options.tmpdir, "early")
        shutil.copytree(os.path.join(self.options.tmpdir, "node0"), self.early_node_dir)
        self.early_dir = os.path.join(self.early_node_dir, "regtest")
        self.nodes[0] = start_node(0, self.options.tmpdir, ["-txindex=1"])
        node = self.nodes[0]

        node.generatetoaddress(SOURCE_HEIGHT - EARLY_HEIGHT, addr)
        # A header-only branch. (Sent first: upstream AcceptBlockHeader asserts
        # on new headers after an invalidateblock/reconsiderblock pair.)
        self.headers_only = self.send_headers_only(node, node.getblockhash(HEADERS_FORK), 3)
        # A side branch: 2 blocks on top of SIDE_FORK (the replaced block is reconsidered).
        replaced = node.getblockhash(SIDE_FORK + 1)
        node.invalidateblock(replaced)
        self.side_branch = node.generatetoaddress(2, node.getnewaddress())
        node.reconsiderblock(replaced)
        assert_equal(node.getblockcount(), SOURCE_HEIGHT)
        statuses = sorted(t['status'] for t in node.getchaintips())
        assert_equal(statuses, ['active', 'headers-only', 'valid-fork'])

        self.main_hashes = [node.getblockhash(h) for h in range(SOURCE_HEIGHT + 1)]
        self.all_hashes = self.main_hashes + self.side_branch + self.headers_only
        stop_node(node, 0)
        self.nodes = []

    def source_dir(self):
        return os.path.join(self.options.tmpdir, "node0", "regtest")

    def make_instance(self, name, source=None):
        base = os.path.join(self.options.tmpdir, "inst-" + name)
        datadir = os.path.join(base, "node%d" % INSTANCE)
        os.makedirs(os.path.join(datadir, "shadowfork"))
        for sub in ("blocks", "chainstate"):
            shutil.copytree(os.path.join(source or self.source_dir(), sub), os.path.join(datadir, "shadowfork", sub))
        user, password = rpc_auth_pair(INSTANCE)
        with open(os.path.join(datadir, "dogecoin.conf"), "w", encoding="utf8") as f:
            f.write("shadowfork=1\nshadowforkchain=regtest\ntxindex=1\ncheckblockindex=1\n")
            f.write("rpcuser=%s\nrpcpassword=%s\n" % (user, password))
            f.write("port=%d\nrpcport=%d\nlistenonion=0\n" % (p2p_port(INSTANCE), rpc_port(INSTANCE)))
        return base

    def log_path(self, base):
        return os.path.join(base, "node%d" % INSTANCE, "shadowfork", "debug.log")

    def start(self, base, args, snapshot_root=None):
        """Start an instance; with snapshot_root it uses that snapshot root.
        Returns the node and the debug.log text written by this start."""
        if os.path.exists(self.log_path(base)):
            os.remove(self.log_path(base))
        if snapshot_root is not None:
            args = args + ["-shadowforkusesnapshot=1", "-shadowforksnapshotroot=" + snapshot_root]
        return start_node(INSTANCE, base, args, stderr=subprocess.DEVNULL)

    def stop(self, node, base):
        stop_node(node, INSTANCE)
        with open(self.log_path(base), encoding="utf8", errors="replace") as f:
            return f.read()

    def index_state(self, node, extra_hashes=()):
        """Everything the block index answers for the known blocks."""
        info = node.getblockchaininfo()
        state = {
            'best': node.getbestblockhash(),
            'info': {k: info[k] for k in ('blocks', 'headers', 'bestblockhash', 'chainwork')},
            'tips': sorted(node.getchaintips(), key=lambda t: t['hash']),
            'utxo': node.gettxoutsetinfo(),
            'headers': {},
        }
        for h in list(self.all_hashes) + list(extra_hashes):
            try:
                state['headers'][h] = node.getblockheader(h)
            except Exception as e:
                state['headers'][h] = str(e)
        return state

    def load_both(self, base, args, snapshot_root, expect_loaded=True, expect_text=None, extra_hashes=()):
        """Start without and with the snapshot; the index must be the same."""
        node = self.start(base, args)
        reference = self.index_state(node, extra_hashes)
        self.stop(node, base)
        node = self.start(base, args, snapshot_root)
        state = self.index_state(node, extra_hashes)
        log = self.stop(node, base)
        assert_equal(state, reference)
        if expect_loaded:
            assert LOADED in log, log[-3000:]
            assert NOT_USED not in log
        else:
            assert LOADED not in log
            assert NOT_USED in log, log[-3000:]
        if expect_text is not None:
            assert expect_text in log, "missing %r" % expect_text
        return reference

    # ------------------------------------------------------------------ tests

    def run_test(self):
        self.build_source()
        self.snaps = os.path.join(self.options.tmpdir, "snaps")
        self.build_snapshot(os.path.join(self.options.tmpdir, "node0"), self.snaps)
        self.early_snaps = os.path.join(self.options.tmpdir, "snaps-early")
        self.build_snapshot(self.early_node_dir, self.early_snaps)

        for fast in (1, 0):
            self.log.info("Snapshot load matches the plain load (fast candidates %d)", fast)
            self.test_no_cut(fast)

        self.log.info("RPCs that walk the inherited history")
        self.test_history_rpcs()

        self.log.info("Mining and invalidateblock, then restart")
        self.test_mine_invalidate_restart()

        self.log.info("Invalidating an inherited block, then restart")
        self.test_invalidate_inherited()

        self.log.info("Startup cut with the snapshot")
        self.test_cut()

        self.log.info("Stale, newer, foreign, damaged and missing snapshots")
        self.test_snapshot_mismatches()

        self.log.info("Fallbacks: extras budget and scan abort")
        self.test_fallbacks()

    def test_no_cut(self, fast):
        base = self.make_instance("nocut-%d" % fast)
        state = self.load_both(base, ["-shadowforkfastblockindexcandidates=%d" % fast], self.snaps)
        assert_equal(state['best'], self.main_hashes[-1])
        assert_equal(sorted(t['status'] for t in state['tips']), ['active', 'headers-only', 'valid-fork'])
        # Restart with the snapshot again.
        node = self.start(base, [], self.snaps)
        assert_equal(self.index_state(node), state)
        assert LOADED in self.stop(node, base)

    def test_history_rpcs(self):
        base = self.make_instance("history")
        node = self.start(base, ["-shadowforkskipwalletrescan=0"], self.snaps)
        assert_equal(node.getblockhash(0), self.main_hashes[0])
        assert_equal(node.getblockhash(1), self.main_hashes[1])
        assert_equal(node.getblockheader(self.main_hashes[1])['previousblockhash'], self.main_hashes[0])
        assert_equal(node.getblockheader(self.main_hashes[2])['nextblockhash'], self.main_hashes[3])
        assert_equal(node.getblock(self.main_hashes[3])['previousblockhash'], self.main_hashes[2])
        assert_equal(len(node.getchaintips()), 3)
        assert node.gettxout(self.low_coinbase, 0) is not None
        # rescan finds a payment deep in the inherited chain.
        node.importaddress(self.rescan_addr, "", False)
        result = node.rescan()
        assert result['after']['txcount'] > result['before']['txcount']
        txids = [t['txid'] for t in node.listtransactions("*", 1000, 0, True)]
        assert self.rescan_txid in txids
        result = node.rescan(EARLY_HEIGHT - 5)
        assert_equal(result['blocks_scanned'], SOURCE_HEIGHT - (EARLY_HEIGHT - 5))
        log = self.stop(node, base)
        assert LOADED in log

    def test_mine_invalidate_restart(self):
        base = self.make_instance("mine")
        node = self.start(base, [], self.snaps)
        mined = node.generatetoaddress(5, node.getnewaddress())
        node.invalidateblock(mined[2])
        replacement = node.generatetoaddress(3, node.getnewaddress())
        assert_equal(node.getbestblockhash(), replacement[-1])
        self.stop(node, base)
        state = self.load_both(base, [], self.snaps, extra_hashes=mined + replacement)
        assert_equal(state['best'], replacement[-1])
        assert_equal(state['headers'][mined[-1]]['confirmations'], -1)
        assert 'invalid' in [t['status'] for t in state['tips']]
        # And the snapshot load is still used after a reconsiderblock.
        node = self.start(base, [], self.snaps)
        node.reconsiderblock(mined[2])
        node.generatetoaddress(1, node.getnewaddress())
        self.stop(node, base)
        self.load_both(base, [], self.snaps, extra_hashes=mined + replacement)

    def test_invalidate_inherited(self):
        base = self.make_instance("invalidate-inherited")
        node = self.start(base, [], self.snaps)
        node.invalidateblock(self.main_hashes[SIDE_FORK])
        assert_equal(node.getblockcount(), SIDE_FORK - 1)
        mined = node.generatetoaddress(3, node.getnewaddress())
        self.stop(node, base)
        state = self.load_both(base, [], self.snaps, extra_hashes=mined)
        assert_equal(state['best'], mined[-1])
        assert_equal(state['headers'][self.main_hashes[-1]]['confirmations'], -1)
        # Undo it: the inherited chain has more work again.
        node = self.start(base, [], self.snaps)
        node.reconsiderblock(self.main_hashes[SIDE_FORK])
        assert_equal(node.getbestblockhash(), self.main_hashes[-1])
        self.stop(node, base)
        state = self.load_both(base, [], self.snaps, extra_hashes=mined)
        assert_equal(state['best'], self.main_hashes[-1])

    def test_cut(self):
        base = self.make_instance("cut")
        args = ["-shadowforkheight=%d" % CUT_HEIGHT]
        node = self.start(base, args, self.snaps)
        assert_equal(node.getblockcount(), CUT_HEIGHT)
        assert_equal(len(node.getchaintips()), 1)
        assert_equal(node.getblockheader(self.main_hashes[CUT_HEIGHT])['height'], CUT_HEIGHT)
        mined = node.generatetoaddress(4, node.getnewaddress())
        log = self.stop(node, base)
        # One load: the cut is finished in memory.
        assert_equal(log.count(LOADED), 1)
        assert "applied; erased" in log
        assert "finished the cut in memory" in log
        state = self.load_both(base, args, self.snaps, extra_hashes=mined)
        assert_equal(state['best'], mined[-1])
        assert_equal(len(state['tips']), 1)
        # A cut instance made without the snapshot ends up the same.
        plain = self.make_instance("cut-plain")
        node = self.start(plain, args)
        node.generatetoaddress(4, node.getnewaddress())
        reference = self.index_state(node)
        self.stop(node, plain)
        node = self.start(plain, args, self.snaps)
        assert_equal(self.index_state(node), reference)
        assert LOADED in self.stop(node, plain)

    def test_snapshot_mismatches(self):
        # Stale snapshot: the datadir has 20 more blocks and both branches.
        self.load_both(self.make_instance("stale"), [], self.early_snaps)
        # Newer snapshot than the datadir.
        state = self.load_both(self.make_instance("newer", source=self.early_dir), [], self.snaps)
        assert_equal(state['info']['blocks'], EARLY_HEIGHT)

        # A snapshot of another regtest chain (same genesis).
        other = os.path.join(self.options.tmpdir, "other")
        initialize_datadir(other, 2)
        node = start_node(2, other, ["-txindex=1"])
        node.generate(30)
        stop_node(node, 2)
        other_snaps = os.path.join(self.options.tmpdir, "snaps-other")
        self.build_snapshot(os.path.join(other, "node2"), other_snaps)
        self.load_both(self.make_instance("foreign"), [], other_snaps)

        # Damaged and old-format snapshots are refused.
        damaged = os.path.join(self.options.tmpdir, "snaps-damaged")
        os.makedirs(os.path.join(damaged, "regtest"))
        with open(os.path.join(self.snaps, "regtest", "blockindex.dat"), "rb") as f:
            data = f.read()
        with open(os.path.join(damaged, "regtest", "blockindex.dat"), "wb") as f:
            f.write(data[:-40])
        base = self.make_instance("damaged")
        self.load_both(base, [], damaged, expect_loaded=False)
        with open(os.path.join(damaged, "regtest", "blockindex.dat"), "wb") as f:
            f.write(data[:8] + bytes([2, 0, 0, 0]) + data[12:])
        self.load_both(base, [], damaged, expect_loaded=False, expect_text="-buildshadowforksnapshot")
        # Missing snapshot.
        self.load_both(base, [], os.path.join(self.options.tmpdir, "snaps-none"), expect_loaded=False)

    def test_fallbacks(self):
        base = self.make_instance("fallback")
        self.load_both(base, ["-shadowforksnapshotmaxextras=2"], self.snaps, expect_loaded=False,
                       expect_text="too many blocks/index entries")
        self.load_both(base, ["-shadowforktestfailpoint=snapshot-scan-abort"], self.snaps, expect_loaded=False,
                       expect_text="snapshot-scan-abort")
        # A cut whose loads fall back still completes.
        cut = self.make_instance("fallback-cut")
        node = self.start(cut, ["-shadowforkheight=%d" % CUT_HEIGHT, "-shadowforksnapshotmaxextras=2"], self.snaps)
        assert_equal(node.getblockcount(), CUT_HEIGHT)
        log = self.stop(node, cut)
        assert NOT_USED in log
        # The upstream loader's index is finished in memory too.
        assert "finished the cut in memory" in log
        # After the cut there are no extras left, so the snapshot loads.
        node = self.start(cut, ["-shadowforksnapshotmaxextras=2"], self.snaps)
        assert_equal(node.getblockcount(), CUT_HEIGHT)
        assert LOADED in self.stop(node, cut)


if __name__ == '__main__':
    ShadowForkSnapshotTest().main()
