#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Test that a startup cut finished in memory matches a fresh load.

A fresh -shadowforkheight cut erases the inherited block-index entries above
the cut from disk and from memory, and rebuilds the derived block-index state
(block candidates, unlinked blocks, best header, best invalid block, caches)
in place instead of reloading the whole index. The result must be what a
normal load of the cut datadir gives.

The source chain has, below the cut: a valid side branch, an invalidated side
branch, a headers-only branch and a block whose parent's data is missing
(an unlinked block); above the cut: a side branch, an invalidated side branch
with more work than the one below, and headers with more work than the tip.

Two kinds of instance:
- verify instances start with -shadowforktestverifycut, which compares the
  in-memory state with a reload of the same datadir in the same process
  (every block-index entry, the active chain, block candidates, unlinked
  blocks, best header, best invalid block, block file info, caches);
- behaviour instances start without it, so every RPC check sees the state the
  in-memory finish left: the state right after the cut must equal the state
  after a restart (a normal load), also after submitting the missing parent,
  switching to a retained branch and mining.

Also covers: fast block candidates on and off, the trusted cut, cuts at the
tip and at genesis, an equal-work branch at the cut height, the fallback to a
reload, a crash after the cut is marked applied, and (with --usesnapshot)
loads through the block-index snapshot, including one that falls back to the
upstream loader. Every start runs with -checkblockindex.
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
    bytes_to_hex_str,
    p2p_port,
    rpc_auth_pair,
    rpc_port,
    start_node,
    stop_node,
)

SOURCE_HEIGHT = 140
CUT_HEIGHT = 120
TIE_HEIGHT = 107       # the valid side branch below the cut ends here
INSTANCE = 1
IN_MEMORY = "finished the cut in memory"
RELOAD = "finishing the cut by reloading the block index"
UNLOADED = "Shadow fork cut: unloaded the block index"
VERIFIED = "in-memory cut matches a fresh load"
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


class ShadowForkCutMemoryTest(BitcoinTestFramework):

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.log = logging.getLogger("ShadowForkCutMemoryTest")

    def add_options(self, parser):
        parser.add_option("--usesnapshot", dest="usesnapshot", default=False, action="store_true",
                          help="Load every instance's block index with the block-index snapshot")

    def setup_network(self, split=False):
        self.nodes = [start_node(0, self.options.tmpdir, ["-txindex=1"])]
        self.is_network_split = False

    # ------------------------------------------------------------------ source

    def binary(self):
        return os.getenv("DOGECOIND", os.path.join(self.options.srcdir, "dogecoind"))

    def build_blocks(self, parent_hash, parent_time, parent_height, count):
        blocks = []
        prev = int(parent_hash, 16)
        for i in range(count):
            block = create_block(prev, create_coinbase(parent_height + 1 + i), parent_time + 1 + i)
            block.solve()
            blocks.append(block)
            prev = block.sha256
        return blocks

    def send_headers(self, node, branches):
        """Send each branch's headers (no blocks) in its own headers message."""
        sender = HeaderSender()
        conn = NodeConn('127.0.0.1', p2p_port(0), node, sender)
        sender.connection = conn
        NetworkThread().start()
        sender.wait_for_verack()
        for blocks in branches:
            message = msg_headers()
            message.headers = [CBlockHeader(b) for b in blocks]
            sender.connection.send_message(message)
            assert sender.sync_with_ping()
        conn.disconnect_node()
        time.sleep(1)

    def side_branch(self, node, height, count):
        """count blocks on top of main-chain block height-1 (the main chain stays active)."""
        replaced = node.getblockhash(height)
        node.invalidateblock(replaced)
        branch = node.generatetoaddress(count, node.getnewaddress())
        node.reconsiderblock(replaced)
        return branch

    def build_source(self):
        node = self.nodes[0]
        node.generatetoaddress(SOURCE_HEIGHT, node.getnewaddress())
        main = [node.getblockhash(h) for h in range(SOURCE_HEIGHT + 1)]

        def header(h):
            return node.getblockheader(main[h])

        # Headers first (upstream AcceptBlockHeader asserts on new headers
        # after an invalidateblock/reconsiderblock pair).
        headers_low = self.build_blocks(main[110], header(110)['time'], 110, 3)            # 111..113, below the cut
        unlinked = self.build_blocks(main[112], header(112)['time'] + 10, 112, 2)        # 113..114, below the cut
        headers_high = self.build_blocks(main[130], header(130)['time'] + 20, 130, 2)    # 131..132, above
        headers_best = self.build_blocks(main[SOURCE_HEIGHT], header(SOURCE_HEIGHT)['time'], SOURCE_HEIGHT, 3)  # more work than the tip
        self.send_headers(node, [headers_low, unlinked, headers_high, headers_best])
        # The second unlinked block arrives without the first one's data.
        node.submitblock(bytes_to_hex_str(unlinked[1].serialize()))
        self.unlinked_parent_hex = bytes_to_hex_str(unlinked[0].serialize())
        self.unlinked = [b.hash for b in unlinked]
        assert_equal(node.getblockheader(self.unlinked[1])['height'], 114)

        self.valid_low = self.side_branch(node, 106, 2)          # 106', 107' (TIE_HEIGHT)
        self.invalid_low = self.side_branch(node, 108, 2)        # 108'', 109''
        node.invalidateblock(self.invalid_low[-1])
        self.valid_high = self.side_branch(node, 125, 2)         # 125', 126'
        self.invalid_high = self.side_branch(node, 133, 3)       # 133', 134', 135'
        node.invalidateblock(self.invalid_high[-1])
        assert_equal(node.getbestblockhash(), main[-1])
        info = node.getblockchaininfo()
        assert_equal(info['headers'], SOURCE_HEIGHT + 3)

        # A fully stored branch above the active tip, left invalidated on disk.
        self.above_tip = node.generatetoaddress(4, node.getnewaddress())
        node.invalidateblock(self.above_tip[0])
        assert_equal(node.getbestblockhash(), main[-1])

        self.main = main
        self.mine_address = node.getnewaddress()
        self.all_hashes = (main + self.above_tip + self.valid_low + self.invalid_low + self.valid_high + self.invalid_high +
                           [b.hash for b in headers_low + unlinked + headers_high + headers_best])
        stop_node(node, 0)
        self.nodes = []
        self.source_dir = os.path.join(self.options.tmpdir, "node0", "regtest")
        self.snapshot_root = os.path.join(self.options.tmpdir, "snaps")
        subprocess.run([self.binary(), "-datadir=" + os.path.join(self.options.tmpdir, "node0"), "-regtest",
                        "-buildshadowforksnapshot", "-shadowforksnapshotroot=" + self.snapshot_root,
                        "-server=0", "-listen=0", "-txindex=1"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=120)

    # ---------------------------------------------------------------- instances

    def make_instance(self, name):
        base = os.path.join(self.options.tmpdir, "inst-" + name)
        datadir = os.path.join(base, "node%d" % INSTANCE)
        os.makedirs(os.path.join(datadir, "shadowfork"))
        for sub in ("blocks", "chainstate"):
            shutil.copytree(os.path.join(self.source_dir, sub), os.path.join(datadir, "shadowfork", sub))
        user, password = rpc_auth_pair(INSTANCE)
        with open(os.path.join(datadir, "dogecoin.conf"), "w", encoding="utf8") as f:
            f.write("shadowfork=1\nshadowforkchain=regtest\ntxindex=1\ncheckblockindex=1\n")
            if self.options.usesnapshot:
                f.write("shadowforkusesnapshot=1\nshadowforksnapshotroot=%s\n" % self.snapshot_root)
            f.write("rpcuser=%s\nrpcpassword=%s\n" % (user, password))
            f.write("port=%d\nrpcport=%d\nlistenonion=0\n" % (p2p_port(INSTANCE), rpc_port(INSTANCE)))
        return base

    def log_path(self, base):
        return os.path.join(base, "node%d" % INSTANCE, "shadowfork", "debug.log")

    def start(self, base, args):
        if os.path.exists(self.log_path(base)):
            os.remove(self.log_path(base))
        self.running = start_node(INSTANCE, base, args, stderr=subprocess.DEVNULL)
        return self.running

    def stop(self, node, base):
        self.running = None
        stop_node(node, INSTANCE)
        with open(self.log_path(base), encoding="utf8", errors="replace") as f:
            return f.read()

    def run_until_exit(self, base, args, expect_text):
        datadir = os.path.join(base, "node%d" % INSTANCE)
        if os.path.exists(self.log_path(base)):
            os.remove(self.log_path(base))
        proc = subprocess.run([self.binary(), "-datadir=" + datadir, "-server", "-keypool=1"] + args,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              universal_newlines=True, timeout=120)
        assert proc.returncode != 0, "dogecoind unexpectedly exited cleanly"
        with open(self.log_path(base), encoding="utf8", errors="replace") as f:
            logs = proc.stdout + proc.stderr + f.read()
        assert expect_text in logs, "missing %r in:\n%s" % (expect_text, logs[-3000:])

    def index_state(self, node, extra_hashes=()):
        """Everything the RPCs answer about the block index."""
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

    def assert_log(self, log, in_memory=True):
        if in_memory:
            assert IN_MEMORY in log, log[-3000:]
            assert "by key" in log
            assert UNLOADED not in log and RELOAD not in log
        else:
            assert RELOAD in log, log[-3000:]
            assert UNLOADED in log and IN_MEMORY not in log
            assert "database scan" in log
        if self.options.usesnapshot:
            assert LOADED in log

    # -------------------------------------------------------------------- tests

    def run_test(self):
        self.running = None
        try:
            self.run_cases()
        finally:
            # Don't leave an instance running when a check fails.
            if self.running is not None:
                try:
                    stop_node(self.running, INSTANCE)
                except Exception:
                    pass

    def run_cases(self):
        self.build_source()
        cut = ["-shadowforkheight=%d" % CUT_HEIGHT]

        self.log.info("In-memory cut matches a reload in the same process")
        for name, args in (("fast", cut), ("nofast", cut + ["-shadowforkfastblockindexcandidates=0"]),
                           ("trusted", ["-shadowforkheight=%d" % SOURCE_HEIGHT, "-shadowforktruststartupcut=1"]),
                           ("at-tip", ["-shadowforkheight=%d" % SOURCE_HEIGHT]),
                           ("tip", ["-shadowforkheight=tip"]),
                           ("at-genesis", ["-shadowforkheight=0"]),
                           ("tie-nofast", ["-shadowforkheight=%d" % TIE_HEIGHT, "-shadowforkfastblockindexcandidates=0"])):
            self.test_verify(name, args)

        self.log.info("RPC state right after the in-memory cut equals the state after a restart")
        self.reference = {}
        for name, args in (("fast", cut), ("nofast", cut + ["-shadowforkfastblockindexcandidates=0"]),
                           ("trusted", ["-shadowforkheight=%d" % SOURCE_HEIGHT, "-shadowforktruststartupcut=1"]),
                           ("at-tip", ["-shadowforkheight=%d" % SOURCE_HEIGHT]),
                           ("tip", ["-shadowforkheight=tip"]),
                           ("at-genesis", ["-shadowforkheight=0"])):
            self.reference[name] = self.test_restart_matches(name, args)
        state = self.reference["fast"]
        assert_equal(state['info']['headers'], CUT_HEIGHT)
        statuses = {t['hash']: t['status'] for t in state['tips']}
        assert_equal(statuses[self.main[CUT_HEIGHT]], 'active')
        assert_equal(statuses[self.valid_low[-1]], 'valid-fork')
        assert_equal(statuses[self.invalid_low[-1]], 'invalid')
        assert_equal(statuses[self.unlinked[1]], 'headers-only')
        assert_equal(len(state['tips']), 5)  # active, valid, invalid, headers-only, unlinked
        assert_equal(self.reference["at-tip"]['info']['headers'], SOURCE_HEIGHT)
        assert_equal(self.reference["tip"], self.reference["at-tip"])
        assert_equal(len(self.reference["at-genesis"]['tips']), 1)

        self.test_tip_cut()

        self.log.info("Behaviour after the in-memory cut: unlinked parent, branch switch, mining")
        self.test_behaviour_after_cut()

        self.log.info("Equal-work branch at the cut height")
        self.test_tie()

        self.log.info("Fallback to a reload, and a crash after the cut is applied")
        self.test_fallback_and_crash()

        if self.options.usesnapshot:
            self.log.info("Snapshot load that falls back to the upstream loader; with vs without the snapshot")
            self.test_snapshot_fallback()

    def test_tip_cut(self):
        # With no disconnect needed, mid-disconnect is unreachable. All other
        # durability boundaries must recover using the original numeric record.
        for failpoint in (None, "after-pending", "after-flush", "after-sync",
                          "mid-purge", "before-applied", "after-applied"):
            base = self.make_instance("tip-" + str(failpoint))
            args = ["-shadowforkheight=tip"]
            if failpoint:
                self.run_until_exit(base, args + ["-shadowforktestfailpoint=" + failpoint,
                                                  "-shadowforkcutpurgebatch=1"],
                                    "Shadow fork test failpoint %s reached" % failpoint)
            node = self.start(base, args)
            assert_equal(node.getblockcount(), SOURCE_HEIGHT)
            for h in self.above_tip:
                try:
                    node.getblockheader(h)
                except Exception as e:
                    assert "Block not found" in str(e)
                else:
                    raise AssertionError("inherited block above tip survived")
            mined = node.generatetoaddress(2, self.mine_address)
            self.stop(node, base)
            node = self.start(base, args)
            assert_equal(node.getbestblockhash(), mined[-1])
            node.invalidateblock(mined[0])
            assert_equal(node.getbestblockhash(), self.main[-1])
            node.reconsiderblock(mined[0])
            assert_equal(node.getbestblockhash(), mined[-1])
            self.stop(node, base)
            # A numeric restart matches the saved height, not the mined tip.
            node = self.start(base, ["-shadowforkheight=%d" % SOURCE_HEIGHT])
            assert_equal(node.getbestblockhash(), mined[-1])
            self.stop(node, base)
            self.run_until_exit(base, ["-shadowforkheight=%d" % (SOURCE_HEIGHT + 2)],
                                "was cut at height %d" % SOURCE_HEIGHT)

    def test_verify(self, name, args):
        base = self.make_instance("verify-" + name)
        node = self.start(base, args + ["-shadowforktestverifycut=1"])
        node.getblockcount()
        log = self.stop(node, base)
        self.assert_log(log)
        assert VERIFIED in log, log[-3000:]

    def test_restart_matches(self, name, args, extra_hashes=()):
        base = self.make_instance("restart-" + name)
        node = self.start(base, args)
        tip = node.waitfornewblock(1)
        assert_equal(tip['hash'], node.getbestblockhash())
        state = self.index_state(node, extra_hashes)
        self.assert_log(self.stop(node, base))
        node = self.start(base, args)
        assert_equal(self.index_state(node, extra_hashes), state)
        log = self.stop(node, base)
        assert IN_MEMORY not in log and "applied; erased" not in log
        return state

    def behaviour_states(self, base, args):
        """Run the same operations on a cut instance; return the state after each."""
        node = self.start(base, args)
        node.setmocktime(self.mocktime)
        states = [self.index_state(node)]
        # The missing parent arrives: both unlinked blocks connect to the tree.
        node.submitblock(self.unlinked_parent_hex)
        tips = {t['hash']: t['status'] for t in node.getchaintips()}
        assert_equal(tips[self.unlinked[1]], 'valid-headers')
        states.append(self.index_state(node))
        # Invalidate the main chain below every branch but the valid one: the
        # retained branch becomes the active chain.
        node.invalidateblock(self.main[106])
        assert_equal(node.getbestblockhash(), self.valid_low[-1])
        mined = node.generatetoaddress(2, self.mine_address)
        states.append(self.index_state(node, mined))
        # And back to the main chain.
        node.reconsiderblock(self.main[106])
        assert_equal(node.getbestblockhash(), self.main[CUT_HEIGHT])
        mined += node.generatetoaddress(1, self.mine_address)
        states.append(self.index_state(node, mined))
        log = self.stop(node, base)
        node = self.start(base, args)
        states.append(self.index_state(node, mined))
        self.stop(node, base)
        return states, log

    def test_behaviour_after_cut(self):
        # invalidateblock leaves the best header alone, so after it a live
        # node and a restarted one differ on any path. Compare the in-memory
        # cut with the reload path instead, doing the same things to both
        # (same mock time and address, so the mined blocks are the same).
        self.mocktime = int(time.time()) + 3600
        for fast in (1, 0):
            args = ["-shadowforkheight=%d" % CUT_HEIGHT, "-shadowforkfastblockindexcandidates=%d" % fast]
            in_memory, log = self.behaviour_states(self.make_instance("behaviour-%d" % fast), args)
            self.assert_log(log)
            reloaded, log = self.behaviour_states(self.make_instance("behaviour-reload-%d" % fast),
                                                  args + ["-shadowforktestfailpoint=cut-memory-decline"])
            self.assert_log(log, in_memory=False)
            assert_equal(len(in_memory), len(reloaded))
            for step, (a, b) in enumerate(zip(in_memory, reloaded)):
                assert_equal((step, a), (step, b))

    def test_tie(self):
        # A retained branch with the same work as the cut target. Without fast
        # candidates it is a candidate and the cut finishes in memory; with
        # them the cut falls back to a reload. Which tip wins is decided by
        # allocation order, as on any load.
        tips = {self.main[TIE_HEIGHT], self.valid_low[-1]}
        for fast in (0, 1):
            args = ["-shadowforkheight=%d" % TIE_HEIGHT, "-shadowforkfastblockindexcandidates=%d" % fast]
            base = self.make_instance("tie-%d" % fast)
            node = self.start(base, args)
            assert node.getbestblockhash() in tips
            assert_equal(node.getblockcount(), TIE_HEIGHT)
            log = self.stop(node, base)
            self.assert_log(log, in_memory=not fast)
            if fast:
                assert "at least the tip's work" in log
            node = self.start(base, args)
            assert node.getbestblockhash() in tips
            self.stop(node, base)

    def test_fallback_and_crash(self):
        args = ["-shadowforkheight=%d" % CUT_HEIGHT]
        base = self.make_instance("decline")
        node = self.start(base, args + ["-shadowforktestfailpoint=cut-memory-decline"])
        assert_equal(self.index_state(node), self.reference["fast"])
        log = self.stop(node, base)
        self.assert_log(log, in_memory=False)
        assert "test failpoint cut-memory-decline" in log

        for trusted in (False, True):
            crash_args = (["-shadowforkheight=%d" % SOURCE_HEIGHT, "-shadowforktruststartupcut=1"]
                          if trusted else args)
            base = self.make_instance("after-applied" + ("-trusted" if trusted else ""))
            self.run_until_exit(base, crash_args + ["-shadowforktestfailpoint=after-applied"],
                                "Shadow fork test failpoint after-applied reached")
            node = self.start(base, crash_args)
            assert_equal(self.index_state(node), self.reference["trusted" if trusted else "fast"])
            log = self.stop(node, base)
            assert IN_MEMORY not in log and "applied; erased" not in log

    def test_snapshot_fallback(self):
        args = ["-shadowforkheight=%d" % CUT_HEIGHT]
        # The snapshot load gives up (too many entries off the snapshot
        # chain); the upstream loader's index still finishes in memory.
        base = self.make_instance("snapshot-fallback")
        node = self.start(base, args + ["-shadowforksnapshotmaxextras=2", "-shadowforktestverifycut=1"])
        node.getblockcount()
        log = self.stop(node, base)
        assert NOT_USED in log and IN_MEMORY in log and VERIFIED in log, log[-3000:]
        base = self.make_instance("snapshot-fallback-rpc")
        node = self.start(base, args + ["-shadowforksnapshotmaxextras=2"])
        assert_equal(self.index_state(node), self.reference["fast"])
        log = self.stop(node, base)
        assert NOT_USED in log and IN_MEMORY in log
        # No snapshot at all.
        base = self.make_instance("no-snapshot")
        node = self.start(base, args + ["-shadowforkusesnapshot=0"])
        assert_equal(self.index_state(node), self.reference["fast"])
        log = self.stop(node, base)
        assert LOADED not in log and IN_MEMORY in log


if __name__ == '__main__':
    ShadowForkCutMemoryTest().main()
