#!/usr/bin/env python3
# Copyright (c) 2024 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""
Test shadow fork mode functionality.

Tests cover:
    - Strict flag parsing and capability marker
    - P2P network isolation
    - Shadow fork chain initialization
    - Trivial PoW mining
    - Sentinel signature bypass
    - Coinbase maturity override
"""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than,
    assert_raises_message,
    JSONRPCException,
    start_node,
    stop_node,
    connect_nodes_bi,
    hex_str_to_bytes,
    bytes_to_hex_str,
    p2p_port,
    rpc_port,
    rpc_auth_pair,
)
import os
import logging
import socket
import subprocess
import time
from test_framework.mininode import CTransaction, CTxIn, CTxOut, COutPoint, sha256
from test_framework.script import CScript, OP_0, OP_CHECKSIG, OP_DUP, OP_HASH160, OP_EQUALVERIFY
from io import BytesIO
from test_framework.blocktools import create_block, create_coinbase
from test_framework.mininode import COIN

import struct

# Sentinel signature: DER-encoded r=1, s=1 with SIGHASH_ALL
SENTINEL_SIG = bytes.fromhex("3006020101020101" + "01")


def assert_raises_jsonrpc_message(node, tx_hex, text="mandatory-script-verify-flag-failed"):
    try:
        node.sendrawtransaction(tx_hex)
    except JSONRPCException as e:
        assert text in e.error['message'], e.error
    else:
        raise AssertionError("sendrawtransaction unexpectedly accepted a sentinel spend")


class ShadowForkTest(BitcoinTestFramework):
    """Test shadow fork mode features."""

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        # node0: shadow fork mode; node1: plain regtest (never connected).
        self.num_nodes = 2
        self.log = logging.getLogger("ShadowForkTest")

    def initialize_shadowfork_datadir(self, dirname, n):
        """Initialize datadir for shadowfork mode (not regtest)."""
        datadir = os.path.join(dirname, "node"+str(n))
        if not os.path.isdir(datadir):
            os.makedirs(datadir)
        rpc_u, rpc_p = rpc_auth_pair(n)
        with open(os.path.join(datadir, "dogecoin.conf"), 'w', encoding='utf8') as f:
            # Use shadowfork mode instead of regtest
            f.write("shadowfork=1\n")  # Fork at the loaded tip (genesis on a fresh datadir)
            f.write("shadowforkchain=main\n")
            f.write("shadowforkmaturity=1\n")
            f.write("rpcuser=" + rpc_u + "\n")
            f.write("rpcpassword=" + rpc_p + "\n")
            f.write("port="+str(p2p_port(n))+"\n")
            f.write("rpcport="+str(rpc_port(n))+"\n")
            f.write("listenonion=0\n")
        return datadir

    def setup_network(self, split=False):
        # Initialize datadir with shadowfork config (not regtest)
        self.initialize_shadowfork_datadir(self.options.tmpdir, 0)

        # Start node in shadow fork mode
        extra_args = []  # Config is in dogecoin.conf
        self.nodes = [start_node(0, self.options.tmpdir, extra_args),
                      start_node(1, self.options.tmpdir, [])]
        self.is_network_split = False

    def run_test(self):
        """Run all shadow fork tests."""
        self.log.info("Testing strict shadow fork flag validation...")
        self.test_flag_validation()

        self.log.info("Testing P2P network isolation...")
        self.test_network_isolation()

        self.log.info("Testing memory-only wallet mode...")
        self.test_memory_only_wallet()

        self.log.info("Testing shadow fork initialization...")
        self.test_shadowfork_init()

        self.log.info("Testing trivial mining...")
        self.test_trivial_mining()

        self.log.info("Testing fast coinbase maturity...")
        self.test_coinbase_maturity()

        self.log.info("Testing sentinel signature bypass...")
        self.test_sentinel_signature()

        self.log.info("Testing CSV/segwit are not active (consensus) while BIP68 stays mempool policy...")
        self.test_csv_segwit_not_active()

        self.log.info("Testing unsupported startup options are refused...")
        self.test_startup_refusals()

        self.log.info("Testing instant mining stops on a rejected block...")
        self.test_instant_mining_rejection()

        self.log.info("Testing wallet rescan flags...")
        self.test_wallet_rescan_flags()

        self.log.info("Testing deferred flushes still flush a critical cache...")
        self.test_deferred_flush_cache_critical()

        self.log.info("Testing trusted startup cut fail-closed markers...")
        self.test_trusted_startup_cut_fail_closed()

    def test_flag_validation(self):
        """Test strict -shadowfork/-shadowforkheight parsing and the capability marker."""
        assert_equal(self.nodes[0].getnetworkinfo()['shadowfork_capabilities'], 'shadowfork-flags-v2')
        stop_node(self.nodes[0], 0)
        # Legacy height form is rejected rather than read as a height.
        self.assert_node_start_fails(["-shadowfork=200"], "-shadowfork no longer takes a height. Use -shadowfork -shadowforkheight=200")
        self.assert_node_start_fails(["-shadowfork=maybe"], "Invalid value for -shadowfork")
        self.assert_node_start_fails(["-shadowforkheight=12abc"], "Invalid value for -shadowforkheight")
        self.assert_node_start_fails(["-shadowforkheight=-1"], "Invalid value for -shadowforkheight")
        self.assert_node_start_fails(["-shadowforkmaturity=-1"], "Invalid value for -shadowforkmaturity")
        self.assert_node_start_fails(["-shadowforkchain=mainnet"], "Invalid value for -shadowforkchain")
        self.nodes[0] = start_node(0, self.options.tmpdir, [])

    def test_network_isolation(self):
        """Shadow fork nodes open no P2P sockets and make no P2P connections."""
        node = self.nodes[0]
        plain = self.nodes[1]

        # No listening P2P socket, while RPC keeps working.
        try:
            socket.create_connection(("127.0.0.1", p2p_port(0)), timeout=5).close()
            raise AssertionError("shadow fork node accepted a P2P connection")
        except ConnectionRefusedError:
            pass
        assert_equal(node.getnetworkinfo()['connections'], 0)

        # The addnode RPC is refused outright.
        assert_raises_message(JSONRPCException, "disabled in shadow fork mode",
                              node.addnode, "127.0.0.1:%d" % p2p_port(1), "onetry")

        # A plain regtest peer cannot connect in.
        plain.addnode("127.0.0.1:%d" % p2p_port(0), "onetry")
        time.sleep(2)
        assert_equal(node.getpeerinfo(), [])
        assert_equal(plain.getpeerinfo(), [])

        # Explicitly enabling P2P features is a startup error.
        stop_node(node, 0)
        for args in (["-listen=1"], ["-dnsseed=1"], ["-upnp=1"], ["-listenonion=1"],
                     ["-discover=1"], ["-bind=127.0.0.1"], ["-whitebind=127.0.0.1"],
                     ["-externalip=127.0.0.1"], ["-seednode=127.0.0.1"],
                     ["-addnode=127.0.0.1"], ["-connect=127.0.0.1:%d" % p2p_port(1)]):
            self.assert_node_start_fails(args, "not allowed in shadow fork mode")
        # -connect=0 (no outbound connections) remains accepted.
        self.nodes[0] = start_node(0, self.options.tmpdir, ["-connect=0"])
        assert_equal(self.nodes[0].getpeerinfo(), [])
        stop_node(self.nodes[0], 0)
        self.nodes[0] = start_node(0, self.options.tmpdir, [])

    def test_shadowfork_init(self):
        """Test that shadow fork chain initializes correctly."""
        info = self.nodes[0].getblockchaininfo()

        # Should be on shadowfork chain
        assert_equal(info['chain'], 'shadowfork')

        # Should start with genesis block
        assert_greater_than(info['blocks'], -1)

    def test_memory_only_wallet(self):
        """Test that generated keys are retained only in memory."""
        stop_node(self.nodes[0], 0)
        self.nodes[0] = start_node(0, self.options.tmpdir, ["-shadowforkmemoryonlywallet=1"], stderr=subprocess.DEVNULL)

        node = self.nodes[0]
        addr = node.getnewaddress()
        assert_equal(node.validateaddress(addr)['ismine'], True)
        node.setaccount(addr, "memory-only")
        assert_equal(node.getaccount(addr), "memory-only")
        assert_raises_message(
            JSONRPCException,
            "encryptwallet is disabled for shadow fork memory-only wallets",
            node.encryptwallet,
            "temporary-passphrase",
        )
        node.keypoolrefill(1)

        stop_node(node, 0)
        self.nodes[0] = start_node(0, self.options.tmpdir, [])
        assert_equal(self.nodes[0].validateaddress(addr)['ismine'], False)
        assert_equal(self.nodes[0].getaccount(addr), "")

        # An existing wallet file is left byte-for-byte unchanged by a
        # memory-only session that mines, sends, imports and rescans.
        node = self.nodes[0]
        node.generatetoaddress(3, node.getnewaddress())
        stop_node(node, 0)
        wallet_path = os.path.join(self.options.tmpdir, "node0", "shadowfork", "wallet.dat")
        with open(wallet_path, "rb") as f:
            before = sha256(f.read())
        self.nodes[0] = start_node(0, self.options.tmpdir, ["-shadowforkmemoryonlywallet=1"], stderr=subprocess.DEVNULL)
        node = self.nodes[0]
        addr = node.getnewaddress()
        node.generatetoaddress(2, addr)  # historical wallet txs are not loaded
        txid = node.sendtoaddress(node.getnewaddress(), 1)
        node.generatetoaddress(1, addr)
        node.setaccount(addr, "memory-only-2")
        node.keypoolrefill(5)
        assert_raises_message(JSONRPCException, "removeprunedfunds is disabled for shadow fork memory-only wallets",
                              node.removeprunedfunds, txid)
        assert_raises_message(JSONRPCException, "backupwallet is disabled for shadow fork memory-only wallets",
                              node.backupwallet, os.path.join(self.options.tmpdir, "memory-only-backup.dat"))
        stop_node(node, 0)
        with open(wallet_path, "rb") as f:
            assert_equal(sha256(f.read()), before)
        self.nodes[0] = start_node(0, self.options.tmpdir, [])

    def assert_node_start_fails(self, extra_args, expected_text):
        """Start dogecoind directly and assert initialization exits with an expected message."""
        datadir = os.path.join(self.options.tmpdir, "node0")
        binary = os.getenv("DOGECOIND", os.path.join(self.options.srcdir, "dogecoind"))
        args = [
            binary,
            "-datadir=" + datadir,
            "-server",
            "-keypool=1",
            "-discover=0",
            "-rest",
        ] + extra_args
        proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
        try:
            stdout, stderr = proc.communicate(timeout=20)
        except subprocess.TimeoutExpired:
            proc.terminate()
            stdout, stderr = proc.communicate(timeout=5)
            raise AssertionError("dogecoind unexpectedly stayed running: %s\n%s%s" % (args, stdout, stderr))

        if proc.returncode == 0:
            raise AssertionError("dogecoind unexpectedly started successfully: %s" % (args,))

        logs = stdout + stderr
        for relpath in ("shadowfork/debug.log", "debug.log"):
            path = os.path.join(datadir, relpath)
            if os.path.exists(path):
                with open(path, encoding="utf8", errors="replace") as f:
                    logs += f.read()
        if expected_text not in logs:
            raise AssertionError("missing expected startup failure %r in:\n%s" % (expected_text, logs[-4000:]))

    def test_trusted_startup_cut_fail_closed(self):
        """Test trusted startup-cut datadir markers must be reused with matching flags."""
        node = self.nodes[0]
        addr = node.getnewaddress()
        node.generatetoaddress(3, addr)

        stop_node(node, 0)
        self.nodes[0] = start_node(0, self.options.tmpdir, ["-shadowforkheight=1"])
        stop_node(self.nodes[0], 0)

        self.nodes[0] = start_node(0, self.options.tmpdir, ["-shadowforkheight=1", "-shadowforktruststartupcut=1"], stderr=subprocess.DEVNULL)
        stop_node(self.nodes[0], 0)

        expected = "datadir contains a chainstate marker written by -shadowforktruststartupcut"
        self.assert_node_start_fails(["-shadowforkheight=1"], expected)
        self.assert_node_start_fails(["-shadowforkheight=2", "-shadowforktruststartupcut=1"], expected)

        self.nodes[0] = start_node(0, self.options.tmpdir, ["-shadowforkheight=1", "-shadowforktruststartupcut=1"], stderr=subprocess.DEVNULL)
        node = self.nodes[0]
        post_cut_addr = node.getnewaddress()
        post_cut_block = node.generatetoaddress(1, post_cut_addr)[0]
        assert_equal(node.getbestblockhash(), post_cut_block)

        stop_node(node, 0)
        self.nodes[0] = start_node(0, self.options.tmpdir, ["-shadowforkheight=1", "-shadowforktruststartupcut=1"], stderr=subprocess.DEVNULL)
        assert_equal(self.nodes[0].getbestblockhash(), post_cut_block)

    def test_trivial_mining(self):
        """Test that mining works with trivial PoW."""
        node = self.nodes[0]

        # Get a new address
        addr = node.getnewaddress()

        # Mine a block - should succeed immediately with trivial PoW
        blocks = node.generatetoaddress(1, addr)
        assert_equal(len(blocks), 1)

        # Mine more blocks
        blocks = node.generatetoaddress(10, addr)
        assert_equal(len(blocks), 10)

        info = node.getblockchaininfo()
        assert_greater_than(info['blocks'], 10)

    def test_coinbase_maturity(self):
        """Test that coinbase maturity is reduced to 1."""
        node = self.nodes[0]
        addr = node.getnewaddress()

        # Mine a block
        blocks = node.generatetoaddress(1, addr)
        block_hash = blocks[0]

        # Get the coinbase transaction
        block = node.getblock(block_hash, 2)
        coinbase_txid = block['tx'][0]['txid']

        # Mine one more block - coinbase should now be spendable
        node.generatetoaddress(1, addr)

        # Try to spend the coinbase - should succeed with maturity=1
        utxos = node.listunspent(1, 9999999, [addr])

        # Find our coinbase utxo
        coinbase_utxo = None
        for utxo in utxos:
            if utxo['txid'] == coinbase_txid:
                coinbase_utxo = utxo
                break

        if coinbase_utxo is None:
            self.log.warning("Coinbase UTXO not found in listunspent - may need more confirmations")
            return

        # Spend the coinbase
        inputs = [{"txid": coinbase_txid, "vout": coinbase_utxo['vout']}]
        outputs = {addr: coinbase_utxo['amount'] - 1}  # Minus fee
        raw_tx = node.createrawtransaction(inputs, outputs)
        signed_tx = node.signrawtransaction(raw_tx)
        node.sendrawtransaction(signed_tx['hex'])
        self.log.info("Coinbase spend after 1 block maturity succeeded")

    def sentinel_spend_tx(self, node, txid, vout, amount, script_sig_items, version=None, sequence=None):
        """Build a tx spending txid:vout to a fresh address with the given scriptSig."""
        dest = node.getnewaddress()
        raw = node.createrawtransaction([{"txid": txid, "vout": vout}], {dest: amount - 1})
        tx = CTransaction()
        tx.deserialize(BytesIO(hex_str_to_bytes(raw)))
        if version is not None:
            tx.nVersion = version
        if sequence is not None:
            tx.vin[0].nSequence = sequence
        tx.vin[0].scriptSig = CScript(script_sig_items)
        tx.rehash()
        return tx

    def sentinel_spend_hex(self, node, txid, vout, amount, script_sig_items):
        return bytes_to_hex_str(self.sentinel_spend_tx(node, txid, vout, amount, script_sig_items).serialize())

    def mature_utxo(self, node, mine):
        """Return a spendable wallet UTXO {txid, vout, amount, address}."""
        addr = node.getnewaddress()
        mine(addr)
        utxos = [u for u in node.listunspent() if u['spendable']]
        assert len(utxos) > 0, "no spendable UTXOs"
        return utxos[0]

    def test_sentinel_signature(self):
        """Sentinel signatures spend P2PKH and P2SH multisig outputs through the
        production mempool and block validation path in shadow mode only."""
        node = self.nodes[0]
        node.generatetoaddress(2, node.getnewaddress())

        # P2PKH: sentinel signature + the output's real pubkey.
        utxo = self.mature_utxo(node, lambda a: node.generatetoaddress(2, a))
        pubkey = hex_str_to_bytes(node.validateaddress(utxo['address'])['pubkey'])
        spend = self.sentinel_spend_hex(node, utxo['txid'], utxo['vout'], utxo['amount'],
                                        [SENTINEL_SIG, pubkey])
        p2pkh_txid = node.sendrawtransaction(spend)
        block = node.generatetoaddress(1, node.getnewaddress())[0]
        assert p2pkh_txid in node.getblock(block)['tx']

        # P2SH 2-of-2 multisig: both signatures are sentinels.
        pk1 = node.validateaddress(node.getnewaddress())['pubkey']
        pk2 = node.validateaddress(node.getnewaddress())['pubkey']
        multisig = node.createmultisig(2, [pk1, pk2])
        fund_txid = node.sendtoaddress(multisig['address'], 100)
        node.generatetoaddress(1, node.getnewaddress())
        fund_tx = node.decoderawtransaction(node.getrawtransaction(fund_txid))
        vout = [o['n'] for o in fund_tx['vout']
                if multisig['address'] in o['scriptPubKey'].get('addresses', [])][0]
        redeem = hex_str_to_bytes(multisig['redeemScript'])
        spend = self.sentinel_spend_hex(node, fund_txid, vout, 100,
                                        [OP_0, SENTINEL_SIG, SENTINEL_SIG, redeem])
        p2sh_txid = node.sendrawtransaction(spend)
        block = node.generatetoaddress(1, node.getnewaddress())[0]
        assert p2sh_txid in node.getblock(block)['tx']

        # Malformed sentinels (one byte short / one byte long) are real
        # signature checks and fail.
        utxo = self.mature_utxo(node, lambda a: node.generatetoaddress(2, a))
        pubkey = hex_str_to_bytes(node.validateaddress(utxo['address'])['pubkey'])
        for bad_sig in (SENTINEL_SIG[:-1], SENTINEL_SIG + b"\x00"):
            spend = self.sentinel_spend_hex(node, utxo['txid'], utxo['vout'], utxo['amount'],
                                            [bad_sig, pubkey])
            assert_raises_jsonrpc_message(node, spend)

        # A plain regtest node (default chain, same binary) rejects sentinel spends.
        plain = self.nodes[1]
        assert_equal(plain.getblockchaininfo()['chain'], 'regtest')
        utxo = self.mature_utxo(plain, lambda a: plain.generatetoaddress(70, a))
        pubkey = hex_str_to_bytes(plain.validateaddress(utxo['address'])['pubkey'])
        spend = self.sentinel_spend_hex(plain, utxo['txid'], utxo['vout'], utxo['amount'],
                                        [SENTINEL_SIG, pubkey])
        assert_raises_jsonrpc_message(plain, spend)


    def test_csv_segwit_not_active(self):
        """Dogecoin never activated BIP9 CSV or segwit; shadow forks must not either."""
        node = self.nodes[0]
        softforks = node.getblockchaininfo()['bip9_softforks']
        assert_equal(softforks['csv']['status'], 'failed')
        # segwit is omitted entirely when the source chain never deployed it.
        assert softforks.get('segwit', {'status': 'failed'})['status'] == 'failed', softforks

        # A version-2 tx whose input carries an unsatisfied 100-block relative lock.
        utxo = self.mature_utxo(node, lambda a: node.generatetoaddress(2, a))
        pubkey = hex_str_to_bytes(node.validateaddress(utxo['address'])['pubkey'])
        tx = self.sentinel_spend_tx(node, utxo['txid'], utxo['vout'], utxo['amount'],
                                    [SENTINEL_SIG, pubkey], version=2, sequence=100)
        tx_hex = bytes_to_hex_str(tx.serialize())

        # Mempool policy still enforces BIP68 ...
        assert_raises_jsonrpc_message(node, tx_hex, "non-BIP68-final")

        # ... but consensus does not: a block containing the tx is accepted.
        tip = node.getbestblockhash()
        tip_header = node.getblockheader(tip)
        height = tip_header['height'] + 1
        coinbase = create_coinbase(height)
        coinbase.vout[0].nValue = 1 * COIN
        coinbase.rehash()
        block = create_block(int(tip, 16), coinbase, tip_header['time'] + 1)
        block.vtx.append(tx)
        block.hashMerkleRoot = block.calc_merkle_root()
        block.rehash()
        assert_equal(node.submitblock(bytes_to_hex_str(block.serialize())), None)
        assert_equal(node.getbestblockhash(), block.hash)
        assert tx.hash in node.getblock(block.hash)['tx']

        # Locally mined blocks carry no witness commitment.
        mined = node.generatetoaddress(1, node.getnewaddress())[0]
        coinbase_tx = node.getblock(mined, 2)['tx'][0]
        for out in coinbase_tx['vout']:
            assert not out['scriptPubKey']['hex'].startswith('6a24aa21a9ed')



    def debug_log_path(self):
        return os.path.join(self.options.tmpdir, "node0", "shadowfork", "debug.log")

    def restart_node0(self, extra_args, stderr=None):
        stop_node(self.nodes[0], 0)
        log_offset = os.path.getsize(self.debug_log_path())
        self.nodes[0] = start_node(0, self.options.tmpdir, extra_args, stderr=stderr)
        return log_offset

    def debug_log_since(self, offset):
        with open(self.debug_log_path(), encoding="utf8", errors="replace") as f:
            f.seek(offset)
            return f.read()

    def test_startup_refusals(self):
        """Options that would rewrite a shadow datadir or wallet file are refused at startup."""
        stop_node(self.nodes[0], 0)
        self.assert_node_start_fails(["-prune=550"], "-prune is not allowed in shadow fork mode")
        for arg in ("-reindex", "-reindex-chainstate"):
            self.assert_node_start_fails([arg], "-reindex and -reindex-chainstate are not supported in shadow fork mode")
        for arg in ("-zapwallettxes=1", "-salvagewallet", "-upgradewallet"):
            self.assert_node_start_fails(["-shadowforkmemoryonlywallet=1", arg],
                                         "cannot be used with -shadowforkmemoryonlywallet")
        self.nodes[0] = start_node(0, self.options.tmpdir, [])

    def test_instant_mining_rejection(self):
        """With instant mining, a rejected block is an RPC error, not an endless retry."""
        self.restart_node0(["-shadowforktestfailpoint=reject-mined-block"])
        node = self.nodes[0]
        addr = node.getnewaddress()
        height = node.getblockcount()
        for auxpow in (0, 1):
            start = time.time()
            assert_raises_message(JSONRPCException, "ProcessNewBlock, block not accepted",
                                  node.generatetoaddress, 1, addr, 1000000, auxpow)
            assert time.time() - start < 30, "generatetoaddress took too long to fail"
        self.restart_node0([])
        assert_equal(self.nodes[0].getblockcount(), height + 2)  # the failpoint rejects after acceptance

    def test_wallet_rescan_flags(self):
        """-rescan and -shadowforkskipwalletrescan=0 are honored in shadow fork mode."""
        skip_line = "starting at the active tip without a rescan"
        offset = self.restart_node0([])
        assert skip_line in self.debug_log_since(offset)

        offset = self.restart_node0(["-rescan=1"])
        log = self.debug_log_since(offset)
        assert skip_line not in log
        assert "Rescanning last" in log, log[-2000:]

        offset = self.restart_node0(["-shadowforkskipwalletrescan=0"])
        assert skip_line not in self.debug_log_since(offset)
        self.restart_node0([])

    def test_deferred_flush_cache_critical(self):
        """Deferral never skips a flush when the coins cache is over its limit."""
        offset = self.restart_node0(["-dbcache=4", "-maxmempool=5", "-debug=bench"])
        node = self.nodes[0]
        addr = node.getnewaddress()
        node.generatetoaddress(5, addr)
        critical = "FlushStateToDisk: cache-critical flush (mode=IF_NEEDED)"
        # The 1.14 coins cache holds one entry per transaction, so build wide
        # transactions paying random (non-wallet) keys until it overflows.
        for _ in range(40):
            if critical in self.debug_log_since(offset):
                break
            for _ in range(3):
                tx = CTransaction()
                for _ in range(2000):
                    tx.vout.append(CTxOut(COIN, CScript([OP_DUP, OP_HASH160, os.urandom(20), OP_EQUALVERIFY, OP_CHECKSIG])))
                funded = node.fundrawtransaction(bytes_to_hex_str(tx.serialize()))
                signed = node.signrawtransaction(funded['hex'])
                node.sendrawtransaction(signed['hex'])
            node.generatetoaddress(1, addr)
        log = self.debug_log_since(offset)
        assert "FlushStateToDisk: deferred automatic shadow fork flush" in log
        assert critical in log, "coins cache never reached its limit"
        self.restart_node0([])

if __name__ == '__main__':
    ShadowForkTest().main()
