#!/usr/bin/env python3
# Copyright (c) 2025 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""
Standalone integration tests for shadow fork mode.

Tests cover sentinel signature spending for P2PKH, P2SH-P2PKH, bare multisig
and P2SH multisig, plus rejection of missing-input and double-spend blocks.
No external source node or helper binary is needed.

With a binary built using --enable-shadowfork, run directly:

    qa/rpc-tests/shadowfork_integration.py --srcdir=src

Or select the opt-in extended test through the runner:

    qa/pull-tester/rpc-tests.py shadowfork_integration
"""

import os
import logging

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    start_node,
    hex_str_to_bytes,
    p2p_port,
    rpc_port,
    rpc_auth_pair,
)
from test_framework.mininode import (
    CTransaction,
    CTxIn,
    CTxOut,
    COutPoint,
    ToHex,
    COIN,
)
from test_framework.script import (
    CScript,
    OP_TRUE,
)
from test_framework.blocktools import create_block, create_coinbase
from test_framework.shadowfork_util import (
    create_p2pkh_script_pubkey,
    create_p2pkh_scriptsig,
    create_p2sh_script_pubkey,
    create_multisig_script_pubkey,
    create_funding_tx,
    build_sentinel_spend_tx,
)


class ShadowForkIntegrationTest(BitcoinTestFramework):
    """Standalone integration tests for shadow fork mode."""

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.log = logging.getLogger("ShadowForkIntegrationTest")

    def initialize_shadowfork_datadir(self, dirname, n):
        """Initialize datadir for shadowfork mode."""
        datadir = os.path.join(dirname, "node"+str(n))
        if not os.path.isdir(datadir):
            os.makedirs(datadir)
        rpc_u, rpc_p = rpc_auth_pair(n)
        with open(os.path.join(datadir, "dogecoin.conf"), 'w', encoding='utf8') as f:
            f.write("shadowfork=1\n")  # Fork at the loaded tip (genesis on a fresh datadir)
            f.write("shadowforkchain=test\n")  # Use testnet consensus parameters
            f.write("shadowforkmaturity=1\n")
            f.write("rpcuser=" + rpc_u + "\n")
            f.write("rpcpassword=" + rpc_p + "\n")
            f.write("port="+str(p2p_port(n))+"\n")
            f.write("rpcport="+str(rpc_port(n))+"\n")
            f.write("listenonion=0\n")
        return datadir

    def setup_network(self, split=False):
        # Initialize datadir with shadowfork config
        self.initialize_shadowfork_datadir(self.options.tmpdir, 0)

        # Start node in shadow fork mode
        self.nodes = [start_node(0, self.options.tmpdir, [])]
        self.is_network_split = False

        # Preflight check
        info = self.nodes[0].getblockchaininfo()
        if info['chain'] != 'shadowfork':
            raise AssertionError("Node not in shadow fork mode - check configuration")
        self.log.info(f"Shadow fork node started at height {info['blocks']}")

    def _run_test(self, name, test_func):
        """Run a single test with banner logging."""
        self.log.info("=" * 60)
        self.log.info(name)
        self.log.info("=" * 60)
        test_func()

    def run_test(self):
        """Run all integration tests."""
        # Standalone tests (always run) - can mine local blocks freely
        self._run_test("Test 2: P2PKH Sentinel Spend", self.test_p2pkh_sentinel_spend)
        self._run_test("Test 3: P2SH-P2PKH Sentinel Spend", self.test_p2sh_sentinel_spend)
        self._run_test("Test 4: Bare Multisig Sentinel Spend", self.test_bare_multisig_spend)
        self._run_test("Test 5: P2SH Multisig Sentinel Spend", self.test_p2sh_multisig_spend)

        self._run_test("Test 6: Invalid Block - Missing UTXO", self.test_invalid_block_missing_utxo)
        self._run_test("Test 7: Invalid Block - Double Spend", self.test_invalid_block_double_spend)

        self.log.info("=" * 60)
        self.log.info("All tests passed!")
        self.log.info("=" * 60)

    def _get_output_script(self, node, addr):
        """Get scriptPubKey bytes for an address."""
        return bytes.fromhex(node.validateaddress(addr)['scriptPubKey'])

    def _broadcast_and_confirm(self, node, tx, addr, label):
        """Broadcast a transaction, mine a block, and verify confirmation."""
        spend_txid = node.sendrawtransaction(ToHex(tx))
        self.log.info(f"Sentinel spend tx: {spend_txid}")
        node.generatetoaddress(1, addr)
        assert_equal(node.gettransaction(spend_txid)['confirmations'], 1)
        self.log.info(f"{label} sentinel spend: SUCCESS")
        return spend_txid

    # =========================================================================
    # Test 2: P2PKH Sentinel Spend
    # =========================================================================
    def test_p2pkh_sentinel_spend(self):
        """Test spending a P2PKH output with sentinel signature."""
        node = self.nodes[0]
        addr = node.getnewaddress()
        node.generatetoaddress(2, addr)

        pubkey = hex_str_to_bytes(node.validateaddress(addr)['pubkey'])
        script_pubkey = create_p2pkh_script_pubkey(pubkey)

        amount = 10 * COIN
        txid, vout, _ = create_funding_tx(node, script_pubkey, amount)
        self.log.info(f"Funded P2PKH output: {txid}:{vout}")
        node.generatetoaddress(1, addr)

        tx = build_sentinel_spend_tx(
            utxo_txid=txid,
            utxo_vout=vout,
            utxo_amount=amount,
            script_type='p2pkh',
            pubkey=pubkey,
            output_script=self._get_output_script(node, node.getnewaddress()),
        )

        self._broadcast_and_confirm(node, tx, addr, "P2PKH")

    # =========================================================================
    # Test 3: P2SH-P2PKH Sentinel Spend
    # =========================================================================
    def test_p2sh_sentinel_spend(self):
        """Test spending a P2SH-wrapped P2PKH output with sentinel signature."""
        node = self.nodes[0]
        addr = node.getnewaddress()
        node.generatetoaddress(2, addr)

        pubkey = hex_str_to_bytes(node.validateaddress(addr)['pubkey'])
        redeem_script = create_p2pkh_script_pubkey(pubkey)
        script_pubkey = create_p2sh_script_pubkey(redeem_script)

        amount = 10 * COIN
        txid, vout, _ = create_funding_tx(node, script_pubkey, amount)
        self.log.info(f"Funded P2SH output: {txid}:{vout}")
        node.generatetoaddress(1, addr)

        tx = build_sentinel_spend_tx(
            utxo_txid=txid,
            utxo_vout=vout,
            utxo_amount=amount,
            script_type='p2sh-p2pkh',
            pubkey=pubkey,
            redeem_script=redeem_script,
            output_script=self._get_output_script(node, node.getnewaddress()),
        )

        self._broadcast_and_confirm(node, tx, addr, "P2SH-P2PKH")

    def _get_multisig_pubkeys(self, node, count=3):
        """Generate addresses and extract their pubkeys."""
        addrs = [node.getnewaddress() for _ in range(count)]
        return [hex_str_to_bytes(node.validateaddress(a)['pubkey']) for a in addrs]

    # =========================================================================
    # Test 4: Bare Multisig Sentinel Spend
    # =========================================================================
    def test_bare_multisig_spend(self):
        """Test spending a bare 2-of-3 multisig output with sentinel signatures."""
        node = self.nodes[0]
        addr = node.getnewaddress()
        node.generatetoaddress(2, addr)

        pubkeys = self._get_multisig_pubkeys(node, 3)
        script_pubkey = create_multisig_script_pubkey(2, pubkeys)

        amount = 10 * COIN
        txid, vout, _ = create_funding_tx(node, script_pubkey, amount)
        self.log.info(f"Funded bare multisig output: {txid}:{vout}")
        node.generatetoaddress(1, addr)

        tx = build_sentinel_spend_tx(
            utxo_txid=txid,
            utxo_vout=vout,
            utxo_amount=amount,
            script_type='multisig',
            m=2,
            output_script=self._get_output_script(node, node.getnewaddress()),
        )

        self._broadcast_and_confirm(node, tx, addr, "Bare multisig")

    # =========================================================================
    # Test 5: P2SH Multisig Sentinel Spend
    # =========================================================================
    def test_p2sh_multisig_spend(self):
        """Test spending a P2SH 2-of-3 multisig output with sentinel signatures."""
        node = self.nodes[0]
        addr = node.getnewaddress()
        node.generatetoaddress(2, addr)

        pubkeys = self._get_multisig_pubkeys(node, 3)
        redeem_script = create_multisig_script_pubkey(2, pubkeys)
        script_pubkey = create_p2sh_script_pubkey(redeem_script)

        amount = 10 * COIN
        txid, vout, _ = create_funding_tx(node, script_pubkey, amount)
        self.log.info(f"Funded P2SH multisig output: {txid}:{vout}")
        node.generatetoaddress(1, addr)

        tx = build_sentinel_spend_tx(
            utxo_txid=txid,
            utxo_vout=vout,
            utxo_amount=amount,
            script_type='p2sh-multisig',
            m=2,
            redeem_script=redeem_script,
            output_script=self._get_output_script(node, node.getnewaddress()),
        )

        self._broadcast_and_confirm(node, tx, addr, "P2SH multisig")

    # =========================================================================
    # Test 6: Invalid Block - Missing UTXO
    # =========================================================================
    def test_invalid_block_missing_utxo(self):
        """Test that blocks with transactions referencing non-existent UTXOs are rejected."""
        node = self.nodes[0]
        addr = node.getnewaddress()

        # Mine a block to get tip
        node.generatetoaddress(1, addr)

        tip_hash = node.getbestblockhash()
        tip = node.getblock(tip_hash)
        tip_height = tip['height']

        # Build a block manually
        coinbase = create_coinbase(tip_height + 1)
        block = create_block(
            int(tip_hash, 16),
            coinbase,
            tip['time'] + 1
        )

        # Add invalid transaction referencing non-existent UTXO
        fake_txid = 0xdeadbeef12345678deadbeef12345678deadbeef12345678deadbeef12345678
        bad_tx = CTransaction()
        bad_tx.vin.append(CTxIn(COutPoint(fake_txid, 0), b"", 0xffffffff))
        bad_tx.vout.append(CTxOut(1 * COIN, CScript([OP_TRUE])))
        bad_tx.calc_sha256()

        block.vtx.append(bad_tx)
        block.hashMerkleRoot = block.calc_merkle_root()
        block.solve()

        # Submit block and verify rejection
        result = node.submitblock(ToHex(block))
        self.log.info(f"submitblock result: {result}")

        # Should be rejected with input missing error
        assert result is not None, "Block should have been rejected"
        assert "bad-txns-inputs-missingorspent" in result or "Inputs unavailable" in result, \
            f"Unexpected rejection reason: {result}"

        self.log.info("Invalid block (missing UTXO) correctly rejected: SUCCESS")

    # =========================================================================
    # Test 7: Invalid Block - Double Spend
    # =========================================================================
    def test_invalid_block_double_spend(self):
        """Test that blocks containing double-spend transactions are rejected."""
        node = self.nodes[0]
        addr = node.getnewaddress()

        # Mine blocks to have funds
        node.generatetoaddress(2, addr)

        # Get a UTXO and spend it
        utxos = node.listunspent()
        utxo = utxos[0]
        utxo_txid = utxo['txid']
        utxo_vout = utxo['vout']
        utxo_amount = int(utxo['amount'] * COIN)

        # Spend the UTXO normally
        inputs = [{"txid": utxo_txid, "vout": utxo_vout}]
        outputs = {addr: float(utxo['amount']) - 0.01}
        raw_tx = node.createrawtransaction(inputs, outputs)
        signed_tx = node.signrawtransaction(raw_tx)
        first_spend_txid = node.sendrawtransaction(signed_tx['hex'])
        self.log.info(f"First spend: {first_spend_txid}")

        # Mine it
        node.generatetoaddress(1, addr)

        # Now try to double-spend in a new block
        tip_hash = node.getbestblockhash()
        tip = node.getblock(tip_hash)
        tip_height = tip['height']

        # Build block with double-spend
        coinbase = create_coinbase(tip_height + 1)
        block = create_block(
            int(tip_hash, 16),
            coinbase,
            tip['time'] + 1
        )

        # Create double-spend transaction
        double_spend_tx = CTransaction()
        double_spend_tx.vin.append(CTxIn(
            COutPoint(int(utxo_txid, 16), utxo_vout),
            b"",
            0xffffffff
        ))
        double_spend_tx.vout.append(CTxOut(utxo_amount - 10000, CScript([OP_TRUE])))
        # Sign with sentinel (in shadow fork mode this should work for the sig)
        pubkey = hex_str_to_bytes(node.validateaddress(addr)['pubkey'])
        double_spend_tx.vin[0].scriptSig = bytes(create_p2pkh_scriptsig(pubkey))
        double_spend_tx.calc_sha256()

        block.vtx.append(double_spend_tx)
        block.hashMerkleRoot = block.calc_merkle_root()
        block.solve()

        # Submit and verify rejection
        result = node.submitblock(ToHex(block))
        self.log.info(f"submitblock result: {result}")

        assert result is not None, "Block should have been rejected"
        assert "bad-txns-inputs-missingorspent" in result or "Inputs unavailable" in result, \
            f"Unexpected rejection reason: {result}"

        self.log.info("Invalid block (double spend) correctly rejected: SUCCESS")


if __name__ == '__main__':
    ShadowForkIntegrationTest().main()
