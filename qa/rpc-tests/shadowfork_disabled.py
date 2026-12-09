#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Check that a default build (no --enable-shadowfork) refuses shadow fork mode."""

import os
import subprocess

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class ShadowForkDisabledTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 1

    def setup_network(self):
        self.nodes = self.setup_nodes()
        self.is_network_split = False

    def run_dogecoind(self, extra_args):
        binary = os.getenv("DOGECOIND", os.path.join(self.options.srcdir, "dogecoind"))
        datadir = os.path.join(self.options.tmpdir, "disabled")
        os.makedirs(datadir, exist_ok=True)
        proc = subprocess.run([binary, "-datadir=" + datadir] + extra_args,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              universal_newlines=True, timeout=60)
        return proc.returncode, proc.stdout + proc.stderr

    def run_test(self):
        code, output = self.run_dogecoind(["-regtest", "-shadowfork"])
        assert code != 0
        assert "built without --enable-shadowfork" in output, output

        code, output = self.run_dogecoind(["-shadowfork", "-shadowforkchain=regtest"])
        assert code != 0
        assert "built without --enable-shadowfork" in output, output

        code, output = self.run_dogecoind(["-version"])
        assert_equal(code, 0)
        assert "Shadow fork capabilities" not in output

        # The running regtest node is unaffected and reports no shadow fields.
        assert "shadowfork_capabilities" not in self.nodes[0].getnetworkinfo()


if __name__ == '__main__':
    ShadowForkDisabledTest().main()
