#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Scrypt proof-of-work hash for the functional tests.

Dogecoin's proof-of-work hash is scrypt with N=1024, r=1, p=1 and a 32-byte
output, using the 80-byte block header as both password and salt. This uses
hashlib.scrypt from the Python standard library (Python 3.6+ built against
OpenSSL 1.1+), so the tests need no compiled extension.
"""

import hashlib


def getPoWHash(header):
    """Return the scrypt PoW hash of a serialized block header, as bytes in
    the same (little-endian) order as the ltc_scrypt module returned."""
    return hashlib.scrypt(header, salt=header, n=1024, r=1, p=1, dklen=32)


def _self_check():
    # Known-answer vector from src/test/scrypt_tests.cpp.
    header = bytes.fromhex(
        "020000004c1271c211717198227392b029a64a7971931d351b387bb80db027f270411e39"
        "8a07046f7d4a08dd815412a8712f874a7ebf0507e3878bd24e20a3b73fd750a667d2f4"
        "51eac7471b00de6659")
    expected = "00000000002bef4107f882f6115e0b01f348d21195dacd3582aa2dabd7985806"
    actual = getPoWHash(header)[::-1].hex()
    if actual != expected:
        raise RuntimeError("scrypt PoW hash self-check failed: got %s, expected %s"
                           % (actual, expected))


_self_check()
