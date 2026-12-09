#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Regression tests for mininode connection setup (no dogecoind needed).

A NodeConn used to be added to mininode_socket_map before it was fully
initialized and before connect() was called. If NetworkThread polled it in
that window, the connection was closed before it was made (or NetworkThread
died), and the test then waited for a verack forever. These tests widen that
window on purpose and check that the connection still reaches the listener.

Run: python3 qa/pull-tester/mininode_tests.py
"""

import os
import socket
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "rpc-tests"))

from test_framework import mininode  # noqa: E402
from test_framework.mininode import NetworkThread, NodeConn, NodeConnCB, mininode_socket_map  # noqa: E402

DELAY = 0.3  # seconds; far longer than NetworkThread's 0.1 s poll interval


class Listener:
    """A local TCP listener that records accepted connections."""

    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.accepted = []
        self.thread = threading.Thread(target=self._accept, daemon=True)
        self.thread.start()

    def _accept(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            self.accepted.append(conn)

    def close(self):
        self.sock.close()
        for conn in self.accepted:
            conn.close()


def wait_for(predicate, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.05)
    return predicate()


class NodeConnSetupTest(unittest.TestCase):
    def setUp(self):
        self.listener = Listener()
        self.addCleanup(self.listener.close)
        self.addCleanup(self._stop_network)
        self.patches = []
        # One established connection keeps NetworkThread looping.
        self.keepalive = self._connect()
        self.network_thread = NetworkThread()
        self.network_thread.daemon = True  # never keep the interpreter alive
        self.network_thread.start()
        self.assertTrue(wait_for(lambda: len(self.listener.accepted) == 1))

    def _connect(self):
        return NodeConn("127.0.0.1", self.listener.port, None, NodeConnCB())

    def _patch(self, name, value):
        self.patches.append((name, NodeConn.__dict__.get(name)))
        setattr(NodeConn, name, value)

    def _stop_network(self):
        for name, value in reversed(self.patches):
            if value is None:
                delattr(NodeConn, name)  # inherited from asyncore.dispatcher
            else:
                setattr(NodeConn, name, value)
        with mininode.mininode_lock:
            conns = list(mininode_socket_map.values())
        for conn in conns:
            conn.disconnect_node()
        # NetworkThread closes them and exits once the map is empty.
        self.network_thread.join(timeout=10)
        if self.network_thread.is_alive():
            for conn in list(mininode_socket_map.values()):
                conn.handle_close()

    def _assert_connects(self, conn):
        self.assertTrue(wait_for(lambda: len(self.listener.accepted) == 2),
                        "connection never reached the listener")
        self.assertTrue(wait_for(lambda: conn.state == "connected"))
        self.assertTrue(self.network_thread.is_alive(), "NetworkThread died")

    def test_poll_before_connect(self):
        """NetworkThread must not poll the socket before connect() is called."""
        orig_connect = NodeConn.connect

        def slow_connect(conn, address):
            time.sleep(DELAY)
            return orig_connect(conn, address)
        self._patch("connect", slow_connect)
        self._assert_connects(self._connect())

    def test_poll_right_after_publish(self):
        """NetworkThread must not see a half-initialized connection."""
        orig_create_socket = NodeConn.create_socket

        def slow_create_socket(conn, *args):
            orig_create_socket(conn, *args)  # the socket is in the map from here on
            time.sleep(DELAY)
        self._patch("create_socket", slow_create_socket)
        self._assert_connects(self._connect())

    def test_wait_for_verack_times_out(self):
        cb = NodeConnCB()
        start = time.monotonic()
        with self.assertRaises(AssertionError):
            cb.wait_for_verack(timeout=1)
        self.assertLess(time.monotonic() - start, 30)


if __name__ == "__main__":
    unittest.main()
