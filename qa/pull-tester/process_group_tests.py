#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Tests for process_group.py, the rpc-tests.py timeout and cleanup logic.

Each test starts a small Python "script" (standing in for a test script)
that may start a long-running "grandchild" (standing in for dogecoind) and
then behaves in a controlled way: exits, handles SIGINT, or ignores it.

Run: python3 qa/pull-tester/process_group_tests.py
"""

import os
import shutil
import signal
import sys
import tempfile
import textwrap
import time
import unittest
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import process_group  # noqa: E402
from process_group import TestProcess, defer_sigint, stop_all  # noqa: E402

# The fake test script. argv: mode, ready file, grandchild marker.
#   exit:        start the grandchild, report ready, exit 0.
#   sigint-exit: report ready, exit 3 on SIGINT (like the test framework).
#   sigint-ignore: ignore SIGINT, report ready, sleep forever.
#   sleep:       report ready, sleep 3 s, exit 0.
SCRIPT = textwrap.dedent("""
    import os, signal, subprocess, sys, time
    mode, ready_file, marker = sys.argv[1:4]
    if mode == "sigint-ignore":
        signal.signal(signal.SIGINT, signal.SIG_IGN)
    try:
        grandchild = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(300)", marker],
                                      stderr=subprocess.DEVNULL)
        # Report readiness only after the signal setup and the grandchild exist.
        with open(ready_file + ".tmp", "w") as f:
            f.write("%d\\n" % grandchild.pid)
        os.rename(ready_file + ".tmp", ready_file)
        print("script output before exit", flush=True)
        if mode == "exit":
            sys.exit(0)
        if mode == "sleep":
            time.sleep(3)
            sys.exit(0)
        while True:
            time.sleep(0.1)
    except KeyboardInterrupt:
        print("interrupted", flush=True)
        sys.exit(3)
""")

WAIT = 30  # generous bound for anything that should happen promptly


def proc_state(pid):
    """Process state letter from /proc, or None if the pid is gone."""
    try:
        with open("/proc/%d/stat" % pid) as f:
            return f.read().rsplit(")", 1)[1].split()[0]
    except (FileNotFoundError, ProcessLookupError, IndexError):
        return None


def is_running(pid, marker):
    """True if pid is alive (not a zombie) and is our grandchild."""
    try:
        with open("/proc/%d/cmdline" % pid, "rb") as f:
            if marker.encode() not in f.read():
                return False
    except (FileNotFoundError, ProcessLookupError):
        return False
    return proc_state(pid) not in (None, "Z", "X")


def wait_for(predicate, timeout=WAIT):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.05)
    return predicate()


@unittest.skipUnless(process_group.GROUP_KILL and os.path.isdir("/proc/self"),
                     "needs POSIX process groups and /proc")
class TestProcessTest(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="process_group_tests")
        self.addCleanup(shutil.rmtree, self.tmpdir, True)
        self.grandchildren = []  # (pid, marker)
        self.processes = []
        self.addCleanup(self._cleanup)

    def _cleanup(self):
        for p in self.processes:
            if p.returncode is None:
                stop_all([p], grace=0)
        for pid, marker in self.grandchildren:
            if is_running(pid, marker):  # never signal a pid that is not ours
                os.kill(pid, signal.SIGKILL)

    def start(self, mode, **kwargs):
        ready = os.path.join(self.tmpdir, uuid.uuid4().hex)
        marker = "process_group_tests-" + uuid.uuid4().hex
        out = tempfile.TemporaryFile(dir=self.tmpdir)
        self.addCleanup(out.close)
        p = TestProcess([sys.executable, "-c", SCRIPT, mode, ready, marker], stdout=out, **kwargs)
        p.out = out
        self.processes.append(p)
        self.assertTrue(wait_for(lambda: os.path.exists(ready)), "script never became ready")
        with open(ready) as f:
            pid = int(f.read())
        self.grandchildren.append((pid, marker))
        self.assertTrue(is_running(pid, marker))
        p.grandchild = (pid, marker)
        return p

    def finish(self, p, timeout=WAIT):
        deadline = time.monotonic() + timeout
        while p.poll() is None:
            self.assertLess(time.monotonic(), deadline, "process was not finished in time")
            time.sleep(0.05)
        p.out.seek(0)
        return p.out.read().decode()

    def assert_gone(self, p):
        self.assertTrue(wait_for(lambda: not is_running(*p.grandchild)), "grandchild still running")

    def test_timeout_interrupts_script(self):
        p = self.start("sigint-exit")
        p.set_timeout(1)
        out = self.finish(p)
        self.assertTrue(p.timed_out)
        self.assertFalse(p.killed_after_grace)
        self.assertEqual(p.returncode, 3)
        self.assertIn("script output before exit", out)
        self.assertIn("interrupted", out)
        self.assert_gone(p)

    def test_timeout_kills_group_if_sigint_ignored(self):
        p = self.start("sigint-ignore", kill_grace=1)
        p.set_timeout(1)
        self.finish(p)
        self.assertTrue(p.timed_out)
        self.assertTrue(p.killed_after_grace)
        self.assertEqual(p.returncode, -signal.SIGKILL)
        self.assert_gone(p)

    def test_exit_during_grace_kills_group(self):
        # The script exits on SIGINT; its grandchild must not wait for the grace period.
        p = self.start("sigint-exit", kill_grace=600)
        p.set_timeout(1)
        start = time.monotonic()
        self.finish(p)
        self.assertLess(time.monotonic() - start, WAIT)
        self.assertFalse(p.killed_after_grace)
        self.assert_gone(p)

    def test_normal_exit_kills_leftovers(self):
        p = self.start("exit")
        self.finish(p)
        self.assertFalse(p.timed_out)
        self.assertEqual(p.returncode, 0)
        self.assert_gone(p)

    def test_keep_on_exit(self):
        # --noshutdown: a normal exit leaves the group alone...
        p = self.start("exit", keep_on_exit=True)
        self.finish(p)
        self.assertEqual(p.returncode, 0)
        time.sleep(0.5)
        self.assertTrue(is_running(*p.grandchild))
        # ...but a timeout still kills it.
        q = self.start("sigint-exit", keep_on_exit=True)
        q.set_timeout(1)
        self.finish(q)
        self.assertTrue(q.timed_out)
        self.assert_gone(q)

    def test_timeout_zero_disables_deadline_only(self):
        p = self.start("sleep", timeout=0)
        self.finish(p)
        self.assertFalse(p.timed_out)
        self.assertEqual(p.returncode, 0)
        self.assert_gone(p)  # exit cleanup still runs

    def test_parallel_jobs_supervised_independently(self):
        # The quick job (3 s) must finish while the slow one sits in its
        # grace period, so one job's timeout never holds up the other.
        slow = self.start("sigint-ignore", kill_grace=WAIT)
        slow.set_timeout(0.5)
        quick = self.start("sleep")
        deadline = time.monotonic() + WAIT
        while quick.poll() is None:
            slow.poll()
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.05)
        self.assertTrue(slow.timed_out)
        self.assertIsNone(slow.returncode, "slow job left its grace period before the quick job finished")
        slow.kill_grace = 0
        while slow.poll() is None:
            self.assertLess(time.monotonic(), deadline + WAIT)
            time.sleep(0.05)
        self.assertTrue(slow.killed_after_grace)
        self.assertFalse(quick.timed_out)
        self.assertEqual(quick.returncode, 0)
        self.assert_gone(slow)
        self.assert_gone(quick)

    def test_stop_all(self):
        polite = self.start("sigint-exit", timeout=0)
        stubborn = self.start("sigint-ignore", timeout=0)
        stop_all([polite, stubborn], grace=1)
        self.assertEqual(polite.returncode, 3)
        self.assertEqual(stubborn.returncode, -signal.SIGKILL)
        self.assert_gone(polite)
        self.assert_gone(stubborn)


class DeferSigintTest(unittest.TestCase):
    def test_interrupt_is_deferred_to_block_end(self):
        reached_end = False
        with self.assertRaises(KeyboardInterrupt):
            with defer_sigint():
                os.kill(os.getpid(), signal.SIGINT)
                time.sleep(0.2)  # the signal has been handled by now
                reached_end = True
        self.assertTrue(reached_end)

    def test_no_interrupt(self):
        with defer_sigint():
            pass


if __name__ == "__main__":
    unittest.main()
