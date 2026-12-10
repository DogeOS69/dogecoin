#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Run a test script in its own process group, with an optional timeout.

Used by rpc-tests.py. On POSIX systems that support it, each script starts a
new session, so the script and every dogecoind it starts share one process
group whose id is the script's pid. That lets the runner kill whatever a test
leaves behind, including after a timeout.

The group is only signalled while its leader (the script) has not been reaped:
until then the kernel cannot hand the group id to another process. So exits
are detected with waitid(WNOWAIT), the group is killed, and only then is the
script reaped. Popen.poll() and Popen.send_signal() reap, so they are not
used on supervised processes.

Where that is not supported, the script runs in the runner's process group
as before, and a timeout kills only the script.
"""

import contextlib
import os
import signal
import subprocess
import time

GROUP_KILL = (
    os.name == "posix"
    and hasattr(signal, "SIGKILL")
    and all(hasattr(os, name) for name in ("killpg", "waitid", "P_PID", "WEXITED", "WNOHANG", "WNOWAIT"))
)

# Seconds between the SIGINT sent on timeout and killing the whole group.
DEFAULT_KILL_GRACE = 60


class TestProcess:
    """A test script started in its own process group.

    timeout: seconds before the script is interrupted; 0 disables the deadline.
    keep_on_exit: when the script exits by itself (no timeout, no interrupt),
        leave the rest of its group running (for --noshutdown). A timed-out or
        interrupted script's group is always killed.
    """

    def __init__(self, args, timeout=0, keep_on_exit=False, kill_grace=DEFAULT_KILL_GRACE, env=None, **popen_kwargs):
        env = dict(os.environ if env is None else env)
        # Keep output written before a kill.
        env["PYTHONUNBUFFERED"] = "1"
        self.keep_on_exit = keep_on_exit
        self.kill_grace = kill_grace
        self.timed_out = False
        self.killed_after_grace = False
        self.interrupted_at = None
        self.returncode = None
        self.set_timeout(timeout)
        self.proc = subprocess.Popen(args, env=env, start_new_session=GROUP_KILL, **popen_kwargs)
        self.pid = self.proc.pid

    def set_timeout(self, timeout):
        """Set the deadline to `timeout` seconds from now (0 disables it)."""
        self.timeout = timeout
        self.start_time = time.monotonic()

    def _leader_exited(self):
        if not GROUP_KILL:
            return self.proc.poll() is not None
        try:
            return os.waitid(os.P_PID, self.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None
        except ChildProcessError:
            return True

    def _kill_group(self):
        if GROUP_KILL:
            try:
                os.killpg(self.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
        else:
            self.proc.kill()

    def _reap(self):
        self.returncode = self.proc.wait()
        return self.returncode

    def interrupt(self):
        """Interrupt the script (SIGINT), giving the test framework a chance
        to print where it was and stop its nodes."""
        if self.interrupted_at is None:
            self.interrupted_at = time.monotonic()
        if GROUP_KILL:
            os.kill(self.pid, signal.SIGINT)  # not reaped yet, so the pid is still ours
        else:
            self.proc.kill()

    def interrupt_group(self):
        """Send SIGINT to the whole group, as a terminal Ctrl-C would."""
        if self.interrupted_at is None:
            self.interrupted_at = time.monotonic()
        if GROUP_KILL:
            try:
                os.killpg(self.pid, signal.SIGINT)
            except (ProcessLookupError, PermissionError):
                pass
        else:
            self.proc.kill()

    def poll(self):
        """Check on the script; enforce the deadline and the kill grace period.

        Returns the exit code once the script has exited and been reaped
        (after its group was killed), else None."""
        if self.returncode is not None:
            return self.returncode
        if self._leader_exited():
            if not (self.keep_on_exit and self.interrupted_at is None):
                self._kill_group()
            return self._reap()
        now = time.monotonic()
        if self.interrupted_at is None:
            if self.timeout > 0 and now - self.start_time > self.timeout:
                self.timed_out = True
                self.interrupt()
        elif now - self.interrupted_at > self.kill_grace:
            self.killed_after_grace = True
            self._kill_group()
        return None


@contextlib.contextmanager
def defer_sigint():
    """Hold off KeyboardInterrupt until the block is done (e.g. until a new
    process has been recorded, so cleanup can find it)."""
    received = []
    try:
        previous = signal.signal(signal.SIGINT, lambda signum, frame: received.append(signum))
    except ValueError:  # not the main thread
        yield
        return
    try:
        yield
    finally:
        signal.signal(signal.SIGINT, previous)
        if received:
            raise KeyboardInterrupt


def stop_all(processes, grace=10):
    """Interrupt every running process group, wait up to `grace` seconds,
    then kill the groups and reap the scripts."""
    running = [p for p in processes if p.returncode is None]
    for p in running:
        p.interrupt_group()
    deadline = time.monotonic() + grace
    while time.monotonic() < deadline and not all(p._leader_exited() for p in running):
        time.sleep(0.1)
    for p in running:
        p._kill_group()
        p._reap()
