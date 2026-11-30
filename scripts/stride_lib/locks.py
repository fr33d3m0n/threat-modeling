# Threat Modeling Skill | Version 3.3.0 (20261130b) | https://github.com/fr33d3m0n/threat-modeling | License: BSD-3-Clause
"""Shared reentrant thread+process sibling lock primitives enforcing LOCK_ORDER_HIERARCHY."""

import contextlib
import os
import sys
import threading
from pathlib import Path

try:
    import fcntl
except ImportError:
    fcntl = None
    import msvcrt

from stride_lib.io_safe import _assert_safe_path

LOCK_ORDER_HIERARCHY = ("meta", "session", "queue")


def _shared_lock_registry() -> dict:
    """Return process-wide reentrant lock registry shared between phase_data and task_state."""
    reg = sys.__dict__.get("_stride_lock_registry")
    if reg is None:
        reg = {
            "guard": threading.Lock(),
            "rlocks": {},
            "depths": {},
        }
        sys.__dict__["_stride_lock_registry"] = reg
    return reg


@contextlib.contextmanager
def _file_lock(target_path: Path):
    """Process-safe and thread-reentrant exclusive sibling lock shared under LOCK_ORDER_HIERARCHY."""
    _assert_safe_path(target_path.parent)
    target_path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = target_path.with_name(f".{target_path.name}.lock")
    _assert_safe_path(lock_path)
    lock_key = str(lock_path.resolve())
    reg = _shared_lock_registry()
    with reg["guard"]:
        rlock = reg["rlocks"].setdefault(lock_key, threading.RLock())
    depths = reg["depths"]
    state_key = (os.getpid(), threading.get_ident(), lock_key)
    with rlock:
        depth = depths.get(state_key, 0)
        if depth > 0:
            depths[state_key] = depth + 1
            try:
                yield
            finally:
                depths[state_key] -= 1
            return

        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(lock_path, flags, 0o644)
        try:
            if fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_EX)
            else:
                msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
            depths[state_key] = 1
            try:
                yield
            finally:
                depths.pop(state_key, None)
        finally:
            try:
                if fcntl is not None:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                else:
                    os.lseek(fd, 0, 0)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            finally:
                os.close(fd)
