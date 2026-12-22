"""Marks for the tests that need Unix (the bridge runs only on Linux): on Windows they are skipped, each saying why."""

import sys

import pytest


def _needs_unix(why: str) -> pytest.MarkDecorator:
    return pytest.mark.skipif(sys.platform == "win32", reason=f"needs Unix: {why}")


needs_flock = _needs_unix("the state lock is fcntl.flock")
needs_atomic_write = _needs_unix("atomic_write renames its still-open file")
needs_sh = _needs_unix("the fake docker is a /bin/sh script")
needs_modes = _needs_unix("asserts Unix file modes")
