"""Shared fixtures for the sigstore_core tests."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from tap_cares.run_context import RunContext
from tap_plugin.sigstore_core import verify as verify_mod
from tap_plugins.datadir import scratch_env as core_scratch_env


class ScratchRun(RunContext):
    """A run context whose scratch is a temporary run directory, laid out by core's own ``scratch_env``.

    Inside a real run ``ctx.scratch_env()`` returns HOME, TMPDIR and the XDG homes, each an existing
    directory inside the run's scratch (tap's req-tap-plugin-datadir-scratch-env); this one does the same
    over ``run_dir`` and counts how often it is asked.
    """

    def __init__(self, run_dir: Path) -> None:
        super().__init__(owner_slug="sigstore_core")
        self.run_dir = run_dir
        self.scratch_env_calls = 0

    def scratch_env(self) -> dict[str, str]:
        self.scratch_env_calls += 1
        return core_scratch_env(self.run_dir)


@pytest.fixture
def run_context(tmp_path: Path) -> ScratchRun:
    run_dir = tmp_path / "run"
    run_dir.mkdir(mode=0o700)
    return ScratchRun(run_dir)


@pytest.fixture(autouse=True)
def _fresh_verifier() -> Iterator[None]:
    """No test sees a Verifier another test cached."""
    verify_mod._reset_verifier()
    yield
    verify_mod._reset_verifier()
