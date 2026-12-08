"""Shared fixtures for the sigstore_core tests."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from tap_plugin.sigstore_core import verify as verify_mod
from tap_plugins.datadir import scratch_env as core_scratch_env


@pytest.fixture
def scratch_env(tmp_path: Path) -> dict[str, str]:
    """A run's scratch environment, made by core's own ``scratch_env`` over a temporary run directory.

    It is what ``ctx.scratch_env()`` returns inside a run: HOME, TMPDIR and the XDG homes, each an
    existing directory inside the run's scratch (tap's req-tap-plugin-datadir-scratch-env).
    """
    run_dir = tmp_path / "run"
    run_dir.mkdir(mode=0o700)
    return core_scratch_env(run_dir)


@pytest.fixture(autouse=True)
def _fresh_verifier() -> Iterator[None]:
    """No test sees a Verifier another test cached."""
    verify_mod._reset_verifier()
    yield
    verify_mod._reset_verifier()
