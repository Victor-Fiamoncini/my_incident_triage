"""Opt-in: calls the real GitHub API. Run with `GITHUB_TOKEN=... uv run pytest -m live`."""

import pytest

from incident_triage.config import code_host_from_environment

pytestmark = pytest.mark.live

REPOSITORY = "Victor-Fiamoncini/my_linktree"


def test_reads_the_target_repository_at_its_default_branch() -> None:
    code_host = code_host_from_environment()
    ref = code_host.get_default_branch(REPOSITORY)

    tree = code_host.get_tree(REPOSITORY, ref)

    assert "Gemfile" in tree
    assert (code_host.read_file(REPOSITORY, ref, "Gemfile") or "").startswith("source")
    assert code_host.read_file(REPOSITORY, ref, "does/not/exist.rb") is None
