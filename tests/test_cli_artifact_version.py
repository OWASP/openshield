"""Regression tests for release package version and artifact selection."""

from pathlib import Path
import runpy
import subprocess
from unittest.mock import patch

import pytest

from scripts import verify_cli_artifact


ROOT = Path(__file__).resolve().parents[1]
RELEASE = "0.4.0"


@pytest.mark.parametrize(
    ("tag", "commits", "error"),
    [
        (f"v{RELEASE}", [b"a\n", b"a\n"], None),
        (f"v{RELEASE}", [b"a\n", b"b\n"], "does not point"),
        ("v0.3.0", [], "does not match package release version"),
    ],
)
def test_release_metadata_requires_expected_tag_at_head(monkeypatch, tag, commits, error):
    monkeypatch.setenv("RELEASE_TAG", tag)
    with (
        patch("setuptools.setup") as setup,
        patch.object(subprocess, "check_output", side_effect=[commit.decode() for commit in commits]),
    ):
        if error:
            with pytest.raises(ValueError, match=error):
                runpy.run_path(str(ROOT / "setup.py"))
            setup.assert_not_called()
        else:
            runpy.run_path(str(ROOT / "setup.py"))
            assert setup.call_args.kwargs["version"] == RELEASE


@pytest.mark.parametrize(
    ("filenames", "error"),
    [
        (["owasp_openshield-0.4.0-py3-none-any.whl", "extra.whl"], "Expected only one"),
        (["owasp_openshield-0.4.0-py3-none-any.whl", "owasp_openshield-0.4.0.tar.gz", "extra"], "Expected only one"),
        (["owasp_openshield-0.4.0-py3-none-any.whl", "owasp_openshield-0.4.0.post1.tar.gz"], "filenames do not match"),
    ],
)
def test_verifier_rejects_invalid_publish_set(monkeypatch, tmp_path, filenames, error):
    monkeypatch.setenv("RELEASE_TAG", f"v{RELEASE}")
    monkeypatch.setattr("sys.argv", ["verify_cli_artifact.py", str(tmp_path)])
    for filename in filenames:
        (tmp_path / filename).touch()
    with pytest.raises(SystemExit, match=error):
        verify_cli_artifact.main()
