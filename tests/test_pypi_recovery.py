"""Offline checks for the one-time PyPI recovery verifier."""

import hashlib
import io
import tarfile
import zipfile
from unittest.mock import Mock

import pytest

from scripts import recover_pypi_v040 as recovery


@pytest.mark.parametrize("mutation", [None, "workflow", "commit", "artifact", "run", "digest", "expired"])
def test_recovery_pins_original_run_and_artifact(mutation):
    run = {
        "id": 46212113111,
        "run_attempt": 1,
        "workflow_id": 309055233,
        "path": ".github/workflows/release.yml",
        "event": "push",
        "status": "completed",
        "head_branch": "v0.4.0",
        "head_sha": "c933c50c2e0aa2dd918eb76956f7da3806acefa3",
        "repository": {"id": 1220905802},
        "head_repository": {"id": 1220905802},
    }
    artifact = {
        "id": 15289938312,
        "name": "validated-python-distributions-1",
        "digest": "sha256:c03bf6aaef1f8b32587093e3fa15b7fd24f6ac0adf54197e480096c1339078ff",
        "expired": False,
        "workflow_run": {
            "id": 46212113111,
            "repository_id": 1220905802,
            "head_repository_id": 1220905802,
            "head_branch": "v0.4.0",
            "head_sha": "c933c50c2e0aa2dd918eb76956f7da3806acefa3",
        },
    }
    if mutation == "workflow":
        run["workflow_id"] += 1
    elif mutation == "commit":
        run["head_sha"] = "0" * 40
    elif mutation == "artifact":
        artifact["id"] += 1
    elif mutation == "run":
        artifact["workflow_run"]["id"] += 1
    elif mutation == "digest":
        artifact["digest"] = "sha256:" + "0" * 64
    elif mutation == "expired":
        artifact["expired"] = True
    responses = {"actions/runs/46212113111/attempts/1": run, "actions/artifacts/15289938312": artifact}
    verify_tag = Mock()
    if mutation:
        with pytest.raises(ValueError, match="does not match"):
            recovery.verify_source(responses.__getitem__, verify_tag)
        verify_tag.assert_not_called()
    else:
        assert recovery.verify_source(responses.__getitem__, verify_tag) == {
            "run_id": 46212113111,
            "artifact_id": 15289938312,
        }
        verify_tag.assert_called_once_with(
            "v0.4.0", "c933c50c2e0aa2dd918eb76956f7da3806acefa3", "ae6e4f6b7186a511f7973c233fc2c2a7e9133053"
        )


@pytest.mark.parametrize("mutation", [None, "nested", "renamed", "extra", "tampered", "version"])
def test_recovery_checks_exact_filenames_checksums_and_metadata(tmp_path, monkeypatch, mutation):
    directory = tmp_path
    if mutation == "nested":
        directory = tmp_path / recovery.ARTIFACT_NAME
        directory.mkdir()
    wheel, sdist = directory / recovery.WHEEL, directory / recovery.SDIST
    version = "0.4.1" if mutation == "version" else "0.4.0"
    metadata = f"Name: owasp-openshield\nVersion: {version}\n\n".encode()
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr("owasp_openshield-0.4.0.dist-info/METADATA", metadata)
    with tarfile.open(sdist, "w:gz") as archive:
        member = tarfile.TarInfo("owasp_openshield-0.4.0/PKG-INFO")
        member.size = len(metadata)
        archive.addfile(member, io.BytesIO(metadata))
    manifest = "".join(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n" for path in (wheel, sdist))
    expected = hashlib.sha256(manifest.encode()).hexdigest()
    monkeypatch.setattr(recovery, "DISTRIBUTIONS_DIGEST", expected)
    if mutation == "renamed":
        wheel.rename(directory / "unexpected.whl")
    elif mutation == "extra":
        (directory / ".extra").touch()
    elif mutation == "tampered":
        wheel.write_bytes(b"modified")
    if mutation:
        with pytest.raises(
            ValueError,
            match={
                "nested": "exactly",
                "renamed": "exactly",
                "extra": "exactly",
                "tampered": "checksums",
                "version": "versions",
            }[mutation],
        ):
            recovery.verify_distributions(tmp_path)
    else:
        assert recovery.verify_distributions(tmp_path) == {"digest": expected}
