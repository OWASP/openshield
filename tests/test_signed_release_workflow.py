"""Safety checks for the signed release workflow."""

from pathlib import Path
import os
import re
import shutil
import subprocess

import pytest
import yaml


WORKFLOW = Path(__file__).parents[1] / ".github" / "workflows" / "release.yml"


def _workflow():
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))


def test_release_workflow_has_keyless_attestation_permissions():
    assert _workflow()["permissions"] == {}
    assert _workflow()["jobs"]["release"]["permissions"] == {
        "contents": "write",
        "id-token": "write",
        "attestations": "write",
    }


def test_release_requires_verified_annotated_tag():
    steps = _workflow()["jobs"]["release"]["steps"]
    verification = next(step for step in steps if step.get("id") == "verify")
    assert verification["run"] == "python3 scripts/release_integrity.py verify"
    assert steps.index(verification) < next(i for i, step in enumerate(steps) if step["name"] == "Install Syft")


def test_release_attests_every_distributed_manifest():
    source = WORKFLOW.read_text(encoding="utf-8")
    action = "actions/attest-build-provenance@0f67c3f4856b2e3261c31976d6725780e5e4c373"
    assert source.count(action) == 3
    assert "openshield-${{ env.TAG }}.tar.gz" in source
    assert "openshield-${{ env.TAG }}-sbom.cyclonedx.json" in source
    assert "subject-path: dist/SHA256SUMS" in source


def test_release_artifact_is_deterministic_and_checksums_are_published():
    source = WORKFLOW.read_text(encoding="utf-8")
    assert "git archive --format=tar" in source
    assert "gzip --no-name" in source
    assert "sha256sum" in source
    assert "files: dist/*" in source


def test_pypi_uses_immutable_artifact_from_validated_release_job():
    jobs = _workflow()["jobs"]
    build = jobs["python-artifacts"]
    assert build["needs"] == "release"
    assert build["permissions"] == {"contents": "read"}
    assert build["env"]["RELEASE_TAG"] == "${{ needs.release.outputs.release_tag }}"
    assert build["env"]["EXPECTED_TAG_OBJECT"] == "${{ needs.release.outputs.tag_object }}"
    assert build["steps"][0]["with"]["ref"] == "${{ needs.release.outputs.release_commit }}"
    assert [step["run"].splitlines()[0] for step in build["steps"] if "run" in step][:3] == [
        "python3 scripts/release_integrity.py verify",
        "python -m pip install build",
        "python scripts/verify_cli_artifact.py python-dist",
    ]
    assert build["steps"][-1]["with"]["path"].splitlines() == [
        "python-dist/*.whl",
        "python-dist/*.tar.gz",
    ]
    assert build["outputs"]["artifact_id"] == "${{ steps.upload.outputs.artifact-id }}"

    publish = jobs["pypi"]
    assert publish["needs"] == ["python-artifacts", "pypi-recovery"]
    assert "needs.python-artifacts.result == 'success'" in publish["if"]
    assert publish["environment"] == "pypi"
    assert publish["permissions"] == {"id-token": "write"}
    download, check, upload = publish["steps"]
    assert download["with"]["artifact-ids"] == (
        "${{ needs.python-artifacts.outputs.artifact_id || needs.pypi-recovery.outputs.artifact_id }}"
    )
    assert download["with"]["merge-multiple"] is True
    assert check["env"]["EXPECTED_DIGEST"] == (
        "${{ needs.python-artifacts.outputs.checksums_digest || needs.pypi-recovery.outputs.checksums_digest }}"
    )
    assert re.fullmatch(r"pypa/gh-action-pypi-publish@[0-9a-f]{40}", upload["uses"])
    assert upload["with"] == {"packages-dir": "python-dist/", "attestations": True}


@pytest.mark.skipif(shutil.which("sha256sum") is None, reason="release uses GNU sha256sum")
@pytest.mark.parametrize("mutation", [None, "tampered", "extra", "missing"])
def test_publish_distribution_check_rejects_mutated_set(tmp_path, mutation):
    jobs = _workflow()["jobs"]
    record = next(step for step in jobs["python-artifacts"]["steps"] if step.get("id") == "checksums")
    check = jobs["pypi"]["steps"][1]
    wheel = tmp_path / "test.whl"
    sdist = tmp_path / "test.tar.gz"
    output = tmp_path.parent / f"{tmp_path.name}-output"
    wheel.write_bytes(b"wheel")
    sdist.write_bytes(b"sdist")
    subprocess.run(
        ["bash", "-c", record["run"]], cwd=tmp_path, env={**os.environ, "GITHUB_OUTPUT": str(output)}, check=True
    )
    digest = output.read_text().strip().removeprefix("digest=")
    if mutation == "tampered":
        wheel.write_bytes(b"modified")
    elif mutation == "extra":
        (tmp_path / ".extra").touch()
    elif mutation == "missing":
        sdist.unlink()
    result = subprocess.run(["bash", "-c", check["run"]], cwd=tmp_path, env={**os.environ, "EXPECTED_DIGEST": digest})
    assert (result.returncode == 0) == (mutation is None)


def test_dispatch_is_verify_only_by_default_and_cannot_run_release_jobs():
    workflow = _workflow()
    assert workflow[True]["workflow_dispatch"]["inputs"]["publish_recovery"]["default"] is False
    jobs = workflow["jobs"]
    assert jobs["release"]["if"] == "github.event_name == 'push'"
    for job in ("container", "python-artifacts"):
        assert jobs[job]["needs"] == "release"
        assert "if" not in jobs[job]

    recovery = jobs["pypi-recovery"]
    assert recovery["if"] == (
        "github.event_name == 'workflow_dispatch' && github.repository == 'OWASP/openshield' && "
        "github.ref == 'refs/heads/main' && github.ref_protected"
    )
    assert recovery["permissions"] == {"actions": "read", "contents": "read"}
    assert "environment" not in recovery
    _, source, download, verify, stage = recovery["steps"]
    assert source["run"] == "python3 -m scripts.recover_pypi_v040 source"
    assert download["with"] == {
        "github-token": "${{ github.token }}",
        "run-id": "${{ steps.source.outputs.run_id }}",
        "artifact-ids": "${{ steps.source.outputs.artifact_id }}",
        "path": "python-dist",
        "merge-multiple": True,
    }
    assert verify["run"] == "python3 -m scripts.recover_pypi_v040 distributions python-dist"
    assert stage["if"] == "inputs.publish_recovery"
    assert (
        "github.ref_protected && inputs.publish_recovery && needs.pypi-recovery.result == 'success'"
        in jobs["pypi"]["if"]
    )
