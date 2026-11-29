"""Verify the original OpenShield v0.4.0 distributions for PyPI recovery."""

import argparse
from email import policy
from email.parser import BytesParser
import hashlib
import json
import os
from pathlib import Path
import tarfile
import zipfile

from scripts.release_integrity import REPOSITORY, command, verify_signed_source

TAG = "v0.4.0"
COMMIT = "c933c50c2e0aa2dd918eb76956f7da3806acefa3"
TAG_OBJECT = "ae6e4f6b7186a511f7973c233fc2c2a7e9133053"
REPOSITORY_ID = 1220905802
WORKFLOW_ID = 309055233
RUN_ID = 46212113111
ARTIFACT_ID = 15289938312
ARTIFACT_NAME = "validated-python-distributions-1"
ARCHIVE_DIGEST = "sha256:c03bf6aaef1f8b32587093e3fa15b7fd24f6ac0adf54197e480096c1339078ff"
DISTRIBUTIONS_DIGEST = "a94119069c6d13a0d5d16154a096c2229ee63b2ba58475f1f168e04a7576dc63"
WHEEL = "owasp_openshield-0.4.0-py3-none-any.whl"
SDIST = "owasp_openshield-0.4.0.tar.gz"


def api(path):
    return json.loads(command(["gh", "api", f"repos/{REPOSITORY}/{path}"]))


def verify_source(get=api, verify_tag=verify_signed_source):
    run = get(f"actions/runs/{RUN_ID}/attempts/1")
    if (
        run["id"],
        run["run_attempt"],
        run["workflow_id"],
        run["path"],
        run["event"],
        run["status"],
        run["head_branch"],
        run["head_sha"],
        run["repository"]["id"],
        run["head_repository"]["id"],
    ) != (
        RUN_ID,
        1,
        WORKFLOW_ID,
        ".github/workflows/release.yml",
        "push",
        "completed",
        TAG,
        COMMIT,
        REPOSITORY_ID,
        REPOSITORY_ID,
    ):
        raise ValueError("Original release workflow identity does not match")

    artifact = get(f"actions/artifacts/{ARTIFACT_ID}")
    if (
        artifact["id"] != ARTIFACT_ID
        or artifact["name"] != ARTIFACT_NAME
        or artifact["expired"] is not False
        or artifact["digest"] != ARCHIVE_DIGEST
        or artifact["workflow_run"]
        != {
            "id": RUN_ID,
            "repository_id": REPOSITORY_ID,
            "head_repository_id": REPOSITORY_ID,
            "head_branch": TAG,
            "head_sha": COMMIT,
        }
    ):
        raise ValueError("Original validated artifact provenance does not match")

    verify_tag(TAG, COMMIT, TAG_OBJECT)
    return {"run_id": RUN_ID, "artifact_id": ARTIFACT_ID}


def verify_distributions(directory):
    wheel, sdist = directory / WHEEL, directory / SDIST
    if set(directory.iterdir()) != {wheel, sdist} or any(
        path.is_symlink() or not path.is_file() for path in (wheel, sdist)
    ):
        raise ValueError("Expected exactly the original v0.4.0 wheel and sdist")
    # Match the original sha256sum manifest, including file order and spacing.
    manifest = "".join(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n" for path in (wheel, sdist))
    digest = hashlib.sha256(manifest.encode("ascii")).hexdigest()
    if digest != DISTRIBUTIONS_DIGEST:
        raise ValueError("Distribution checksums do not match the original release")

    with zipfile.ZipFile(wheel) as archive:
        wheel_metadata = archive.read("owasp_openshield-0.4.0.dist-info/METADATA")
    with tarfile.open(sdist, "r:gz") as archive:
        with archive.extractfile("owasp_openshield-0.4.0/PKG-INFO") as metadata:
            sdist_metadata = metadata.read()
    for raw in (wheel_metadata, sdist_metadata):
        metadata = BytesParser(policy=policy.default).parsebytes(raw)
        if metadata.get_all("Name") != ["owasp-openshield"] or metadata.get_all("Version") != ["0.4.0"]:
            raise ValueError("Distribution names or versions do not match owasp-openshield 0.4.0")
    return {"digest": digest}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    modes.add_parser("source")
    modes.add_parser("distributions").add_argument("directory", type=Path)
    args = parser.parse_args()
    result = verify_source() if args.mode == "source" else verify_distributions(args.directory)
    print(json.dumps(result))
    if output := os.environ.get("GITHUB_OUTPUT"):
        with Path(output).open("a", encoding="utf-8") as stream:
            for key, value in result.items():
                print(f"{key}={value}", file=stream)


if __name__ == "__main__":
    main()
