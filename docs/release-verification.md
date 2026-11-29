# Verifying OpenShield Releases

For the current OWASP-hosted container workflow, see
[container release integrity](container-release-integrity.md), including owner
opt-in, the new GHCR namespace and digest verification. The commands below retain
the historical source-artifact identity for releases from `openshield-org`;
for new OWASP-hosted source releases substitute `OWASP/openshield` in both
`--repo` and `--signer-workflow`.

OpenShield release artifacts are produced only from a GitHub-verified signed
annotated tag. GitHub Actions generates a deterministic source archive, a
CycloneDX SBOM and SHA-256 checksums, then creates identity-bound Sigstore
provenance attestations before uploading the files to the release.

## Verify checksums

Download all release assets into one directory, then run:

```bash
sha256sum --check SHA256SUMS
```

## Verify provenance

Install the GitHub CLI and verify each artifact against this repository:

```bash
gh attestation verify openshield-vX.Y.Z.tar.gz \
  --repo openshield-org/openshield \
  --signer-workflow openshield-org/openshield/.github/workflows/release.yml

gh attestation verify openshield-vX.Y.Z-sbom.cyclonedx.json \
  --repo openshield-org/openshield \
  --signer-workflow openshield-org/openshield/.github/workflows/release.yml

gh attestation verify SHA256SUMS \
  --repo openshield-org/openshield \
  --signer-workflow openshield-org/openshield/.github/workflows/release.yml
```

Successful verification proves that the artifact digest was attested by the
OpenShield release workflow for this public repository. It does not mean that
GitHub or Sigstore audited the source code.

## Maintainer release procedure

1. Confirm the release commit is on the approved `main` history and CI passes.
2. Create a signed annotated tag: `git tag -s vX.Y.Z -m "OpenShield vX.Y.Z"`.
   SSH signing may be used when Git is configured with `gpg.format=ssh`.
3. Verify locally with `git tag -v vX.Y.Z` using the project's trusted signer
   configuration.
4. Push only the tag: `git push origin vX.Y.Z`.
5. The workflow independently asks GitHub to verify the tag signature. A
   lightweight or unverified tag fails before artifacts are produced.
6. After publication, download and verify every asset using the commands above.

Existing historical lightweight tags are not retroactively described as signed.

## First PyPI publication

1. In [repository environments](https://github.com/OWASP/openshield/settings/environments),
   create `pypi`. Add an independent required reviewer, enable Prevent self-review,
   disable administrator bypass, and allow only the exact release tag `v0.4.0`
   under Selected branches and tags. Update the tag allowlist for later versions.
2. Recheck the [package name](https://pypi.org/project/owasp-openshield/).
   Register a [pending GitHub publisher](https://pypi.org/manage/account/publishing/)
   with project `owasp-openshield`, owner `OWASP`, repository `openshield`,
   workflow `release.yml`, and environment `pypi`. Pending registration does
   not reserve the name. The first successful upload creates the PyPI project.
3. Confirm the release preparation commit is on official `main` and required
   CI passed. Check that the target tag does not exist locally or remotely, then
   create and verify the signed annotated tag. Replace the SHA with the approved
   commit that contains the release preparation changes.

   ```sh
   set -eu
   git fetch owasp main dev
   release_commit=APPROVED_MAIN_COMMIT_SHA
   git merge-base --is-ancestor "$release_commit" owasp/main
   test -z "$(git tag --list v0.4.0)"
   existing_tag=$(git ls-remote owasp refs/tags/v0.4.0)
   test -z "$existing_tag"
   git tag -s -m "OpenShield v0.4.0" v0.4.0 "$release_commit"
   git tag -v v0.4.0
   git push owasp refs/tags/v0.4.0:refs/tags/v0.4.0
   ```

4. In the Signed Release Actions run, confirm signed-tag and main-ancestry
   verification and the Python artifact validation passed. An independent
   reviewer approves the `pypi` deployment. GitHub Releases and the Docker
   workflow retain their separate publication controls.
5. Verify both distributions on PyPI, then smoke-test a fresh install. On the
   PyPI file details pages, confirm the publisher is `OWASP/openshield`, the
   workflow is `release.yml`, and the environment is `pypi`.

   ```sh
   python3.11 -m venv .venv-verify
   . .venv-verify/bin/activate
   python -m pip install --index-url https://pypi.org/simple 'owasp-openshield==0.4.0'
   python -m pip check
   openshield --version
   openshield scan --help
   python -m pip install --index-url https://pypi.org/simple pypi-attestations
   pypi-attestations verify pypi --repository https://github.com/OWASP/openshield \
     pypi:owasp_openshield-0.4.0-py3-none-any.whl \
     pypi:owasp_openshield-0.4.0.tar.gz
   ```
