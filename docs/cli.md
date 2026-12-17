# OpenShield CLI

Use `openshield scan` to run the Azure rule engine locally. Use `openshield ask`
from a checkout that includes the command to query a running CSPM AI API. The
Python distribution is `owasp-openshield`, and its command is `openshield`.

## Install and authenticate

Python 3.11 or later is required. Install the published scanner from PyPI.

```sh
python -m venv .venv
. .venv/bin/activate                 # Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install owasp-openshield
python -m pip check
openshield --version
```

For maintainer setup and provenance verification, see the [release guide](release-verification.md).

The CLI uses Azure's `DefaultAzureCredential` chain. For local use, `az login` is one supported option. In automation, use an appropriate workload identity or service principal. Grant the identity read access to the subscription and to the specific resource APIs needed by the rules. Some identity and DevOps rules need additional Microsoft Graph or Azure DevOps permissions; a subscription Reader role alone does not prove their coverage. The CLI first acquires an Azure Resource Manager token and checks that the subscription is readable. It does not modify Azure resources.

```sh
openshield scan --subscription-id 00000000-0000-0000-0000-000000000001
openshield scan --subscription-id 00000000-0000-0000-0000-000000000001 --format json

# Alternative to repeating the flag:
export AZURE_SUBSCRIPTION_ID=00000000-0000-0000-0000-000000000001
openshield scan
```

The UUID above is an example, not a usable subscription. `openshield --help`, `openshield scan --help`, and `openshield --version` work without Azure credentials.

## Query CSPM AI (`openshield ask`, not yet in a PyPI release)

The PyPI 0.4.0 wheel provides `scan`. To use `ask` before a release includes it,
install the CLI from a checkout of the branch containing the command:

```sh
python -m pip install .
openshield ask --help
```

Start an OpenShield API with the agent configured. Set `OPENSHIELD_TOKEN` in
your environment to an API bearer token with a tenant claim authorised for the
subscription. The local Docker Compose API listens on port 8000:

```sh
openshield ask "What are my critical findings?" --url http://localhost:8000 --subscription <uuid>
```

You can set `OPENSHIELD_API_URL` and `AZURE_SUBSCRIPTION_ID` to omit the
corresponding flags. The default API URL is `http://localhost:5000`.
The optional `--framework` hint accepts `mcsb`, `cis`, or `iso27001`.
Prefer the environment variable to `--token`, which shows up in shell history and process lists. The command refuses to send the token over plain `http://` to any host except loopback (`localhost`, `127.0.0.1`, `::1`) unless `OPENSHIELD_ALLOW_INSECURE=1`, and strips terminal control characters from everything it prints.
The command prints the answer and execution metadata. A successful query exits
with status 0, and a configuration, connection, or API error exits with status 1.

## Scan output and exit status

Readable output shows the scan ID, subscription, status, finding count, each finding's severity, rule ID and resource ID, and failed rule IDs. `--format json` prints the existing scan result object, including `findings`, `evaluations`, `failed_rule_ids`, and `severity_contract_version`. On startup or configuration failure, JSON mode returns a small error object with `status`, `subscription_id`, `failed_rule_ids`, and `error`.

The following is **synthetic offline output** to explain the format. It is not evidence of an Azure scan:

```text
OpenShield scan offline-example
Subscription: 00000000-0000-0000-0000-000000000001
Status: completed
Findings: 1
  [HIGH] AZ-TEST-001: example-resource
Failed rules: none
```


| Exit | Meaning |
| --- | --- |
| 0 | The engine completed its run. Findings may be present. |
| 2 | Configuration or authentication failed, the subscription could not be read, a rule could not load or finish, or the scan failed. |

`status: incomplete` and `failed_rule_ids` identify a known rule failure. A rule may produce findings and still be incomplete. A missing packaged rule is reported by comparing the installed modules with `scanner/rules/manifest.txt`.

## Troubleshooting

- `authentication_failed`: renew the credential used by `DefaultAzureCredential`. For an Azure CLI login, run `az login`, then verify ARM token acquisition with `az account get-access-token --resource https://management.azure.com/ --subscription <id> --query expiresOn -o tsv`. This displays only the expiry. Never paste the token into an issue or PR.
- `subscription_unavailable`: verify the subscription ID, selected tenant, and read access with `az account show --subscription <id>`. Subscription Reader access alone may not cover Graph or Azure DevOps rules.
- `incomplete`: inspect `failed_rule_ids` in the result. If a packaged rule is missing or fails to import, reinstall a verified wheel. If a rule cannot query an Azure API, check the identity's service-specific permissions. Do not interpret the remaining findings as complete coverage.
- Package not found on PyPI: check whether the version appears on the official package page. Build a wheel from a reviewed checkout. Installing the unrelated `openshield` distribution will not provide this CLI.

**Coverage limit:** Most legacy rules have not yet migrated to per-resource `evaluate()` results. Their `UNKNOWN` evaluation placeholders mean that a zero-finding completed scan is not proof that every resource was inspected or compliant. See the [evaluation contract](../scanner/evaluation.py) and [rule migration epic](https://github.com/OWASP/openshield/issues/380). Some Azure SDK helpers handle service failures internally; the CLI's subscription preflight cannot prove that every downstream API call succeeded. Review `evaluations` and rule logs before making assurance claims.

## Safety and data handling

- The scanner reads Azure state. Packaged playbooks are reference files; the CLI never runs them.
- JSON and readable findings can contain Azure resource IDs, names, and configuration evidence. Store outputs as sensitive operational data and redact them before posting in an issue or PR.
- Error output avoids echoing raw Azure exception bodies, credentials, and tokens. `openshield scan` prints its results locally. `openshield ask` sends the question and subscription ID to the API you configure.
- Use a dedicated least-privilege identity for automated scans. Do not put client secrets in command arguments or checked-in files.
- An install from a local wheel proves that artifact can be installed. It does not prove that the package exists on PyPI or that a real subscription scan succeeded.

## Package and release blueprint

```mermaid
flowchart LR
  Tag[Signed release tag] --> Build[Build wheel and sdist]
  Build --> Verify[Validate exact wheel and sdist]
  Verify --> PyPI[Approve Trusted Publishing]
  PyPI --> Consumer[pip install owasp-openshield]
  Consumer --> CLI[openshield scan]
  CLI --> Azure[Azure Resource Manager and rule APIs]
```

The package contains `openshield`, the standalone `scanner` modules and all `scanner.rules` modules, `contracts/severity.v1.json`, and referenced `playbooks/cli` scripts. It excludes the API, worker entry points, database, frontend, website, tests, and deployment files. `scanner/engine.py` imports scanner metrics from `openshield.metrics`; `api.observability` re-exports the same collectors for the hosted services.

Package CI builds and installs both Python artifacts on Linux, macOS, and
Windows. The tag workflow validates the release artifacts on Linux and passes
those exact distributions to the protected PyPI job. GitHub Releases carries
the source archive, SBOM, checksums, and their provenance attestations.
