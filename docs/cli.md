# OpenShield scanner CLI

The standalone CLI runs the Azure rule engine on your machine and prints a scan result. The dashboard, hosted API and worker, AI agent, and MCP server are separate repository deployments. The Python distribution is `owasp-openshield`; the command is `openshield`. The `openshield` project on PyPI belongs to another publisher.

## Install and authenticate

Python 3.11 or later is required. Install the standalone scanner from PyPI once v0.4.0 is published.

```sh
python -m venv .venv
. .venv/bin/activate                 # Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install owasp-openshield==0.4.0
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

## Output and exit status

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

## Chat with the agent

`openshield chat` is a terminal client for the OpenShield agent API. It does not scan
locally. It sends your questions to a running OpenShield API, which uses its own database,
tools and AI provider, and streams the answer back.

```sh
export OPENSHIELD_API_URL=https://your-openshield-api.example.com
export OPENSHIELD_TOKEN=<your API token>

openshield chat                          # interactive session
openshield chat "what is my worst exposure?"   # one question, then exit
openshield chat --resume                 # continue your latest conversation
```

### Signing in without a pasted token

If the API runs in `oidc` mode (see [authentication](security/authentication.md)), people can
sign in with their Microsoft Entra account instead of handling a token:

```sh
export OPENSHIELD_OIDC_CLIENT_ID=<app registration client id>
export OPENSHIELD_OIDC_TENANT=<tenant id>        # optional, defaults to "organizations"
openshield chat --login
```

The CLI prints a short code and a Microsoft URL, you approve the sign-in in a browser, and the
chat starts. The token is held in memory and refreshed silently while the session runs. It is
never written to disk, so you sign in again for each new session. `OPENSHIELD_OIDC_SCOPE`
overrides the default scope `api://<client id>/.default`.

One-time setup by an admin: register an Entra app for OpenShield, expose an API scope, enable
"Allow public client flows" (device code), assign the OpenShield roles (`viewer`, `operator`,
`admin`) as app roles, and point the API at it with `OPENSHIELD_AUTH_MODE=oidc`, `OIDC_ISSUER`,
`OIDC_AUDIENCE` and `OIDC_JWKS_URL`. A static `OPENSHIELD_TOKEN` always takes priority when set.

Inside a session: `/new`, `/history`, `/resume <n>`, `/config`, `/help`, `/exit`. Press
Ctrl+C while a reply is streaming to stop it, and Ctrl+D to quit.

| Setting | Source |
|---|---|
| API URL | `--url`, then `OPENSHIELD_API_URL`, then `http://localhost:5000` |
| Token | `OPENSHIELD_TOKEN` (preferred, since `--token` shows up in process lists) |
| Azure subscription | `--subscription`, then `AZURE_SUBSCRIPTION_ID`, then the server default |

Safety notes: the client strips terminal control characters from everything it prints
(scan data such as resource names is attacker influenced), and it refuses to send your
token over plain `http://` to any host except loopback (`localhost`, `127.0.0.1`, `::1`) unless you set
`OPENSHIELD_ALLOW_INSECURE=1`. The agent reads data and explains fixes. It does not change
your cloud resources from chat; the only action it can take is queuing a scan, and only if your role is `operator` or `admin`.

## Troubleshooting

- `authentication_failed`: renew the credential used by `DefaultAzureCredential`. For an Azure CLI login, run `az login`, then verify ARM token acquisition with `az account get-access-token --resource https://management.azure.com/ --subscription <id> --query expiresOn -o tsv`. This displays only the expiry. Never paste the token into an issue or PR.
- `subscription_unavailable`: verify the subscription ID, selected tenant, and read access with `az account show --subscription <id>`. Subscription Reader access alone may not cover Graph or Azure DevOps rules.
- `incomplete`: inspect `failed_rule_ids` in the result. If a packaged rule is missing or fails to import, reinstall a verified wheel. If a rule cannot query an Azure API, check the identity's service-specific permissions. Do not interpret the remaining findings as complete coverage.
- Package not found on PyPI: check whether the version appears on the official package page. Build a wheel from a reviewed checkout. Installing the unrelated `openshield` distribution will not provide this CLI.

**Coverage limit:** Most legacy rules have not yet migrated to per-resource `evaluate()` results. Their `UNKNOWN` evaluation placeholders mean that a zero-finding completed scan is not proof that every resource was inspected or compliant. See the [evaluation contract](../scanner/evaluation.py) and [rule migration epic](https://github.com/OWASP/openshield/issues/380). Some Azure SDK helpers handle service failures internally; the CLI's subscription preflight cannot prove that every downstream API call succeeded. Review `evaluations` and rule logs before making assurance claims.

## Safety and data handling

- The scanner reads Azure state. Packaged playbooks are reference files; the CLI never runs them.
- JSON and readable findings can contain Azure resource IDs, names, and configuration evidence. Store outputs as sensitive operational data and redact them before posting in an issue or PR.
- Error output avoids echoing raw Azure exception bodies, credentials, and tokens. The CLI does not persist scans locally or send findings to OpenShield's hosted API.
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
