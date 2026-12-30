# OpenShield cloud scanner CLI

The `owasp-openshield` distribution provides the standalone `openshield` command for Azure, AWS, Contabo and Google Cloud. It discovers resources in an authorized scope, runs applicable checks locally and prints findings in text or JSON. The dashboard, API, worker, AI agent and MCP server are separate deployment components.

> **Package name:** Install `owasp-openshield`, then run `openshield`. The separate `openshield` distribution on PyPI belongs to an unrelated antivirus project.

## Quick start

Python 3.11 or later is required.

```sh
python -m pip install owasp-openshield
openshield --version
openshield scan --help
openshield scopes --provider azure
openshield scan --subscription-id YOUR-AZURE-SUBSCRIPTION-UUID
openshield scan --provider aws --profile YOUR-AWS-PROFILE --format json
openshield scan --provider contabo --format json
openshield scan --provider gcp --project-id YOUR-PROJECT-ID --format json
```

Set up the selected provider first. Azure uses `DefaultAzureCredential` and accepts `AZURE_SUBSCRIPTION_ID`. AWS uses the SDK credential chain. Google Cloud uses Application Default Credentials. Contabo accepts `CONTABO_ACCESS_TOKEN` or API credentials and needs separate S3 credentials to check buckets. Use a dedicated read identity and consult the guide for required permissions.

Use `openshield report --plan client.json aws.json contabo.json` to group explicit-provider JSON scans by approved target, owner and priority. The [plan example](https://github.com/OWASP/openshield/blob/main/docs/cli.md#one-client-report) includes scope and freshness requirements. Missing or unresolved evidence returns exit code `2` with the available findings. `openshield export --help` describes offline collection export for eligible complete scans. Neither command sends data.

Completed runs exit `0` even when findings are present. Invalid configuration, access failures and incomplete scans exit `2`. The scanner never executes remediation playbooks.

Coverage varies by provider. Review `coverage`, `evaluations` and `failed_rule_ids` before interpreting results. Some Azure rules report `UNKNOWN`. Inventory entries and zero findings cannot establish compliance. Protect scan output as sensitive operational data.

Read the [full CLI guide](https://github.com/OWASP/openshield/blob/main/docs/cli.md), [source](https://github.com/OWASP/openshield), [security policy](https://github.com/OWASP/openshield/blob/main/.github/SECURITY.md), and [release verification guide](https://github.com/OWASP/openshield/blob/main/docs/release-verification.md).
