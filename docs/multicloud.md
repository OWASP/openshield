# Connect your clouds

Start with the [standalone CLI](cli.md) if the customer wants a local assessment. For the console, use a matching API and worker version and run [database migrations](database-migrations.md) before admitting scans.

| Provider | Default hosted behavior | Shared inventory mode |
| --- | --- | --- |
| Azure | Native subscription scanner, compliance, attack paths, investigations and proposed fixes | Existing Azure path with coverage on new scans |
| AWS | 17 checks, attack tests and proposed fixes for public buckets | 35 controls, up to 37 with optional policies |
| Contabo | External collections until a customer is pinned and listed | 15 controls, up to 18 with optional policies |
| Google Cloud | 11 checks, attack tests and proposed fixes for public buckets | 16 controls from Cloud Asset Inventory and project IAM |
| Other | External collections | No native inventory reader |

The inventory mode uses the CLI readers and rules in the worker. It replaces the default AWS or Google Cloud checks for new scans on the selected provider. Counts overlap and vary in applicability. The mode is read-only. It rejects [attack tests](attack-test.md) and does not add automated changes. Compare coverage before switching profiles because different rule and resource IDs can change finding history. Azure compliance, derived paths, CVE enrichment and provider-specific [investigations](investigations.md) retain their existing scope.

## Configure a deployment

Use approved account references with no credentials in them. Here is an example for an install scanning three clouds.

```dotenv
OPENSHIELD_AUTHORIZED_ACCOUNTS=aws:123456789012,contabo:12345,gcp:my-project
OPENSHIELD_CONTABO_CUSTOMER_ID=12345
OPENSHIELD_INVENTORY_PROVIDERS=aws,gcp
```

- Keep the deployment list, provider selection and customer pin consistent on the API, workers and any MCP service. Existing Azure subscription settings still work. Session account claims further restrict access.
- In the self-hosted install, set these values in `deploy/.env` and rerun `./deploy/install.sh`. For the development Compose stack use `.env`. On a managed service such as Render, configure the same variables in each service's environment. Inject cloud credentials only where the scans run. Keep secrets out of images, reports, frontend settings and source control.
- Set optional worker policies with `OPENSHIELD_AWS_OWNER_TAGS` or `OPENSHIELD_CONTABO_OWNER_TAGS` (comma-separated), `OPENSHIELD_MAX_SNAPSHOT_AGE_DAYS` (both) and `OPENSHIELD_MIN_SNAPSHOT_VALID_DAYS` (Contabo). The [control descriptions](cli.md#server-inventory-and-recovery-evidence) explain applicability.
- Run `docker compose -f deploy/compose.yml exec worker python -m openshield.check` to verify basic connections. It skips import-only accounts. A successful preflight cannot verify every read, region or resource count.
- Under **Tasks**, select **New scan** and enter the approved account. The [API](api-reference.md#post-apiscanstrigger) and existing agent and [MCP](../openshield_mcp/README.md) tools use the same queue. Inspect the task and reconcile counts against the provider console. An incomplete run keeps its findings on that scan. Account-wide findings continue to use the last completed scan.

## AWS

Create a role named `openshield-reader` in each account. Attach the AWS managed
policy `SecurityAudit`, and trust the identity OpenShield runs as. Then set:

| Variable | Value |
| --- | --- |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` | The identity OpenShield runs as. Leave empty on an AWS host that has a role |
| `OPENSHIELD_AWS_ROLE_NAME` | `openshield-reader`. Leave empty to scan only the identity's own account |
| `OPENSHIELD_AWS_EXTERNAL_ID` | Optional, if the role's trust policy requires one |
| `OPENSHIELD_AWS_REGIONS` | Optional. Default: every region enabled in the account |

The default hosted checks cover the root user, password policy, user MFA, old access keys,
roles open to other accounts, permanent administrators,
public S3 buckets, open security groups, IMDSv1, public or unencrypted EBS, RDS
exposure and encryption, and CloudTrail.

For inventory mode, verify the [AWS read permissions](cli.md#aws-read-permissions) individually. Do not assume a managed policy covers every service or discovery call. The worker verifies the target account after assuming the role. If you supply temporary keys, set `AWS_SESSION_TOKEN` as well. `OPENSHIELD_AWS_REGIONS` takes a comma-separated subset of enabled regions. Account-wide reads still run.

## Google Cloud

Create a service account and grant it **Security Reviewer**
(`roles/iam.securityReviewer`) and **Browser** (`roles/browser`) on each project.
Enable the Cloud Resource Manager API in the project that owns the service
account and in each project you scan.

On a Google Cloud host, attach the service account to the host. Elsewhere, set
`OPENSHIELD_GCP_CREDENTIALS` to the content of its key file on one line:

```bash
echo "OPENSHIELD_GCP_CREDENTIALS=$(python3 -c 'import json; print(json.dumps(json.load(open("key.json"))))')" >> deploy/.env
```

The default hosted checks cover public roles, Owner and Editor service accounts and personal
accounts, old keys,
public buckets, open firewall rules, default service accounts on instances, and
Cloud SQL exposure and encryption. An API that is turned off counts as unused.

Inventory mode needs the [Google Cloud Asset Inventory and IAM reads](cli.md#google-cloud). Use a project ID for the hosted account. A denied or disabled inventory read creates a coverage gap.

## Contabo

Pin one customer per worker deployment. Both `OPENSHIELD_CONTABO_CUSTOMER_ID` and its `contabo:<id>` entry in `OPENSHIELD_AUTHORIZED_ACCOUNTS` are required for native scanning. Use the exact customer ID from the provider for the pin. The worker verifies the active customer with a user-list read before collecting server evidence. Other customers remain import-only.

Supply `CONTABO_ACCESS_TOKEN` or the four [Contabo API credentials and read permissions](cli.md#contabo). Each Object Storage allocation needs its own `CONTABO_S3_CREDENTIALS` entry. Missing S3 access produces an explicit gap. Compare instance counts with the client, including tag restrictions, dedicated products and any servers outside the instance API.

## Client report

Sign in and select **Tasks → Client report**. Choose approved accounts, enter client-safe labels, then set priorities and requirements. Copy the report for review. **Copy plan** contains account references and belongs in private client storage. The same [JSON plan](cli.md#one-client-report) works with `openshield report` and `POST /api/scans/report`.

The report uses the latest completed or incomplete scan per account. It warns when a newer attempt has no results. Legacy and imported findings remain visible with inventory marked unavailable. Plans requiring specific AWS regions need a native inventory scan with verifiable regions. The report never starts a scan or calls a model.

## Collection delivery

Prefer native scanning when the console needs inventory and coverage. For findings-only delivery, first [export a complete scan](cli.md#optional-collection-export) and inspect it privately. Send the resulting collection with an operator token supplied through `OPENSHIELD_TOKEN`.

```sh
python -m openshield.ocsf collection.json --account contabo:12345 --url https://openshield.example.com
```

The sender checks the expected account before transmission. Reuse the same document on retry. A completed collection replaces the account's previous result for current findings. Do not mix partial exports or unrelated collectors for an account.

## Any other cloud

Run a scanner that writes [OCSF](https://ocsf.io) findings as a JSON list, then
send the file with an operator token:

```bash
export OPENSHIELD_TOKEN=...
python -m openshield.ocsf results.json --account oracle:my-tenancy --url https://openshield.example.com
```

On the OpenShield host, you can use the container instead:

```bash
docker compose -f deploy/compose.yml exec -T -e OPENSHIELD_TOKEN api \
  python -m openshield.ocsf - --account oracle:my-tenancy < results.json
```

Failed checks become findings. Each file replaces the account's earlier result,
so send the full output, including passed checks, and not only new failures.
Sending the same file again changes nothing. One file holds one account and at
most 5,000 findings.

To write your own collector, follow the
[contract for collectors](console-integration.md#contract-for-collectors).
Azure results are not accepted this way.

## Not verified

Automated tests use synthetic cloud responses, local PostgreSQL and packaged CLI installations. The browser tests exercise the API and console with simulated providers. These results do not verify live tenant permissions, full estate coverage or the recoverability of client data. Complete [client validation](cli.md#client-validation) before sign-off.
