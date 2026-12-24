# Connect your clouds

| Cloud | How | What you get |
| --- | --- | --- |
| Azure | Built-in scanner | All rules, compliance, attack paths, attack tests, investigations and proposed fixes |
| AWS | Built-in scanner | 17 read-only checks, attack tests, and proposed fixes for public buckets |
| Google Cloud | Built-in scanner | 11 read-only checks, attack tests, and proposed fixes for public buckets |
| Any other | Send results from another scanner | Findings, assets, reviews, notifications and agents |

Compliance scores, derived attack paths and CVE lookup cover Azure only. See
[Attack test](attack-test.md) and [Investigations](investigations.md).

An account is written `<provider>:<account id>`, such as `aws:123456789012`,
`gcp:my-project` or `oracle:my-tenancy`. List every account this install may
read, separated by commas:

```bash
OPENSHIELD_AUTHORIZED_ACCOUNTS=aws:123456789012,gcp:my-project,oracle:my-tenancy
```

For the self-hosted install, put this page's settings in `deploy/.env` and run
`./deploy/install.sh` again. To scan, open **Tasks**, choose **New scan** and
enter the account.

To test the connection to every listed account, run
`docker compose -f deploy/compose.yml exec worker python -m openshield.check`.
The install script does this for you.

A check that could not read what it needs is never shown as passed. The scan's
page lists it under "This result is incomplete".

## AWS

Create a role named `openshield-reader` in each account. Attach the AWS managed
policy `SecurityAudit`, and trust the identity OpenShield runs as. Then set:

| Variable | Value |
| --- | --- |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` | The identity OpenShield runs as. Leave empty on an AWS host that has a role |
| `OPENSHIELD_AWS_ROLE_NAME` | `openshield-reader`. Leave empty to scan only the identity's own account |
| `OPENSHIELD_AWS_EXTERNAL_ID` | Optional, if the role's trust policy requires one |
| `OPENSHIELD_AWS_REGIONS` | Optional. Default: every region enabled in the account |

The checks cover the root user, password policy, user MFA, old access keys,
roles open to other accounts, permanent administrators,
public S3 buckets, open security groups, IMDSv1, public or unencrypted EBS, RDS
exposure and encryption, and CloudTrail.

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

The checks cover public roles, Owner and Editor service accounts and personal
accounts, old keys,
public buckets, open firewall rules, default service accounts on instances, and
Cloud SQL exposure and encryption. An API that is turned off counts as unused.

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

These checks were tested with fake answers. AWS requests and answers were
validated against the AWS service definitions in botocore, and Google request
paths and field names were compared with its published API definitions. No real
AWS account, Google Cloud project or scanner file has been used yet.
