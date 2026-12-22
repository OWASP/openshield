# OpenShield scanner CLI

The standalone CLI scans one authorized Azure subscription, AWS account, Contabo customer or Google Cloud project at a time. Start with `scopes` when the asset list is unknown. The client must supply a read identity and approve the scope. No server list, guest login, dashboard, database or hosted service is required.

## Install this checkout

Use Python 3.11 or later in a clean environment. From a reviewed Git checkout with release tags, run the following commands. A previously published package may have only the Azure commands.

```sh
python -m venv .venv
. .venv/bin/activate                 # Windows PowerShell uses .venv\Scripts\Activate.ps1
python -m pip install .
python -m pip check
openshield --version
openshield scan --help
openshield scopes --help
```

For client distribution, install the reviewed wheel with `python -m pip install /path/to/owasp_openshield-<version>-py3-none-any.whl` in a fresh environment. Replace the path and version with the actual artifact. The Python project name is `owasp-openshield`. The `openshield` project on PyPI belongs to another publisher. See the [release guide](release-verification.md).

## Discover scopes and run scans

Run only the commands for the provider you have permission to inspect. All IDs and profile names below are examples. Use `--format json` on either command for automation. A partial scope list exits 2 even if some targets are visible. Scope discovery never switches accounts or scans the returned list.

### Azure

```sh
openshield scopes --provider azure
openshield scan --subscription-id 00000000-0000-0000-0000-000000000001
openshield scan --provider azure --subscription-id 00000000-0000-0000-0000-000000000001 --format json
```

`openshield scan` still defaults to Azure and accepts `AZURE_SUBSCRIPTION_ID`. The original invocation preserves the legacy output and exit behavior. Adding `--provider azure` includes Azure Resource Graph inventory, evaluation counts and gaps. A partial or missing Resource Graph snapshot makes this explicit scan incomplete, even if direct SDK checks return findings.

Use `DefaultAzureCredential` with an approved workload identity, service principal or local `az login`. The CLI checks token acquisition and subscription read access. Some rules also require Microsoft Graph, Azure DevOps or workload-specific read access. For example, `AZ-IDN-004` reads both role definitions and [PIM eligibility schedules](https://learn.microsoft.com/en-us/graph/api/rbacapplication-list-roleeligibilityschedules?view=graph-rest-1.0). A denied schedules request leaves that rule incomplete. Review the organization's [governance policy](governance-rules.md) when `POLICY_UNAVAILABLE` appears.

### AWS

```sh
openshield scopes --provider aws --profile client-audit
openshield scan --provider aws --profile client-audit --account-id 123456789012 --format json
openshield scan --provider aws --profile client-audit --region eu-west-1 --region us-east-1
```

Use the AWS SDK credential chain or an approved profile. STS identifies the current account. `--account-id` verifies it before inventory. Scan each additional account with an appropriate profile. Scope discovery also calls [Organizations ListAccounts](https://docs.aws.amazon.com/organizations/latest/APIReference/API_ListAccounts.html). A denial leaves the caller's account visible with incomplete discovery. This permission is optional for a scan.

The default scan enumerates all enabled regions. Repeating `--region` limits regional checks. IAM and general-purpose S3 bucket checks run once across the account even when regions are selected. Review `coverage.regions` and `coverage.excluded_regions`. [Resource Groups Tagging API](https://docs.aws.amazon.com/resourcegroupstagging/latest/APIReference/API_GetResources.html) provides additional type counts for tagged or previously tagged resources. It cannot enumerate every untagged service.

The following API actions describe the current read surface. Scope each permission to the resources and regions that the client approves wherever the service allows it.

| Area | API actions |
| --- | --- |
| Scope and IAM | `sts:GetCallerIdentity`, `iam:GetAccountSummary`, `iam:ListUsers`, `iam:GetLoginProfile`, `iam:ListMFADevices`, `iam:ListAttachedUserPolicies`, optional `organizations:ListAccounts` |
| Buckets | `s3:ListAllMyBuckets`, `s3:GetBucketPublicAccessBlock`, `s3:GetBucketPolicyStatus`, `s3:GetBucketAcl`, `s3:GetBucketVersioning` |
| Compute and networking | `ec2:DescribeRegions`, `ec2:DescribeSecurityGroups`, `ec2:DescribeInstances`, `ec2:DescribeVolumes`, `ec2:DescribeVpcs`, `ec2:DescribeFlowLogs`, `tag:GetResources` |
| Data and clusters | `rds:DescribeDBInstances`, `rds:DescribeDBClusters`, `eks:ListClusters`, `eks:DescribeCluster` |
| Audit and keys | `cloudtrail:DescribeTrails`, `cloudtrail:GetTrailStatus`, `kms:ListKeys`, `kms:DescribeKey`, `kms:GetKeyRotationStatus`, `secretsmanager:ListSecrets` |

### Contabo

```sh
openshield scopes --provider contabo
openshield scan --provider contabo --format json
```

Inject `CONTABO_ACCESS_TOKEN` through the runtime secret store. Alternatively provide `CONTABO_CLIENT_ID`, `CONTABO_CLIENT_SECRET`, `CONTABO_API_USER` and `CONTABO_API_PASSWORD` for the [Contabo API](https://api.contabo.com/) token exchange. Scope discovery reads the customer ID from visible users. A scan uses the authenticated customer and rejects inconsistent customer IDs. Permit list access for users, firewalls, compute instances, snapshots, object storage allocations, private networks, virtual IPs and DNS zones.

[Contabo Object Storage](https://docs.contabo.com/docs/storage/object-storage/) uses separate S3 credentials. If storage allocations exist, supply `CONTABO_S3_CREDENTIALS` through a secret store as a JSON object in the form `{"<objectStorageId>":{"access_key_id":"<key>","secret_access_key":"<secret>"}}`. Each entry must correspond to the named allocation. Grant bucket listing, bucket ACL and versioning reads. The scanner uses a fixed set of Contabo storage endpoints and explicit keys. It never falls back to an AWS profile for Contabo. Missing keys produce `S3_CREDENTIALS_REQUIRED`. An unsupported endpoint or a denied read leaves a coverage gap.

### Google Cloud

```sh
openshield scopes --provider gcp --format json
openshield scan --provider gcp --project-id example-project --format json
```

Use Application Default Credentials (ADC), for example an approved workload identity or `gcloud auth application-default login` for local testing. Supply the project ID or number explicitly to pin the target. Omitting it uses the ADC project. The CLI verifies the project is active, lists [Cloud Asset Inventory resources](https://docs.cloud.google.com/asset-inventory/docs/list-assets) and reads direct project IAM bindings. Resource Manager's `getIamPolicy` read uses HTTP POST.

Enable the Resource Manager and Cloud Asset Inventory APIs for the authorized environment. Reads require `resourcemanager.projects.get`, `resourcemanager.projects.getIamPolicy`, `cloudasset.assets.listResource` and `serviceusage.services.use` on the applicable projects. The snapshot can lag changes. Review `coverage.read_time` and [supported asset types](https://docs.cloud.google.com/asset-inventory/docs/asset-types).

## What gets evaluated

The same `ScanEngine` evaluates provider evidence and reports findings. The Azure manifest and existing `AZ-*` identifiers remain intact. Equivalent checks reuse the Azure decision and portable framework references. Other providers use unprefixed control IDs. Azure-specific CIS numbers and Azure commands stay on Azure results. Framework references provide supporting evidence only.

For example, an inbound rule allowing TCP ports 20–25 from all IPv4 or IPv6 addresses includes SSH. The Azure NSG, AWS security group, Contabo firewall and Google Cloud firewall readers pass those ports and sources to the same check. The result is a HIGH finding under `AZ-NET-001` on Azure and `NET-001` elsewhere. For an explicit provider, `coverage.control_ids` lists the controls selected for the scan. Count individual evaluations separately because one control can inspect many resources.

| Provider | Current checks and boundaries |
| --- | --- |
| Azure | Existing manifest, subscription rules and legacy playbook links. Resource Graph and SDK rules can see different sets of resources. |
| AWS | Root MFA flag, console-user MFA, direct AdministratorAccess, bucket versioning, ACLs, policy and public blocks, security group SSH/RDP grants, VPC flow logs, EC2 metadata tokens, EBS/RDS encryption, RDS public instances and backup retention, EKS public endpoint ranges, eligible KMS key rotation, Secrets Manager rotation and active regional CloudTrail coverage. |
| Contabo | Enabled-user TOTP, active firewall SSH/RDP grants, firewall assignment, instance snapshot presence, bucket ACLs and versioning. Private networks, virtual IPs and DNS zones are inventory only. |
| Google Cloud | Direct public project bindings, active user-managed service account keys, VPC firewall SSH/RDP grants, instance IP forwarding, subnet flow logs, bucket versioning, uniform access and local public access prevention, Cloud SQL backups, public IPv4 and TLS, GKE legacy authorization and public IP endpoint ranges, KMS rotation and Secret Manager rotation notifications. Other visible asset types appear as inventory only. |

These are configuration checks. A firewall grant alone cannot establish effective reachability. Review rule priority, attachments and guest firewalls. Bucket policy inheritance, centralized AWS root management, central flow logging and secret rotation handlers require context. A snapshot alone cannot prove recoverability. The CLI does not inspect guest operating systems, objects or secret values.

## Output and exit status

| Exit | Meaning |
| --- | --- |
| 0 | Discovery or the selected checks completed. Findings may be present. |
| 2 | Invalid arguments, failed authentication or preflight, incomplete discovery or evaluation, or scanner failure. |

`--format json` prints findings, evaluations, failed rule IDs and the severity contract version. With an explicit provider, inspect `provider`, `scope`, `inventory` and `coverage`. A successful empty collection produces `NOT_APPLICABLE`. Missing evidence can produce `UNKNOWN`. A denied call or truncated listing can produce `ERROR`. Partial results retain earlier findings. Review `coverage.gaps`, `coverage.unsupported`, `coverage.limitations` and `failed_rule_ids`. An inventory-only type has no pass or fail decision. A completed scan describes selected checks only. Scores are withheld on incomplete provider scans or known unassessed asset types. Scores across providers have different denominators and should not be compared.

Azure legacy rules can return findings while their evaluations remain `UNKNOWN`. Review the [evaluation contract](../scanner/evaluation.py) and [migration work](https://github.com/OWASP/openshield/issues/380). The explicit Azure report suppresses the score when unknown evaluations remain. The original Azure invocation retains its existing behavior.

## Remediation and safety

The scanner never executes a playbook. Existing Azure findings still point to their Azure scripts. For other providers, use the finding's `rule_id` and full `resource_id` with the separately invoked playbook. The default preview performs no authentication or writes.

```sh
python -m playbooks.cli.fix_cloud STOR-011 aws://123456789012/s3/bucket/example-bucket --profile client-audit
```

Manual steps are required for changes such as access restrictions, MFA enrollment and data migration. For supported changes only, an authorized operator can run the reviewed command with `--apply` and a separate change identity. This can affect access, compatibility or cost. Confirm the account, project or customer, the exact target, a rollback plan and the change window first. The playbook can enable bucket versioning on AWS, Contabo and Google Cloud, set AWS bucket public access blocks, require EC2 metadata tokens, enable eligible AWS KMS rotation or request a Contabo snapshot. A successful request still requires a rescan and service verification.

Keep secrets out of command arguments and the repository. Treat reports as sensitive because they include identifiers and configuration evidence. The scanner prints results locally and does not upload them to the hosted OpenShield API.

## Package and release blueprint

```mermaid
flowchart LR
  Tag[Signed release tag] --> Build[Build wheel and sdist]
  Build --> Verify[Validate exact wheel and sdist]
  Verify --> PyPI[Approve Trusted Publishing]
  PyPI --> Consumer[pip install owasp-openshield]
  Consumer --> CLI[openshield scan]
  CLI --> Cloud[Selected cloud read APIs]
```

The package contains `openshield`, the standalone `scanner` modules and all `scanner.rules` modules, `contracts/severity.v1.json`, and referenced `playbooks/cli` scripts. It excludes the API, worker entry points, database, frontend, website, tests, and deployment files. `scanner/engine.py` imports scanner metrics from `openshield.metrics`; `api.observability` re-exports the same collectors for the hosted services.

Package CI builds and installs both Python artifacts on Linux, macOS, and
Windows. The tag workflow validates the release artifacts on Linux and passes
those exact distributions to the protected PyPI job. GitHub Releases carries
the source archive, SBOM, checksums, and their provenance attestations.
