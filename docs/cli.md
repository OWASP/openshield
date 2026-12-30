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

Use the AWS SDK credential chain or a client-approved profile. STS identifies the active account. Pin the expected ID with `--account-id` to catch a wrong profile before inventory. Scope discovery also calls [Organizations ListAccounts](https://docs.aws.amazon.com/organizations/latest/APIReference/API_ListAccounts.html). A denial keeps the caller's account visible with incomplete discovery. The scan itself needs no Organizations access. Select a suitable profile and run a separate scan for each authorized account.

OpenShield reads IAM, general-purpose S3 buckets, Route 53 hosted zones and domains, and CloudFront once per account. Route 53 Domains uses its commercial `us-east-1` endpoint. Regional checks run in all enabled regions by default. Repeat `--region` to limit them. Check `coverage.regions` and `coverage.excluded_regions` in the report.

Service APIs supply the configuration checks. The CLI also calls [Resource Explorer ListResources](https://docs.aws.amazon.com/resource-explorer/latest/apireference/API_ListResources.html) with account and region filters and the existing default view. This can surface untagged resources. A restricted or stale view can omit assets. An unavailable view produces `RESOURCE_EXPLORER_UNAVAILABLE`. The CLI never creates a view or enables a service. [Resource Groups Tagging](https://docs.aws.amazon.com/resourcegroupstagging/latest/APIReference/API_GetResources.html) adds currently or previously tagged resources. Additional ARNs are deduplicated and marked with `attributes.discovered_by`. They carry no assumed pass or fail decision. Native collection continues if either discovery API fails.

#### AWS read permissions

Restrict permissions to approved resources and regions wherever supported. Use a separate role for changes. The table identifies the reads performed by the CLI. In particular, [AWS authorizes ListResources with `resource-explorer-2:Search`](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsresourceexplorer.html). The `resource-explorer-2:Operation` condition can restrict that permission to `ListResources`.

| Area | IAM actions |
| --- | --- |
| Scope and discovery | `sts:GetCallerIdentity`, optional `organizations:ListAccounts` for scope discovery, `ec2:DescribeRegions`, `resource-explorer-2:Search`, `tag:GetResources` |
| Identity | `iam:GetAccountSummary`, [`iam:GetAccountPasswordPolicy`](https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetAccountPasswordPolicy.html), [`iam:ListAccessKeys`](https://docs.aws.amazon.com/IAM/latest/APIReference/API_ListAccessKeys.html), `iam:ListRoles`, `iam:ListUsers`, `iam:GetLoginProfile`, `iam:ListMFADevices`, `iam:ListAttachedUserPolicies` |
| S3 | `s3:ListAllMyBuckets`, `s3:GetBucketPublicAccessBlock`, `s3:GetBucketPolicyStatus`, `s3:GetBucketAcl`, `s3:GetBucketVersioning` |
| Compute and management | `ec2:DescribeInstances`, `ec2:DescribeImages`, `ec2:DescribeLaunchTemplates`, `autoscaling:DescribeAutoScalingGroups`, `cloudformation:ListStacks`, `ssm:DescribeInstanceInformation`, `ssm:DescribeInstancePatchStates` |
| Network | `ec2:DescribeSecurityGroups`, `ec2:DescribeVpcs`, `ec2:DescribeFlowLogs`, `ec2:DescribeAddresses`, `ec2:DescribeSubnets`, `ec2:DescribeNetworkInterfaces`, `ec2:DescribeRouteTables`, `ec2:DescribeInternetGateways`, `ec2:DescribeNatGateways`, `ec2:DescribeNetworkAcls`, `ec2:DescribeVpcEndpoints`, `ec2:DescribeVpcPeeringConnections` |
| Load balancing, edge and DNS | `elasticloadbalancing:DescribeLoadBalancers`, `elasticloadbalancing:DescribeTargetGroups`, `elasticloadbalancing:DescribeTargetHealth`, `route53:ListHostedZones`, `route53domains:ListDomains`, `cloudfront:ListDistributions` |
| Storage and recovery | `ec2:DescribeVolumes`, [`ec2:DescribeSnapshots`](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeSnapshots.html), [`ec2:GetEbsEncryptionByDefault`](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_GetEbsEncryptionByDefault.html), `elasticfilesystem:DescribeFileSystems`, `backup:ListBackupPlans`, `backup:ListBackupVaults`, `backup:ListProtectedResources` |
| Data services | `rds:DescribeDBInstances`, `rds:DescribeDBClusters`, `redshift:DescribeClusters`, `elasticache:DescribeReplicationGroups`, `elasticache:DescribeCacheClusters`, `dynamodb:ListTables` |
| Containers and applications | `eks:ListClusters`, `eks:DescribeCluster`, `ecs:ListClusters`, `ecs:ListServices`, `ecr:DescribeRepositories`, `lambda:ListFunctions`, `sqs:ListQueues`, `sns:ListTopics`, `apigateway:GET` on the `/restapis` and `/apis` collections |
| Audit and keys | `cloudtrail:DescribeTrails`, `cloudtrail:GetTrailStatus`, `logs:DescribeLogGroups`, `kms:ListKeys`, `kms:DescribeKey`, `kms:GetKeyRotationStatus`, `secretsmanager:ListSecrets` |

### Contabo

```sh
openshield scopes --provider contabo
openshield scan --provider contabo --customer-id 12345 --format json
```

Supply `CONTABO_ACCESS_TOKEN` through the runtime secret store. Alternatively set `CONTABO_CLIENT_ID`, `CONTABO_CLIENT_SECRET`, `CONTABO_API_USER` and `CONTABO_API_PASSWORD` for the [Contabo API](https://api.contabo.com/) token exchange. Scope discovery reads `GET /v1/me/accounts`. The visible user list can identify the active customer if account discovery is restricted. The CLI never switches customers. Use credentials for the target customer and `--customer-id` to reject a mismatch.

Grant read access to these Contabo API collections under `/v1`. The role must also be able to see the approved resources. Tag restrictions can hide resources even when a list request succeeds.

| Area | Paths |
| --- | --- |
| Access | `users`, `roles`, `me/accounts` for discovery |
| Compute and storage | `compute/instances`, `compute/instances/{instanceId}/snapshots` where supported, `compute/images?standardImage=false`, `object-storages` |
| Network and DNS | `firewalls`, `private-networks`, `vips`, `domains`, `dns/zones`, `dns/zones/{zoneName}/records` |
| Organization | `tags`, `tags/{tagId}/assignments` |

[Contabo Object Storage](https://docs.contabo.com/docs/storage/object-storage/) requires separate S3 credentials. Supply `CONTABO_S3_CREDENTIALS` through a secret store as a JSON object of the form `{"<objectStorageId>":{"access_key_id":"<key>","secret_access_key":"<secret>"}}`. Use the credentials for each named allocation. Permit bucket listing and reads of ACLs, policy and versioning. The scanner uses explicit keys and a fixed list of Contabo endpoints. It never falls back to an AWS profile. Missing credentials produce `S3_CREDENTIALS_REQUIRED`. A truncated allocation list marks the bucket checks incomplete while keeping verified results.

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
| AWS | 35 default controls, up to 37 with client policies. IAM including root, passwords and key age, S3 access and versioning, inbound grants, public IPs, subnet IPv4 defaults, flow logs, CloudFront HTTPS, domain locks, EC2 metadata and patch counts, EBS snapshots, volume use and encryption defaults, Backup Vault Lock, EBS/EFS/RDS/Redshift/ElastiCache encryption, public databases, RDS backups and deletion protection, cache TLS, ECR tag immutability, EKS endpoint ranges, KMS and secret rotation, CloudTrail logging. |
| Contabo | 15 default controls, up to 18 with client policies. Enabled-user TOTP, verified email, administrator and all-resource roles, inbound grants and firewall assignment, snapshot presence, domain locks and listed DNSSEC keys, bucket ACLs, unconditional public policy grants and versioning. |
| Google Cloud | 16 controls. Direct public project bindings, active user-managed service account keys, VPC firewall SSH/RDP grants, instance IP forwarding, subnet flow logs, bucket versioning, uniform access and local public access prevention, Cloud SQL backups, public IPv4 and TLS, GKE legacy authorization and public IP endpoint ranges, KMS rotation and Secret Manager rotation notifications. Other visible asset types appear as inventory only. |

On AWS and Contabo, `NET-032` covers unrestricted TCP ports 1433, 1521, 3306, 5432, 6379 and 27017. `NET-033` covers TCP 445 and 2049. A single all-TCP grant from any address raises the associated portable findings to critical severity. Missing root MFA and active root access keys are also critical on AWS.

- **AWS** flags an absent password policy or a minimum below 14 characters and active IAM user keys older than 90 whole days. It checks owned snapshots for public grants and regional default encryption where volumes exist. A disabled [deletion protection setting](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DBInstance.html) or missing [Vault Lock](https://docs.aws.amazon.com/aws-backup/latest/devguide/API_BackupVaultListMember.html) calls for a recovery policy review. Review reservations and retention with the owner before acting on an [unassociated Elastic IP](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_Address.html) or [available volume](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_Volume.html). These checks do not estimate savings.
- **Contabo** checks for a role with access to all resources on an enabled non-administrator. The DNSSEC check looks for listed keys on ready domains in the [Contabo API](https://api.contabo.com/). It cannot verify the delegation chain.

These are configuration checks. A firewall grant alone cannot establish effective reachability. Review rule priority, attachments and guest firewalls. Bucket policy inheritance, centralized AWS root management, central flow logging and secret rotation handlers require context. A snapshot alone cannot prove recoverability. The CLI does not inspect guest operating systems, objects or secret values.

### Server inventory and recovery evidence

For AWS and Contabo, `coverage.resource_counts` counts inventory rows by type. `coverage.servers.discovered` counts servers returned by the primary compute API. `coverage.servers.with_findings` counts distinct servers affected by direct or linked findings. A server with no linked findings may still have unassessed components. Each server entry has `related_resource_ids`. A shared resource produces one finding per violated control with all associated servers in `metadata.related_server_ids`.

- **AWS** links non-terminated EC2 instances to visible images, interfaces, Elastic IPs, security groups, VPCs, subnets, network ACLs, [explicit or main route tables](https://docs.aws.amazon.com/vpc/latest/userguide/subnet-route-tables.html), gateways, Auto Scaling groups, Classic Load Balancers, instance-type target groups and their load balancers. Disk links include attached EBS volumes, owned snapshots and [AWS Backup protected resources](https://docs.aws.amazon.com/aws-backup/latest/devguide/API_ListProtectedResources.html) for instances or volumes. Missing expected attachments produce `ATTACHMENT_NOT_IN_INVENTORY`. The [last Systems Manager patch operation](https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_InstancePatchState.html) supplies missing and failed patch counts for managed EC2 nodes. Review the operation time. The report distinguishes `reported`, `unknown` and `not_observed` patch evidence. The scanner never runs a patch command.
- **Contabo** links visible instances to active [provider firewalls](https://docs.contabo.com/docs/network-services/firewall/), virtual IPs, private networks, custom images, tags and snapshots. Check product eligibility before acting on a firewall finding. Known dedicated products are excluded from that check. Known dedicated, Storage VPS and VDS or Max Performance VPS products are excluded from the snapshot check. Servers outside the instance API and guest settings require separate evidence.

`BAK-008` looks for at least one completed AWS EBS snapshot per volume or an unexpired Contabo snapshot per eligible instance. Add `--max-snapshot-age-days 7` to either scan to select `BAK-009` with a seven-day limit. Choose the limit from the client's recovery policy. The check is inapplicable without a current snapshot. An invalid timestamp or denied read cannot earn a pass. [Contabo Auto Backup](https://docs.contabo.com/docs/servers-hosting/vps-auto-backup/) is a separate service. Snapshot presence and backup timestamps alone cannot establish whether restoration works.

Choose optional thresholds with the client. `--min-snapshot-valid-days 2` enables `BAK-011` on Contabo and asks whether a current snapshot will remain valid for at least two more days. `--owner-tag Owner` enables `GOV-011` on AWS or Contabo. Repeat it to accept any approved tag. AWS requires a matching tag key with a nonempty value. Contabo requires an assigned tag with the exact name. A tag cannot verify the responsible team.

### Client validation

1. Have the client select an approved account or customer and compare the reported resource counts with its console inventory for the same scope and time. Investigate missing regions, restricted views, tag filters and denied calls.
2. Pick a known server in each environment. Match its attached disks and network controls to the resource IDs in the report. Confirm the last patch and recovery evidence where available.
3. Inspect `coverage.gaps`, `coverage.unsupported`, `UNKNOWN` and `ERROR` alongside findings. A known SSH grant remains a finding even if a second permission is malformed. A port without enough evidence remains unknown.
4. Preview remediation for a verified finding, have the client review the action, then rescan after any approved change. Keep reports in the client's approved storage.

## One client report

Agree on account boundaries, expected server counts and owners before comparing findings. Keep scan files and the plan in a private directory. An approved plan describes the scope for reporting. It cannot grant access or authenticate a file.

Use one explicit-provider scan per account. In this example the AWS client approved only `eu-west-1` for regional checks. Account-wide reads still run. Replace the example IDs, tag names and policy values.

```sh
umask 077
openshield scan --provider aws --profile client-audit --account-id 123456789012 \
  --region eu-west-1 --owner-tag Owner --max-snapshot-age-days 7 --format json > aws.json
openshield scan --provider contabo --customer-id 12345 --owner-tag orders-team \
  --max-snapshot-age-days 7 --min-snapshot-valid-days 2 --format json > contabo.json
```

Save the plan as `client.json`. Use unique display names without secrets or account identifiers. The report includes those labels verbatim.

```json
{
  "client": "Example",
  "max_scan_age_days": 7,
  "targets": [
    {
      "account": "aws:123456789012",
      "name": "Orders",
      "owner": "Platform",
      "environment": "Production",
      "critical": true,
      "regions": ["eu-west-1"],
      "expected_servers": 2,
      "required_controls": ["NET-001", "CMP-009"]
    },
    {
      "account": "contabo:12345",
      "name": "Storefront",
      "owner": "Operations",
      "expected_servers": 3,
      "required_controls": ["NET-032", "BAK-011"]
    }
  ]
}
```

```sh
openshield report --plan client.json aws.json contabo.json
openshield report --plan client.json aws.json contabo.json --format json > report.json
```

- Add `azure:<subscription UUID>` or `gcp:<project ID>` and the matching scan files for other approved targets. Use `scan --provider azure` for the coverage fields. A target may instead specify its exact CLI `scope`, such as `gcp://projects/123456789012`. Hosted Google Cloud reporting requires project IDs. Keep Contabo customer case exact for CLI files.
- Only `client`, a nonempty `targets` list and each target's name and account or scope are mandatory. The optional age limit uses scan start time or an earlier inventory read time. Without `regions`, AWS expects every enabled region. Server counts apply to AWS and Contabo. Required controls use the scan's original IDs. A required `CMP-009` also checks for missing patch evidence on individual EC2 instances.
- Exit `2` with a report means at least one target is missing, stale, incomplete or outside a stated requirement. Confirmed findings remain visible. Foreign accounts, unexpected AWS regions, duplicate inputs and inconsistent evidence reject the report before it prints any client results.
- A directly assessed resource has at least one pass or fail. Review the remaining inventory and every gap. No combined score is computed. The report groups equivalent findings, then sorts by highest severity, critical targets, affected targets, linked servers and finding count. Linked servers can overlap across priorities.
- Reports use only the files supplied on the command line. To use saved scans in the console or API, follow [Connect your clouds](multicloud.md#client-report).

### Optional collection export

```sh
openshield export --account contabo:12345 contabo.json > collection.json
```

Export validates one complete AWS, Contabo or Google Cloud scan against the local [collection contract](../contracts/collection.v1.json). The expected account must match. Use all current default controls and all enabled AWS regions. A withheld score, unresolved checks, inventory-only types or an incomplete scan block export. Keep that evidence locally or run the native hosted scanner. Collection v1 carries resource IDs and findings and cannot preserve inventory coverage. Protect the file accordingly. No command above uploads data. [Delivery](multicloud.md#collection-delivery) is a separate operator action.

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

Manual steps are required for changes such as access restrictions, MFA enrollment and data migration. For supported changes only, an authorized operator can run the reviewed command with the full `--apply` flag and a separate change identity. Abbreviations are rejected. This can affect access, compatibility or cost. Confirm the account, project or customer, the exact target, a rollback plan and the change window first. The playbook can enable bucket versioning on AWS, Contabo and Google Cloud, set AWS bucket public access blocks, require EC2 metadata tokens, enable eligible AWS KMS rotation or request a Contabo snapshot. A successful request still requires a rescan and service verification.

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
