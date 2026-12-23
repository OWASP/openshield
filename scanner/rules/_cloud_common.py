"""Controls indexed by normalized evidence, independent of which client supplied it."""

from collections.abc import Callable
from dataclasses import dataclass
from types import ModuleType
from typing import Any

from openshield.severity import normalize_severity
from scanner.cloud import Inventory, Resource, Unavailable, boolean, rows
from scanner.evaluation import MISSING_PROPERTIES, NO_RESOURCES_FOUND, EvaluationStatus as Status, RuleEvaluation
from scanner.rules import az_db_001, az_db_003, az_idn_007, az_net_001, az_net_002, az_net_006, az_net_012, az_net_016


def disabled(value: bool) -> bool:
    return not boolean(value)


@dataclass(frozen=True)
class Control:
    """The same evaluate() interface used by ScanEngine's Azure modules."""

    RULE_ID: str
    field: str
    title: str
    remediation: str
    severity: str
    category: str
    frameworks: dict[str, str]
    violates: Callable[[Any], bool] = disabled
    port: int | None = None
    service_ports: tuple[int, ...] = ()
    azure_id: str | None = None

    def evaluate(self, inventory: Inventory, scope: str) -> list[RuleEvaluation]:
        types = {kind for kind, fields in inventory.readers.items() if self.field in fields}
        results = [
            self._evaluate_resource(resource, inventory)
            for resource in inventory.resources.values()
            if self.field in resource.facts
        ]
        for gap in inventory.gaps:
            if gap["resource_type"] in types:
                results.append(
                    RuleEvaluation(self.RULE_ID, gap["scope"], gap["resource_type"], Status.ERROR, gap["reason_code"])
                )
        for location, kind in inventory.empty:
            if kind in types:
                results.append(RuleEvaluation(self.RULE_ID, location, kind, Status.NOT_APPLICABLE, NO_RESOURCES_FOUND))
        return results or [RuleEvaluation(self.RULE_ID, scope, "", Status.ERROR, "INVENTORY_UNAVAILABLE")]

    def _evaluate_resource(self, resource: Resource, inventory: Inventory) -> RuleEvaluation:
        args = (self.RULE_ID, resource.resource_id, resource.resource_type)
        value = resource.facts[self.field]
        if value is Unavailable.NOT_APPLICABLE:
            return RuleEvaluation(*args, Status.NOT_APPLICABLE, "RESOURCE_EXCLUDED")
        if value is Unavailable.ERROR:
            return RuleEvaluation(*args, Status.ERROR, "EVIDENCE_UNAVAILABLE")
        if value is Unavailable.MISSING:
            return RuleEvaluation(*args, Status.UNKNOWN, MISSING_PROPERTIES)
        try:
            if self.port or self.service_ports:
                matches, partial, all_tcp = self._check_grants(rows(value))
                violation = bool(matches)
                if partial and not violation:
                    return RuleEvaluation(*args, Status.UNKNOWN, MISSING_PROPERTIES)
                evidence = {"protocol": "tcp", "unrestricted": violation}
                if self.port:
                    evidence["port"] = self.port
                else:
                    evidence["unrestricted_ports"] = sorted(matches)
                    evidence["checked_ports"] = list(self.service_ports)
                if partial:
                    evidence["partial"] = True
                if all_tcp:
                    evidence["all_tcp"] = True
            else:
                fact = boolean(value)
                violation = boolean(self.violates(fact))
                evidence = {self.field: fact}
        except (TypeError, ValueError, AttributeError):
            return RuleEvaluation(*args, Status.UNKNOWN, MISSING_PROPERTIES)
        if self.field in {"snapshots", "snapshot_fresh", "snapshot_lifetime"}:
            for key in ("snapshot_count", "latest_snapshot_at"):
                if key in resource.attributes:
                    evidence[key] = resource.attributes[key]
            if self.field == "snapshot_fresh":
                evidence["max_snapshot_age_days"] = inventory.coverage["max_snapshot_age_days"]
            if self.field == "snapshot_lifetime":
                evidence["min_snapshot_valid_days"] = inventory.coverage["min_snapshot_valid_days"]
                if "last_expiry_at" in resource.attributes:
                    evidence["last_expiry_at"] = resource.attributes["last_expiry_at"]
        if self.field == "patch_compliant":
            for key in ("MissingCount", "FailedCount", "last_patch_operation"):
                if key in resource.attributes:
                    evidence[key] = resource.attributes[key]
        if not violation:
            return RuleEvaluation(*args, Status.PASS, evidence=evidence)
        root = resource.resource_type == "iam/account" and self.field in ("mfa", "root_access_key")
        finding = {
            "rule_id": self.RULE_ID,
            "rule_name": self.title,
            "severity": "CRITICAL" if root or evidence.get("all_tcp") else self.severity,
            "category": self.category,
            "resource_id": resource.resource_id,
            "resource_name": resource.resource_id.rsplit("/", 1)[-1],
            "resource_type": resource.resource_type,
            "description": self.title,
            "remediation": self.remediation,
            "playbook": "playbooks/cli/fix_cloud.py",
            "frameworks": dict(self.frameworks),
            "metadata": {"provider": inventory.provider, "control": self.field, **evidence},
        }
        return RuleEvaluation(*args, Status.FAIL, evidence=evidence, finding=finding)

    def _check_grants(self, grants: list) -> tuple[set[int], bool, bool]:
        # Evaluate every entry independently, including malformed port ranges
        # and CIDRs detected only when the shared predicate runs.
        matched: set[int] = set()
        partial = False
        all_tcp = False
        for grant in grants:
            if grant is Unavailable.MISSING:
                partial = True
                continue
            try:
                all_tcp = all_tcp or grant.opens(None)
                if self.port and boolean(self.violates([grant])):
                    matched.add(self.port)
                for port in self.service_ports:
                    if grant.opens(port):
                        matched.add(port)
            except (TypeError, ValueError, AttributeError):
                partial = True
        return matched, partial, all_tcp


def shared(module: ModuleType, field: str, title: str, remediation: str) -> Control:
    # CIS identifiers on AZ-* rules refer to the Azure benchmark only.
    frameworks = {k: v for k, v in module.FRAMEWORKS.items() if k != "CIS"}
    return Control(
        module.RULE_ID.removeprefix("AZ-"),
        field,
        title,
        remediation,
        module.SEVERITY,
        module.CATEGORY,
        frameworks,
        module.violates,
        getattr(module, "PORT", None),
        azure_id=module.RULE_ID,
    )


# Portable supporting references. No Azure benchmark IDs or Azure-only playbooks.
ACCESS = {"NIST": "PR.AC-4", "ISO27001": "A.8.3", "SOC2": "CC6.1"}
NETWORK = {"NIST": "PR.AC-5", "ISO27001": "A.8.20", "SOC2": "CC6.6"}
BACKUP = {"NIST": "PR.IP-4", "ISO27001": "A.8.13", "SOC2": "A1.2"}
ENCRYPTION = {"NIST": "PR.DS-1", "ISO27001": "A.8.24", "SOC2": "CC6.1"}
CREDENTIALS = {"NIST": "PR.AC-1", "ISO27001": "A.5.17", "SOC2": "CC6.1"}
LOGGING = {"NIST": "DE.CM-1", "ISO27001": "A.8.15", "SOC2": "CC7.2"}

CONTROLS = (
    shared(
        az_net_001, "ingress", "Inbound SSH allowed from any address", "Restrict TCP 22 to trusted management networks."
    ),
    shared(
        az_net_002,
        "ingress",
        "Inbound RDP allowed from any address",
        "Restrict TCP 3389 to trusted management networks.",
    ),
    shared(
        az_net_006,
        "address_associated",
        "Public IP address has no resource association",
        "Check reservations, DNS and failover dependencies before deciding whether to release the address.",
    ),
    shared(az_net_012, "flow_logs", "Network flow logging disabled", "Enable flow logging or verify central coverage."),
    shared(
        az_net_016,
        "forwarding",
        "IP forwarding enabled",
        "Disable forwarding unless the workload is an approved router.",
    ),
    shared(az_db_001, "database_public", "Public database endpoint enabled", "Use private database connectivity."),
    shared(
        az_db_003, "database_tls", "Database permits unencrypted sessions", "Require TLS after checking client support."
    ),
    shared(
        az_idn_007,
        "mfa",
        "Account has no registered second factor",
        "Verify interactive sign-in is needed and enroll the account in multi-factor authentication.",
    ),
    Control(
        "NET-032",
        "service_ingress",
        "Inbound database or cache ports allowed from any address",
        "Restrict the listed TCP ports to approved application networks and verify database connectivity.",
        "HIGH",
        "Network",
        NETWORK,
        service_ports=(1433, 1521, 3306, 5432, 6379, 27017),
    ),
    Control(
        "NET-033",
        "service_ingress",
        "Inbound file sharing ports allowed from any address",
        "Limit SMB and NFS to approved private clients. Verify mounts before removing existing access.",
        "HIGH",
        "Network",
        NETWORK,
        service_ports=(445, 2049),
    ),
    Control(
        "NET-034",
        "dnssec_keys",
        "Registered domain has no DNSSEC keys listed",
        "Confirm DNSSEC support and coordinate signing and delegation with the DNS operator before changes.",
        "LOW",
        "Network",
        {"NIST": "PR.DS-6", "ISO27001": "A.8.20", "SOC2": "CC6.6"},
    ),
    Control(
        "GOV-011",
        "owner_tag",
        "Server lacks an approved ownership tag",
        "Confirm the accountable team and assign one of the organization's approved ownership tags.",
        "MEDIUM",
        "Governance",
        {"NIST": "ID.AM-1", "ISO27001": "A.5.9", "SOC2": "CC2.2"},
    ),
    Control(
        "IDN-030",
        "email_verified",
        "Enabled user has an unverified email address",
        "Confirm the user's identity and complete email verification or review whether access is still needed.",
        "MEDIUM",
        "Identity",
        CREDENTIALS,
    ),
    Control(
        "IDN-031",
        "all_resources",
        "Non-administrator has access to all resources through a role",
        "Review the assigned permissions and replace unnecessary all-resource grants with scoped access.",
        "MEDIUM",
        "Identity",
        ACCESS,
        boolean,
    ),
    Control(
        "DB-009",
        "deletion_protection",
        "Database deletion protection is disabled",
        "Confirm the database lifecycle and enable deletion protection for persistent workloads.",
        "MEDIUM",
        "Database",
        BACKUP,
    ),
    Control(
        "BAK-010",
        "vault_lock",
        "Backup vault has no Vault Lock",
        "Test retention and recovery requirements before choosing a lock mode. Review irreversible settings.",
        "HIGH",
        "Backup",
        BACKUP,
    ),
    Control(
        "BAK-011",
        "snapshot_lifetime",
        "All current snapshots expire before the selected recovery window ends",
        "Verify the recovery schedule and retain an independent recovery point beyond the configured window.",
        "MEDIUM",
        "Backup",
        BACKUP,
    ),
    Control(
        "IDN-032",
        "password_length",
        "Password policy missing or minimum length below 14 characters",
        "Review interactive accounts and require at least 14 characters for password sign-in.",
        "MEDIUM",
        "Identity",
        CREDENTIALS,
    ),
    Control(
        "IDN-033",
        "key_current",
        "Active access key older than 90 days",
        "Identify consumers, migrate to short-lived credentials or rotate the key and verify the cutover.",
        "MEDIUM",
        "Identity",
        CREDENTIALS,
    ),
    Control(
        "STOR-017",
        "public_snapshot",
        "Disk snapshot has a public sharing grant",
        "Review snapshot sharing permissions, restrict access to approved accounts and assess possible disclosure.",
        "CRITICAL",
        "Storage",
        ACCESS,
        boolean,
    ),
    Control(
        "ENC-002",
        "encryption_default",
        "Default disk encryption disabled in a region with volumes",
        "Review key access before enabling default encryption. Review existing volumes separately.",
        "MEDIUM",
        "Storage",
        ENCRYPTION,
    ),
    Control(
        "STOR-016",
        "unattached_volume",
        "Storage volume is available and unattached",
        "Identify the owner and retention requirements before reusing or retiring the volume.",
        "LOW",
        "Storage",
        {"NIST": "ID.AM-1", "ISO27001": "A.5.9", "SOC2": "CC2.2"},
        boolean,
    ),
    Control(
        "IDN-026",
        "direct_admin",
        "User has direct administrator permissions",
        "Replace direct administrator grants with a scoped role.",
        "HIGH",
        "Identity",
        ACCESS,
        boolean,
    ),
    Control(
        "IDN-027",
        "public_binding",
        "Resource policy contains a public grant",
        "Restrict the binding to named principals.",
        "HIGH",
        "Identity",
        ACCESS,
        boolean,
    ),
    Control(
        "IDN-028",
        "user_key",
        "Enabled user-managed service account key",
        "Migrate to short-lived workload credentials.",
        "MEDIUM",
        "Identity",
        CREDENTIALS,
        boolean,
    ),
    Control(
        "IDN-029",
        "root_access_key",
        "Root account has access keys",
        "Migrate consumers to scoped credentials and retire root access keys.",
        "HIGH",
        "Identity",
        CREDENTIALS,
        boolean,
    ),
    Control(
        "NET-029",
        "public_ipv4_default",
        "Subnet assigns a public IPv4 address by default",
        "Disable default public addressing on subnets intended for private workloads.",
        "LOW",
        "Network",
        NETWORK,
        boolean,
    ),
    Control(
        "NET-030",
        "https_only",
        "Distribution accepts HTTP without redirecting to HTTPS",
        "Redirect HTTP to HTTPS or require HTTPS for every viewer behavior.",
        "MEDIUM",
        "Network",
        {"NIST": "PR.DS-2", "ISO27001": "A.8.24", "SOC2": "CC6.7"},
    ),
    Control(
        "NET-031",
        "domain_locked",
        "Registered domain is unlocked",
        "Confirm whether a transfer is planned and restore the registrar lock when supported.",
        "MEDIUM",
        "Network",
        ACCESS,
    ),
    Control(
        "NET-028",
        "firewall_attached",
        "Instance lacks an active firewall assignment",
        "Review eligibility and attach a firewall with approved access.",
        "MEDIUM",
        "Network",
        NETWORK,
    ),
    Control(
        "STOR-011",
        "versioning",
        "Bucket versioning is disabled or suspended",
        "Enable versioning and review lifecycle retention.",
        "MEDIUM",
        "Storage",
        BACKUP,
    ),
    Control(
        "STOR-012",
        "public_blocks",
        "Bucket-level public access blocks are incomplete",
        "Enable all four bucket access blocks after reviewing intended sharing.",
        "HIGH",
        "Storage",
        ACCESS,
    ),
    Control(
        "STOR-013",
        "public_acl",
        "Bucket ACL grants broad group access",
        "Remove public grants and verify authorized access.",
        "HIGH",
        "Storage",
        ACCESS,
        boolean,
    ),
    Control(
        "STOR-014",
        "uniform_access",
        "Uniform bucket-level access disabled",
        "Migrate object ACLs to IAM and enable uniform access.",
        "MEDIUM",
        "Storage",
        ACCESS,
    ),
    Control(
        "STOR-015",
        "prevention_enforced",
        "Bucket inherits public access prevention",
        "Verify the inherited policy or enforce prevention locally.",
        "MEDIUM",
        "Storage",
        ACCESS,
    ),
    Control(
        "CMP-008",
        "metadata_tokens",
        "Metadata requests can omit session tokens",
        "Require session tokens or disable the endpoint.",
        "MEDIUM",
        "Compute",
        ACCESS,
    ),
    Control(
        "CMP-009",
        "patch_compliant",
        "Last patch baseline operation reported missing or failed patches",
        "Review the baseline and maintenance window, apply approved updates and verify the next result.",
        "MEDIUM",
        "Compute",
        {"NIST": "PR.IP-12", "ISO27001": "A.8.8", "SOC2": "CC7.1"},
    ),
    Control(
        "CMP-010",
        "immutable_tags",
        "Container repository permits tag replacement",
        "Use immutable tags for release images and review workflows that reuse tags.",
        "MEDIUM",
        "Compute",
        {"NIST": "PR.DS-6", "ISO27001": "A.8.9", "SOC2": "CC8.1"},
    ),
    Control(
        "ENC-001",
        "encrypted",
        "Storage encryption disabled",
        "Migrate to encrypted storage and verify before cutover.",
        "HIGH",
        "Encryption",
        ENCRYPTION,
    ),
    Control(
        "BAK-007",
        "automatic_backups",
        "Database automated backups disabled",
        "Configure scheduled backups and validate a restore.",
        "HIGH",
        "Backup",
        BACKUP,
    ),
    Control(
        "BAK-008",
        "snapshots",
        "Resource has no current snapshot",
        "Review recovery needs and maintain independent backups.",
        "LOW",
        "Backup",
        BACKUP,
    ),
    Control(
        "BAK-009",
        "snapshot_fresh",
        "Latest snapshot is older than the configured limit",
        "Review the snapshot schedule, take a new snapshot if appropriate and verify recovery separately.",
        "MEDIUM",
        "Backup",
        BACKUP,
    ),
    Control(
        "K8S-001",
        "api_unrestricted",
        "Public cluster endpoint permits any source",
        "Restrict control plane access to approved networks.",
        "HIGH",
        "Kubernetes",
        NETWORK,
        boolean,
    ),
    Control(
        "K8S-002",
        "legacy_abac",
        "Legacy cluster authorization enabled",
        "Migrate to RBAC and disable legacy authorization.",
        "HIGH",
        "Kubernetes",
        ACCESS,
        boolean,
    ),
    Control(
        "KEY-001",
        "key_rotation",
        "Eligible encryption key lacks automatic rotation",
        "Set a rotation schedule and verify key usage.",
        "MEDIUM",
        "Key management",
        ENCRYPTION,
    ),
    Control(
        "SEC-001",
        "secret_schedule",
        "Secret lacks a recurring rotation schedule",
        "Configure rotation and verify the consuming application.",
        "MEDIUM",
        "Secrets",
        CREDENTIALS,
    ),
    Control(
        "LOG-001",
        "audit_logging",
        "No active audit trail covers this region",
        "Enable trail logging and verify delivery.",
        "HIGH",
        "Logging",
        LOGGING,
    ),
)


def controls_for(inventory: Inventory) -> list[Control]:
    fields = {key for readers in inventory.readers.values() for key in readers}
    controls = [control for control in CONTROLS if control.field in fields]
    if not controls or {c.field for c in controls} != fields or len({c.RULE_ID for c in controls}) != len(controls):
        raise ValueError("Incomplete or ambiguous control registry")
    for control in controls:
        if normalize_severity(control.severity) != control.severity:
            raise ValueError("Invalid control severity")
    return controls
