"""AZ-FUNC-003: Function App FTP publishing is enabled."""

from scanner.evaluation import fail_findings
from scanner.rules._enterprise_resilience_common import FRAMEWORKS, evaluate_functions

RULE_ID = "AZ-FUNC-003"
RULE_NAME = "Function App FTP Publishing Enabled"
SEVERITY = "MEDIUM"
CATEGORY = "Serverless"
FRAMEWORKS = {**FRAMEWORKS, "CIS": "N/A-FUNC-003"}
DESCRIPTION = "The Function App exposes an FTP or FTPS deployment channel."
REMEDIATION = "Disable FTP/FTPS publishing after migrating deployment automation."
PLAYBOOK = "playbooks/cli/fix_az_func_003.sh"


def scan(azure_client, subscription_id):
    return fail_findings(evaluate(azure_client, subscription_id))


def evaluate(azure_client, subscription_id):
    return evaluate_functions(
        azure_client,
        globals(),
        subscription_id,
        "ftps_state",
        lambda v: str(v).strip().lower() != "disabled",
        recognized=lambda v: str(v).strip().lower() in {"allallowed", "ftpsonly", "disabled"},
    )
