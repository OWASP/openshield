"""AZ-FUNC-005: Function App has no managed identity."""

from scanner.evaluation import fail_findings
from scanner.rules._enterprise_resilience_common import FRAMEWORKS, evaluate_functions

RULE_ID = "AZ-FUNC-005"
RULE_NAME = "Function App Managed Identity Missing"
SEVERITY = "MEDIUM"
CATEGORY = "Serverless"
FRAMEWORKS = {**FRAMEWORKS, "CIS": "N/A-FUNC-005"}
DESCRIPTION = "The Function App has no Azure managed identity for secretless resource access."
REMEDIATION = "Assign a managed identity and migrate supported credentials to identity-based access."
PLAYBOOK = "playbooks/cli/fix_az_func_005.sh"


def scan(azure_client, subscription_id):
    return fail_findings(evaluate(azure_client, subscription_id))


def evaluate(azure_client, subscription_id):
    return evaluate_functions(
        azure_client,
        globals(),
        subscription_id,
        "identity_type",
        lambda v: str(v).strip().lower() == "none",
        recognized=lambda v: (
            str(v).replace(" ", "").lower() in {"none", "systemassigned", "userassigned", "systemassigned,userassigned"}
        ),
    )
