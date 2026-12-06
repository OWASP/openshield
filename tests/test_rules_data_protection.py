from types import SimpleNamespace

import scanner.rules.az_cache_001 as az_cache_001
import scanner.rules.az_cosmos_001 as az_cosmos_001
import scanner.rules.az_cosmos_002 as az_cosmos_002
import scanner.rules.az_db_005 as az_db_005
import scanner.rules.az_db_006 as az_db_006
import scanner.rules.az_db_007 as az_db_007
from scanner.evaluation import EvaluationStatus


RID = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Sql/servers/sql"


class Client:
    def __init__(self, server=None, va=None, audit=None, cosmos=None, cache=None):
        self.server = server
        self.va = va
        self.audit = audit
        self.cosmos = cosmos or []
        self.cache = cache or []

    def get_sql_servers(self):
        return [self.server] if self.server else []

    def parse_resource_id(self, value):
        return {"resource_group": "rg", "name": "sql"}

    def get_sql_server_vulnerability_assessment(self, *_):
        return self.va

    def get_sql_server_azure_ad_only_authentication(self, *_):
        return self.server.azure_ad_only_authentication

    def get_sql_server_auditing_policy(self, *_):
        return self.audit

    def get_cosmos_accounts(self):
        return self.cosmos

    def get_managed_caches(self):
        return self.cache


def server(**kwargs):
    values = {"id": RID, "name": "sql", "tags": {}}
    values.update(kwargs)
    return SimpleNamespace(**values)


def account(resource_type, name, **kwargs):
    values = {"id": f"/subscriptions/s/{resource_type}/{name}", "name": name, "tags": {}}
    values.update(kwargs)
    return SimpleNamespace(**values)


def test_sql_identity_and_vulnerability_rules_are_opt_in():
    s = server(
        tags={"oshield:entra-only-required": "true", "oshield:sql-va-required": "true"},
        azure_ad_only_authentication=False,
    )
    c = Client(s, va=SimpleNamespace(is_enabled=False))
    assert az_db_005.scan(c, "s")[0]["rule_id"] == "AZ-DB-005"
    assert az_db_006.scan(c, "s")[0]["rule_id"] == "AZ-DB-006"
    assert az_db_005.scan(Client(server(azure_ad_only_authentication=False)), "s") == []


def test_sql_missing_vulnerability_assessment_is_noncompliant():
    s = server(tags={"oshield:sql-va-required": "true"}, azure_ad_only_authentication=True)
    assert az_db_006.scan(Client(s, va=False), "s")[0]["rule_id"] == "AZ-DB-006"


def test_sql_audit_retention_flags_only_explicitly_short_retention():
    s = server(tags={"oshield:sql-audit-required": "true"})
    c = Client(s, audit=SimpleNamespace(state="Enabled", retention_days=30))
    assert az_db_007.scan(c, "s")[0]["metadata"]["retention_days"] == 30
    assert az_db_007.scan(Client(s, audit=SimpleNamespace(state="Enabled", retention_days=90)), "s") == []
    assert az_db_007.scan(Client(s, audit=SimpleNamespace(state="Enabled", retention_days=0)), "s") == []
    assert az_db_007.scan(Client(s, audit=False), "s")[0]["metadata"]["state"] == "missing"


def test_cosmos_rules_honor_opt_in_tags_and_secure_values():
    local = account(
        "Microsoft.DocumentDB/databaseAccounts",
        "cosmos",
        disable_local_auth=False,
        public_network_access="Enabled",
        tags={"oshield:cosmos-local-auth-disabled": "true", "oshield:cosmos-public-access-disabled": "true"},
    )
    c = Client(cosmos=[local])
    assert az_cosmos_001.scan(c, "s")[0]["rule_id"] == "AZ-COSMOS-001"
    assert az_cosmos_002.scan(c, "s")[0]["rule_id"] == "AZ-COSMOS-002"
    secure = account(
        "Microsoft.DocumentDB/databaseAccounts",
        "secure",
        disable_local_auth=True,
        public_network_access="Disabled",
        tags={"oshield:cosmos-local-auth-disabled": "true", "oshield:cosmos-public-access-disabled": "true"},
    )
    assert az_cosmos_001.scan(Client(cosmos=[secure]), "s") == []
    assert az_cosmos_002.scan(Client(cosmos=[secure]), "s") == []


def test_cache_rule_flags_public_or_weak_tls():
    cache = account(
        "Microsoft.Cache/Redis",
        "cache",
        public_network_access="Enabled",
        minimum_tls_version="1.2",
        tags={"oshield:cache-private-tls-required": "true"},
    )
    assert az_cache_001.scan(Client(cache=[cache]), "s")[0]["rule_id"] == "AZ-CACHE-001"
    secure = account(
        "Microsoft.Cache/Redis",
        "secure",
        public_network_access="Disabled",
        minimum_tls_version="1.2",
        tags={"oshield:cache-private-tls-required": "true"},
    )
    assert az_cache_001.scan(Client(cache=[secure]), "s") == []


# ── evaluate(): coverage contract (#378) ────────────────────────────────────
#
# Inventory failure, empty inventory, finding shape and scan() parity are
# covered for every rule by tests/test_rule_evaluation_contract.py. These
# tests pin the rule-specific branches that scan() used to skip silently.

COSMOS_TYPE = "Microsoft.DocumentDB/databaseAccounts"
LOCAL_AUTH_TAGS = {"oshield:cosmos-local-auth-disabled": "true"}
PUBLIC_ACCESS_TAGS = {"oshield:cosmos-public-access-disabled": "true"}
CACHE_TAGS = {"oshield:cache-private-tls-required": "true"}


def _cosmos(name, **kwargs):
    return account(COSMOS_TYPE, name, **kwargs)


def _cache(name, **kwargs):
    return account("Microsoft.Cache/Redis", name, **kwargs)


def _by_id(evaluations):
    return {e.resource_id: (e.status, e.reason_code) for e in evaluations}


def _rid(kind, name):
    return f"/subscriptions/s/{kind}/{name}"


class NoInventoryClient:
    """A client that does not offer the Cosmos DB or managed cache getters at all."""


class FailingInventoryClient:
    def get_cosmos_accounts(self):
        return None

    def get_managed_caches(self):
        return None


def test_cosmos_001_reports_pass_fail_and_policy_exemptions():
    cosmos = [
        _cosmos("secure", disable_local_auth=True, tags=LOCAL_AUTH_TAGS),
        _cosmos("open", disable_local_auth=False, tags=LOCAL_AUTH_TAGS),
        _cosmos("untagged", disable_local_auth=False),
        _cosmos("excepted", disable_local_auth=False, tags={**LOCAL_AUTH_TAGS, "oshield:exception-approved": "true"}),
    ]
    evaluations = az_cosmos_001.evaluate(Client(cosmos=cosmos), "s")
    assert _by_id(evaluations) == {
        _rid(COSMOS_TYPE, "secure"): (EvaluationStatus.PASS, None),
        _rid(COSMOS_TYPE, "open"): (EvaluationStatus.FAIL, None),
        _rid(COSMOS_TYPE, "untagged"): (EvaluationStatus.NOT_APPLICABLE, "POLICY_NOT_REQUIRED"),
        _rid(COSMOS_TYPE, "excepted"): (EvaluationStatus.NOT_APPLICABLE, "APPROVED_EXCEPTION"),
    }
    assert [e.evidence for e in evaluations[:2]] == [{"disable_local_auth": True}, {"disable_local_auth": False}]
    assert [f["resource_name"] for f in az_cosmos_001.scan(Client(cosmos=cosmos), "s")] == ["open"]


def test_cosmos_001_unset_local_auth_is_unknown_not_pass():
    cosmos = [_cosmos("unset", tags=LOCAL_AUTH_TAGS), _cosmos("none", disable_local_auth=None, tags=LOCAL_AUTH_TAGS)]
    evaluations = az_cosmos_001.evaluate(Client(cosmos=cosmos), "s")
    assert set(_by_id(evaluations).values()) == {(EvaluationStatus.UNKNOWN, "MISSING_PROPERTIES")}
    assert az_cosmos_001.scan(Client(cosmos=cosmos), "s") == []


def test_cosmos_002_reports_pass_fail_and_policy_exemptions():
    cosmos = [
        _cosmos("private", public_network_access="Disabled", tags=PUBLIC_ACCESS_TAGS),
        _cosmos("public", public_network_access="Enabled", tags=PUBLIC_ACCESS_TAGS),
        _cosmos("untagged", public_network_access="Enabled"),
        _cosmos(
            "excepted", public_network_access="Enabled", tags={**PUBLIC_ACCESS_TAGS, "oshield:exception-approved": "1"}
        ),
    ]
    evaluations = az_cosmos_002.evaluate(Client(cosmos=cosmos), "s")
    assert _by_id(evaluations) == {
        _rid(COSMOS_TYPE, "private"): (EvaluationStatus.PASS, None),
        _rid(COSMOS_TYPE, "public"): (EvaluationStatus.FAIL, None),
        _rid(COSMOS_TYPE, "untagged"): (EvaluationStatus.NOT_APPLICABLE, "POLICY_NOT_REQUIRED"),
        _rid(COSMOS_TYPE, "excepted"): (EvaluationStatus.NOT_APPLICABLE, "APPROVED_EXCEPTION"),
    }
    assert evaluations[1].finding["metadata"] == {"public_network_access": "Enabled"}
    assert [f["resource_name"] for f in az_cosmos_002.scan(Client(cosmos=cosmos), "s")] == ["public"]


def test_cosmos_002_accepts_enum_values_and_unset_is_unknown():
    cosmos = [
        _cosmos("enum", public_network_access=SimpleNamespace(value="Disabled"), tags=PUBLIC_ACCESS_TAGS),
        _cosmos("unset", tags=PUBLIC_ACCESS_TAGS),
        _cosmos("none", public_network_access=None, tags=PUBLIC_ACCESS_TAGS),
    ]
    assert _by_id(az_cosmos_002.evaluate(Client(cosmos=cosmos), "s")) == {
        _rid(COSMOS_TYPE, "enum"): (EvaluationStatus.PASS, None),
        _rid(COSMOS_TYPE, "unset"): (EvaluationStatus.UNKNOWN, "MISSING_PROPERTIES"),
        _rid(COSMOS_TYPE, "none"): (EvaluationStatus.UNKNOWN, "MISSING_PROPERTIES"),
    }


def test_cache_001_reports_pass_fail_and_policy_exemptions():
    caches = [
        _cache("secure", public_network_access="Disabled", minimum_tls_version="1.2", tags=CACHE_TAGS),
        _cache("public", public_network_access="Enabled", minimum_tls_version="1.2", tags=CACHE_TAGS),
        _cache("old-tls", public_network_access="Disabled", minimum_tls_version="TLS1_1", tags=CACHE_TAGS),
        _cache("untagged", public_network_access="Enabled", minimum_tls_version="1.0"),
        _cache(
            "excepted",
            public_network_access="Enabled",
            minimum_tls_version="1.0",
            tags={**CACHE_TAGS, "oshield:exception-approved": "yes"},
        ),
    ]
    evaluations = az_cache_001.evaluate(Client(cache=caches), "s")
    kind = "Microsoft.Cache/Redis"
    assert _by_id(evaluations) == {
        _rid(kind, "secure"): (EvaluationStatus.PASS, None),
        _rid(kind, "public"): (EvaluationStatus.FAIL, None),
        _rid(kind, "old-tls"): (EvaluationStatus.FAIL, None),
        _rid(kind, "untagged"): (EvaluationStatus.NOT_APPLICABLE, "POLICY_NOT_REQUIRED"),
        _rid(kind, "excepted"): (EvaluationStatus.NOT_APPLICABLE, "APPROVED_EXCEPTION"),
    }
    assert evaluations[0].evidence == {"public_network_access": "Disabled", "minimum_tls_version": "1.2"}
    assert [f["resource_name"] for f in az_cache_001.scan(Client(cache=caches), "s")] == ["public", "old-tls"]


def test_cache_001_missing_setting_is_unknown_unless_the_other_one_already_fails():
    caches = [
        _cache("no-tls", public_network_access="Disabled", tags=CACHE_TAGS),
        _cache("no-public", minimum_tls_version="1.2", tags=CACHE_TAGS),
        _cache("neither", tags=CACHE_TAGS),
        _cache("public-no-tls", public_network_access="Enabled", tags=CACHE_TAGS),
        _cache("old-tls-no-public", minimum_tls_version="1.0", tags=CACHE_TAGS),
    ]
    kind = "Microsoft.Cache/Redis"
    evaluations = az_cache_001.evaluate(Client(cache=caches), "s")
    assert _by_id(evaluations) == {
        _rid(kind, "no-tls"): (EvaluationStatus.UNKNOWN, "MISSING_PROPERTIES"),
        _rid(kind, "no-public"): (EvaluationStatus.UNKNOWN, "MISSING_PROPERTIES"),
        _rid(kind, "neither"): (EvaluationStatus.UNKNOWN, "MISSING_PROPERTIES"),
        _rid(kind, "public-no-tls"): (EvaluationStatus.FAIL, None),
        _rid(kind, "old-tls-no-public"): (EvaluationStatus.FAIL, None),
    }
    assert [f["resource_name"] for f in az_cache_001.scan(Client(cache=caches), "s")] == [
        "public-no-tls",
        "old-tls-no-public",
    ]


def test_cache_001_enum_values_are_normalised():
    cache = _cache(
        "enum",
        public_network_access=SimpleNamespace(value="Disabled"),
        minimum_tls_version=SimpleNamespace(value="1.2"),
        tags=CACHE_TAGS,
    )
    assert _by_id(az_cache_001.evaluate(Client(cache=[cache]), "s")) == {
        _rid("Microsoft.Cache/Redis", "enum"): (EvaluationStatus.PASS, None)
    }


def test_account_without_id_is_unknown_instead_of_an_empty_id_finding():
    cosmos = _cosmos(
        "noid",
        disable_local_auth=False,
        public_network_access="Enabled",
        tags={**LOCAL_AUTH_TAGS, **PUBLIC_ACCESS_TAGS},
    )
    cosmos.id = ""
    cache = _cache("noid", public_network_access="Enabled", minimum_tls_version="1.0", tags=CACHE_TAGS)
    cache.id = None
    for rule, client in (
        (az_cosmos_001, Client(cosmos=[cosmos])),
        (az_cosmos_002, Client(cosmos=[cosmos])),
        (az_cache_001, Client(cache=[cache])),
    ):
        evaluations = rule.evaluate(client, "sub")
        assert _by_id(evaluations) == {"/subscriptions/sub": (EvaluationStatus.UNKNOWN, "MISSING_PROPERTIES")}
        assert rule.scan(client, "sub") == []


def test_failed_inventory_is_error_and_still_creates_no_findings(caplog):
    for rule in (az_cosmos_001, az_cosmos_002, az_cache_001):
        (evaluation,) = rule.evaluate(FailingInventoryClient(), "s")
        assert (evaluation.status, evaluation.reason_code) == (EvaluationStatus.ERROR, "INVENTORY_UNAVAILABLE")
        assert evaluation.resource_id == "/subscriptions/s"
        assert rule.scan(FailingInventoryClient(), "s") == []
    assert caplog.text.count("result is indeterminate") == 6


def test_client_without_the_inventory_method_is_error_not_a_silent_pass():
    for rule in (az_cosmos_001, az_cosmos_002, az_cache_001):
        (evaluation,) = rule.evaluate(NoInventoryClient(), "s")
        assert (evaluation.status, evaluation.reason_code) == (EvaluationStatus.ERROR, "INVENTORY_UNAVAILABLE")
        assert rule.scan(NoInventoryClient(), "s") == []


def test_empty_inventory_is_not_applicable():
    for rule in (az_cosmos_001, az_cosmos_002, az_cache_001):
        (evaluation,) = rule.evaluate(Client(), "s")
        assert (evaluation.status, evaluation.reason_code) == (EvaluationStatus.NOT_APPLICABLE, "NO_RESOURCES_FOUND")
