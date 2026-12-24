"""Attack tests against a local listener and recorded cloud answers. Nothing leaves the machine."""

import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import SimpleNamespace

import pytest

from scanner import attack_test as attack
from scanner.hosted_cloud import cloud_engine
from tests.test_cloud_scanners import ACCOUNT, PROJECT, amazon, firewall, google_cloud  # noqa: F401


def finding(rule, name="web", resource=None, severity="HIGH", **metadata):
    return {
        "rule_id": rule,
        "rule_name": "Name of " + rule,
        "severity": severity,
        "resource_id": resource or "x/" + name,
        "resource_name": name,
        "remediation": "Close it",
        "metadata": metadata,
    }


@pytest.fixture
def probes(monkeypatch):
    """Record what would be contacted. ``answers`` maps a target to its outcome."""
    seen = SimpleNamespace(targets=[], answers={})

    def attempt(probe):
        seen.targets.append(probe.target)
        return seen.answers.get(probe.target, attack.CLOSED), "detail"

    monkeypatch.setattr(attack, "_try_port", attempt)
    monkeypatch.setattr(attack, "_try_listing", attempt)
    return seen


def outcomes(report):
    return sorted((row["rule_id"], row["outcome"], row.get("target")) for row in report["tests"])


# The probes themselves


def test_a_port_test_connects_without_sending_anything(monkeypatch):
    server = socket.create_server(("127.0.0.1", 0))
    port, received = server.getsockname()[1], []

    def serve():
        connection, _ = server.accept()
        received.append(connection.recv(100))
        connection.close()

    thread = threading.Thread(target=serve)
    thread.start()
    probe = attack.Port("web", "127.0.0.1", port)
    # A loopback or private address is never tried.
    assert attack._try_port(probe)[0] == attack.NOT_TESTED
    assert not received
    monkeypatch.setattr(attack.ipaddress, "ip_address", lambda _: SimpleNamespace(is_global=True))
    assert attack._try_port(probe)[0] == attack.OPEN
    thread.join(5)
    server.close()
    assert received == [b""]
    assert attack._try_port(probe)[0] == attack.CLOSED


@pytest.mark.parametrize("address", ["10.0.0.4", "169.254.169.254", "127.0.0.1", "100.64.0.1"])
def test_internal_addresses_are_refused(address, monkeypatch):
    monkeypatch.setattr(attack.socket, "create_connection", lambda *_, **__: pytest.fail("connected"))
    assert attack._try_port(attack.Port("db", address, 5432))[0] == attack.NOT_TESTED


def test_a_listing_is_anonymous_and_needs_a_real_listing(monkeypatch, tmp_path):
    requests_seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            requests_seen.append(dict(self.headers))
            status = {"/closed": 403, "/moved": 302}.get(self.path, 200)
            self.send_response(status)
            self.send_header("Location", "/open")
            self.end_headers()
            self.wfile.write(b"<ListBucketResult>" if self.path == "/open" else b"<html>sign in</html>")

        def log_message(self, *_):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    netrc = tmp_path / "netrc"
    netrc.write_text("machine 127.0.0.1 login someone password not-a-real-one")
    monkeypatch.setenv("NETRC", str(netrc))
    base = f"http://127.0.0.1:{server.server_port}"
    # A private endpoint would answer here although no outsider can reach it.
    assert attack._try_listing(attack.Listing("b", base + "/open", b"<ListBucketResult"))[0] == attack.NOT_TESTED
    monkeypatch.setattr(attack.ipaddress, "ip_address", lambda _: SimpleNamespace(is_global=True))
    results = {
        path: attack._try_listing(attack.Listing("b", base + path, b"<ListBucketResult"))[0]
        for path in ("/open", "/closed", "/moved", "/page")
    }
    server.shutdown()
    server.server_close()
    assert results == {"/open": "open", "/closed": "closed", "/moved": "not_tested", "/page": "closed"}
    assert all("Authorization" not in headers for headers in requests_seen)
    assert {headers["User-Agent"] for headers in requests_seen} == {attack.USER_AGENT}


# Finding the targets


def test_aws_targets_come_from_the_accounts_inventory(amazon, probes):  # noqa: F811
    card = {"NetworkInterfaceId": "eni-1", "Attachment": {"InstanceId": "i-1"}, "Association": {"PublicIp": "8.8.8.8"}}
    amazon.answers |= {
        "DescribeNetworkInterfaces": lambda sent: {
            "NetworkInterfaces": [card, {"NetworkInterfaceId": "eni-2"}]
            if sent["Filters"][0]["Values"] == ["sg-ssh"]
            else []
        },
        "DescribeInstances": {
            "Reservations": [
                {
                    "Instances": [
                        {
                            "InstanceId": "i-1",
                            "State": {"Name": "running"},
                            "IamInstanceProfile": {"Arn": f"arn:aws:iam::{ACCOUNT}:instance-profile/web"},
                        }
                    ]
                }
            ]
        },
        "GetInstanceProfile": {
            "InstanceProfile": {
                "Path": "/",
                "InstanceProfileName": "web",
                "InstanceProfileId": "A" * 16,
                "Arn": "arn:aws:iam::1:instance-profile/web",
                "CreateDate": "2026-01-01T00:00:00Z",
                "Roles": [
                    {
                        "Path": "/",
                        "RoleName": "web-role",
                        "RoleId": "A" * 16,
                        "Arn": f"arn:aws:iam::{ACCOUNT}:role/web-role",
                        "CreateDate": "2026-01-01T00:00:00Z",
                    }
                ],
            }
        },
        "ListAttachedRolePolicies": {
            "AttachedPolicies": [
                {"PolicyName": "AdministratorAccess", "PolicyArn": "arn:aws:iam::aws:policy/A1234567890"}
            ]
        },
    }
    amazon.answers["DescribeDBInstances"]["DBInstances"][0]["Endpoint"] = {"Address": "shop.example.com", "Port": 5432}
    engine = cloud_engine("aws", ACCOUNT)
    result = engine.run_scan("s1")
    listing = "https://s3.eu-west-1.amazonaws.com/policy"
    probes.answers = {"8.8.8.8:22": "open", listing: "open"}
    report = attack.run("aws", engine, result["findings"])
    assert outcomes(report) == [
        ("AWS-EC2-001", "not_tested", None),
        ("AWS-EC2-001", "open", "8.8.8.8:22"),
        ("AWS-EC2-002", "not_tested", None),
        ("AWS-RDS-001", "closed", "shop.example.com:5432"),
        ("AWS-S3-001", "closed", "https://s3.eu-west-1.amazonaws.com/acl"),
        ("AWS-S3-001", "open", listing),
    ]
    network = next(route for route in report["routes"] if route["rule_id"] == "AWS-EC2-001")
    assert network["severity"] == "CRITICAL" and "web-role with AdministratorAccess" in network["steps"][-1]
    assert {row["rule_id"] for row in report["persistence"]} == {"AWS-IAM-002", "AWS-IAM-006", "AWS-IAM-007"}
    assert all(name.startswith(("Get", "List", "Describe")) for name, _ in amazon.calls)


def test_google_targets_follow_the_firewall_rule(google_cloud, probes):  # noqa: F811
    base = f"/compute/v1/projects/{PROJECT}"

    def vm(name, address, network="net", tags=()):
        cards = [{"network": network, "accessConfigs": [{"natIP": address}]}]
        return {"name": name, "networkInterfaces": cards, "tags": {"items": list(tags)}}

    google_cloud.answers |= {
        f"{base}/global/firewalls/ssh": firewall("ssh", network="net", targetTags=["bastion"]),
        f"{base}/global/firewalls/all": firewall("all", network="other"),
        f"{base}/aggregated/instances": {
            "items": {
                "zones/a": {
                    "instances": [
                        vm("hit", "8.8.8.8", tags=["bastion"]),
                        vm("untagged", "8.8.4.4"),
                        vm("elsewhere", "1.1.1.1", network="third", tags=["bastion"]),
                    ]
                }
            }
        },
        f"/v1/projects/{PROJECT}/instances/db": {
            "databaseVersion": "POSTGRES_16",
            "ipAddresses": [{"type": "PRIMARY", "ipAddress": "9.9.9.9"}, {"type": "OUTGOING", "ipAddress": "9.9.9.8"}],
        },
    }
    engine = cloud_engine("gcp", PROJECT)
    attack.run("gcp", engine, engine.run_scan()["findings"])
    assert sorted(probes.targets) == [
        "8.8.8.8:22",
        "9.9.9.9:5432",
        "https://storage.googleapis.com/storage/v1/b/open/o",
    ]


def test_azure_targets_cover_cards_and_subnets_but_not_unread_addresses(probes):
    ref = lambda value: SimpleNamespace(id=value)  # noqa: E731

    def card(name, address, group=None, subnet=None):
        config = SimpleNamespace(subnet=subnet and ref(subnet), public_ip_address=address and ref(address))
        return SimpleNamespace(name=name, network_security_group=group and ref(group), ip_configurations=[config])

    nsg = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/networkSecurityGroups/web"
    storage = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/files"
    cards = [card("direct", "/ip/1", group=nsg.upper()), card("inside", "/ip/2", subnet="/SUBNET/1")]
    cards += [card("other", "/ip/3", subnet="/subnet/2"), card("private", None, group=nsg)]
    azure = SimpleNamespace(
        get_network_interfaces=lambda: cards,
        get_network_security_groups=lambda: [SimpleNamespace(id=nsg, subnets=[ref("/subnet/1")])],
        get_public_ip_addresses=lambda: [
            SimpleNamespace(id="/IP/1", ip_address="8.8.8.8"),
            SimpleNamespace(id="/ip/2", ip_address="8.8.4.4"),
        ],
        get_blob_containers=lambda group, account: [
            SimpleNamespace(name="public", public_access="Container"),
            SimpleNamespace(name="closed", public_access="None"),
        ],
    )
    engine = SimpleNamespace(client=azure)
    found = [finding("AZ-NET-001", resource=nsg), finding("AZ-STOR-001", "files", storage), finding("AZ-KV-001")]
    attack.run("azure", engine, found)
    listing = "https://files.blob.core.windows.net/public"
    assert sorted(probes.targets) == ["8.8.4.4:22", "8.8.8.8:22", listing]

    azure.get_public_ip_addresses = lambda: []
    report = attack.run("azure", engine, found[:1])
    assert outcomes(report) == [("AZ-NET-001", "not_tested", None)]


def test_limits_and_errors_are_reported_and_never_look_safe(probes, monkeypatch):
    def locate(_engine, row):
        if row["resource_name"] == "broken":
            raise RuntimeError("secret detail")
        return [attack.Port(row["resource_name"], "8.8.8.8", 22)]

    monkeypatch.setitem(attack._TESTED, "aws", (locate, {"R"}))
    monkeypatch.setattr(attack, "MAX_FINDINGS", 2)
    rows = [finding("R", "low", severity="LOW"), finding("R", "broken", severity="CRITICAL"), finding("R", "one")]
    report = attack.run("aws", None, rows)
    assert {row["resource_name"]: row["outcome"] for row in report["tests"]} == {
        "broken": "not_tested",
        "one": "closed",
        "low": "not_tested",
    }
    assert "secret" not in str(report)
    assert attack.run("aws", None, [])["tests"] == []
