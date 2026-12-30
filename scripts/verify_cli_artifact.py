"""Install both distribution artifacts outside the checkout and inspect CLI contents."""

import os
import subprocess
import sys
import tarfile
import tempfile
import venv
import zipfile
from pathlib import Path, PurePosixPath


def run(*args, cwd, env=None, check=True, capture_output=False):
    return subprocess.run(args, cwd=cwd, env=env, check=check, capture_output=capture_output, text=capture_output)


def verify_archive_scope(artifact: Path) -> None:
    """Reject files from hosted services or other repository products."""
    if artifact.suffix == ".whl":
        with zipfile.ZipFile(artifact) as archive:
            members = archive.namelist()
        paths = [PurePosixPath(name) for name in members]
        allowed = {"openshield", "scanner", "contracts", "playbooks"}
        assert all(path.parts[0] in allowed or path.parts[0].endswith(".dist-info") for path in paths)
    else:
        with tarfile.open(artifact, "r:gz") as archive:
            members = archive.getnames()
        paths = [
            PurePosixPath(*PurePosixPath(name).parts[1:]) for name in members if len(PurePosixPath(name).parts) > 1
        ]
        allowed = {
            "openshield",
            "scanner",
            "contracts",
            "playbooks",
            "docs",
            "LICENSE",
            "MANIFEST.in",
            "PKG-INFO",
            "README.md",
            "owasp_openshield.egg-info",
            "pyproject.toml",
            "setup.cfg",
            "setup.py",
        }
        assert all(path.parts[0] in allowed for path in paths)
        assert all(
            path.parts[0] != "docs" or path == PurePosixPath("docs/pypi-readme.md") or path == PurePosixPath("docs")
            for path in paths
        )
    files = {str(path) for path in paths}
    assert {"contracts/collection.v1.json", "openshield/report.py", "scanner/graph/snapshot_bridge.py"} <= files
    assert not any(
        "hosted_cloud" in path.parts
        or path.name.endswith("worker.py")
        or path.name
        in {
            "check.py",
            "automation.py",
            "attack_test.py",
            "container_connector.py",
            "bucket_connectors.py",
            "node_service.py",
            "path_traversal.py",
            "graph_populator.py",
            "edge_detector.py",
        }
        for path in paths
    )


def main() -> None:
    artifacts = Path(sys.argv[1]).resolve()
    wheels = list(artifacts.glob("owasp_openshield-*.whl"))
    sdists = list(artifacts.glob("owasp_openshield-*.tar.gz"))
    files = wheels + sdists
    if len(wheels) != 1 or len(sdists) != 1 or set(artifacts.iterdir()) != set(files):
        raise SystemExit(f"Expected only one OpenShield wheel and one sdist in {artifacts}")
    release_tag = os.environ.get("RELEASE_TAG")
    if release_tag:
        expected = release_tag.removeprefix("v")
        if wheels[0].name != f"owasp_openshield-{expected}-py3-none-any.whl" or (
            sdists[0].name != f"owasp_openshield-{expected}.tar.gz"
        ):
            raise SystemExit(f"Distribution filenames do not match {release_tag}")
    for artifact in files:
        verify_archive_scope(artifact)
    with tempfile.TemporaryDirectory(prefix="openshield-package-") as temporary:
        root = Path(temporary)
        for index, artifact in enumerate(files):
            target = root / str(index)
            target.mkdir()
            environment = target / "environment"
            venv.EnvBuilder(with_pip=True).create(environment)
            bin_dir = environment / ("Scripts" if os.name == "nt" else "bin")
            python = bin_dir / ("python.exe" if os.name == "nt" else "python")
            openshield = bin_dir / ("openshield.exe" if os.name == "nt" else "openshield")
            run(str(python), "-m", "pip", "install", str(artifact), cwd=target)
            run(str(python), "-m", "pip", "check", cwd=target)
            run(str(openshield), "--help", cwd=target)
            run(str(openshield), "--version", cwd=target)
            if release_tag:
                version_result = run(str(openshield), "--version", cwd=target, capture_output=True)
                output = version_result.stdout.strip()
                print(f"Version check: expected {expected}, got {output}")
                assert output == f"openshield {expected}", f"Unexpected CLI version: {output!r}"
            run(str(openshield), "scan", "--help", cwd=target)
            run(str(openshield), "scopes", "--help", cwd=target)
            run(str(openshield), "report", "--help", cwd=target)
            run(str(openshield), "export", "--help", cwd=target)
            verification = """
import importlib.resources as resources
import importlib.util
from importlib.metadata import metadata
import contextlib
import io
import json
import pathlib
import sys
from types import SimpleNamespace
from unittest.mock import patch
from azure.core.exceptions import ClientAuthenticationError
from scanner.engine import ScanEngine
from openshield import cli
from openshield.severity import CONTRACT_VERSION

assert 'api' not in sys.modules
assert CONTRACT_VERSION
distribution = metadata('owasp-openshield')
assert distribution['Name'] == 'owasp-openshield'
assert distribution['Requires-Python'].startswith('>=3.11')
requirements = ' '.join(distribution.get_all('Requires-Dist') or []).lower()
assert all(name not in requirements for name in ('flask', 'psycopg', 'alembic', 'gunicorn'))
assert importlib.util.find_spec('api') is None
assert not (pathlib.Path(str(resources.files('scanner'))) / 'worker.py').exists()
assert not (pathlib.Path(str(resources.files('scanner'))) / 'enrichment_worker.py').exists()
rules = pathlib.Path(str(resources.files('scanner.rules')))
manifest = set((rules / 'manifest.txt').read_text().splitlines())
assert manifest and manifest == {p.stem for p in rules.glob('az_*.py')}
engine = ScanEngine('00000000-0000-0000-0000-000000000001')
assert len(engine.rules) == len(manifest)
playbooks = resources.files('playbooks.cli')
for rule in engine.rules:
    reference = getattr(rule, 'PLAYBOOK', '')
    assert reference.startswith('playbooks/cli/'), rule.RULE_ID
    assert playbooks.joinpath(pathlib.Path(reference).name).is_file(), reference
assert 'api' not in sys.modules

class OfflineEngine:
    def __init__(self, subscription_id):
        self.client = SimpleNamespace(credential=SimpleNamespace(get_token=lambda *args: object()))
    def run_scan(self):
        return {'scan_id': 'offline', 'subscription_id': '00000000-0000-0000-0000-000000000001',
                'status': 'completed', 'total_findings': 1,
                'findings': [{'rule_id': 'AZ-TEST-001', 'severity': 'HIGH', 'resource_id': 'resource'}],
                'failed_rule_ids': []}

args = ['scan', '--subscription-id', '00000000-0000-0000-0000-000000000001']
with patch('scanner.engine.ScanEngine', OfflineEngine), patch('openshield.cli._preflight', lambda *args: None):
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        assert cli.main(args) == 0
    assert '[HIGH] AZ-TEST-001' in output.getvalue()
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        assert cli.main(args + ['--format', 'json']) == 0
    assert json.loads(output.getvalue())['total_findings'] == 1
    OfflineEngine.run_scan = lambda self: {'scan_id': 'offline', 'subscription_id': args[2],
        'status': 'completed', 'total_findings': 0, 'findings': [], 'failed_rule_ids': ['AZ-TEST-002']}
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        assert cli.main(args + ['--format', 'json']) == 2
    assert json.loads(output.getvalue())['failed_rule_ids'] == ['AZ-TEST-002']

class AuthFailure(OfflineEngine):
    def __init__(self, subscription_id):
        def fail(*args):
            raise ClientAuthenticationError('offline authentication failure')
        self.client = SimpleNamespace(credential=SimpleNamespace(get_token=fail))
with patch('scanner.engine.ScanEngine', AuthFailure):
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        assert cli.main(args + ['--format', 'json']) == 2
    assert json.loads(output.getvalue())['status'] == 'authentication_failed'

# Exercise installed dependencies, native evidence readers, the shared engine and
# the playbook without calling a provider or consulting any local credentials.
import boto3
from google.auth.transport.requests import AuthorizedSession
from scanner import aws_client, contabo_client, gcp_client
from scanner.cloud import Inventory
from scanner.rules._cloud_common import controls_for
from playbooks.cli import fix_cloud

assert AuthorizedSession
session = boto3.Session(aws_access_key_id='example', aws_secret_access_key='example', region_name='us-east-1')
assert session.client('s3').can_paginate('list_buckets')
# Validate the SDK operation and the result/identifier fields used in regional discovery.
for resource_type, (operation, collection, identifier) in aws_client.REGIONAL_LISTS.items():
    service = resource_type.split('/')[0]
    sdk = session.client('elbv2' if service == 'elasticloadbalancing' else service)
    assert sdk.can_paginate(operation), resource_type
    model = sdk.meta.service_model.operation_model(sdk.meta.method_to_api_mapping[operation])
    assert identifier in model.output_shape.members[collection].member.members, resource_type
for service, operation in (
    ('resource-explorer-2', 'list_resources'), ('ssm', 'describe_instance_patch_states'),
    ('route53domains', 'list_domains'), ('sqs', 'list_queues'), ('ecs', 'list_services'),
):
    assert session.client(service).can_paginate(operation), operation
for provider, module, scope, kind, name, native, rule_id in (
    ('aws', aws_client, 'aws://123456789012/us-east-1', 'ec2/volume', 'vol-123',
     {'Encrypted': False, 'snapshots': True, 'State': 'in-use'}, 'ENC-001'),
    ('contabo', contabo_client, 'contabo://test', 'users', 'user',
     {'enabled': True, 'totp': False, 'roles': [], 'emailVerified': True}, 'IDN-007'),
    ('gcp', gcp_client, 'gcp://projects/demo-project', 'compute.googleapis.com/Instance', 'vm',
     {'canIpForward': True}, 'NET-016'),
):
    assert controls_for(Inventory(provider, scope, module.READERS, module.LIMITS))
    inventory = Inventory(provider, scope, {kind: module.READERS[kind]}, module.LIMITS)
    inventory.record(scope, kind, name, native)
    client = SimpleNamespace(inventory=lambda *args: inventory)
    output = io.StringIO()
    with patch.object(module, 'connect', return_value=client), contextlib.redirect_stdout(output):
        assert cli.main(['scan', '--provider', provider, '--format', 'json']) == 0
    report = json.loads(output.getvalue())
    assert report['provider'] == provider and report['coverage']['evaluations']['FAIL'] == 1
    finding, = report['findings']
    assert finding['rule_id'] == rule_id
    assert playbooks.joinpath(pathlib.Path(finding['playbook']).name).is_file()
    with contextlib.redirect_stdout(io.StringIO()):
        assert fix_cloud.main([rule_id, finding['resource_id']]) == 0

from openshield.collection import parse_collection
from scanner.contabo_client import Contabo

class Session:
    def get(self, url, **kwargs):
        users = [{'customerId':'test', 'userId':'example', 'enabled':True, 'emailVerified':True,
                  'roles':[], 'totp':False}] if url.endswith('/users') else []
        page = {'data':users, '_pagination':{'page':1, 'totalPages':1, 'totalElements':len(users)}}
        return SimpleNamespace(status_code=200, json=lambda:page)

result = ScanEngine(inventory=Contabo(Session(), {}).inventory('test')).run_scan()
pathlib.Path('scan.json').write_text(json.dumps(result), encoding='utf-8')
plan = {'client':'Example','targets':[{'account':'contabo:test','name':'Store'}]}
pathlib.Path('plan.json').write_text(json.dumps(plan), encoding='utf-8')
with contextlib.redirect_stdout(io.StringIO()) as out:
    assert cli.main(['report','--plan','plan.json','scan.json','--format','json']) == 0
assert json.loads(out.getvalue())['summary']['findings'] == 1 and 'contabo://' not in out.getvalue()
with contextlib.redirect_stdout(io.StringIO()) as out:
    assert cli.main(['export','--account','contabo:test','scan.json']) == 0
assert parse_collection(json.loads(out.getvalue()))['scan_id'] == result['scan_id']
assert 'api' not in sys.modules
"""
            run(str(python), "-I", "-c", verification, cwd=target)
            invalid = run(
                str(openshield),
                "scan",
                "--subscription-id",
                "invalid",
                "--format",
                "json",
                cwd=target,
                check=False,
                capture_output=True,
            )
            assert invalid.returncode == 2 and '"status": "invalid_configuration"' in invalid.stdout
            print(f"Verified {artifact.name}")


if __name__ == "__main__":
    main()
