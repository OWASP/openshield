<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/openshield-logo-dark.png">
  <img src="docs/assets/openshield-logo-light.png" alt="OpenShield" width="640" />
</picture>

<br/>

**Open source Cloud Security Posture Management (CSPM) that you run in your own environment.**

Scan your cloud accounts, confirm what is really exposed, investigate with an AI agent, and review every fix before anyone applies it.

[**Quick start**](#quick-start) · [**Website**](https://owasp.github.io/openshield/) · [**Documentation**](docs/) · [**Roadmap**](ROADMAP.md) · [**Security policy**](.github/SECURITY.md) · [**Discord**](https://discord.gg/openshield)

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/13618/badge)](https://www.bestpractices.dev/projects/13618)
[![OpenShield CI](https://github.com/OWASP/openshield/actions/workflows/ci.yml/badge.svg)](https://github.com/OWASP/openshield/actions/workflows/ci.yml)
[![CodeQL](https://github.com/OWASP/openshield/actions/workflows/codeql.yml/badge.svg)](https://github.com/OWASP/openshield/actions/workflows/codeql.yml)
[![Deploy](https://github.com/OWASP/openshield/actions/workflows/deploy.yml/badge.svg?branch=dev)](https://github.com/OWASP/openshield/actions/workflows/deploy.yml)
[![OWASP](https://img.shields.io/badge/OWASP-listing%20review-orange.svg)](https://owasp.org)

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.11](https://img.shields.io/badge/python-3.11-blue.svg)](https://www.python.org/downloads/release/python-3110/)
[![GitHub Repo stars](https://img.shields.io/github/stars/OWASP/openshield?style=flat-square)](https://github.com/OWASP/openshield/stargazers)
[![GitHub contributors](https://img.shields.io/github/contributors/OWASP/openshield?style=flat-square)](https://github.com/OWASP/openshield/graphs/contributors)
[![GitHub last commit](https://img.shields.io/github/last-commit/OWASP/openshield?style=flat-square)](https://github.com/OWASP/openshield/commits/main)
[![GitHub issues](https://img.shields.io/github/issues/OWASP/openshield?style=flat-square)](https://github.com/OWASP/openshield/issues)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)
[![Discord](https://img.shields.io/badge/Discord-Join%20Us-7289da)](https://discord.gg/openshield)

</div>

---

## Contents

- [Overview](#overview)
- [Features](#features)
- [Supported clouds](#supported-clouds)
- [Quick start](#quick-start)
- [Architecture](#architecture)
- [Command line](#command-line)
- [Post-quantum readiness](#post-quantum-readiness)
- [Security and assurance](#security-and-assurance)
- [Documentation](#documentation)
- [Project structure](#project-structure)
- [Contributing](#contributing)
- [Roadmap](#roadmap)
- [License](#license)

## Overview

Enterprise cloud security platforms are priced for large companies. Startups, SMEs, universities and student teams are often left without a clear view of their cloud security posture, where one public storage container or open firewall rule can go unnoticed for months.

OpenShield is a free platform for finding and understanding those problems. It has a web console, an API, a background worker and a standalone command line tool.

**You stay in control.** OpenShield does not change your cloud settings. An approval is recorded, a person runs the shown command, and a fresh check confirms the result.

## Features

| Capability | What it does |
|---|---|
| **Cloud scanning** | Checks storage, network, identity, database, compute, Key Vault, AKS, cryptography and governance settings |
| **CSPM console** | Scans, findings, assets, compliance, reviews, activity and settings in one place |
| **Attack test** | On request, confirms from outside whether exposed storage and ports can be reached, without signing in or exploiting anything ([details](docs/attack-test.md)) |
| **Investigations** | A stored, read-only check of a public container or bucket, with evidence and a proposed fix ([details](docs/investigations.md)) |
| **AI agent** | Questions about your findings, using Azure OpenAI, OpenAI, Anthropic or a self-hosted model, with configurable agents, skills, tools and MCP servers ([details](docs/console-services.md)) |
| **Automation** | Notifications to Slack, Teams, DingTalk, Telegram or webhooks, and triggered agents with read-only access |
| **Guardrails** | Roles, account scoping, approval records and interception rules. A rule or model review can refuse an action, never approve it |
| **Compliance** | Maps Azure findings to CIS, NIST CSF, ISO 27001 and SOC 2 |
| **Remediation playbooks** | Review-gated scripts that a person runs |
| **Sentinel integration** | Sends findings to Microsoft Sentinel with KQL analytics rules |

## Supported clouds

| Cloud | Hosted service | Command line |
|---|---|---|
| Azure | 155 rules, 155 matching playbooks, compliance, attack paths, attack tests and investigations | Yes |
| AWS | Read-only checks, attack tests and investigations of public buckets | Yes |
| Google Cloud | Read-only checks, attack tests and investigations of public buckets | Yes |
| Contabo | Read-only inventory for a pinned customer, or imported results | Yes |
| Other clouds | Imported OCSF results | No |

Hosted AWS and Google Cloud scans keep their default profiles. Opt into read-only inventory mode to use the CLI checks instead. Use [one client plan](docs/cli.md#one-client-report) to report on coverage gaps and priorities across approved accounts in the CLI, console or API. See [Connect your clouds](docs/multicloud.md) and the [CLI guide](docs/cli.md).

Not every path has been verified against real cloud and model provider accounts. See [what is verified](docs/console-integration.md#not-verified).

## Quick start

### Self-hosted install

One Linux host with Docker 25 or later runs the console, API, worker, database and HTTPS proxy.

```bash
git clone https://github.com/OWASP/openshield.git
cd openshield
./deploy/install.sh                          # this computer only
./deploy/install.sh openshield.example.com   # or a public hostname

# Create a sign-in token
docker compose -f deploy/compose.yml exec api python -m api.token --name "Your Name" --role admin
```

Add your read-only cloud credentials and authorized accounts to `deploy/.env`, then run the install script again. The [self-hosted guide](docs/deployment/self-hosted.md) covers each step.

### Local development with containers

```bash
# Starts PostgreSQL 16, applies migrations, then starts the API, worker, and dashboard
docker compose --profile local up --build

# Database-aware API readiness
curl --fail http://127.0.0.1:8000/ready
```

The profile is intentionally named `local`: its database credentials and JWT secret are development-only values, ports bind to loopback, and the dashboard talks to `http://localhost:8000`. Set the four `AZURE_*` variables in your shell before starting Compose if you want the worker to execute real scans. Stop the stack with `docker compose --profile local down`; add `--volumes` only when you intentionally want to remove local database and frontend dependency data.

### Run from source

Requires Python 3.11, Node.js and PostgreSQL.

```bash
pip install -r requirements.txt

export DATABASE_URL=postgresql://<user>:<password>@localhost:5432/openshield
export JWT_SECRET=<random value of 32 characters or more>
alembic upgrade head

FLASK_APP=api/app.py flask run     # API on port 5000
python -m scanner.worker           # in a second terminal

cd frontend && npm install && npm run dev   # in a third terminal
```

To look around with sample data and no cloud account, open `/preview/dashboard` in the console.

> [!IMPORTANT]
> Production deployments fail at startup if `JWT_SECRET` is missing, left at the default, or shorter than 32 characters. Set `OPENSHIELD_ENV=production` to enforce this. Generate a secret with `python -c "import secrets; print(secrets.token_urlsafe(32))"`.

### Hosted demo

| Service | URL |
|---|---|
| Dashboard | `https://openshield-gules.vercel.app` |
| REST API | `https://openshield-api.onrender.com` |

## Architecture

```mermaid
flowchart LR
    U["Viewer, operator, admin"] --> UI["CSPM console<br/>React"]
    UI -->|REST with token| API["API<br/>Roles, scope, approvals"]
    API --> DB[("PostgreSQL<br/>Findings, evidence, audit")]
    W["Worker<br/>Scans, tests, investigations, agents"] --> DB
    W -->|read-only| CL["Azure, AWS,<br/>Contabo, Google Cloud"]
    W --> AI["Model provider"]
    API --> AI
    W --> OUT["Notifications"]
    CLI["Command line"] -->|read-only| CL
```

The API accepts requests and records decisions. The worker does the slow work and stores each step, so a closed browser or a restart does not lose it. Compliance scores, derived attack paths and CVE lookup cover Azure only.

## Command line

Scan one authorized subscription, account or project without any server. Install from a reviewed checkout with Python 3.11 or later.

```sh
python -m pip install .
openshield --version
openshield scopes --help
openshield scan --help
openshield report --help
openshield export --help
```

![OpenShield terminal session showing the CLI help and scan options](docs/assets/demo/cli-help.gif)

See the [CLI guide](docs/cli.md) for authentication, coverage and exit codes.

## Post-quantum readiness

Adversaries are collecting encrypted Azure traffic today to decrypt it when quantum computers become available. This is called a Harvest Now Decrypt Later attack and it is happening right now.

OpenShield scans Azure for classical cryptographic assets that need migration before it is too late:

- TLS configurations using RSA or ECDH key exchange on App Services
- Key Vault keys using RSA or ECC algorithms vulnerable to Shor's algorithm
- Certificates using classical signature algorithms

Findings map to NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA) and feed directly into post-quantum migration planning.

## Security and assurance

<p align="center">
  <a href="https://www.bestpractices.dev/projects/13618">
    <img src="docs/assets/openssf-best-practices.svg" alt="OpenSSF Best Practices Passing Badge" width="150">
  </a>
</p>

OpenShield holds the [OpenSSF Best Practices Passing badge](https://www.bestpractices.dev/projects/13618). Release artifacts include SHA-256 checksums, an SBOM and identity-bound provenance attestations.

- [Security policy](.github/SECURITY.md), [requirements](docs/security-requirements.md) and [assurance case](docs/security-assurance-case.md)
- [Release security](docs/release-security.md) and [release verification](docs/release-verification.md)
- [Governance](GOVERNANCE.md) and [maintainer responsibilities](MAINTAINERS.md)
- [OpenSSF Silver evidence register](docs/openssf-silver-evidence.md)

## Documentation

| Topic | Guide |
|---|---|
| Install and connect | [Self-hosted](docs/deployment/self-hosted.md), [Azure setup](docs/azure-setup.md), [Connect your clouds](docs/multicloud.md) |
| Using OpenShield | [Command line](docs/cli.md), [Attack test](docs/attack-test.md), [Investigations](docs/investigations.md), [Console services](docs/console-services.md) |
| Reference | [API](docs/api-reference.md), [Rules](docs/rules-reference.md), [Compliance mappings](docs/compliance-mapping-pack.md), [Database migrations](docs/database-migrations.md) |
| Project | [Roadmap](ROADMAP.md), [Changelog](CHANGELOG.md), [Support](SUPPORT.md), [Accessibility and i18n](docs/accessibility-and-i18n.md) |
| Learn | [Learning portal](https://owasp.github.io/openshield/learn/), [Project website](https://owasp.github.io/openshield/) |

## Project structure

```
openshield/
├── openshield/            # Standalone CLI and account tools
├── scanner/               # Rules, engine and workers
│   ├── rules/             # Azure modules and shared cloud controls
│   ├── hosted_cloud/      # Hosted cloud profiles and inventory adapters
│   ├── cloud.py           # Shared cloud inventory and evidence
│   └── *_client.py        # Azure, AWS, Contabo and Google Cloud readers
├── api/                   # Flask REST API, agent and services
├── frontend/              # CSPM console
├── alembic/               # Database migrations
├── compliance/            # Framework mappings
├── playbooks/             # Remediation playbooks
├── deploy/                # Self-hosted install
├── sentinel/              # Sentinel integration and KQL rules
├── website/               # Project website
└── docs/                  # Documentation
```

## Contributing

Contributions from students and developers at all levels are welcome. You can add a scan rule, a compliance mapping or a playbook, fix a bug, or improve the documentation.

Start with [CONTRIBUTING.md](CONTRIBUTING.md), which shows how to add your first rule. Commits need a [DCO sign-off](docs/dco.md).

## Roadmap

- [x] Azure, AWS, Contabo and Google Cloud scanning on the command line
- [x] CSPM console connected to the API
- [x] AWS and Google Cloud scanning in the hosted service
- [x] Attack tests, investigations and recorded approvals
- [x] Agents, MCP servers, skills, tools and notifications
- [x] Self-hosted install
- [x] Shared AWS and Google Cloud inventory checks in the CLI and hosted service
- [x] Hosted Contabo scanning for a pinned customer
- [x] Client reports across approved cloud accounts
- [ ] Applying approved fixes through the Remediation Gate

See [ROADMAP.md](ROADMAP.md) for the full plan.

## License

Released under the [MIT License](LICENSE).

---

<div align="center">
Built by security engineers and students who believe cloud security tooling should be accessible to everyone.
</div>
