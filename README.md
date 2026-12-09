<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/openshield-logo-dark.png">
  <img src="docs/assets/openshield-logo-light.png" alt="OpenShield" width="640" />
</picture>

<br/>

**Open source Cloud Security Posture Management (CSPM) for Azure.** Detect misconfigurations, map findings to CIS, NIST, ISO 27001, and SOC 2, and flag cryptographic assets for post-quantum migration planning.

[**Website**](https://owasp.github.io/openshield/) · [**Documentation**](docs/) · [**Releases**](https://github.com/OWASP/openshield/releases) · [**Security Policy**](.github/SECURITY.md) · [**Join Discord**](https://discord.gg/RhJDByJBB)

[![OWASP Project](https://img.shields.io/badge/OWASP-Project-00549E)](https://github.com/OWASP/openshield)
[![CSPM AI](https://img.shields.io/badge/CSPM-AI-2563eb)](docs/ai-production-architecture.md)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/13618/badge)](https://www.bestpractices.dev/projects/13618)
[![Build & Tests](https://github.com/OWASP/openshield/actions/workflows/ci.yml/badge.svg)](https://github.com/OWASP/openshield/actions/workflows/ci.yml)
[![CodeQL](https://github.com/OWASP/openshield/actions/workflows/codeql.yml/badge.svg)](https://github.com/OWASP/openshield/actions/workflows/codeql.yml)
[![MIT License](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![GitHub Stars](https://img.shields.io/github/stars/OWASP/openshield)](https://github.com/OWASP/openshield/stargazers)

</div>

---

## The Problem

Azure misconfigurations can be easy to miss across subscriptions. When a scan flags a public storage account, an overprivileged identity, or an exposed network rule, teams still have to work out which resources are affected, which controls apply, and what to fix first. Preparing for post-quantum migration also requires teams to identify where classical cryptography is in use.

## How OpenShield Solves It

OpenShield brings Azure scanning, compliance mapping, and post-quantum cryptography checks into an AI-led investigation workflow. The scanner records the evidence. CSPM AI uses that evidence to answer questions about which resources are affected, which controls apply, and what to address first. For example, a team can ask which public storage accounts have critical findings and what remediation guidance applies.

The current agent can query scan and compliance data through tools scoped by tenant, subscription, and role. Operators can use the API or `openshield ask`, and external agents can access scoped tools through MCP. We're extending this workflow so teams can run specialised security agents, control which actions they can take, review proposed fixes before execution, and verify the outcome with a follow-up scan.

## What OpenShield Does

| Feature | Description |
|---|---|
| **Azure posture scanning** | Runs 150+ checks across identity, networking, storage, compute, databases, Key Vault, Kubernetes, and other Azure services. |
| **CSPM AI** | Investigates questions about Azure posture using a tool-calling agent with tenant, subscription, and role checks. Use the agent API or `openshield ask`. External agents can access scoped CSPM tools through MCP. See the [AI architecture](docs/ai-production-architecture.md). |
| **Post-quantum cryptography readiness** | Flags Azure App Service TLS configurations, classical Key Vault keys, and certificates for migration review. Findings reference NIST FIPS 203, 204, and 205 where applicable. |
| **Compliance mapping** | Maps findings to CIS Benchmarks, NIST CSF, ISO 27001, and SOC 2 controls. |
| **Dashboard and scan history API** | Explore findings, posture scores, compliance, and drift in the dashboard or through the REST API. Scan data is stored in PostgreSQL. |
| **Remediation playbooks** | Provides review-gated Azure CLI scripts for documented findings. |
| **Microsoft Sentinel integration** | Sends normalised findings to a Log Analytics custom table for Sentinel analytics and alerting. |

---

## Security Assurance

Release artifacts include SHA-256 checksums, an SBOM, and identity-bound
provenance attestations. See [release verification](docs/release-verification.md).

OpenShield has achieved the **OpenSSF Best Practices Passing Badge**, completing 100% of the applicable Passing-level criteria across project governance, change control, reporting, quality, security, and code analysis.

<p align="center">
  <a href="https://www.bestpractices.dev/projects/13618">
    <img src="docs/assets/openssf-best-practices.svg" alt="OpenSSF Best Practices Passing Badge" width="170">
  </a>
</p>

<p align="center">
  <strong>OpenSSF Best Practices - Passing</strong>
</p>

The project's OpenSSF status is publicly verifiable through the official OpenSSF Best Practices project record. OpenShield continues to strengthen its engineering, security assurance, and open source governance practices as it progresses through the higher-level criteria.

**[View OpenShield's verified OpenSSF Best Practices record](https://www.bestpractices.dev/projects/13618)**

Project policies and assurance evidence:

- [Governance](GOVERNANCE.md) and [maintainer responsibilities](MAINTAINERS.md)
- [July 2026–June 2027 roadmap](ROADMAP.md)
- [Support and upgrade policy](SUPPORT.md)
- [Security requirements](docs/security-requirements.md) and [security assurance case](docs/security-assurance-case.md)
- [Release security](docs/release-security.md) and [accessibility/i18n policy](docs/accessibility-and-i18n.md)
- [Compliance mapping pack](docs/compliance-mapping-pack.md) — supported framework editions, mapping-pack versioning, and why compliance reports are evidence coverage, not certification
- [OpenSSF Silver evidence register](docs/openssf-silver-evidence.md)

---

## Architecture

```mermaid
flowchart TB
    AZ["Azure subscriptions"] -->|"Resource configuration"| SCAN["OpenShield scanner"]
    SCAN --> DB[("Scan results, compliance and post-quantum findings")]

    CLI["openshield ask"] --> API["Agent API"]
    API --> AGENT["CSPM AI<br/>Tenant, subscription and role checks"]
    AGENT <-->|"Model requests and responses"| MODEL["Configured model provider"]
    AGENT --> TOOLS["Scoped CSPM tools"]

    CLIENT["External agent"] --> MCP["MCP server<br/>Tenant, subscription and role checks"]
    MCP --> TOOLS
    TOOLS --> DB

    DASH["Dashboard"] --> INSIGHTS["REST API and AI insights"]
    INSIGHTS --> DB
```

The scanner produces Azure posture evidence. CSPM AI investigates that evidence
through the agent API, and external agents access scoped tools through MCP.
See the [AI architecture](docs/ai-production-architecture.md) and
[RAG pipeline design](docs/ai-rag-pipeline-design.md) for request flows and
deployment details.

Planned work includes specialised security agents, approval before applying
fixes, and verification with follow-up scans.

<details>
<summary>How CSPM AI works</summary>

```mermaid
sequenceDiagram
    participant CLI as openshield ask
    participant API as Agent API
    participant Model as Model provider
    participant Tools as Scoped CSPM tools
    participant Client as External MCP client
    participant MCP as MCP server

    CLI->>API: Send question and subscription
    API->>API: Bind tenant and check subscription
    loop When the model requests a tool
        API->>Model: Send question and available tools
        Model-->>API: Request tool call
        API->>API: Check role for the requested tool
        API->>Tools: Execute authorised tool
        Tools-->>API: Return scoped result
    end
    API->>Model: Send tool results
    Model-->>API: Return answer
    API-->>CLI: Return answer and tools used

    Client->>MCP: Request a CSPM tool
    MCP->>MCP: Check deployment tenant, subscription and role
    MCP->>Tools: Execute authorised tool
    Tools-->>MCP: Return scoped result
    MCP-->>Client: Return tool result
```

</details>

## Demo

The dashboard screenshot uses synthetic findings and scan history. The terminal
recording shows the standalone CLI help and scan options.

![OpenShield dashboard showing posture score, finding counts, and scan trend](docs/assets/demo/dashboard-monitoring.png)

![OpenShield terminal session showing the CLI help and scan options](docs/assets/demo/cli-help.gif)

Install the standalone CLI with Python 3.11 or later (see the
[Releases](https://github.com/OWASP/openshield/releases) page for the latest version):

```sh
python -m pip install owasp-openshield
openshield --version

# Scan an Azure subscription
openshield scan --subscription-id <uuid>

# Ask the CSPM AI agent about your posture
openshield ask "What are my critical findings?" --subscription <uuid>
```

The dashboard, API, and MCP server use separate repository deployments.
See the [CLI guide](docs/cli.md) for Azure authentication and exit codes.

> [!IMPORTANT]
> **Security Requirement:** Production deployments **fail at startup** if `JWT_SECRET` is missing, set to the insecure default, or shorter than 32 characters. Generate a strong secret with:
> ```
> python -c "import secrets; print(secrets.token_urlsafe(32))"
> ```
> Set `OPENSHIELD_ENV=production` (or rely on Render's automatic `RENDER=true`) to enable this enforcement. Local development runs without these signals are allowed to use the default with a warning.

---

## Tech Stack

| Layer | Technology |
|---|---|
| Project Website | Astro, deployed on GitHub Pages |
| Security Dashboard | React + Vite + Tailwind, deployed on Vercel |
| Backend API | Python + Flask |
| Database | PostgreSQL |
| Cloud Scanner | Python + Azure SDK |
| CSPM AI | Tool-calling agent, scoped MCP tools, and retrieval-backed AI routes |
| Remediation | Azure CLI playbooks |
| SIEM | Microsoft Sentinel |
| CI/CD | GitHub Actions |
| Repo | GitHub |

---

## Project Structure

```
openshield/
├── openshield/            # Standalone CLI
├── scanner/               # Azure misconfiguration rule engine
│   ├── rules/             # Individual scan rules (contribute here!)
│   ├── engine.py          # Core scanning orchestration
│   └── azure_client.py    # Azure SDK wrapper
├── compliance/            # Framework mapping engine
│   └── frameworks/        # CIS, NIST, ISO 27001, SOC 2 mappings
├── playbooks/             # Remediation playbooks
│   ├── arm/               # Reserved for future ARM templates
│   ├── terraform/         # Reserved for future Terraform fixes
│   └── cli/               # Azure CLI scripts
├── api/                   # Flask REST API
│   ├── routes/
│   └── models/
├── frontend/              # React security dashboard (Vercel)
├── website/               # Astro project website (GitHub Pages)
├── sentinel/              # Sentinel integration & KQL rules
├── .github/workflows/     # CI checks
├── docs/                  # Documentation and demo assets
├── CONTRIBUTING.md
└── README.md
```

---


## Quick Start

**Backend (Flask API + Scanner)**

```bash
# Clone the repo
git clone https://github.com/OWASP/openshield.git
cd openshield

# Install Python dependencies
pip install -r requirements.txt

# Set your Azure credentials
export AZURE_SUBSCRIPTION_ID=your-subscription-id
export AZURE_CLIENT_ID=your-client-id
export AZURE_CLIENT_SECRET=your-client-secret
export AZURE_TENANT_ID=your-tenant-id
export JWT_SECRET=your-strong-secret   # used to protect write endpoints (scan trigger, AI)
export DATABASE_URL=postgresql://openshield:openshield@localhost:5432/openshield

# Create or update the database schema
alembic upgrade head

# Run a scan
python -c "
from scanner.engine import ScanEngine
import json, os
result = ScanEngine(os.environ['AZURE_SUBSCRIPTION_ID']).run_scan()
print(json.dumps(result, indent=2))
"

# Start the API
FLASK_APP=api/app.py flask run
```

See [Database Migrations](docs/database-migrations.md) for schema changes and the
one-time onboarding step required for existing production databases.

**Local containers (Compose)**

```bash
# Starts PostgreSQL 16, applies migrations, then starts the API, worker, and dashboard
docker compose --profile local up --build

# Database-aware API readiness
curl --fail http://127.0.0.1:8000/ready
```

The profile is intentionally named `local`: its database credentials and JWT secret are development-only values, ports bind to loopback, and the dashboard talks to `http://localhost:8000`. Set the four `AZURE_*` variables in your shell before starting Compose if you want the worker to execute real scans. Stop the stack with `docker compose --profile local down`; add `--volumes` only when you intentionally want to remove local database and frontend dependency data.

**Frontend (React dashboard)**

```bash
cd frontend
npm install

# Local dev - points at http://localhost:5000 by default
npm run dev
```

No token is required in public demo mode. By default, API endpoints require a JWT, and POST endpoints always require one.

---

## Contributing

We actively welcome contributions from students and developers at all levels.

**Ways to contribute:**
- Add a new misconfiguration scan rule
- Add a compliance framework mapping
- Write a remediation playbook
- Fix a bug
- Improve documentation

See [CONTRIBUTING.md](CONTRIBUTING.md) for a full guide, including how to add your first rule in under 30 minutes.

Contributors are credited below.

---

See the [roadmap](ROADMAP.md) for planned work.

---

## License

MIT - free to use, modify, and distribute.

---

> Built by security engineers and students who believe cloud security tooling should be accessible to everyone.

---

## Learn OpenShield

Learn OpenShield covers:

- Azure CSPM fundamentals
- OpenShield architecture
- Compliance mappings
- Remediation workflows
- Contributor onboarding
- Documentation navigation

Live Learning Portal: https://owasp.github.io/openshield/learn/
Full documentation, the security rules gallery, architecture guide, evidence guide, and blog are available at the project website:

**[owasp.github.io/openshield](https://owasp.github.io/openshield/)**

## API Reference

Full API documentation is available at [docs/api-reference.md](docs/api-reference.md).

## Changelog

See [CHANGELOG.md](CHANGELOG.md) for the full release history.
