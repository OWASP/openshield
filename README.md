<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/openshield-logo-dark.png">
  <img src="docs/assets/openshield-logo-light.png" alt="OpenShield" width="640" />
</picture>

<br/>

**Open source Cloud Security Posture Management (CSPM) for Azure** detect misconfigurations, map them to CIS / NIST / ISO 27001 / SOC 2, remediate with one command, and identify cryptographic assets requiring quantum-safe migration.

[**Website**](https://owasp.github.io/openshield/) · [**Documentation**](docs/) · [**Changelog**](CHANGELOG.md) · [**Security Policy**](.github/SECURITY.md) · [**Discord**](https://discord.gg/openshield)

[![CSPM AI](https://img.shields.io/badge/CSPM-AI-2563eb)](docs/ai-production-architecture.md)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/13618/badge)](https://www.bestpractices.dev/projects/13618)
[![OpenShield CI](https://github.com/OWASP/openshield/actions/workflows/ci.yml/badge.svg)](https://github.com/OWASP/openshield/actions/workflows/ci.yml)
[![CodeQL](https://github.com/OWASP/openshield/actions/workflows/codeql.yml/badge.svg)](https://github.com/OWASP/openshield/actions/workflows/codeql.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.11](https://img.shields.io/badge/python-3.11-blue.svg)](https://www.python.org/downloads/release/python-3110/)
[![GitHub Repo stars](https://img.shields.io/github/stars/OWASP/openshield?style=flat-square)](https://github.com/OWASP/openshield/stargazers)

</div>

Release artifacts include SHA-256 checksums, an SBOM, and identity-bound
provenance attestations. See [release verification](docs/release-verification.md).

---

## Project Leadership

OpenShield is led through a collaborative, maintainer-led governance model.

| Name | Role | Responsibilities |
|---|---|---|
| [Vishnu Ajith](https://github.com/Vishnu2707) | Project Lead | Project direction, final governance decisions, releases, and organization administration |
| [Muhammad Ibrahim](https://github.com/m-khan-97) | Co-Project Lead | Engineering direction, security and enterprise-readiness, contributor coordination, and project delivery |
| [Muhammad Sihan Haroon](https://github.com/H-Sihan) | Co-Project Lead | Technical leadership, contributor coordination, and project delivery |

The complete leadership and maintainer responsibilities are recorded in
[MAINTAINERS.md](MAINTAINERS.md) and governed by [GOVERNANCE.md](GOVERNANCE.md).

---

## The Problem

Comprehensive cloud security tooling is often priced well beyond the reach of startups, SMEs, universities, and student teams, so many Azure environments run with little or no posture visibility. A misconfigured storage blob, an overprivileged service principal, or an open NSG rule can sit undetected for months.

OpenShield gives these teams free, open source visibility into their Azure security posture, with compliance mapping, one-command remediation, and a built-in CSPM AI assistant.

## Post-Quantum Readiness

OpenShield also flags classical cryptographic assets that will eventually need migration to post-quantum algorithms: TLS key exchange on App Services, RSA or ECC Key Vault keys, and certificates using classical signatures. Findings map to NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA) to support migration planning.

---

## What OpenShield Does

| Feature | Description |
|---|---|
| **Misconfiguration Scanner** | Runs 150+ Azure security rules across storage, network, identity, database, compute, Key Vault, AKS, Kubernetes workloads, post-quantum cryptography, backup, serverless, private endpoint, supply chain, and governance posture |
| **CSPM AI Assistant** | Natural-language Q&A over your findings, grounded in retrieval (RAG) and guarded against prompt injection. Bring your own model key (Claude, Gemini, Groq). Reachable from the dashboard AI Layer, the REST API (`/api/agent/query`), the `openshield ask` CLI command, and an MCP server for Claude Desktop and Copilot |
| **Compliance Mapper** | Maps findings to CIS Benchmarks, NIST CSF, ISO 27001, and SOC 2 framework JSON files |
| **Scan History API** | Stores scans and findings in PostgreSQL and exposes findings, score, scan history, compliance posture, drift, and resource inventory over REST |
| **Remediation Playbooks** | Every documented rule ships with a matching review-gated remediation script |
| **Security Dashboard** | Full React dashboard deployed on Vercel - live monitoring, findings, compliance, drift, prioritization, and AI-layer views |
| **Project Website** | Documentation and reference site at [owasp.github.io/openshield](https://owasp.github.io/openshield/) - blog, rules gallery, architecture, evidence guides, roadmap, and releases |
| **Sentinel Integration** | Normalises findings and pushes them into Microsoft Sentinel via a Log Analytics custom table and KQL analytics rules |

---

## Security Assurance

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
flowchart TD
    A["React Dashboard\nVercel · Live"]
    B["Flask REST API\nJWT · CORS · Blueprints"]
    C["Scanner Engine\n150+ Python rules"]
    D["Azure Subscription\nScanned via Azure SDK + Graph"]
    E["Compliance Framework JSON\nCIS · NIST · ISO 27001 · SOC 2"]
    F["PostgreSQL Database\nFindings · Scans"]
    G["Azure CLI Playbooks\nremediation scripts"]
    H["sentinel/ingest.py\nNormalise + HMAC upload"]
    I["Microsoft Sentinel\nOpenShieldFindings_CL · KQL rules"]

    A -->|REST calls| B
    B -->|trigger scans| C
    B -->|read/write| F
    B -->|compliance score| E
    C -->|Azure SDK + Graph| D
    C -->|findings| F
    C -->|scan output JSON| H
    G -->|manual fixes| D
    H -->|Data Collector API| I
    I -->|alerts| A
```

For the CSPM AI assistant (providers, RAG pipeline, guardrails, and deployment
tiers), see the [AI production architecture](docs/ai-production-architecture.md)
and [RAG pipeline design](docs/ai-rag-pipeline-design.md).

## Product Preview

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

# Ask the CSPM AI assistant about your posture
openshield ask "What are my critical findings?" --subscription <uuid>
```

The dashboard, API, and MCP server use separate repository deployments.
See the [CLI guide](docs/cli.md) for Azure authentication and exit codes.

## Live Demo

| Service | URL |
|---|---|
| **Security Dashboard** (Vercel) | `https://openshield-gules.vercel.app` |
| **REST API** (Render) | `https://openshield-api.onrender.com` |
| **Project Website** | `https://owasp.github.io/openshield/` |

> **Note:** The API is hosted on Render. The dashboard connects automatically on load and shows live data from the PostgreSQL database.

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
| CSPM AI Assistant | RAG + guardrails, bring-your-own model key (Claude, Gemini, Groq) |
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

# To develop against the live Render backend:
VITE_API_URL=https://openshield-api.onrender.com npm run dev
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

## Roadmap

The scanner, compliance mapping, REST API, dashboard, Sentinel integration, and
CSPM AI assistant are shipped. Active and upcoming work:

- [ ] Production hardening of the CSPM AI (real-time guardrails, self-hosted open-model option)
- [ ] Multi-cloud support (AWS, GCP)

See [ROADMAP.md](ROADMAP.md) for the full July 2026 to June 2027 plan.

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
