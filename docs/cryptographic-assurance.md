# Cryptographic Security, PQC and CBOM Architecture

OpenShield's cryptographic assurance capability is a provider-neutral inventory,
evidence and assessment layer. It does not collect private key material, does
not claim certification, and does not infer live cloud support from fixture
adapters.

## Ownership boundaries

Vishnu owns cryptographic security, cryptographic discovery, CBOM, TLS/PKI
assessment, cryptographic risk, post-quantum cryptography, quantum-risk and
HNDL assessment, cryptographic agility, hybrid cryptography assessment, PQC
migration planning, cryptographic compliance methodology, research and shared
architectural oversight.

Other contributors keep their existing domains and own their implementations:

- Tanvir: infrastructure connectors, collectors, CSPM, CWPP, vulnerability
  management and IaC security. Cryptographic collectors should emit the
  provider-neutral evidence contract below instead of creating parallel CBOM
  models.
- Ritik: asset intelligence, security graphs, attack paths, CIEM, DSPM, EASM
  and frontend. Frontend work consumes the API endpoints and fields documented
  here; OpenShield does not ship a competing frontend implementation.
- Parth: authentication, RBAC, tenant isolation, compliance orchestration, AI,
  agents, MCP and operational security. New routes run behind the existing
  bearer-token middleware and derive tenant scope only from the verified
  principal.

## Core modules

- `scanner/crypto/models.py` — validated evidence, asset and snapshot models.
  Metadata validation rejects secret field names and PEM private-key blocks.
- `scanner/crypto/registry.py` — versioned algorithm, protocol and standards
  registry. Includes classical, symmetric, hash, post-quantum (`ML-KEM`,
  `ML-DSA`, `SLH-DSA`, `XMSS`, `LMS`) and hybrid (`X25519MLKEM768`) entries,
  aliases, parameter sets and references.
- `scanner/crypto/inventory.py` — deduplicating inventory engine, deterministic
  snapshots, comparison, coverage/missing-evidence reporting, JSON/CSV and
  CycloneDX 1.6 CBOM exports.
- `scanner/crypto/providers.py` — Azure finding adapter plus fixture-backed
  AWS, GCP, Contabo and generic normalisers.

## Evidence contract

Canonical evidence records contain tenant/account scope, provider, resource
identity, asset type, cryptographic properties, provenance and confidence.
Assets receive deterministic IDs derived from tenant, account, provider,
resource ID, asset type and optional component. Algorithm and protocol are
deliberately excluded so identity survives migration and comparison detects
the change.

Provenance distinguishes configured, observed, advertised, declared, static
analysis, library presence, certificate metadata and fixture evidence.
Confidence values are `verified`, `reported`, `inferred` and `unknown`.
Freshness uses observation time and optional per-evidence max age.

## Provider status

Azure integrates with existing `AZ-PQC-001`, `AZ-PQC-002` and `AZ-PQC-003`
findings without changing their rule IDs or the legacy `/api/cbom` response
shape. AWS, GCP, Contabo and generic adapters accept caller-supplied or fixture
records only; no live collectors for those providers exist in this repository.

## API endpoints (PR 1)

All new endpoints require bearer authentication. Tenant scope comes from the
verified principal; a missing tenant returns `403`.

- `GET /api/crypto/registry`
- `GET /api/crypto/providers`
- `GET /api/crypto/inventory`
- `GET /api/crypto/inventory/coverage`
- `GET /api/crypto/inventory/export?format=json|csv|cyclonedx`
- `GET /api/cbom/export?format=json|csv|cyclonedx`
- `POST /api/crypto/inventory/snapshots`
- `GET /api/crypto/inventory/snapshots`
- `GET /api/crypto/inventory/snapshots/<snapshot_id>`
- `GET /api/crypto/inventory/snapshots/<snapshot_id>/export`
- `GET /api/crypto/inventory/compare?from=...&to=...`

Legacy `/api/cbom`, `/api/cbom/summary` and `/api/cbom/migration-roadmap`
remain backward compatible.

Snapshots are stored in `crypto_inventory_snapshots` with tenant-scoped
uniqueness. Snapshot validation recomputes the content identifier and rejects
cross-scope payloads.

## Security controls

- Tenant scope is never accepted from request bodies or headers.
- Evidence rejects sensitive keys and private-key markers.
- Metadata and request sizes are bounded.
- CSV export neutralises spreadsheet formula prefixes.
- CycloneDX export validates its emitted structural contract. This is not a
  claim of external schema certification.
- No live active network checks are performed in PR 1.

## Assessment modules (PR 2)

- `scanner/crypto/rules.py` — deterministic rule catalogue. Stable rule IDs:
  `CRYPTO-TLS-001..004`, `CRYPTO-SSH-001`, `CRYPTO-VPN-001`,
  `CRYPTO-PKI-001..004`, `CRYPTO-KEY-001..004`, `CRYPTO-SW-001..002` and
  `CRYPTO-EVID-001`. Evaluations use the existing status contract:
  `PASS`, `FAIL`, `UNKNOWN`, `ERROR`, `NOT_APPLICABLE`.
- `scanner/crypto/tls.py` — deterministic TLS, SSH and VPN/IPsec configuration
  assessment. Missing evidence yields `UNKNOWN`, never a fabricated `PASS`.
- `scanner/crypto/certificates.py` — public certificate parsing (PEM/DER,
  bounded to 1 MiB), hostname verification, chain signature/order/trust checks,
  certificate reuse detection and PKI rule assessment. Private-key markers are
  rejected before parsing.
- `scanner/crypto/keys.py` — key strength, rotation, lifecycle and
  exportability/protection checks for asymmetric, symmetric and firmware
  signing key metadata.
- `scanner/crypto/software.py` — caller-supplied dependency/manifest assessment
  and bounded static source scanning. The deprecation list is an explicit
  maintenance policy, not a CVE or vulnerability claim. Source findings never
  echo matched source lines or snippets.
- `scanner/crypto/assessment.py` — unified deterministic batch/snapshot
  dispatcher and finding aggregation.
- `scanner/crypto/active.py` — authorization-gated active TLS handshake
  assessment with SSRF, timeout and per-tenant rate-limit controls.

### Deterministic assessment endpoints (PR 2)

All endpoints require bearer authentication and a verified tenant; missing or
mismatched tenant scope returns `403`. Request bodies reject unknown fields,
secret-like metadata and private key material. Batch/source/manifest sizes are
bounded.

- `GET /api/crypto/rules`
- `GET /api/crypto/rules/<rule_id>`
- `POST /api/crypto/assess` — batch assess normalized asset/evidence objects.
- `POST /api/crypto/assess/certificate` — parse and assess one public PEM
  certificate; private keys are rejected with `400`.
- `POST /api/crypto/assess/source` — scan caller-supplied source files for
  deprecated cryptographic APIs; matched text is not returned.
- `POST /api/crypto/assess/dependencies` — assess a dependency manifest
  (`pypi`/requirements, `package.json`, `go.mod`, generic) or explicit
  dependency records.
- `GET /api/crypto/inventory/snapshots/<snapshot_id>/assessment` — assess a
  stored tenant-scoped snapshot.
- `GET /api/crypto/inventory/assessment` — assess a stored snapshot (optional
  `snapshot_id`) or the legacy derived inventory.
- `POST /api/crypto/active/tls` — explicit authorized active TLS handshake and
  leaf-certificate assessment.

Response contracts are `contracts/crypto_assessment.v1.json` and
`contracts/crypto_active_tls.v1.json`.

### Active TLS assessment safety controls

- Requires `authorization_confirmed: true`; otherwise `403`. An optional
  `authorization_reference` (change/ticket reference) is echoed back for audit.
- Hostnames are syntax-checked and resolved once. Every resolved address must
  be globally routable; loopback, private, link-local, multicast, reserved,
  documentation and unspecified ranges are rejected (SSRF guard). Connections
  pin the already validated address rather than re-resolving the hostname.
- No HTTP client or redirect handling is involved; only the TLS handshake and
  public peer certificate are read. No application-layer request is sent.
- Connect/read timeouts are bounded between 1 and 10 seconds (default 3) and
  share one monotonic operation deadline across DNS resolution, all address
  attempts and the fallback certificate-collection handshake. A slow resolver
  or retry cannot reset or extend that budget.
- Per-tenant sliding-window rate limit (default 10 probes per 15 minutes);
  exceeded requests return `429` with `Retry-After`. The limiter is in-memory
  per process; multi-worker deployments should add a shared quota.
- Peer certificate verification is attempted first. If verification fails, a
  second unverified handshake retrieves the public leaf certificate for
  evidence. The rejection is returned as a bounded `verification_failure`
  category (`expired`, `not_yet_valid`, `hostname_mismatch`,
  `untrusted_issuer` or `verification_failed`) without library exception text.
  Expiry is reported by the PKI validity rule, not as disabled TLS controls.
  Hostname/trust controls remain `UNKNOWN` unless that specific outcome was
  observed; only a hostname mismatch or untrusted issuer maps to its
  corresponding single `CRYPTO-TLS-004` failure.
- Both verified and fallback unverified contexts require TLS 1.2 or newer.
  Endpoints that only support SSL, TLS 1.0 or TLS 1.1 fail closed instead of
  being contacted with an insecure protocol; deprecated configured protocol
  metadata remains detectable through the deterministic TLS rules.
- Active results include limitations: only the negotiated handshake and leaf
  certificate are inspected; the full set of supported protocol versions or
  cipher suites is not enumerated.

## Known limitations

- Legacy Azure inventory derives only from existing PQC findings, so compliant
  assets need snapshot ingestion or a full collector.
- Algorithm classification does not prove implementation correctness, protocol
  negotiation, FIPS validation or quantum resistance.
- AWS/GCP/Contabo/generic support is fixture-tested only.
- Deterministic rules evaluate supplied evidence; they do not prove runtime
  negotiation or implementation correctness beyond inspected metadata.
- Software dependency deprecation entries are policy/maintenance decisions, not
  vulnerability determinations. No package registry or network lookup occurs.
- Active TLS probing inspects only the negotiated handshake and leaf
  certificate; it does not perform full protocol/cipher enumeration or chain
  collection, and rate limiting is per-process.
