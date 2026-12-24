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
cross-scope payloads. Legacy Azure-derived inventory selects only completed
scans with durable lifecycle ownership in the verified tenant and optional
account scope; scans without that ownership link fail closed with `404`.
`AZURE_SUBSCRIPTION_ID` is used as an implicit account only for this legacy
Azure path. Stored/provider-neutral snapshot reads, listings, creation and
exports do not apply that environment default, so AWS/GCP/Contabo snapshots
cannot be hidden or mis-scoped by an unrelated Azure setting.

## Security controls

- Tenant scope is never accepted from request bodies or headers.
- Evidence rejects sensitive keys and private-key markers.
- Metadata and request sizes are bounded.
- CSV export neutralises spreadsheet formula prefixes.
- CycloneDX export validates its emitted structural contract. This is not a
  claim of external schema certification.
- No live active network checks are performed in PR 1.

## Known limitations

- Legacy Azure inventory derives only from existing PQC findings, so compliant
  assets need snapshot ingestion or a full collector.
- Algorithm classification does not prove implementation correctness, protocol
  negotiation, FIPS validation or quantum resistance.
- AWS/GCP/Contabo/generic support is fixture-tested only.
