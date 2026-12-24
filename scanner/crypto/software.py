"""Software cryptographic dependency and static source assessment."""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Sequence, Tuple

from scanner.crypto.models import CryptoValidationError
from scanner.crypto.registry import classify_algorithm, lookup_algorithm
from scanner.crypto.rules import evaluation_to_dict, fail, passed, unknown

SOFTWARE_RULE_IDS = ("CRYPTO-SW-001", "CRYPTO-SW-002")

MAX_SOURCE_BYTES = 512 * 1024
MAX_TOTAL_SOURCE_BYTES = 2 * 1024 * 1024
MAX_SOURCE_FILES = 200
MAX_SOURCE_FINDINGS = 500
MAX_MANIFEST_BYTES = 512 * 1024

# Policy deprecation list. These are maintenance/support decisions, not CVE
# claims. Entries use lower-case package names and ecosystem identifiers.
DEPRECATED_CRYPTO_DEPENDENCIES: Dict[str, Dict[str, str]] = {
    "pypi": {
        "pycrypto": "unmaintained",
        "crypto": "unmaintained",
    },
    "npm": {
        "cryptiles": "deprecated",
        "crypto": "shadows-node-builtin",
    },
    "go": {
        "github.com/dgrijalva/jwt-go": "deprecated",
    },
    "maven": {
        "org.bouncycastle:bcprov-jdk15on": "superseded",
    },
    "generic": {
        "pycrypto": "unmaintained",
        "node-rsa": "unmaintained",
    },
}

_WEAK_DEPENDENCY_ALGORITHMS = {"DES", "3DES", "RC4", "RC2", "MD5", "SHA1", "SHA-1", "DSA"}

_SOURCE_PATTERNS: Tuple[Tuple[str, str, str, re.Pattern[str]], ...] = (
    (
        "weak_hash_api",
        "MD5/SHA1",
        "WEAK_HASH_API",
        re.compile(r"hashlib\.(?:md5|sha1)\s*\(", re.IGNORECASE),
    ),
    (
        "weak_hash_js",
        "MD5/SHA1",
        "WEAK_HASH_API",
        re.compile(r"createHash\s*\(\s*['\"](?:md5|sha1)['\"]\s*\)", re.IGNORECASE),
    ),
    (
        "weak_hash_java",
        "MD5/SHA1",
        "WEAK_HASH_API",
        re.compile(r"MessageDigest\.getInstance\s*\(\s*['\"](?:MD5|SHA-?1)['\"]\s*\)", re.IGNORECASE),
    ),
    (
        "weak_hash_go",
        "MD5/SHA1",
        "WEAK_HASH_API",
        re.compile(r"\b(?:md5|sha1)\.New\s*\(\s*\)", re.IGNORECASE),
    ),
    (
        "weak_hash_python_legacy",
        "MD5/SHA1",
        "WEAK_HASH_API",
        re.compile(r"\b(?:MD5\.new|SHA\.new|SHA1\.new)\s*\(\s*\)", re.IGNORECASE),
    ),
    (
        "weak_cipher_java",
        "DES/3DES/RC4",
        "WEAK_CIPHER_API",
        re.compile(r"Cipher\.getInstance\s*\(\s*['\"][^'\"]*(?:DES|RC4|RC2|Blowfish)[^'\"]*['\"]\s*\)", re.IGNORECASE),
    ),
    (
        "weak_cipher_js",
        "DES/3DES/RC4",
        "WEAK_CIPHER_API",
        re.compile(r"\b(?:des|des3|rc4|rc2)\.create(?:Encrypt|Decrypt)Cipher\s*\(", re.IGNORECASE),
    ),
    (
        "weak_cipher_go",
        "DES/3DES/RC4",
        "WEAK_CIPHER_API",
        re.compile(r"\b(?:des|rc4)\.New(?:TripleDES)?Cipher\s*\(", re.IGNORECASE),
    ),
    (
        "weak_cipher_python",
        "DES/3DES/RC4",
        "WEAK_CIPHER_API",
        re.compile(r"\b(?:DES|DES3|ARC4|RC4)\.new\s*\(", re.IGNORECASE),
    ),
    (
        "ecb_mode",
        "AES-ECB",
        "ECB_MODE",
        re.compile(
            r"(?:\b(?:AES\.MODE_ECB|MODE_ECB)\b|Cipher\.getInstance\s*\(\s*['\"][^'\"]*ECB[^'\"]*['\"]\s*\))",
            re.IGNORECASE,
        ),
    ),
    (
        "implicit_aes_ecb_java",
        "AES-ECB",
        "IMPLICIT_ECB_MODE",
        re.compile(r"Cipher\.getInstance\s*\(\s*['\"]AES['\"]\s*\)", re.IGNORECASE),
    ),
    (
        "deprecated_tls_python",
        "TLS1.0/TLS1.1/SSLv3",
        "DEPRECATED_TLS_PROTOCOL_API",
        re.compile(r"ssl\.PROTOCOL_(?:SSLv2|SSLv3|TLSv1|TLSv1_1)\b", re.IGNORECASE),
    ),
)


def _assess(
    rule_id: str,
    resource_id: str,
    asset_id: Optional[str],
    status: str,
    *,
    reason_code: Optional[str] = None,
    reason: Optional[str] = None,
    evidence: Optional[Dict[str, Any]] = None,
):
    resource_type = "crypto:software"
    if status == "FAIL":
        return fail(
            rule_id,
            resource_id=resource_id,
            resource_type=resource_type,
            reason_code=reason_code or "POLICY_VIOLATION",
            reason=reason or "Software cryptographic configuration violates policy.",
            evidence=evidence,
            asset_id=asset_id,
        )
    if status == "UNKNOWN":
        return unknown(
            rule_id,
            resource_id=resource_id,
            resource_type=resource_type,
            reason_code=reason_code or "MISSING_SOFTWARE_EVIDENCE",
            reason=reason or "Required software cryptographic evidence is unavailable.",
            evidence=evidence,
        )
    return passed(rule_id, resource_id=resource_id, resource_type=resource_type, evidence=evidence)


def _deprecated_library(name: str, ecosystem: str) -> Optional[str]:
    normalized = name.strip().lower()
    eco = ecosystem.strip().lower() or "generic"
    table = DEPRECATED_CRYPTO_DEPENDENCIES.get(eco, {})
    if normalized in table:
        return table[normalized]
    generic = DEPRECATED_CRYPTO_DEPENDENCIES["generic"]
    return generic.get(normalized)


def assess_software_dependency(dependency: Any) -> Dict[str, Any]:
    """Evaluate CRYPTO-SW-001 for one software crypto dependency record."""
    if not isinstance(dependency, dict):
        raise CryptoValidationError("dependency must be an object")
    name = dependency.get("name")
    version = dependency.get("version")
    ecosystem = dependency.get("ecosystem") or "generic"
    resource_id = dependency.get("resource_id") or (
        f"crypto-dependency:{ecosystem}:{name}@{version}"
        if isinstance(name, str) and isinstance(version, str)
        else "crypto-dependency:unknown"
    )
    if not isinstance(resource_id, str) or not resource_id.strip() or len(resource_id) > 512:
        raise CryptoValidationError("resource_id must be a non-empty string up to 512 characters")
    asset_id = dependency.get("asset_id")
    if asset_id is not None and (not isinstance(asset_id, str) or len(asset_id) > 192):
        raise CryptoValidationError("asset_id must be a string up to 192 characters")
    for field, value in (("name", name), ("version", version)):
        if value is not None and (not isinstance(value, str) or len(value) > 256):
            raise CryptoValidationError(f"{field} must be a string up to 256 characters")
    if not isinstance(ecosystem, str) or not ecosystem.strip() or len(ecosystem) > 32:
        raise CryptoValidationError("ecosystem must be a non-empty string up to 32 characters")
    if not isinstance(name, str) or not name.strip() or not isinstance(version, str) or not version.strip():
        evaluation = _assess(
            "CRYPTO-SW-001",
            resource_id,
            asset_id,
            "UNKNOWN",
            reason_code="MISSING_DEPENDENCY_VERSION",
            reason="Dependency name and version are required.",
            evidence={
                "name": name if isinstance(name, str) else None,
                "version": version if isinstance(version, str) else None,
            },
        )
        return {"resource_id": resource_id, "evaluations": [evaluation_to_dict(evaluation)]}

    reasons: List[str] = []
    evidence: Dict[str, Any] = {
        "name": name.strip(),
        "version": version.strip(),
        "ecosystem": ecosystem.strip().lower(),
    }
    deprecated_reason = _deprecated_library(name, ecosystem)
    if deprecated_reason:
        reasons.append("DEPRECATED_CRYPTO_DEPENDENCY")
        evidence["library_status"] = deprecated_reason
    algorithms = dependency.get("algorithms")
    if algorithms is None and dependency.get("algorithm") is not None:
        single = dependency.get("algorithm")
        if not isinstance(single, str) or not single.strip() or len(single) > 128:
            raise CryptoValidationError("algorithm must be a non-empty string up to 128 characters")
        algorithms = [single]
    if algorithms is not None:
        if not isinstance(algorithms, (list, tuple)) or len(algorithms) > 64:
            raise CryptoValidationError("algorithms must be a list of up to 64 algorithm names")
        weak_algorithms: List[str] = []
        for item in algorithms:
            if not isinstance(item, str) or not item.strip() or len(item) > 128:
                raise CryptoValidationError("algorithms entries must be non-empty strings up to 128 characters")
            record = lookup_algorithm(item)
            canonical = record.name if record else item.strip()
            classification = classify_algorithm(item)
            if (
                canonical.upper() in _WEAK_DEPENDENCY_ALGORITHMS
                or classification == "weak"
                or (record is not None and record.status in {"broken", "deprecated"})
            ):
                weak_algorithms.append(canonical)
        if weak_algorithms:
            reasons.append("WEAK_CRYPTO_ALGORITHM_DEPENDENCY")
            evidence["weak_algorithms"] = sorted(set(weak_algorithms))
    if reasons:
        evaluation = _assess(
            "CRYPTO-SW-001",
            resource_id,
            asset_id,
            "FAIL",
            reason_code=reasons[0],
            reason="The software dependency is deprecated or uses weak cryptographic algorithms.",
            evidence={**evidence, "reasons": reasons},
        )
    else:
        evaluation = _assess("CRYPTO-SW-001", resource_id, asset_id, "PASS", evidence=evidence)
    return {"resource_id": resource_id, "evaluations": [evaluation_to_dict(evaluation)]}


def _clean_version(version: str) -> str:
    version = version.strip().strip("'\"")
    version = re.split(r"[;\s]", version)[0].strip()
    return version[:128]


def parse_dependency_manifest(content: str, ecosystem: str = "pypi") -> List[Dict[str, str]]:
    """Parse a bounded dependency manifest into name/version records."""
    if not isinstance(content, str):
        raise CryptoValidationError("manifest content must be a string")
    if len(content.encode("utf-8")) > MAX_MANIFEST_BYTES:
        raise CryptoValidationError("manifest exceeds 512 KiB")
    if not isinstance(ecosystem, str) or not ecosystem.strip():
        raise CryptoValidationError("ecosystem must be a non-empty string")
    eco = ecosystem.strip().lower()
    records: List[Dict[str, str]] = []
    seen = set()
    if eco in {"npm", "package.json"}:
        try:
            parsed = json.loads(content)
        except (ValueError, TypeError) as exc:
            raise CryptoValidationError("package.json manifest is not valid JSON") from exc
        if not isinstance(parsed, dict):
            raise CryptoValidationError("package.json manifest must be a JSON object")
        for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
            deps = parsed.get(section)
            if deps is None:
                continue
            if not isinstance(deps, dict):
                raise CryptoValidationError(f"manifest {section} must be an object")
            for name, version in deps.items():
                if not isinstance(name, str) or not isinstance(version, str):
                    raise CryptoValidationError("manifest dependency names and versions must be strings")
                key = (name.strip().lower(), version.strip())
                if key not in seen:
                    seen.add(key)
                    records.append({"name": name.strip(), "version": _clean_version(version), "ecosystem": "npm"})
        return sorted(records, key=lambda item: (item["name"].lower(), item["version"]))

    if eco in {"go", "go.mod"}:
        in_block = False
        for line in content.splitlines():
            stripped = line.split("//", 1)[0].strip()
            if not stripped:
                continue
            if stripped.startswith("require ("):
                in_block = True
                continue
            if in_block and stripped == ")":
                in_block = False
                continue
            parts: Sequence[str] = ()
            if in_block:
                parts = stripped.split()
            elif stripped.startswith("require "):
                parts = stripped[len("require ") :].split()
            if len(parts) >= 2:
                name, version = parts[0], parts[1]
                key = (name.lower(), version)
                if key not in seen:
                    seen.add(key)
                    records.append({"name": name, "version": version, "ecosystem": "go"})
        return sorted(records, key=lambda item: (item["name"].lower(), item["version"]))

    # requirements.txt / generic line-oriented manifests.
    for line in content.splitlines():
        stripped = line.split("#", 1)[0].strip()
        if not stripped or stripped.startswith("-"):
            continue
        if "://" in stripped:
            continue
        match = re.match(r"^([A-Za-z0-9_.@/-]+)(?:\[[^\]]*\])?\s*(?:==|>=|<=|~=|!=|>|<)?\s*([^\s;]+)?", stripped)
        if not match:
            continue
        name = match.group(1).strip()
        version = _clean_version(match.group(2) or "unspecified")
        key = (name.lower(), version)
        if key not in seen:
            seen.add(key)
            records.append({"name": name, "version": version, "ecosystem": eco})
    return sorted(records, key=lambda item: (item["name"].lower(), item["version"]))


def _validate_file_path(path: Any) -> str:
    if not isinstance(path, str) or not path.strip() or len(path) > 512:
        raise CryptoValidationError("file path must be a non-empty string up to 512 characters")
    if "\x00" in path or "\r" in path or "\n" in path:
        raise CryptoValidationError("file path contains unsupported control characters")
    return path.strip()


def scan_source_text(source: Any, file_path: str, *, max_findings: int = 100) -> List[Dict[str, Any]]:
    """Return deterministic CRYPTO-SW-002 matches without storing source text."""
    path = _validate_file_path(file_path)
    if not isinstance(source, str):
        raise CryptoValidationError("source content must be a string")
    encoded = source.encode("utf-8")
    if len(encoded) > MAX_SOURCE_BYTES:
        raise CryptoValidationError("source file exceeds 512 KiB")
    if "\x00" in source:
        raise CryptoValidationError("binary source files are not supported")
    if isinstance(max_findings, bool) or not isinstance(max_findings, int) or not 1 <= max_findings <= 500:
        raise CryptoValidationError("max_findings must be an integer between 1 and 500")
    matches: List[Dict[str, Any]] = []
    for line_number, line in enumerate(source.splitlines(), start=1):
        for pattern_id, algorithm, reason_code, regex in _SOURCE_PATTERNS:
            match = regex.search(line)
            if match is None:
                continue
            matches.append(
                {
                    "file_path": path,
                    "line": line_number,
                    "column": match.start() + 1,
                    "pattern_id": pattern_id,
                    "algorithm": algorithm,
                    "reason_code": reason_code,
                }
            )
            if len(matches) >= max_findings:
                break
        if len(matches) >= max_findings:
            break
    return matches


def scan_source_files(files: Any) -> Dict[str, Any]:
    """Scan caller-supplied source files for deprecated cryptographic APIs.

    Source text is processed in memory only; findings never contain the
    matched line, preventing accidental secret or credential disclosure.
    """
    if not isinstance(files, list) or len(files) > MAX_SOURCE_FILES:
        raise CryptoValidationError(f"files must be a list of at most {MAX_SOURCE_FILES} entries")
    total_bytes = 0
    parsed: List[Tuple[str, str]] = []
    for index, item in enumerate(files):
        if not isinstance(item, dict):
            raise CryptoValidationError(f"files[{index}] must be an object")
        unknown = set(item) - {"path", "content", "asset_id"}
        if unknown:
            raise CryptoValidationError(f"files[{index}] has unsupported field '{sorted(unknown)[0]}'")
        path = _validate_file_path(item.get("path"))
        content = item.get("content")
        if not isinstance(content, str):
            raise CryptoValidationError(f"files[{index}].content must be a string")
        total_bytes += len(content.encode("utf-8"))
        if total_bytes > MAX_TOTAL_SOURCE_BYTES:
            raise CryptoValidationError("total source content exceeds 2 MiB")
        parsed.append((path, content))
    parsed.sort(key=lambda pair: pair[0])
    findings: List[Dict[str, Any]] = []
    for path, content in parsed:
        allowance = MAX_SOURCE_FINDINGS - len(findings)
        if allowance <= 0:
            break
        matches = scan_source_text(content, path, max_findings=min(100, allowance))
        for match in matches:
            resource_id = f"crypto-source:{path}:{match['line']}"
            evaluation = fail(
                "CRYPTO-SW-002",
                resource_id=resource_id,
                resource_type="crypto:source",
                reason_code=match["reason_code"],
                reason="Static analysis found a weak or deprecated cryptographic API.",
                evidence={
                    "file_path": match["file_path"],
                    "line": match["line"],
                    "column": match["column"],
                    "pattern_id": match["pattern_id"],
                    "algorithm": match["algorithm"],
                },
            )
            findings.append(evaluation_to_dict(evaluation))
    files_with_findings = sorted({item["evidence"]["file_path"] for item in findings})
    return {
        "files_scanned": len(parsed),
        "findings": findings,
        "evaluations": findings,
        "summary": {
            "total_findings": len(findings),
            "files_with_findings": files_with_findings,
            "by_pattern": _count_by(findings, "pattern_id"),
        },
    }


def _count_by(findings: Sequence[Dict[str, Any]], key: str) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for finding in findings:
        value = finding.get("evidence", {}).get(key)
        if isinstance(value, str):
            counts[value] = counts.get(value, 0) + 1
    return dict(sorted(counts.items()))


def software_rule_ids() -> Tuple[str, ...]:
    return SOFTWARE_RULE_IDS
