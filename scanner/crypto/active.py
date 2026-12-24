"""Authorization-gated active TLS assessment with SSRF and rate-limit guards.

Active probes are disabled unless the caller explicitly confirms authorization
for the target. Every resolved address must be publicly routable, connections
pin the validated address, timeouts are bounded, and probes are rate limited per
tenant. Only the TLS handshake and public peer certificate are read; no
application-layer data or private key material is requested.
"""

from __future__ import annotations

import ipaddress
import math
import re
import socket
import ssl
import threading
import time
from collections import deque
from datetime import datetime, timezone
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple

from scanner.crypto.assessment import finalize_evaluations
from scanner.crypto.certificates import assess_certificate_metadata, parse_certificate
from scanner.crypto.models import CryptoValidationError
from scanner.crypto.tls import assess_tls

ACTIVE_SCAN_SCHEMA_VERSION = "1.0"
DEFAULT_ACTIVE_TIMEOUT_SECONDS = 3.0
MIN_ACTIVE_TIMEOUT_SECONDS = 1.0
MAX_ACTIVE_TIMEOUT_SECONDS = 10.0
MAX_ACTIVE_CERTIFICATE_BYTES = 1024 * 1024
DEFAULT_ACTIVE_SCAN_LIMIT = 10
DEFAULT_ACTIVE_SCAN_WINDOW_SECONDS = 900
_MAX_ACTIVE_HOST_LENGTH = 253
_MAX_RATE_LIMIT_KEYS = 4096

_HOST_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_BLOCKED_HOST_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa")
_TLS_VERSION_RE = re.compile(r"^TLSv?(\d+(?:\.\d+)?)$", re.IGNORECASE)


class ActiveScanError(CryptoValidationError):
    """Base exception for active cryptographic assessment failures."""


class ActiveScanTargetError(ActiveScanError):
    """Target is malformed, unresolved or not safe to contact."""


class ActiveScanConnectionError(ActiveScanError):
    """The active TLS probe could not establish a handshake."""


class ActiveScanTimeoutError(ActiveScanConnectionError):
    """The complete active probe exceeded its configured deadline."""


class ActiveScanRateLimitError(Exception):
    """The tenant exceeded the active assessment rate limit."""

    def __init__(self, message: str = "active assessment rate limit exceeded", *, retry_after: int = 60) -> None:
        super().__init__(message)
        self.retry_after = max(1, int(retry_after))


class ActiveScanRateLimiter:
    """Thread-safe in-memory sliding-window limiter keyed by tenant."""

    def __init__(
        self,
        limit: int = DEFAULT_ACTIVE_SCAN_LIMIT,
        window_seconds: int = DEFAULT_ACTIVE_SCAN_WINDOW_SECONDS,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise ValueError("limit must be a positive integer")
        if isinstance(window_seconds, bool) or not isinstance(window_seconds, int) or window_seconds < 1:
            raise ValueError("window_seconds must be a positive integer")
        self._limit = limit
        self._window_seconds = window_seconds
        self._clock = clock
        self._events: Dict[str, Deque[float]] = {}
        self._lock = threading.Lock()

    def consume(self, key: str) -> None:
        if not isinstance(key, str) or not key.strip():
            raise ValueError("rate limit key must be a non-empty string")
        now = float(self._clock())
        cutoff = now - self._window_seconds
        with self._lock:
            bucket = self._events.setdefault(key, deque())
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self._limit:
                retry_after = max(1, int(math.ceil(bucket[0] + self._window_seconds - now)))
                raise ActiveScanRateLimitError(retry_after=retry_after)
            bucket.append(now)
            if len(self._events) > _MAX_RATE_LIMIT_KEYS:
                stale = [item for item, events in self._events.items() if not events]
                for item in stale:
                    self._events.pop(item, None)


DEFAULT_ACTIVE_SCAN_LIMITER = ActiveScanRateLimiter()


class _OperationDeadline:
    """One monotonic deadline shared by DNS, connections and collection retries."""

    def __init__(self, timeout: float, clock: Callable[[], float]) -> None:
        self._clock = clock
        self._expires_at = float(clock()) + float(timeout)

    def remaining(self) -> float:
        remaining = self._expires_at - float(self._clock())
        if remaining <= 0:
            raise ActiveScanTimeoutError("TLS assessment exceeded the configured timeout")
        return remaining


_VERIFICATION_FAILURE_REASONS = {
    "expired": "CERTIFICATE_EXPIRED",
    "not_yet_valid": "CERTIFICATE_NOT_YET_VALID",
    "hostname_mismatch": "HOSTNAME_MISMATCH",
    "untrusted_issuer": "UNTRUSTED_ISSUER",
    "verification_failed": "CERTIFICATE_VERIFICATION_FAILED",
}


def _certificate_verification_failure(exc: ssl.SSLCertVerificationError) -> Dict[str, str]:
    """Classify a certificate rejection without returning library exception text."""
    message = str(exc).lower()
    if "certificate has expired" in message:
        category = "expired"
    elif "certificate is not yet valid" in message or "not yet valid" in message:
        category = "not_yet_valid"
    elif any(
        token in message for token in ("hostname mismatch", "ip address mismatch", "doesn't match", "not valid for")
    ):
        category = "hostname_mismatch"
    elif any(
        token in message
        for token in (
            "unable to get local issuer certificate",
            "unable to verify the first certificate",
            "self-signed certificate",
            "self signed certificate",
            "unknown ca",
            "untrusted issuer",
        )
    ):
        category = "untrusted_issuer"
    else:
        category = "verification_failed"
    return {"category": category, "reason_code": _VERIFICATION_FAILURE_REASONS[category]}


def _normalize_host(host: Any) -> str:
    if not isinstance(host, str):
        raise ActiveScanTargetError("host must be a non-empty hostname or IP literal")
    host = host.strip().lower()
    if host.endswith("."):
        host = host[:-1]
    if not host or len(host) > _MAX_ACTIVE_HOST_LENGTH:
        raise ActiveScanTargetError("host must be a non-empty hostname or IP literal up to 253 characters")
    if any(ord(char) <= 32 or char in "/\\@[]?#\x7f" for char in host):
        raise ActiveScanTargetError("host contains unsupported characters")
    try:
        address = ipaddress.ip_address(host)
        return str(address)
    except ValueError:
        pass
    if host == "localhost" or host.endswith(_BLOCKED_HOST_SUFFIXES):
        raise ActiveScanTargetError("host is not a permitted public target")
    labels = host.split(".")
    if any(not _HOST_LABEL_RE.fullmatch(label) for label in labels):
        raise ActiveScanTargetError("host is not a valid hostname")
    if all(label.isdigit() for label in labels):
        raise ActiveScanTargetError("host is not a valid IP literal or hostname")
    return host


def _normalize_port(port: Any) -> int:
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ActiveScanTargetError("port must be an integer between 1 and 65535")
    return port


def _normalize_timeout(timeout: Any) -> float:
    if timeout is None:
        return DEFAULT_ACTIVE_TIMEOUT_SECONDS
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(float(timeout))
        or not MIN_ACTIVE_TIMEOUT_SECONDS <= float(timeout) <= MAX_ACTIVE_TIMEOUT_SECONDS
    ):
        raise ActiveScanTargetError(
            f"timeout must be between {MIN_ACTIVE_TIMEOUT_SECONDS:g} and {MAX_ACTIVE_TIMEOUT_SECONDS:g} seconds"
        )
    return float(timeout)


def _public_ip(address: Any) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if not isinstance(address, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        raise ActiveScanTargetError("resolved address is invalid")
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    if (
        not address.is_global
        or address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
    ):
        raise ActiveScanTargetError("target resolves to a non-public address")
    return address


def _resolve_with_deadline(resolve: Callable[..., Any], host: str, port: int, deadline: _OperationDeadline) -> Any:
    """Run DNS resolution on a daemon worker so a stuck resolver cannot outlive the deadline."""
    outcome: Dict[str, Any] = {}

    def run() -> None:
        try:
            outcome["infos"] = resolve(host, port, type=socket.SOCK_STREAM)
        except Exception as exc:  # Resolver errors are normalised by the caller.
            outcome["error"] = exc

    worker = threading.Thread(target=run, name="openshield-tls-resolver", daemon=True)
    worker.start()
    worker.join(deadline.remaining())
    if worker.is_alive():
        raise ActiveScanTimeoutError("TLS assessment exceeded the configured timeout")
    deadline.remaining()
    if "error" in outcome:
        raise ActiveScanTargetError("target hostname could not be resolved") from outcome["error"]
    return outcome.get("infos")


def resolve_public_addresses(
    host: str,
    port: int,
    *,
    resolver: Optional[Callable[..., Any]] = None,
    deadline: Optional[_OperationDeadline] = None,
) -> List[str]:
    """Resolve a target and reject any non-public address (SSRF guard)."""
    normalized_host = _normalize_host(host)
    normalized_port = _normalize_port(port)
    resolve = resolver or socket.getaddrinfo
    try:
        if deadline is None:
            infos = resolve(normalized_host, normalized_port, type=socket.SOCK_STREAM)
        else:
            infos = _resolve_with_deadline(resolve, normalized_host, normalized_port, deadline)
    except ActiveScanError:
        raise
    except Exception as exc:
        raise ActiveScanTargetError("target hostname could not be resolved") from exc
    addresses: List[str] = []
    for info in infos or []:
        try:
            raw_address = info[4][0]
        except (TypeError, IndexError) as exc:
            raise ActiveScanTargetError("target resolution returned an invalid address") from exc
        if not isinstance(raw_address, str) or "%" in raw_address:
            raise ActiveScanTargetError("target resolution returned an invalid address")
        try:
            parsed = ipaddress.ip_address(raw_address)
        except ValueError as exc:
            raise ActiveScanTargetError("target resolution returned an invalid address") from exc
        public = _public_ip(parsed)
        canonical = str(public)
        if canonical not in addresses:
            addresses.append(canonical)
    if not addresses:
        raise ActiveScanTargetError("target hostname did not resolve to any address")
    if deadline is not None:
        deadline.remaining()
    return addresses


def _tls_contexts() -> Tuple[ssl.SSLContext, ssl.SSLContext]:
    verified = ssl.create_default_context()
    verified.minimum_version = ssl.TLSVersion.TLSv1_2
    unverified = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    unverified.minimum_version = ssl.TLSVersion.TLSv1_2
    unverified.check_hostname = False
    unverified.verify_mode = ssl.CERT_NONE
    return verified, unverified


def _handshake(
    address: str,
    port: int,
    host: str,
    context: ssl.SSLContext,
    deadline: _OperationDeadline,
) -> Dict[str, Any]:
    raw_socket = socket.create_connection((address, port), timeout=deadline.remaining())
    try:
        raw_socket.settimeout(deadline.remaining())
        tls_socket = context.wrap_socket(raw_socket, server_hostname=host)
    except Exception:
        raw_socket.close()
        raise
    try:
        version = tls_socket.version()
        cipher = tls_socket.cipher()
        certificate = tls_socket.getpeercert(binary_form=True)
    finally:
        tls_socket.close()
    deadline.remaining()
    if not isinstance(version, str) or not version.strip() or len(version) > 64:
        raise ActiveScanConnectionError("TLS handshake did not report a valid protocol version")
    cipher_name = None
    if cipher:
        if not isinstance(cipher, tuple) or not cipher or not isinstance(cipher[0], str):
            raise ActiveScanConnectionError("TLS handshake returned invalid cipher evidence")
        if len(cipher[0]) > 256:
            raise ActiveScanConnectionError("TLS handshake returned an oversized cipher name")
        cipher_name = cipher[0]
    if not isinstance(certificate, (bytes, bytearray)) or not certificate:
        raise ActiveScanConnectionError("peer did not present a public certificate")
    if len(certificate) > MAX_ACTIVE_CERTIFICATE_BYTES:
        raise ActiveScanConnectionError("peer certificate exceeds 1 MiB")
    return {
        "tls_version": version.strip(),
        "cipher_suite": cipher_name,
        "certificate_der": bytes(certificate),
    }


def _probe_address(address: str, port: int, host: str, deadline: _OperationDeadline) -> Dict[str, Any]:
    verified_context, unverified_context = _tls_contexts()
    try:
        result = _handshake(address, port, host, verified_context, deadline)
        deadline.remaining()
        result["verified"] = True
        result["verification_failure"] = None
        return result
    except ssl.SSLCertVerificationError as exc:
        failure = _certificate_verification_failure(exc)
        deadline.remaining()
    except (ssl.SSLError, OSError, TimeoutError) as exc:
        deadline.remaining()
        raise ActiveScanConnectionError("TLS connection or handshake failed") from exc
    try:
        result = _handshake(address, port, host, unverified_context, deadline)
    except (ssl.SSLError, OSError, TimeoutError) as exc:
        deadline.remaining()
        raise ActiveScanConnectionError("TLS connection or handshake failed") from exc
    deadline.remaining()
    result["verified"] = False
    result["verification_failure"] = failure
    return result


def probe_tls(
    host: str,
    port: int = 443,
    *,
    timeout: float = DEFAULT_ACTIVE_TIMEOUT_SECONDS,
    resolver: Optional[Callable[..., Any]] = None,
    clock: Optional[Callable[[], float]] = None,
) -> Dict[str, Any]:
    """Connect to a validated public TLS endpoint within one operation deadline."""
    normalized_host = _normalize_host(host)
    normalized_port = _normalize_port(port)
    normalized_timeout = _normalize_timeout(timeout)
    deadline = _OperationDeadline(normalized_timeout, clock or time.monotonic)
    addresses = resolve_public_addresses(normalized_host, normalized_port, resolver=resolver, deadline=deadline)
    last_error: Optional[ActiveScanError] = None
    for address in addresses:
        try:
            return _probe_address(address, normalized_port, normalized_host, deadline)
        except ActiveScanTimeoutError:
            raise
        except ActiveScanConnectionError as exc:
            last_error = exc
            deadline.remaining()
    deadline.remaining()
    raise last_error or ActiveScanConnectionError("TLS connection or handshake failed")


def _reference_datetime(value: Any) -> datetime:
    if value is None:
        return datetime.now(timezone.utc)
    if not isinstance(value, datetime):
        raise ActiveScanError("reference_time must be a datetime")
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _normalized_tls_version(raw: str) -> str:
    match = _TLS_VERSION_RE.fullmatch(raw.strip())
    if match:
        return match.group(1)
    return raw.strip()


def _key_exchange_for(version: str, cipher: Optional[str]) -> Optional[str]:
    if version == "1.3":
        return "ECDHE"
    if not cipher:
        return None
    upper = cipher.upper()
    if "ECDHE" in upper:
        return "ECDHE"
    if "DHE" in upper:
        return "DHE"
    if "RSA" in upper:
        return "RSA"
    return "OTHER"


def _validate_authorization_reference(value: Any) -> Optional[str]:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip() or len(value) > 256:
        raise ActiveScanError("authorization_reference must be a non-empty string up to 256 characters")
    if any(ord(char) < 32 or char == "\x7f" for char in value):
        raise ActiveScanError("authorization_reference contains unsupported control characters")
    return value.strip()


def _verification_controls(raw_probe: Dict[str, Any], verified: bool) -> Tuple[Optional[bool], Optional[bool], Any]:
    """Separate certificate rejection evidence from unobserved client settings."""
    failure = raw_probe.get("verification_failure")
    if verified:
        if failure is not None:
            raise ActiveScanConnectionError("active TLS probe returned inconsistent verification evidence")
        return True, True, None
    if failure is None:
        category = "verification_failed"
    else:
        if not isinstance(failure, dict) or set(failure) - {"category", "reason_code"}:
            raise ActiveScanConnectionError("active TLS probe returned invalid verification failure evidence")
        category = failure.get("category")
        if category not in _VERIFICATION_FAILURE_REASONS:
            raise ActiveScanConnectionError("active TLS probe returned invalid verification failure evidence")
        expected_reason = _VERIFICATION_FAILURE_REASONS[category]
        if failure.get("reason_code") not in {None, expected_reason}:
            raise ActiveScanConnectionError("active TLS probe returned inconsistent verification failure evidence")
    normalized = {"category": category, "reason_code": _VERIFICATION_FAILURE_REASONS[category]}
    hostname_verification = False if category == "hostname_mismatch" else None
    trust_validation = False if category in {"untrusted_issuer", "verification_failed"} else None
    return hostname_verification, trust_validation, normalized


def scan_tls_endpoint(
    host: Any,
    port: Any = 443,
    *,
    tenant_id: str,
    authorization_confirmed: Any,
    authorization_reference: Any = None,
    timeout: Any = DEFAULT_ACTIVE_TIMEOUT_SECONDS,
    reference_time: Any = None,
    rotation_days: int = 30,
    max_validity_days: int = 398,
    rate_limiter: Optional[ActiveScanRateLimiter] = None,
    probe: Optional[Callable[..., Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Run an explicitly authorized active TLS assessment on one public target."""
    if authorization_confirmed is not True:
        raise PermissionError("explicit target authorization confirmation is required for active assessment")
    if not isinstance(tenant_id, str) or not tenant_id.strip() or len(tenant_id) > 128:
        raise ActiveScanError("tenant_id is required for active assessment")
    normalized_host = _normalize_host(host)
    normalized_port = _normalize_port(port)
    normalized_timeout = _normalize_timeout(timeout)
    auth_reference = _validate_authorization_reference(authorization_reference)
    reference = _reference_datetime(reference_time)
    limiter = rate_limiter or DEFAULT_ACTIVE_SCAN_LIMITER
    limiter.consume(tenant_id.strip())
    probe_fn = probe or probe_tls
    raw_probe = probe_fn(normalized_host, normalized_port, timeout=normalized_timeout)
    if not isinstance(raw_probe, dict):
        raise ActiveScanConnectionError("active TLS probe returned invalid evidence")
    tls_version_raw = raw_probe.get("tls_version")
    cipher_suite = raw_probe.get("cipher_suite")
    certificate_der = raw_probe.get("certificate_der")
    verified = raw_probe.get("verified")
    if not isinstance(tls_version_raw, str) or not tls_version_raw.strip() or len(tls_version_raw) > 64:
        raise ActiveScanConnectionError("active TLS probe returned invalid protocol evidence")
    if cipher_suite is not None and (not isinstance(cipher_suite, str) or len(cipher_suite) > 256):
        raise ActiveScanConnectionError("active TLS probe returned invalid cipher evidence")
    if not isinstance(certificate_der, (bytes, bytearray)) or not certificate_der:
        raise ActiveScanConnectionError("active TLS probe returned no public certificate")
    if len(certificate_der) > MAX_ACTIVE_CERTIFICATE_BYTES:
        raise ActiveScanConnectionError("peer certificate exceeds 1 MiB")
    if not isinstance(verified, bool):
        raise ActiveScanConnectionError("active TLS probe returned incomplete verification evidence")
    hostname_verification, trust_validation, verification_failure = _verification_controls(raw_probe, verified)

    metadata = parse_certificate(
        bytes(certificate_der),
        reference_time=reference,
        rotation_days=rotation_days,
    )
    certificate_resource_id = f"crypto:certificate:{metadata['fingerprint_sha256']}"
    certificate_evaluations = assess_certificate_metadata(
        metadata,
        resource_id=certificate_resource_id,
        reference_time=reference,
        rotation_days=rotation_days,
        max_validity_days=max_validity_days,
    )["evaluations"]
    version = _normalized_tls_version(tls_version_raw)
    tls_config = {
        "resource_id": f"crypto:tls-active:{normalized_host}:{normalized_port}",
        "protocol": "TLS",
        "protocol_version": version,
        "cipher_suites": [cipher_suite] if cipher_suite else None,
        "key_exchange": _key_exchange_for(version, cipher_suite),
        "hostname_verification": hostname_verification,
        "trust_validation": trust_validation,
    }
    tls_evaluations = assess_tls(tls_config)["evaluations"]
    finalized = finalize_evaluations([*tls_evaluations, *certificate_evaluations])
    return {
        "schema_version": ACTIVE_SCAN_SCHEMA_VERSION,
        "tenant_id": tenant_id.strip(),
        "target": {"host": normalized_host, "port": normalized_port},
        "authorization": {"confirmed": True, "reference": auth_reference},
        "tls": {
            "negotiated_version": version,
            "cipher_suite": cipher_suite,
            "peer_verified": verified,
            "verification_failure": verification_failure,
            "hostname_verification": hostname_verification,
            "trust_validation": trust_validation,
            "evaluations": tls_evaluations,
        },
        "certificate": metadata,
        "evaluations": finalized["evaluations"],
        "findings": finalized["findings"],
        "summary": finalized["summary"],
        "limitations": [
            "Active probing inspects the negotiated handshake and leaf certificate only; it does not enumerate "
            "every protocol or cipher suite the endpoint may support.",
            "No application-layer request is sent and no private key material is requested.",
            "Rate limiting is in-memory per process; deployments with multiple workers should enforce a shared quota.",
        ],
    }
