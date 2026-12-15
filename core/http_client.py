"""Unified HTTP Transport Layer for Schemathesis API Security Framework.

Provides centralized configuration and creation of sync (`httpx.Client`) and
async (`httpx.AsyncClient`) HTTP clients with explicit HTTP/1.1 and HTTP/2
support, proxy/TLS/cert/timeout/redirect normalization, and protocol
observability.
"""

from __future__ import annotations

from contextlib import contextmanager
import contextvars
from dataclasses import dataclass
from typing import Any, Iterator, Literal, Optional
import importlib.util

import httpx

HttpVersionMode = Literal["http1", "http2", "auto"]
VALID_HTTP_VERSIONS: tuple[str, ...] = ("http1", "http2", "auto")


def is_h2_available() -> bool:
    """Return True if the `h2` package required by httpx for HTTP/2 is installed."""
    return importlib.util.find_spec("h2") is not None


def validate_http_version(http_version: str) -> HttpVersionMode:
    """Validate and normalize the requested HTTP version mode."""
    normalized = (http_version or "http1").strip().lower()
    if normalized not in VALID_HTTP_VERSIONS:
        raise ValueError(
            f"Unsupported http_version '{http_version}'. Expected one of {VALID_HTTP_VERSIONS}."
        )
    return normalized  # type: ignore[return-value]


def resolve_http2_flag(http_version: str) -> bool:
    """Determine whether `http2=True` should be passed to httpx clients.

    - ``http1``: always False (HTTP/1.1 only).
    - ``http2``: requires ``h2`` package; raises RuntimeError if missing.
    - ``auto``: enables HTTP/2 if ``h2`` is installed, otherwise falls back to HTTP/1.1.
    """
    mode = validate_http_version(http_version)
    if mode == "http1":
        return False
    h2_ok = is_h2_available()
    if mode == "http2":
        if not h2_ok:
            raise RuntimeError(
                "HTTP/2 was explicitly requested (http_version='http2'), "
                "but the 'h2' package is not installed."
            )
        return True
    # mode == "auto"
    return h2_ok


@dataclass(slots=True)
class HttpTransportConfig:
    """Unified configuration for sync and async HTTPX clients."""

    http_version: HttpVersionMode = "http1"
    timeout: float = 20.0
    proxy: Optional[str] = None
    verify_ssl: bool = True
    cert: Optional[Any] = None
    follow_redirects: bool = False
    headers: Optional[dict[str, str]] = None
    base_url: Optional[str] = None
    transport: Optional[Any] = None

    def __post_init__(self) -> None:
        self.http_version = validate_http_version(self.http_version)


def build_httpx_client_kwargs(config: HttpTransportConfig) -> dict[str, Any]:
    """Build keyword arguments for `httpx.Client` or `httpx.AsyncClient`."""
    http2_enabled = resolve_http2_flag(config.http_version)
    kwargs: dict[str, Any] = {
        "timeout": config.timeout,
        "verify": config.verify_ssl,
        "follow_redirects": config.follow_redirects,
    }
    if http2_enabled:
        kwargs["http2"] = True
    if config.proxy:
        kwargs["proxy"] = config.proxy
    if config.cert is not None:
        kwargs["cert"] = config.cert
    if config.headers:
        kwargs["headers"] = dict(config.headers)
    if config.base_url:
        kwargs["base_url"] = config.base_url
    if config.transport is not None:
        kwargs["transport"] = config.transport
    return kwargs


def create_async_client(config: Optional[HttpTransportConfig] = None) -> httpx.AsyncClient:
    """Create a configured `httpx.AsyncClient` using the unified transport config."""
    cfg = config or HttpTransportConfig()
    return httpx.AsyncClient(**build_httpx_client_kwargs(cfg))


def create_sync_client(config: Optional[HttpTransportConfig] = None) -> httpx.Client:
    """Create a configured `httpx.Client` using the unified transport config."""
    cfg = config or HttpTransportConfig()
    return httpx.Client(**build_httpx_client_kwargs(cfg))


_PROTOCOL_COLLECTOR: contextvars.ContextVar[Optional[list[dict[str, Any]]]] = (
    contextvars.ContextVar("protocol_collector", default=None)
)


@contextmanager
def protocol_collection_scope() -> Iterator[list[dict[str, Any]]]:
    """Context manager that collects protocol observations for a scan."""
    collector: list[dict[str, Any]] = []
    token = _PROTOCOL_COLLECTOR.set(collector)
    try:
        yield collector
    finally:
        _PROTOCOL_COLLECTOR.reset(token)


def observe_response_protocol(
    response: httpx.Response,
    requested_version: str = "http1",
    target: str = "",
    module: str = "unknown",
    operation_id: Optional[str] = None,
) -> dict[str, Any]:
    """Extract protocol observability metadata from an HTTPX response.

    Distinguishes requested protocol mode from the actual negotiated protocol
    reported by `response.http_version` (e.g. 'HTTP/1.1', 'HTTP/2').
    """
    req_mode = validate_http_version(requested_version)
    actual = getattr(response, "http_version", None) or "unknown"
    actual_str = str(actual)
    fallback_occurred = False
    if req_mode == "http2" and actual_str.upper().startswith("HTTP/1"):
        fallback_occurred = True
    elif req_mode == "auto" and actual_str.upper().startswith("HTTP/1"):
        fallback_occurred = True

    obs = {
        "module": module,
        "operation_id": operation_id,
        "requested_http_version": req_mode,
        "actual_http_version": actual_str,
        "http_fallback": fallback_occurred,
        "target": target or str(getattr(response, "url", "") or ""),
    }
    extensions = getattr(response, "extensions", None)
    if isinstance(extensions, dict):
        extensions["protocol_observation"] = obs
    collector = _PROTOCOL_COLLECTOR.get()
    if collector is not None:
        collector.append(dict(obs))
    return obs


def _sanitize_target_url(target: str) -> str:
    """Strip userinfo and redact sensitive query parameters from a target URL."""
    if not target:
        return ""
    from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

    try:
        parts = urlsplit(target)
    except Exception:
        return target
    if not parts.scheme and not parts.netloc:
        return target
    netloc = parts.netloc
    if "@" in netloc:
        netloc = netloc.split("@", 1)[1]
    sensitive_keys = {
        "token", "access_token", "refresh_token", "api_key", "apikey",
        "key", "secret", "password", "passwd", "auth", "jwt", "session",
        "session_id", "sig", "signature",
    }
    query = parts.query
    if query:
        pairs = parse_qsl(query, keep_blank_values=True)
        redacted = [
            (k, "REDACTED" if k.lower() in sensitive_keys else v)
            for k, v in pairs
        ]
        query = urlencode(redacted)
    return urlunsplit((parts.scheme, netloc, parts.path, query, parts.fragment))


def sanitize_scan_id(scan_id: Optional[str], prefix: str = "scan") -> str:
    """Return a filename-safe, collision-resistant scan identifier."""
    import hashlib
    import re
    import uuid

    raw = (scan_id or "").strip()
    if not raw:
        return f"{prefix}-{uuid.uuid4().hex[:8]}"
    sanitized = re.sub(r"[^A-Za-z0-9_-]+", "_", raw).strip("_-")
    if not sanitized:
        digest = hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:8]
        return f"{prefix}-{digest}"
    if sanitized != raw:
        digest = hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:6]
        return f"{sanitized}-{digest}"
    return sanitized


def _atomic_write_json(path: Any, payload: dict[str, Any]) -> None:
    """Atomically write JSON payload to avoid partial files on interruption."""
    import json
    import os
    import tempfile
    from pathlib import Path

    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    content = json.dumps(payload, indent=2)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp_", suffix=".json", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        os.replace(tmp_name, target)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def save_protocol_metadata(
    output_path: Any,
    observations: list[dict[str, Any]],
    *,
    scan_id: Optional[str] = None,
) -> None:
    """Persist protocol observations to a standalone JSON artifact.

    Keeps protocol metadata separate from vulnerability findings (CSV/NDJSON)
    and strips any sensitive fields.
    """
    safe_obs = []
    for item in observations:
        if not isinstance(item, dict):
            continue
        safe_obs.append({
            "module": item.get("module", "unknown"),
            "operation_id": item.get("operation_id"),
            "requested_http_version": item.get("requested_http_version", "http1"),
            "actual_http_version": item.get("actual_http_version", "unknown"),
            "http_fallback": bool(item.get("http_fallback", False)),
            "target": _sanitize_target_url(str(item.get("target", ""))),
        })
    payload = {
        "schema_version": 1,
        "scan_id": scan_id,
        "observations": safe_obs,
    }
    _atomic_write_json(output_path, payload)


def save_scan_protocol_metadata(
    output_dir: Any,
    observations: list[dict[str, Any]],
    *,
    scan_id: Optional[str] = None,
    prefix: str = "scan",
    write_legacy: bool = True,
) -> Any:
    """Persist per-scan protocol metadata without overwriting other scans.

    Writes canonical `protocol_metadata_<safe_scan_id>.json` and optionally
    updates `protocol_metadata.json` as a latest/legacy compatibility artifact.
    """
    from pathlib import Path

    out_dir = Path(output_dir)
    safe_id = sanitize_scan_id(scan_id, prefix=prefix)
    effective_scan_id = scan_id or safe_id
    per_scan_path = out_dir / f"protocol_metadata_{safe_id}.json"
    save_protocol_metadata(per_scan_path, observations, scan_id=effective_scan_id)
    if write_legacy:
        save_protocol_metadata(out_dir / "protocol_metadata.json", observations, scan_id=effective_scan_id)
    return per_scan_path


def load_protocol_metadata(input_path: Any) -> dict[str, Any]:
    """Load persisted protocol metadata JSON artifact (backward-compatible)."""
    import json
    from pathlib import Path

    path = Path(input_path)
    if not path.exists():
        return {"schema_version": 1, "scan_id": None, "observations": []}
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        return {"schema_version": 1, "scan_id": None, "observations": []}
    data.setdefault("schema_version", 1)
    data.setdefault("observations", [])
    return data
