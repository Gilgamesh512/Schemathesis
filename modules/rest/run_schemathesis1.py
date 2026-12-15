#!/usr/bin/env python3
"""
run_schemathesis.py
Core REST API Security Fuzzing & Mutation Execution Engine.

Workflow:
  1) Load target OpenAPI specification (or auto-discover).
  2) Generate schema-conforming security mutation probes (UUID, email, URI, boundary) or load external corpus.
  3) Execute baseline and attack requests with adaptive concurrency and backoff.
  4) Analyze responses with FeedbackAnalyzer to detect validation barriers and confirm vulnerabilities.
  5) Persist deduplicated findings across execution lifecycles.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
from collections.abc import Mapping
import contextvars
import copy
import hashlib
import html
import json
import logging
import math
import os
import re
import shutil
import sys
import time
import uuid
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation, ROUND_CEILING, ROUND_FLOOR
from fractions import Fraction
from pathlib import Path
from typing import Any, Optional
from urllib.parse import quote, quote_plus, urlparse

logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

try:
    import core.schema_validator  # Ensures pure-Python fallback shim is loaded if needed
except Exception as exc:
    logger.debug("Optional schema_validator shim init skipped: %s", exc)

import httpx
import schemathesis
from pydantic import BaseModel, Field, ValidationError

from modules.security import rules_engine
from core import (
    CircuitBreakerTrippedError,
    ConfirmationEngine,
    DetectionResult,
    Evidence,
    Finding,
    LIFECYCLE_RANK,
    Observation,
    RequestScheduler,
    ProjectPaths,
    ResultManager,
    RunState,
    SchemaManager,
    ValidationDecision,
    DEFAULT_ERROR_SIGNALS,
    MAX_ATTEMPTS_PER_FINGERPRINT,
    SEVERITY_BY_STATUS,
    build_curl_command,
    build_finding_from_observations,
    content_hash,
    extract_response_elapsed_ms,
    redact_headers,
    snapshot_response,
    stable_finding_id,
    FeedbackAnalyzer,
    SemanticMutationEngine,
    ParamSchema,
    CleanupTracker,
    get_audit_headers,
    normalize_validation_verdict,
    verify_deep_state_persistence,
)

PROJECT_PATHS = ProjectPaths.from_root(PROJECT_ROOT)
GLOBAL_CLEANUP_TRACKER = CleanupTracker(
    run_id="schemathesis-run",
    out_dir=PROJECT_PATHS.results,
)

# --------------------------------------------------------------------------
# 1. Payload Model
# --------------------------------------------------------------------------

class Payload(BaseModel):
    endpoint: str                     # e.g. "/api/v1/users/{id}"
    method: str                       # GET/POST/PUT/DELETE/PATCH
    target_param: str = ""            # target parameter name (query/path/body field)
    param_location: str = "query"     # "query" | "path" | "body" | "header"
    attack_type: str                  # SQLi, XSS, BOLA, MassAssignment, ...
    payload_value: Any                # actual value injected into the parameter
    owasp_category: Optional[str] = None
    context: Optional[str] = None
    expected_signal: list[str] = Field(default_factory=list)  # expected response indicators
    technology: Optional[dict[str, str]] = None
    mutation_family: Optional[str] = None
    target_app: Optional[str] = None  # Identifier for multi-target tracking


# --------------------------------------------------------------------------
# 2. Evaluation context and run state
# --------------------------------------------------------------------------

# ContextVar so parallel async tasks share the current run_id without plumbing it manually.
STATE_RUN_ID: "contextvars.ContextVar[str]" = contextvars.ContextVar("run_id", default="")


def fingerprint_of(target_app: str, endpoint: str, method: str, param: str,
                   attack_type: str, mutation_family: Optional[str] = None) -> str:
    """Compute a stable fingerprint over (target_app, endpoint, method, param, attack_type).
    target_app is required so identical paths across different targets do not collide."""
    raw = (f"{target_app.lower()}|{method.upper()}|{endpoint}|{param}|"
           f"{attack_type.lower()}|{mutation_family or ''}")
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


# --------------------------------------------------------------------------
# 4. Load OpenAPI specs and payloads with explicit error diagnostics
# --------------------------------------------------------------------------

def _read_spec_dict(spec_path: str) -> dict:
    """Read an OpenAPI spec into a dict, supporting both JSON and YAML."""
    return SchemaManager(PROJECT_ROOT).load_local(spec_path, allow_outside=True)


def extract_base_url(spec_path: str) -> Optional[str]:
    """Extract base_url from OpenAPI 'servers' or Swagger 2.0 'host'+'basePath'."""
    try:
        raw = _read_spec_dict(spec_path)
    except Exception as exc:
        print(f"[WARNING] Failed to read spec for base_url extraction: {exc}", file=sys.stderr)
        return None
    if not isinstance(raw, dict):
        return None
    servers = raw.get("servers")
    if servers and isinstance(servers, list) and servers[0].get("url"):
        return servers[0]["url"]
    if raw.get("host"):  # Swagger 2.0 style
        scheme = (raw.get("schemes") or ["http"])[0]
        base_path = raw.get("basePath", "")
        return f"{scheme}://{raw['host']}{base_path}"
    return None


def load_schema(
    spec_path: str,
    cli_base_url: Optional[str],
    *,
    allow_remote: bool = False,
):
    schema_manager = SchemaManager(PROJECT_ROOT)
    is_remote = urlparse(spec_path).scheme in {"http", "https"}
    try:
        if is_remote:
            schema_document = schema_manager.load(
                spec_path,
                allow_remote=allow_remote,
            )
            schema = schemathesis.openapi.from_dict(schema_document)
            resolved_spec = spec_path
        else:
            resolved_spec = schema_manager.resolve_local_schema(spec_path, allow_outside=True)
            schema_document = schema_manager.load_local(resolved_spec, allow_outside=True)
            try:
                schema = schemathesis.openapi.from_dict(schema_document)
            except Exception:
                schema = schemathesis.openapi.from_path(str(resolved_spec))
    except Exception as exc:
        print(f"[ERROR] Could not load OpenAPI spec: {spec_path}\n  -> {exc}",
              file=sys.stderr)
        print("  Check: (1) valid OpenAPI 3.0/3.1 (or convertible Swagger 2.0/Postman/HAR), "
              "(2) no circular $ref loops, (3) valid 'servers' or --base-url.",
              file=sys.stderr)
        sys.exit(1)

    base_url = cli_base_url or (
        None if is_remote else extract_base_url(str(resolved_spec))
    )
    if not base_url:
        print("[ERROR] Could not resolve base_url from spec ('servers'/'host'+'basePath'); "
              "re-run with --base-url.",
              file=sys.stderr)
        sys.exit(1)
    # In Schemathesis 4.x, base_url is passed at request construction time (Case.as_transport_kwargs(base_url=...)).
    return schema, base_url


def load_targets(
    targets_arg: str,
    base_urls_arg: Optional[str],
    *,
    allow_remote_schema: bool = False,
) -> dict[str, tuple]:
    """Load multiple OpenAPI specs for multi-target execution.
    --targets 'api1=openapi1.yaml,api2=openapi2.json'
    --base-urls 'api1=http://localhost:8000,api2=http://localhost:8001'
    Returns {target_name: (schema, base_url)}."""
    base_url_overrides: dict[str, str] = {}
    if base_urls_arg:
        for pair in base_urls_arg.split(","):
            name, sep, url = pair.partition("=")
            if not sep:
                print(f"[ERROR] Invalid --base-urls entry '{pair}'. Use 'name=url'.", file=sys.stderr)
                sys.exit(1)
            base_url_overrides[name.strip().lower()] = url.strip()

    targets: dict[str, tuple] = {}
    for pair in targets_arg.split(","):
        name, sep, spec_path = pair.partition("=")
        if not sep:
            print(f"[ERROR] Invalid --targets entry '{pair}'. Use 'name=path', "
                  "e.g. 'api1=openapi.yaml'.", file=sys.stderr)
            sys.exit(1)
        name = name.strip().lower()
        spec_path = spec_path.strip()
        if name in targets:
            print(f"[ERROR] Duplicate target name '{name}' in --targets.", file=sys.stderr)
            sys.exit(1)
        schema, base_url = load_schema(
            spec_path,
            base_url_overrides.get(name),
            allow_remote=allow_remote_schema,
        )
        targets[name] = (schema, base_url)
        print(f"[INFO] Loaded target '{name}': {spec_path} -> base_url={base_url}")

    if not targets:
        print("[ERROR] --targets produced no valid targets.", file=sys.stderr)
        sys.exit(1)
    return targets


_AUTH_ENDPOINT_SEGMENTS = frozenset({
    "login", "signin", "sign-in", "logout", "signout", "token",
    "refresh", "forgot-password", "reset-password", "verify-otp",
})


def _extract_operation_dict(operation: Any) -> dict[str, Any]:
    """Safely extract raw OpenAPI operation dict if available (returns {} on mocks)."""
    definition = getattr(operation, "definition", None)
    raw = getattr(definition, "raw", None)
    if isinstance(raw, dict):
        return raw
    if isinstance(definition, dict):
        return definition
    return {}


def _is_explicit_public_operation(op_raw: dict[str, Any]) -> bool:
    """Return True when OpenAPI operation explicitly sets `security: []`."""
    return "security" in op_raw and op_raw.get("security") == []


def _resolve_local_ref(
    node: Any,
    root_doc: Optional[dict[str, Any]],
    *,
    bundled: Optional[dict[str, Any]] = None,
    max_depth: int = 8,
    _seen: Optional[set[str]] = None,
) -> tuple[Any, Optional[dict[str, Any]], set[str]]:
    """Resolve local OpenAPI JSON Pointer `$ref` (and Schemathesis `x-bundled` refs) safely."""
    active_bundled = bundled
    seen = set(_seen) if _seen is not None else set()
    current = node

    for _ in range(max_depth):
        if not isinstance(current, dict):
            break
        if isinstance(current.get("x-bundled"), dict):
            active_bundled = current["x-bundled"]
        ref = current.get("$ref")
        if not isinstance(ref, str) or not ref.startswith("#/") or ref in seen:
            break
        seen.add(ref)

        parts = [
            part.replace("~1", "/").replace("~0", "~")
            for part in ref[2:].split("/")
        ]
        if ref.startswith("#/x-bundled/"):
            target: Any = active_bundled
            parts = parts[1:]
        else:
            target = root_doc

        if not isinstance(target, dict):
            break

        resolved_ok = True
        for part in parts:
            if isinstance(target, dict) and part in target:
                target = target[part]
            else:
                resolved_ok = False
                break
        if not resolved_ok or not isinstance(target, dict):
            break
        current = target

    return current, active_bundled, seen


def _extract_object_body_info(
    schema: Any,
    root_doc: Optional[dict[str, Any]],
    *,
    bundled: Optional[dict[str, Any]] = None,
    _depth: int = 0,
    _seen_refs: Optional[frozenset[str]] = None,
) -> tuple[bool, dict[str, Any]]:
    """Determine if *schema* represents an object body and collect its top-level properties."""
    if not isinstance(schema, dict) or _depth > 6:
        return False, {}

    ancestor_refs = set(_seen_refs or ())
    ref = schema.get("$ref")
    if isinstance(ref, str) and ref in ancestor_refs:
        return False, {}

    resolved, active_bundled, seen_refs = _resolve_local_ref(
        schema,
        root_doc,
        bundled=bundled,
        _seen=ancestor_refs,
    )
    if not isinstance(resolved, dict):
        return False, {}

    merged_props: dict[str, Any] = {}
    raw_type = resolved.get("type")
    if isinstance(raw_type, list):
        is_object_type = any(str(item).strip().lower() == "object" for item in raw_type)
    else:
        is_object_type = str(raw_type or "").strip().lower() == "object"

    props = resolved.get("properties")
    has_object = is_object_type or isinstance(props, dict)
    if isinstance(props, dict):
        merged_props.update(props)

    next_seen = frozenset(seen_refs)
    for combiner in ("allOf", "oneOf", "anyOf"):
        variants = resolved.get(combiner)
        if not isinstance(variants, list):
            continue
        for item in variants:
            item_is_obj, item_props = _extract_object_body_info(
                item,
                root_doc,
                bundled=active_bundled,
                _depth=_depth + 1,
                _seen_refs=next_seen,
            )
            if item_is_obj:
                has_object = True
                merged_props.update(item_props)

    return has_object, merged_props


def _extract_request_body_schemas(
    operation: Any,
    op_raw: dict[str, Any],
) -> tuple[Optional[dict[str, Any]], list[tuple[str, dict[str, Any], Optional[dict[str, Any]]]]]:
    """Extract `(media_type, schema_dict, x_bundled)` entries for OpenAPI 3.x and Swagger 2.0."""
    schema_obj = getattr(operation, "schema", None)
    raw_schema_doc = getattr(schema_obj, "raw_schema", None)
    root_doc = raw_schema_doc if isinstance(raw_schema_doc, dict) else None

    entries: list[tuple[str, dict[str, Any], Optional[dict[str, Any]]]] = []

    op_body = getattr(operation, "body", None)
    if op_body is not None and type(op_body).__name__ not in ("Mock", "MagicMock", "NonCallableMock"):
        try:
            for body_item in op_body:
                media_type = getattr(body_item, "media_type", None)
                raw_body_schema = getattr(body_item, "raw_schema", None)
                if isinstance(media_type, str) and isinstance(raw_body_schema, dict):
                    bundled = (
                        raw_body_schema.get("x-bundled")
                        if isinstance(raw_body_schema.get("x-bundled"), dict)
                        else None
                    )
                    entries.append((media_type.lower(), raw_body_schema, bundled))
        except TypeError:
            pass

    if not entries and op_raw:
        req_body = op_raw.get("requestBody")
        if isinstance(req_body, dict):
            resolved_body, bundled, _ = _resolve_local_ref(req_body, root_doc)
            content = resolved_body.get("content") if isinstance(resolved_body, dict) else None
            if isinstance(content, dict):
                for media_type, media_def in content.items():
                    if not isinstance(media_def, dict):
                        continue
                    sch = media_def.get("schema")
                    if isinstance(sch, dict):
                        entries.append((str(media_type).lower(), sch, bundled))

        params = op_raw.get("parameters")
        if not entries and isinstance(params, list):
            consumes = op_raw.get("consumes")
            if not isinstance(consumes, list) or not consumes:
                consumes = root_doc.get("consumes") if isinstance(root_doc, dict) else None
            media_types = (
                [str(mt).lower() for mt in consumes if isinstance(mt, str) and mt.strip()]
                if isinstance(consumes, list) and consumes
                else ["application/json"]
            )
            if not media_types:
                media_types = ["application/json"]
            for param in params:
                resolved_param, bundled, _ = _resolve_local_ref(param, root_doc)
                if not isinstance(resolved_param, dict):
                    continue
                if str(resolved_param.get("in") or "").lower() != "body":
                    continue
                sch = resolved_param.get("schema")
                if isinstance(sch, dict):
                    for media_type in media_types:
                        entries.append((media_type, sch, bundled))

    return root_doc, entries


def _is_supported_mass_assignment_media_type(media_type: str) -> bool:
    """Return True for JSON media types currently supported by Mass Assignment body construction."""
    essence = str(media_type or "").split(";", 1)[0].strip().lower()
    if essence in ("application/json", "text/json"):
        return True
    return essence.startswith("application/") and essence.endswith("+json")


def _is_mass_assignment_applicable(operation: Any, op_raw: dict[str, Any]) -> bool:
    """Determine if Mass Assignment injection is applicable to this operation."""
    method = str(getattr(operation, "method", "") or "").upper()
    if method not in ("POST", "PUT", "PATCH"):
        return False

    path_segments = {
        seg.strip().lower()
        for seg in str(getattr(operation, "path", "") or "").split("/")
        if seg.strip()
    }

    body_props: dict[str, Any] = {}
    root_doc, body_entries = _extract_request_body_schemas(operation, op_raw)
    if not op_raw and not body_entries:
        # Permissive when op_raw and operation.body are both absent (e.g. minimal mocks)
        has_object_body = True
    else:
        has_object_body = False
        for media_type, sch, bundled in body_entries:
            if not _is_supported_mass_assignment_media_type(media_type):
                continue
            is_obj, props = _extract_object_body_info(sch, root_doc, bundled=bundled)
            if is_obj:
                has_object_body = True
                body_props.update(props)

    if not has_object_body:
        return False

    if path_segments & _AUTH_ENDPOINT_SEGMENTS:
        # Skip auth/session endpoints unless role/is_admin is explicitly part of body schema
        lower_props = {str(k).lower() for k in body_props}
        if not ({"role", "is_admin"} & lower_props):
            return False

    return True


def schema_payloads(targets: dict[str, tuple], seed_corpus: Any = None) -> list[Payload]:
    """Create built-in schema-conforming security mutation payloads from OpenAPI operations."""
    generated: list[Payload] = []
    import re

    # Auto-load Live Seed Corpus if HAR traffic source is provided
    if seed_corpus is None:
        har_env = os.environ.get("SCHEMATHESIS_SEED_CORPUS")
        if har_env and Path(har_env).is_file():
            try:
                from core import parse_har_file
                seed_corpus = parse_har_file(har_env)
            except Exception as exc:
                logger.warning("Failed to parse HAR seed corpus '%s': %s", har_env, exc)

    for target_name, (schema, _) in sorted(targets.items()):
        for result in schema.get_all_operations():
            if not result.ok():
                continue
            operation = result.ok()
            op_raw = _extract_operation_dict(operation)
            is_explicit_public = _is_explicit_public_operation(op_raw)

            # 1. Baseline case (schema compliance)
            generated.append(Payload(
                endpoint=operation.path,
                method=operation.method,
                target_param="",
                param_location="schema",
                attack_type="schema-generated",
                payload_value=None,
                target_app=target_name,
            ))

            # 2. Schema-Conforming Semantic Mutation Engine for Parameters
            parameters_seen: set[str] = set()
            try:
                for p in operation.iter_parameters():
                    p_name = getattr(p, "name", None)
                    if not p_name or p_name in parameters_seen:
                        continue
                    parameters_seen.add(p_name)
                    loc_raw = getattr(p, "location", "query")
                    loc_val = getattr(loc_raw, "value", loc_raw)
                    loc_str = str(loc_val).lower().strip().split(".")[-1]
                    p_def = getattr(p, "definition", {})

                    param_schema = SemanticMutationEngine.inspect_param(p_name, loc_str, p_def)
                    probes = SemanticMutationEngine.generate_probes(param_schema, seed_corpus=seed_corpus)

                    for probe in probes:
                        if is_explicit_public and probe.attack_type.upper() in ("BOLA", "IDOR"):
                            continue
                        generated.append(Payload(
                            endpoint=operation.path,
                            method=operation.method,
                            target_param=p_name,
                            param_location=loc_str,
                            attack_type=probe.attack_type,
                            payload_value=probe.payload_value,
                            owasp_category=probe.owasp_category,
                            expected_signal=probe.expected_signal,
                            context="schema_conformant",
                            target_app=target_name,
                        ))
            except Exception as exc:
                logger.warning("Parameter inspection failed on %s %s: %s", operation.method, operation.path, exc)

            # Fallback path params if iter_parameters did not catch all path templates
            path_params = re.findall(r"\{([^}]+)\}", operation.path)
            for p_name in path_params:
                if p_name in parameters_seen:
                    continue
                parameters_seen.add(p_name)
                param_schema = SemanticMutationEngine.inspect_param(p_name, "path", {})
                probes = SemanticMutationEngine.generate_probes(param_schema, seed_corpus=seed_corpus)
                for probe in probes:
                    if is_explicit_public and probe.attack_type.upper() in ("BOLA", "IDOR"):
                        continue
                    generated.append(Payload(
                        endpoint=operation.path,
                        method=operation.method,
                        target_param=p_name,
                        param_location="path",
                        attack_type=probe.attack_type,
                        payload_value=probe.payload_value,
                        owasp_category=probe.owasp_category,
                        expected_signal=probe.expected_signal,
                        context="schema_conformant",
                        target_app=target_name,
                    ))

            # 3. Built-in Mass Assignment & Schema Property Injection for applicable state-changing endpoints
            if _is_mass_assignment_applicable(operation, op_raw):
                generated.append(Payload(
                    endpoint=operation.path,
                    method=operation.method,
                    target_param="role",
                    param_location="body",
                    attack_type="MASS_ASSIGNMENT",
                    payload_value="admin",
                    owasp_category="API3:2023",
                    expected_signal=[],
                    context="schema_conformant",
                    target_app=target_name,
                ))
                generated.append(Payload(
                    endpoint=operation.path,
                    method=operation.method,
                    target_param="is_admin",
                    param_location="body",
                    attack_type="MASS_ASSIGNMENT",
                    payload_value=True,
                    owasp_category="API3:2023",
                    expected_signal=[],
                    context="schema_conformant",
                    target_app=target_name,
                ))
    if not generated:
        raise ValueError("No usable operations were found in the selected OpenAPI schema(s)")
    return generated


def load_payloads(payload_path: str) -> list[Payload]:
    path = PROJECT_PATHS.resolve(payload_path, allow_outside=True)
    raw = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(raw, dict):
        raw = raw.get("payloads", [raw])

    valid: list[Payload] = []
    for i, item in enumerate(raw):
        try:
            valid.append(Payload(**item))
        except ValidationError as exc:
            # Skip malformed items rather than aborting the entire batch
            print(f"[WARNING] Payload #{i} failed schema validation, skipping:\n{exc}",
                  file=sys.stderr)
    if not valid:
        print("[ERROR] No valid payloads found in payload corpus.", file=sys.stderr)
        sys.exit(1)
    return valid


# --------------------------------------------------------------------------
# 5. Match payloads to OpenAPI operations and build Schemathesis cases
# --------------------------------------------------------------------------

def find_operation(schema, endpoint: str, method: str):
    """Find an operation matching endpoint+method in a schema (with loose path-prefix fallback)."""
    for result in schema.get_all_operations():
        if result.ok():
            op = result.ok()
            if op.method.upper() == method.upper() and op.path == endpoint:
                return op
    norm = lambda p: p.split("{")[0].rstrip("/")
    for result in schema.get_all_operations():
        if result.ok():
            op = result.ok()
            if op.method.upper() == method.upper() and norm(op.path) == norm(endpoint):
                return op
    return None


def find_operation_multi(targets: dict[str, tuple], payload: "Payload"):
    """Resolve which loaded target owns a payload in multi-target mode."""
    if payload.target_app:
        name = payload.target_app.strip().lower()
        if name not in targets:
            print(f"[WARNING] Payload target_app='{payload.target_app}' is not in "
                  f"--targets ({sorted(targets)}) - skipping.",
                  file=sys.stderr)
            return None
        schema, base_url = targets[name]
        op = find_operation(schema, payload.endpoint, payload.method)
        if op is None:
            return None
        return name, schema, base_url, op

    candidates = []
    for name, (schema, base_url) in targets.items():
        op = find_operation(schema, payload.endpoint, payload.method)
        if op is not None:
            candidates.append((name, schema, base_url, op))

    if not candidates:
        return None
    candidates.sort(key=lambda c: c[0])
    if len(candidates) > 1:
        names = [c[0] for c in candidates]
        print(f"[WARNING] Endpoint '{payload.method} {payload.endpoint}' matches "
              f"multiple targets: {names}. Specify 'target_app' in payload to disambiguate; skipping.",
              file=sys.stderr)
        return None
    return candidates[0]


def _normalize_location(loc: Any) -> str:
    if hasattr(loc, "value"):
        loc = loc.value
    s = str(loc or "query").lower().strip()
    return s.split(".")[-1]


def _baseline_component(baseline_case, name: str):
    if baseline_case is None:
        return None
    value = getattr(baseline_case, name, None)
    if value is not None:
        if type(value).__name__ == "NotSet" or getattr(value, "__class__", None).__name__ == "NotSet":
            return None
        if isinstance(value, dict):
            return copy.deepcopy(value)
        if isinstance(value, Mapping):
            return copy.deepcopy(dict(value))
        if isinstance(value, list):
            return copy.deepcopy(value)
        return value
    return None


_BODY_GEN_FAILED = object()

_SENSITIVE_EXACT_NAMES = frozenset({
    "role", "roles", "admin", "is_admin", "isadmin",
    "privilege", "privileges", "permission", "permissions",
    "superuser", "is_superuser", "issuperuser",
    "staff", "is_staff", "isstaff",
    "root", "is_root", "isroot",
    "access_level", "accesslevel", "auth_level", "authlevel",
    "scope", "scopes", "tier", "user_role", "userrole", "admin_role", "adminrole",
})

_SENSITIVE_TOKENS = frozenset({
    "admin", "privilege", "privileges", "permission", "permissions",
    "role", "roles", "superuser",
})

_PRIVILEGED_STRING_VALUES = frozenset({
    "admin", "administrator", "root", "superuser", "super_admin", "superadmin",
    "system", "sysadmin", "manager", "moderator", "staff", "owner",
    "operator", "elevated", "privileged", "all", "*", "full_access",
})

_PRIVILEGED_STRING_TOKENS = frozenset({
    "admin", "administrator", "root", "superuser", "superadmin", "sysadmin",
    "privileged", "elevated", "staff", "owner", "moderator", "manager",
})

_SAFE_STRING_CHOICES = ("user", "member", "viewer", "guest", "basic", "standard", "reader", "customer")

_AUTH_PARAM_NAMES = frozenset({
    "authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token",
    "proxy-authorization", "x-csrftoken", "x-xsrf-token",
})


def _tokenize_field_name(name: str) -> list[str]:
    if not name:
        return []
    camel_split = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", str(name))
    return [tok for tok in re.split(r"[^a-z0-9]+", camel_split.lower()) if tok]


def _is_sensitive_privilege_field(name: str) -> bool:
    norm = str(name or "").strip().lower()
    if not norm:
        return False
    if norm in _SENSITIVE_EXACT_NAMES:
        return True
    tokens = set(_tokenize_field_name(norm))
    return bool(tokens & _SENSITIVE_TOKENS)


def _is_privileged_string_value(value: str) -> bool:
    norm = str(value or "").strip().lower()
    if not norm:
        return False
    if norm in _PRIVILEGED_STRING_VALUES:
        return True
    if any(marker in norm for marker in ("manage_", "write_", ":admin", "*:", ":*")):
        return True
    tokens = set(_tokenize_field_name(norm))
    return bool(tokens & _PRIVILEGED_STRING_TOKENS)


def _select_json_body_entry(
    operation: Any,
    op_raw: Optional[dict[str, Any]] = None,
) -> tuple[
    Optional[dict[str, Any]],
    list[tuple[str, dict[str, Any], Optional[dict[str, Any]]]],
    Optional[tuple[str, dict[str, Any], Optional[dict[str, Any]]]],
]:
    """Return `(root_doc, all_body_entries, selected_json_entry)` preferring `application/json`."""
    resolved_raw = op_raw if op_raw is not None else _extract_operation_dict(operation)
    root_doc, entries = _extract_request_body_schemas(operation, resolved_raw)
    supported = [entry for entry in entries if _is_supported_mass_assignment_media_type(entry[0])]
    if not supported:
        return root_doc, entries, None

    for entry in supported:
        if entry[0].split(";", 1)[0].strip().lower() == "application/json":
            return root_doc, entries, entry
    return root_doc, entries, supported[0]


def _is_request_body_required(
    operation: Any,
    op_raw: dict[str, Any],
    root_doc: Optional[dict[str, Any]],
    body_schema: dict[str, Any],
    *,
    bundled: Optional[dict[str, Any]] = None,
) -> bool:
    """Return True if the operation or body schema requires body fields."""
    if op_raw:
        req_body = op_raw.get("requestBody")
        if isinstance(req_body, dict):
            resolved_body, _, _ = _resolve_local_ref(req_body, root_doc)
            if isinstance(resolved_body, dict) and resolved_body.get("required") is True:
                return True
        params = op_raw.get("parameters")
        if isinstance(params, list):
            for param in params:
                resolved_param, _, _ = _resolve_local_ref(param, root_doc)
                if isinstance(resolved_param, dict) and str(resolved_param.get("in") or "").lower() == "body":
                    if resolved_param.get("required") is True:
                        return True

    op_body = getattr(operation, "body", None)
    if op_body is not None and type(op_body).__name__ not in ("Mock", "MagicMock", "NonCallableMock"):
        try:
            for item in op_body:
                if getattr(item, "is_required", False) is True:
                    return True
        except TypeError:
            pass

    _, req_keys = _collect_object_schema_shape(body_schema, root_doc, bundled=bundled)
    return bool(req_keys)


def _collect_object_schema_shape(
    schema: Any,
    root_doc: Optional[dict[str, Any]],
    *,
    bundled: Optional[dict[str, Any]] = None,
    _depth: int = 0,
    _seen_refs: Optional[frozenset[str]] = None,
) -> tuple[Optional[dict[str, dict[str, Any]]], set[str]]:
    """Collect flattened `(properties_map, required_keys)` for object / `allOf` schemas."""
    if not isinstance(schema, dict) or _depth > 5:
        return None, set()

    ancestor_refs = set(_seen_refs or ())
    ref = schema.get("$ref")
    if isinstance(ref, str) and ref in ancestor_refs:
        return None, set()

    resolved, active_bundled, seen_refs = _resolve_local_ref(
        schema,
        root_doc,
        bundled=bundled,
        _seen=ancestor_refs,
    )
    if not isinstance(resolved, dict):
        return None, set()
    unresolved_ref = resolved.get("$ref")
    if isinstance(unresolved_ref, str):
        return None, set()

    raw_type = resolved.get("type")
    if isinstance(raw_type, list):
        types_lower = [str(t).strip().lower() for t in raw_type if str(t).strip()]
        is_object_type = "object" in types_lower
        has_explicit_type = bool(types_lower)
    else:
        type_str = str(raw_type or "").strip().lower()
        is_object_type = type_str == "object"
        has_explicit_type = bool(type_str)

    if has_explicit_type and not is_object_type:
        return None, set()

    props = resolved.get("properties")
    req_raw = resolved.get("required")
    required_keys = {str(k) for k in req_raw} if isinstance(req_raw, list) else set()

    merged_props: dict[str, Any] = {}
    enum_vals = resolved.get("enum")
    has_dict_enum = isinstance(enum_vals, list) and any(isinstance(v, dict) for v in enum_vals)
    has_obj_keywords = (
        isinstance(props, dict)
        or isinstance(req_raw, list)
        or has_dict_enum
        or any(
            k in resolved
            for k in ("minProperties", "maxProperties", "additionalProperties", "propertyNames")
        )
    )
    has_object = is_object_type or has_obj_keywords
    if isinstance(props, dict):
        for k, v in props.items():
            if isinstance(v, (dict, bool)):
                merged_props[str(k)] = v

    all_of = resolved.get("allOf")
    if isinstance(all_of, list) and all_of:
        next_seen = frozenset(seen_refs)
        for item in all_of:
            sub_props, sub_req = _collect_object_schema_shape(
                item,
                root_doc,
                bundled=active_bundled,
                _depth=_depth + 1,
                _seen_refs=next_seen,
            )
            if sub_props is None:
                return None, set()
            has_object = True
            merged_props.update(sub_props)
            required_keys.update(sub_req)

    if not has_object:
        return None, set()
    return merged_props, required_keys


_MAX_PATTERN_LEN = 512
_MAX_PATTERN_OUTPUT_LEN = 256
_MAX_PATTERN_CANDIDATE_INPUT_LEN = 256
_MAX_PATTERN_NODES = 128
_MAX_PATTERN_DEPTH = 8
_MAX_PATTERN_CANDIDATES = 24
_MAX_VARIABLE_REPEATS = 4
_SAFE_REGEX_ASCII = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-."
_DIGIT_CHARS = "0123456789"
_WORD_CHARS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"
_SAFE_ESCAPED_LITERALS = frozenset(".^$*+?()[]{}|\\/-_:@,;=!~ ")


def _matches_supported_format(value: str, fmt: str) -> bool:
    """Validate *value* against supported OpenAPI string formats."""
    if not fmt:
        return True
    if fmt == "binary":
        return False
    if fmt == "byte":
        if len(value) % 4 != 0:
            return False
        try:
            base64.b64decode(value.encode("ascii"), validate=True)
            return True
        except Exception:
            return False
    if fmt == "uuid":
        return bool(
            re.fullmatch(
                r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
                value,
            )
        )
    if fmt == "email":
        return bool(re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", value))
    if fmt in ("uri", "url"):
        parsed = urlparse(value)
        return bool(parsed.scheme in ("http", "https") and parsed.netloc) and not any(
            ch.isspace() for ch in value
        )
    if fmt == "date":
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
            return False
        try:
            datetime.strptime(value, "%Y-%m-%d")
            return True
        except ValueError:
            return False
    if fmt in ("date-time", "datetime"):
        if not re.fullmatch(
            r"\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})",
            value,
        ):
            return False
        try:
            datetime.fromisoformat(value.replace("Z", "+00:00").replace("z", "+00:00"))
            return True
        except ValueError:
            return False
    return True


def _is_valid_string_candidate(
    cand: Any,
    *,
    min_len: int,
    max_len: Optional[int],
    compiled_pattern: Optional[re.Pattern[str]],
    fmt: str,
    sensitive: bool,
) -> bool:
    if not isinstance(cand, str):
        return False
    if len(cand) < min_len:
        return False
    if max_len is not None and len(cand) > max_len:
        return False
    if sensitive and _is_privileged_string_value(cand):
        return False
    if fmt and not _matches_supported_format(cand, fmt):
        return False
    if compiled_pattern is not None:
        if len(cand) > _MAX_PATTERN_CANDIDATE_INPUT_LEN:
            return False
        if compiled_pattern.search(cand) is None:
            return False
    return True


def _parse_regex_pattern(pattern: str) -> Optional[tuple[Any, ...]]:
    """Parse a bounded, common subset of regex constructs into a deterministic AST."""
    n = len(pattern)
    if n > 512:
        return None
    node_count = [0]

    def _bump() -> bool:
        node_count[0] += 1
        return node_count[0] <= _MAX_PATTERN_NODES

    def _escape_charset(ch: str) -> Optional[str]:
        if ch == "d":
            return _DIGIT_CHARS
        if ch == "w":
            return _WORD_CHARS
        if ch == "s":
            return " "
        if ch == "D":
            return "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_-"
        if ch == "W":
            return "_-"
        if ch == "S":
            return _SAFE_REGEX_ASCII
        return None

    def _parse_char_class(pos: int) -> Optional[tuple[tuple[Any, ...], int]]:
        pos += 1  # skip '['
        if pos >= n:
            return None
        negated = False
        if pattern[pos] == "^":
            negated = True
            pos += 1
        items: list[str] = []
        first = True
        while pos < n:
            ch = pattern[pos]
            if ch == "]" and not first:
                pos += 1
                if not _bump():
                    return None
                if negated:
                    excluded = set("".join(items))
                    pool = "".join(c for c in _SAFE_REGEX_ASCII if c not in excluded)
                else:
                    seen_chars: set[str] = set()
                    deduped: list[str] = []
                    for block in items:
                        for c in block:
                            if c not in seen_chars and c not in "\r\n":
                                seen_chars.add(c)
                                deduped.append(c)
                    pool = "".join(deduped)
                if not pool:
                    return None
                return ("charset", pool), pos
            first = False

            atom_char: Optional[str] = None
            if ch == "\\":
                pos += 1
                if pos >= n:
                    return None
                esc = pattern[pos]
                cs = _escape_charset(esc)
                if cs is not None:
                    items.append(cs)
                    pos += 1
                    continue
                if esc in _SAFE_ESCAPED_LITERALS:
                    atom_char = esc
                    pos += 1
                else:
                    return None
            else:
                atom_char = ch
                pos += 1

            # Check for character range a-z
            if (
                atom_char is not None
                and pos + 1 < n
                and pattern[pos] == "-"
                and pattern[pos + 1] != "]"
            ):
                pos += 1  # skip '-'
                end_ch = pattern[pos]
                if end_ch == "\\":
                    pos += 1
                    if pos >= n or pattern[pos] not in _SAFE_ESCAPED_LITERALS:
                        return None
                    end_ch = pattern[pos]
                pos += 1
                lo, hi = ord(atom_char), ord(end_ch)
                if lo > hi or (hi - lo) > 256:
                    return None
                items.append("".join(chr(code) for code in range(lo, hi + 1)))
            elif atom_char is not None:
                items.append(atom_char)

        return None

    def _parse_quantifier(pos: int) -> Optional[tuple[Optional[tuple[int, Optional[int]]], int]]:
        if pos >= n:
            return None, pos
        ch = pattern[pos]
        if ch == "?":
            pos += 1
            if pos < n and pattern[pos] == "?":
                pos += 1
            return (0, 1), pos
        if ch == "*":
            pos += 1
            if pos < n and pattern[pos] == "?":
                pos += 1
            return (0, None), pos
        if ch == "+":
            pos += 1
            if pos < n and pattern[pos] == "?":
                pos += 1
            return (1, None), pos
        if ch == "{":
            m = re.match(r"\{(\d+)(?:,(\d*))?\}", pattern[pos:])
            if m:
                min_rep = int(m.group(1))
                if min_rep > _MAX_PATTERN_OUTPUT_LEN:
                    return (0, 0), -1  # signal unsupported/excessive bound
                raw_max = m.group(2)
                if raw_max is None:
                    max_rep: Optional[int] = min_rep
                elif raw_max == "":
                    max_rep = None
                else:
                    max_rep = int(raw_max)
                    if max_rep < min_rep:
                        return (0, 0), -1
                    if max_rep > _MAX_PATTERN_OUTPUT_LEN:
                        max_rep = _MAX_PATTERN_OUTPUT_LEN
                pos += m.end()
                if pos < n and pattern[pos] == "?":
                    pos += 1
                return (min_rep, max_rep), pos
        return None, pos

    def _parse_alt(pos: int, depth: int) -> Optional[tuple[tuple[Any, ...], int]]:
        if depth > _MAX_PATTERN_DEPTH:
            return None
        branches: list[tuple[Any, ...]] = []
        while True:
            seq_res = _parse_seq(pos, depth)
            if seq_res is None:
                return None
            branch, pos = seq_res
            branches.append(branch)
            if pos < n and pattern[pos] == "|":
                pos += 1
                continue
            break
        if len(branches) == 1:
            return branches[0], pos
        if not _bump():
            return None
        return ("alt", tuple(branches)), pos

    def _parse_seq(pos: int, depth: int) -> Optional[tuple[tuple[Any, ...], int]]:
        items: list[tuple[Any, ...]] = []
        while pos < n:
            ch = pattern[pos]
            if ch in (")", "|"):
                break
            if ch in ("*", "+", "?"):
                return None

            repeatable = True
            atom: Optional[tuple[Any, ...]] = None
            if ch == "^":
                atom = ("anchor", "^")
                repeatable = False
                pos += 1
            elif ch == "$":
                atom = ("anchor", "$")
                repeatable = False
                pos += 1
            elif ch == ".":
                atom = ("charset", _SAFE_REGEX_ASCII)
                pos += 1
            elif ch == "[":
                cc_res = _parse_char_class(pos)
                if cc_res is None:
                    return None
                atom, pos = cc_res
            elif ch == "(":
                if pattern.startswith("(?:", pos):
                    pos += 3
                elif pattern.startswith("(?", pos):
                    return None
                else:
                    pos += 1
                inner = _parse_alt(pos, depth + 1)
                if inner is None:
                    return None
                atom, pos = inner
                if pos >= n or pattern[pos] != ")":
                    return None
                pos += 1
            elif ch == "\\":
                pos += 1
                if pos >= n:
                    return None
                esc = pattern[pos]
                if esc == "A":
                    atom = ("anchor", "^")
                    repeatable = False
                    pos += 1
                elif esc == "Z":
                    atom = ("anchor", "$")
                    repeatable = False
                    pos += 1
                else:
                    cs = _escape_charset(esc)
                    if cs is not None:
                        atom = ("charset", cs)
                        pos += 1
                    elif esc in _SAFE_ESCAPED_LITERALS:
                        atom = ("lit", esc)
                        pos += 1
                    else:
                        return None
            else:
                atom = ("lit", ch)
                pos += 1

            if not _bump() or atom is None:
                return None

            quant, q_pos = _parse_quantifier(pos)
            if q_pos == -1:
                return None
            if quant is not None:
                if not repeatable:
                    return None
                min_rep, max_rep = quant
                pos = q_pos
                if pos < n and pattern[pos] in ("*", "+", "?") or (
                    pos < n and pattern[pos] == "{" and re.match(r"\{(\d+)(?:,(\d*))?\}", pattern[pos:])
                ):
                    return None
                if not _bump():
                    return None
                atom = ("repeat", atom, min_rep, max_rep)

            items.append(atom)

        if not _bump():
            return None
        return ("seq", tuple(items)), pos

    parsed = _parse_alt(0, 0)
    if parsed is None:
        return None
    ast, end_pos = parsed
    if end_pos != n:
        return None
    return ast


def _emit_ast_candidates(
    ast: tuple[Any, ...],
    *,
    extra_budget: int,
    max_candidates: int = _MAX_PATTERN_CANDIDATES,
) -> list[str]:
    """Deterministically materialize bounded strings from a parsed regex AST."""

    def _emit_node(node: tuple[Any, ...], budget: int) -> list[tuple[list[tuple[str, str]], int]]:
        kind = node[0]
        if kind == "lit":
            return [([("ch", node[1])], budget)]
        if kind == "charset":
            return [([("ch", node[1][0])], budget)]
        if kind == "anchor":
            return [([("anchor", node[1])], budget)]
        if kind == "alt":
            out: list[tuple[list[tuple[str, str]], int]] = []
            for branch in node[1]:
                out.extend(_emit_node(branch, budget))
                if len(out) >= max_candidates:
                    break
            return out[:max_candidates]
        if kind == "seq":
            states: list[tuple[list[tuple[str, str]], int]] = [([], budget)]
            for item in node[1]:
                next_states: list[tuple[list[tuple[str, str]], int]] = []
                for prefix_tokens, rem_budget in states:
                    for sub_tokens, after_budget in _emit_node(item, rem_budget):
                        combined = prefix_tokens + sub_tokens
                        if sum(1 for tk, _ in combined if tk == "ch") <= _MAX_PATTERN_OUTPUT_LEN:
                            next_states.append((combined, after_budget))
                        if len(next_states) >= max_candidates:
                            break
                    if len(next_states) >= max_candidates:
                        break
                states = next_states
                if not states:
                    return []
            return states
        if kind == "repeat":
            child, min_rep, max_rep = node[1], node[2], node[3]
            base_choices = _emit_node(child, 0)
            if not base_choices:
                return []
            results: list[tuple[list[tuple[str, str]], int]] = []
            for unit_tokens, _ in base_choices[:4]:
                tokens: list[tuple[str, str]] = []
                for _ in range(min_rep):
                    tokens.extend(unit_tokens)
                    if sum(1 for tk, _ in tokens if tk == "ch") > _MAX_PATTERN_OUTPUT_LEN:
                        return []
                count = min_rep
                rem = budget
                unit_len = sum(1 for tk, _ in unit_tokens if tk == "ch")
                while (
                    rem > 0
                    and unit_len > 0
                    and (max_rep is None or count < max_rep)
                    and sum(1 for tk, _ in tokens if tk == "ch") + unit_len <= _MAX_PATTERN_OUTPUT_LEN
                ):
                    tokens.extend(unit_tokens)
                    count += 1
                    rem -= unit_len
                results.append((tokens, rem))
                if len(results) >= max_candidates:
                    break
            return results
        return []

    raw_states = _emit_node(ast, max(0, extra_budget))
    candidates: list[str] = []
    seen: set[str] = set()
    for tokens, _ in raw_states:
        seen_char = False
        seen_end = False
        valid_anchors = True
        chars: list[str] = []
        for tk, val in tokens:
            if tk == "anchor":
                if val == "^":
                    if seen_char or seen_end:
                        valid_anchors = False
                        break
                else:
                    seen_end = True
            else:
                if seen_end:
                    valid_anchors = False
                    break
                seen_char = True
                chars.append(val)
        if not valid_anchors:
            continue
        text = "".join(chars)
        if text not in seen:
            seen.add(text)
            candidates.append(text)
    return candidates


def _is_safe_regex_ast(ast: tuple[Any, ...]) -> bool:
    """Conservatively reject regex ASTs that can trigger catastrophic backtracking."""
    var_repeat_count = [0]

    def _contains_alt(node: tuple[Any, ...]) -> bool:
        kind = node[0]
        if kind == "alt":
            return True
        if kind == "seq":
            return any(_contains_alt(item) for item in node[1])
        if kind == "repeat":
            return _contains_alt(node[1])
        return False

    def _node_charset(node: tuple[Any, ...]) -> Optional[set[str]]:
        kind = node[0]
        if kind == "lit":
            return {node[1]}
        if kind == "charset":
            return set(node[1])
        if kind == "anchor":
            return set()
        if kind == "repeat":
            return _node_charset(node[1])
        if kind == "seq":
            merged: set[str] = set()
            for item in node[1]:
                sub = _node_charset(item)
                if sub is None:
                    return None
                merged.update(sub)
            return merged
        if kind == "alt":
            merged = set()
            for branch in node[1]:
                sub = _node_charset(branch)
                if sub is None:
                    return None
                merged.update(sub)
            return merged
        return None

    def _walk(node: tuple[Any, ...], inside_repeat: bool) -> bool:
        kind = node[0]
        if kind in ("lit", "charset", "anchor"):
            return True
        if kind == "alt":
            return all(_walk(branch, inside_repeat) for branch in node[1])
        if kind == "repeat":
            child, min_rep, max_rep = node[1], node[2], node[3]
            if inside_repeat:
                return False
            is_variable = max_rep is None or min_rep != max_rep
            if is_variable:
                var_repeat_count[0] += 1
                if var_repeat_count[0] > _MAX_VARIABLE_REPEATS:
                    return False
                if _contains_alt(child):
                    return False
            return _walk(child, True)
        if kind == "seq":
            prev_var_charset: Optional[set[str]] = None
            for item in node[1]:
                if not _walk(item, inside_repeat):
                    return False
                if inside_repeat:
                    continue
                if item[0] == "anchor":
                    continue
                if item[0] == "repeat":
                    _, min_rep, max_rep = item[1], item[2], item[3]
                    is_variable = max_rep is None or min_rep != max_rep
                    cs = _node_charset(item)
                    if is_variable:
                        if prev_var_charset is not None:
                            if cs is None or (prev_var_charset & cs):
                                return False
                        prev_var_charset = cs
                    elif prev_var_charset is not None and min_rep >= 1:
                        if cs and not (prev_var_charset & cs):
                            prev_var_charset = None
                        elif cs is None or (prev_var_charset & cs):
                            pass
                elif item[0] in ("lit", "charset"):
                    cs = _node_charset(item)
                    if prev_var_charset is not None and cs and not (prev_var_charset & cs):
                        prev_var_charset = None
                else:
                    # Group / alt in sequence without repeat: conservatively keep prev_var_charset
                    pass
            return True
        return False

    return _walk(ast, False)


def _ast_has_end_anchor(ast: tuple[Any, ...]) -> bool:
    """Return True when every branch of *ast* ends with an end anchor ($ / \\Z)."""
    kind = ast[0]
    if kind == "anchor":
        return ast[1] == "$"
    if kind == "alt":
        return bool(ast[1]) and all(_ast_has_end_anchor(b) for b in ast[1])
    if kind == "seq":
        items = ast[1]
        return bool(items) and _ast_has_end_anchor(items[-1])
    return False


def _synthesize_pattern_sample(
    ast: tuple[Any, ...],
    compiled_pattern: re.Pattern[str],
    *,
    has_end_anchor: bool,
    min_len: int,
    max_len: Optional[int],
    fmt: str,
    sensitive: bool,
) -> Any:
    """Synthesize a deterministic string satisfying *compiled_pattern* and length/format/safety bounds."""
    if min_len > _MAX_PATTERN_OUTPUT_LEN or min_len > _MAX_PATTERN_CANDIDATE_INPUT_LEN:
        return _BODY_GEN_FAILED

    base_candidates = _emit_ast_candidates(ast, extra_budget=0)
    extra_budgets: list[int] = [0]
    if min_len > 0:
        for base in base_candidates[:4]:
            if len(base) < min_len:
                delta = min_len - len(base)
                if delta not in extra_budgets:
                    extra_budgets.append(delta)
        if min_len not in extra_budgets:
            extra_budgets.append(min_len)

    tried: set[str] = set()
    for budget in extra_budgets[:6]:
        for cand in _emit_ast_candidates(ast, extra_budget=budget):
            if cand not in tried:
                tried.add(cand)
                if _is_valid_string_candidate(
                    cand,
                    min_len=min_len,
                    max_len=max_len,
                    compiled_pattern=compiled_pattern,
                    fmt=fmt,
                    sensitive=sensitive,
                ):
                    return cand
            if (
                not has_end_anchor
                and len(cand) < min_len
                and (max_len is None or min_len <= max_len)
            ):
                padded = cand + ("x" * (min_len - len(cand)))
                if padded not in tried:
                    tried.add(padded)
                    if _is_valid_string_candidate(
                        padded,
                        min_len=min_len,
                        max_len=max_len,
                        compiled_pattern=compiled_pattern,
                        fmt=fmt,
                        sensitive=sensitive,
                    ):
                        return padded
            if len(tried) >= _MAX_PATTERN_CANDIDATES * 2:
                break
        if len(tried) >= _MAX_PATTERN_CANDIDATES * 2:
            break

    return _BODY_GEN_FAILED


def _synthesize_string_value(
    schema: dict[str, Any],
    *,
    field_name: str,
    sensitive: bool,
) -> Any:
    raw_min_len = schema.get("minLength")
    raw_max_len = schema.get("maxLength")
    if raw_min_len is not None:
        if isinstance(raw_min_len, bool) or not isinstance(raw_min_len, int) or raw_min_len < 0:
            return _BODY_GEN_FAILED
        min_len = raw_min_len
    else:
        min_len = 0

    if raw_max_len is not None:
        if isinstance(raw_max_len, bool) or not isinstance(raw_max_len, int) or raw_max_len < 0:
            return _BODY_GEN_FAILED
        max_len: Optional[int] = raw_max_len
    else:
        max_len = None

    if max_len is not None and min_len > max_len:
        return _BODY_GEN_FAILED

    fmt = str(schema.get("format") or "").strip().lower()
    if fmt == "binary":
        return _BODY_GEN_FAILED

    raw_pattern = schema.get("pattern")
    pattern_ast: Optional[tuple[Any, ...]] = None
    compiled_pattern: Optional[re.Pattern[str]] = None
    has_end_anchor = False
    if raw_pattern is not None:
        if not isinstance(raw_pattern, str) or len(raw_pattern) > _MAX_PATTERN_LEN:
            return _BODY_GEN_FAILED
        pattern_ast = _parse_regex_pattern(raw_pattern)
        if pattern_ast is None or not _is_safe_regex_ast(pattern_ast):
            return _BODY_GEN_FAILED
        has_end_anchor = _ast_has_end_anchor(pattern_ast)
        try:
            compiled_pattern = re.compile(raw_pattern)
        except re.error:
            return _BODY_GEN_FAILED

    enum_vals = schema.get("enum")
    if isinstance(enum_vals, list) and enum_vals:
        valid_enums = [
            v
            for v in enum_vals
            if _is_valid_string_candidate(
                v,
                min_len=min_len,
                max_len=max_len,
                compiled_pattern=compiled_pattern,
                fmt=fmt,
                sensitive=sensitive,
            )
        ]
        if not valid_enums:
            return _BODY_GEN_FAILED
        if sensitive:
            for preferred in _SAFE_STRING_CHOICES:
                for cand in valid_enums:
                    if cand.strip().lower() == preferred:
                        return cand
        return valid_enums[0]

    for cand_key in ("default", "example"):
        cand = schema.get(cand_key)
        if _is_valid_string_candidate(
            cand,
            min_len=min_len,
            max_len=max_len,
            compiled_pattern=compiled_pattern,
            fmt=fmt,
            sensitive=sensitive,
        ):
            return cand

    format_samples = {
        "byte": "dGVzdA==",
        "uuid": "11111111-1111-1111-1111-111111111111",
        "email": "user@example.com",
        "uri": "https://example.com",
        "url": "https://example.com",
        "date-time": "2026-01-01T00:00:00Z",
        "datetime": "2026-01-01T00:00:00Z",
        "date": "2026-01-01",
    }
    if fmt in format_samples:
        sample = format_samples[fmt]
        if _is_valid_string_candidate(
            sample,
            min_len=min_len,
            max_len=max_len,
            compiled_pattern=compiled_pattern,
            fmt=fmt,
            sensitive=sensitive,
        ):
            return sample
        if compiled_pattern is not None and pattern_ast is not None:
            return _synthesize_pattern_sample(
                pattern_ast,
                compiled_pattern,
                has_end_anchor=has_end_anchor,
                min_len=min_len,
                max_len=max_len,
                fmt=fmt,
                sensitive=sensitive,
            )
        return _BODY_GEN_FAILED

    if compiled_pattern is not None and pattern_ast is not None:
        return _synthesize_pattern_sample(
            pattern_ast,
            compiled_pattern,
            has_end_anchor=has_end_anchor,
            min_len=min_len,
            max_len=max_len,
            fmt=fmt,
            sensitive=sensitive,
        )

    base = "user" if sensitive else "sample_text"
    if len(base) < min_len:
        base = base + ("x" * (min_len - len(base)))
    if max_len is not None and len(base) > max_len:
        base = base[:max_len]

    if _is_valid_string_candidate(
        base,
        min_len=min_len,
        max_len=max_len,
        compiled_pattern=compiled_pattern,
        fmt=fmt,
        sensitive=sensitive,
    ):
        return base
    return _BODY_GEN_FAILED


def _detect_numeric_dialect(
    schema: dict[str, Any],
    root_doc: Optional[dict[str, Any]] = None,
) -> str:
    """Detect whether numeric exclusive bounds follow Draft-4 (OAS 3.0/SW2) or Draft-2020-12 (OAS 3.1)."""
    schema_uri = str(schema.get("$schema") or "").strip().lower()
    if schema_uri:
        if "draft-04" in schema_uri or "draft-03" in schema_uri:
            return "draft4"
        if any(tag in schema_uri for tag in ("draft-06", "draft-07", "2019-09", "2020-12")):
            return "draft2020"

    if isinstance(root_doc, dict):
        if root_doc.get("swagger") is not None:
            return "draft4"
        oa_ver = str(root_doc.get("openapi") or "").strip()
        if oa_ver.startswith("3.0"):
            return "draft4"
        if oa_ver.startswith(("3.1", "3.2")):
            return "draft2020"

    return "auto"


def _to_finite_decimal(value: Any) -> Optional[Decimal]:
    """Convert a JSON numeric value (excluding bool, NaN, Inf) to normalized Decimal."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if isinstance(value, float) and not math.isfinite(value):
        return None
    try:
        dec = Decimal(str(value))
    except (InvalidOperation, ValueError):
        return None
    if not dec.is_finite():
        return None
    if dec == 0:
        return Decimal(0)
    return dec


def _normalize_numeric_output(dec: Decimal, *, is_int: bool) -> Any:
    """Convert finite Decimal into Python int or finite float (with -0.0 normalized)."""
    if dec == 0:
        return 0 if is_int else 0.0
    if is_int:
        if dec != dec.to_integral_value():
            return _BODY_GEN_FAILED
        return int(dec)
    try:
        val = float(dec)
    except (OverflowError, ValueError):
        return _BODY_GEN_FAILED
    if not math.isfinite(val):
        return _BODY_GEN_FAILED
    return 0.0 if val == 0 else val


def _validate_and_normalize_output(
    cand_d: Decimal,
    *,
    is_int: bool,
    low_d: Optional[Decimal],
    low_excl: bool,
    high_d: Optional[Decimal],
    high_excl: bool,
    mult_d: Optional[Decimal],
) -> Any:
    out = _normalize_numeric_output(cand_d, is_int=is_int)
    if out is _BODY_GEN_FAILED:
        return _BODY_GEN_FAILED
    if not is_int:
        out_d = _to_finite_decimal(out)
        if out_d is None or not _is_valid_numeric_decimal(
            out_d,
            is_int=False,
            low_d=low_d,
            low_excl=low_excl,
            high_d=high_d,
            high_excl=high_excl,
            mult_d=mult_d,
        ):
            return _BODY_GEN_FAILED
    return out


def _is_valid_numeric_decimal(
    cand_d: Decimal,
    *,
    is_int: bool,
    low_d: Optional[Decimal],
    low_excl: bool,
    high_d: Optional[Decimal],
    high_excl: bool,
    mult_d: Optional[Decimal],
) -> bool:
    if is_int and cand_d != cand_d.to_integral_value():
        return False
    if low_d is not None:
        if low_excl and cand_d <= low_d:
            return False
        if not low_excl and cand_d < low_d:
            return False
    if high_d is not None:
        if high_excl and cand_d >= high_d:
            return False
        if not high_excl and cand_d > high_d:
            return False
    if mult_d is not None:
        try:
            rem = cand_d % mult_d
        except InvalidOperation:
            return False
        if rem != 0:
            return False
    return True


def _synthesize_number_value(
    schema: dict[str, Any],
    *,
    is_int: bool,
    sensitive: bool,
    root_doc: Optional[dict[str, Any]] = None,
) -> Any:
    dialect = _detect_numeric_dialect(schema, root_doc)

    # 1. Parse and validate multipleOf
    mult_d: Optional[Decimal] = None
    if "multipleOf" in schema and schema["multipleOf"] is not None:
        mult_d = _to_finite_decimal(schema["multipleOf"])
        if mult_d is None or mult_d <= 0:
            return _BODY_GEN_FAILED

    # 2. Parse inclusive minimum / maximum
    low_d: Optional[Decimal] = None
    low_excl = False
    if "minimum" in schema and schema["minimum"] is not None:
        low_d = _to_finite_decimal(schema["minimum"])
        if low_d is None:
            return _BODY_GEN_FAILED

    high_d: Optional[Decimal] = None
    high_excl = False
    if "maximum" in schema and schema["maximum"] is not None:
        high_d = _to_finite_decimal(schema["maximum"])
        if high_d is None:
            return _BODY_GEN_FAILED

    # 3. Parse exclusiveMinimum / exclusiveMaximum according to dialect
    if "exclusiveMinimum" in schema and schema["exclusiveMinimum"] is not None:
        excl_min = schema["exclusiveMinimum"]
        if isinstance(excl_min, bool):
            if dialect == "draft2020" or low_d is None:
                return _BODY_GEN_FAILED
            low_excl = excl_min
        else:
            if dialect == "draft4":
                return _BODY_GEN_FAILED
            excl_min_d = _to_finite_decimal(excl_min)
            if excl_min_d is None:
                return _BODY_GEN_FAILED
            if low_d is None or excl_min_d > low_d:
                low_d = excl_min_d
                low_excl = True
            elif excl_min_d == low_d:
                low_excl = True

    if "exclusiveMaximum" in schema and schema["exclusiveMaximum"] is not None:
        excl_max = schema["exclusiveMaximum"]
        if isinstance(excl_max, bool):
            if dialect == "draft2020" or high_d is None:
                return _BODY_GEN_FAILED
            high_excl = excl_max
        else:
            if dialect == "draft4":
                return _BODY_GEN_FAILED
            excl_max_d = _to_finite_decimal(excl_max)
            if excl_max_d is None:
                return _BODY_GEN_FAILED
            if high_d is None or excl_max_d < high_d:
                high_d = excl_max_d
                high_excl = True
            elif excl_max_d == high_d:
                high_excl = True

    if low_d is not None and high_d is not None:
        if low_d > high_d:
            return _BODY_GEN_FAILED
        if low_d == high_d and (low_excl or high_excl):
            return _BODY_GEN_FAILED

    # 4. Validate enum candidates against all constraints
    enum_vals = schema.get("enum")
    if isinstance(enum_vals, list) and enum_vals:
        valid_enum_decs: list[Decimal] = []
        for raw_v in enum_vals:
            cand_d = _to_finite_decimal(raw_v)
            if cand_d is None:
                continue
            if _is_valid_numeric_decimal(
                cand_d,
                is_int=is_int,
                low_d=low_d,
                low_excl=low_excl,
                high_d=high_d,
                high_excl=high_excl,
                mult_d=mult_d,
            ):
                valid_enum_decs.append(cand_d)
        if not valid_enum_decs:
            return _BODY_GEN_FAILED
        if sensitive:
            chosen_d = min(valid_enum_decs, key=lambda d: (abs(d), d))
        else:
            chosen_d = valid_enum_decs[0]
        return _normalize_numeric_output(chosen_d, is_int=is_int)

    # 5. Validate default / example for non-sensitive fields
    if not sensitive:
        for cand_key in ("default", "example"):
            raw_cand = schema.get(cand_key)
            cand_d = _to_finite_decimal(raw_cand)
            if cand_d is None:
                continue
            if _is_valid_numeric_decimal(
                cand_d,
                is_int=is_int,
                low_d=low_d,
                low_excl=low_excl,
                high_d=high_d,
                high_excl=high_excl,
                mult_d=mult_d,
            ):
                out = _normalize_numeric_output(cand_d, is_int=is_int)
                if out is not _BODY_GEN_FAILED:
                    return out

    # 6. Deterministic feasible candidate synthesis using exact Decimal arithmetic
    step_d: Optional[Decimal] = None
    if is_int:
        if mult_d is None:
            step_d = Decimal(1)
        else:
            try:
                frac = Fraction(mult_d)
                step_d = Decimal(frac.numerator)
            except (ValueError, ZeroDivisionError):
                return _BODY_GEN_FAILED
    elif mult_d is not None:
        step_d = mult_d

    if step_d is not None:
        if step_d <= 0:
            return _BODY_GEN_FAILED
        try:
            k_min: Optional[int] = None
            if low_d is not None:
                k_min = int((low_d / step_d).to_integral_value(rounding=ROUND_CEILING))
                while Decimal(k_min) * step_d < low_d or (
                    low_excl and Decimal(k_min) * step_d <= low_d
                ):
                    k_min += 1

            k_max: Optional[int] = None
            if high_d is not None:
                k_max = int((high_d / step_d).to_integral_value(rounding=ROUND_FLOOR))
                while Decimal(k_max) * step_d > high_d or (
                    high_excl and Decimal(k_max) * step_d >= high_d
                ):
                    k_max -= 1
        except (InvalidOperation, ValueError, OverflowError):
            return _BODY_GEN_FAILED

        if k_min is not None and k_max is not None and k_min > k_max:
            return _BODY_GEN_FAILED

        def _in_k_range(k: int) -> bool:
            return (k_min is None or k >= k_min) and (k_max is None or k <= k_max)

        chosen_k: Optional[int] = None
        if sensitive:
            if _in_k_range(0):
                chosen_k = 0
            elif k_min is not None and k_min > 0:
                chosen_k = k_min
            elif k_max is not None and k_max < 0:
                chosen_k = k_max
            elif k_min is not None:
                chosen_k = k_min
            else:
                chosen_k = k_max
        else:
            # Prefer 1 when 1 is an exact multiple and inside bounds
            try:
                one_q = Decimal(1) / step_d
                if one_q == one_q.to_integral_value() and _in_k_range(int(one_q)):
                    chosen_k = int(one_q)
            except (InvalidOperation, ValueError):
                pass
            if chosen_k is None:
                if _in_k_range(1):
                    chosen_k = 1
                elif k_min is not None:
                    chosen_k = k_min
                elif k_max is not None:
                    chosen_k = k_max
                else:
                    chosen_k = 1

        if chosen_k is None:
            return _BODY_GEN_FAILED
        cand_d = Decimal(chosen_k) * step_d
        if not _is_valid_numeric_decimal(
            cand_d,
            is_int=is_int,
            low_d=low_d,
            low_excl=low_excl,
            high_d=high_d,
            high_excl=high_excl,
            mult_d=mult_d,
        ):
            return _BODY_GEN_FAILED
        return _validate_and_normalize_output(
            cand_d,
            is_int=is_int,
            low_d=low_d,
            low_excl=low_excl,
            high_d=high_d,
            high_excl=high_excl,
            mult_d=mult_d,
        )

    # Unstepped number schema (mult_d is None and not is_int)
    candidates: list[Decimal] = []
    if sensitive:
        candidates.append(Decimal(0))
    else:
        candidates.append(Decimal(1))
        candidates.append(Decimal(0))

    if low_d is not None and not low_excl:
        candidates.append(low_d)
    if high_d is not None and not high_excl:
        candidates.append(high_d)
    if low_d is not None and high_d is not None:
        candidates.append((low_d + high_d) / Decimal(2))
    elif low_d is not None:
        for delta in (Decimal("1"), Decimal("0.5"), Decimal("0.1"), Decimal("0.01")):
            candidates.append(low_d + delta)
    elif high_d is not None:
        for delta in (Decimal("1"), Decimal("0.5"), Decimal("0.1"), Decimal("0.01")):
            candidates.append(high_d - delta)

    for cand_d in candidates:
        if _is_valid_numeric_decimal(
            cand_d,
            is_int=False,
            low_d=low_d,
            low_excl=low_excl,
            high_d=high_d,
            high_excl=high_excl,
            mult_d=None,
        ):
            out = _validate_and_normalize_output(
                cand_d,
                is_int=False,
                low_d=low_d,
                low_excl=low_excl,
                high_d=high_d,
                high_excl=high_excl,
                mult_d=None,
            )
            if out is not _BODY_GEN_FAILED:
                return out
    return _BODY_GEN_FAILED


_MAX_ARRAY_MIN_ITEMS = 5


def _json_schema_canonical_key(val: Any) -> Any:
    """Return a hashable structural key honoring JSON Schema equality (bool != int, 1 == 1.0)."""
    if isinstance(val, bool):
        return ("bool", val)
    if val is None:
        return ("null", None)
    if isinstance(val, (int, float)):
        dec = _to_finite_decimal(val)
        if dec is not None:
            return ("num", Decimal(0) if dec == 0 else dec)
        return ("num_raw", str(val))
    if isinstance(val, str):
        return ("str", val)
    if isinstance(val, list):
        return ("arr", tuple(_json_schema_canonical_key(item) for item in val))
    if isinstance(val, Mapping):
        return (
            "obj",
            tuple(sorted((str(k), _json_schema_canonical_key(v)) for k, v in val.items())),
        )
    return ("other", repr(val))


def _resolve_array_tuple_shape(
    resolved: dict[str, Any],
    root_doc: Optional[dict[str, Any]],
) -> tuple[bool, Optional[list[Any]], Any]:
    """Resolve ``(ok, prefix_schemas, extra_item_schema)`` for homogeneous or tuple array schemas."""
    dialect = _detect_numeric_dialect(resolved, root_doc)
    has_prefix = "prefixItems" in resolved
    raw_items = resolved.get("items")

    if dialect == "draft4":
        if has_prefix:
            return False, None, None
        if isinstance(raw_items, list):
            if not all(isinstance(item, (dict, bool)) for item in raw_items):
                return False, None, None
            extra = resolved.get("additionalItems", True)
            if not isinstance(extra, (dict, bool)):
                return False, None, None
            return True, list(raw_items), extra
        if raw_items is not None and not isinstance(raw_items, (dict, bool)):
            return False, None, None
        return True, None, raw_items

    if dialect == "draft2020":
        if isinstance(raw_items, list):
            return False, None, None
        if has_prefix:
            raw_prefix = resolved.get("prefixItems")
            if not isinstance(raw_prefix, list) or not all(
                isinstance(item, (dict, bool)) for item in raw_prefix
            ):
                return False, None, None
            extra = resolved.get("items", True)
            if not isinstance(extra, (dict, bool)):
                return False, None, None
            return True, list(raw_prefix), extra
        if raw_items is not None and not isinstance(raw_items, (dict, bool)):
            return False, None, None
        return True, None, raw_items

    # Auto dialect when root_doc is omitted
    if has_prefix:
        if isinstance(raw_items, list):
            return False, None, None
        raw_prefix = resolved.get("prefixItems")
        if not isinstance(raw_prefix, list) or not all(
            isinstance(item, (dict, bool)) for item in raw_prefix
        ):
            return False, None, None
        extra = resolved.get("items", True)
        if not isinstance(extra, (dict, bool)):
            return False, None, None
        return True, list(raw_prefix), extra

    if isinstance(raw_items, list):
        if not all(isinstance(item, (dict, bool)) for item in raw_items):
            return False, None, None
        extra = resolved.get("additionalItems", True)
        if not isinstance(extra, (dict, bool)):
            return False, None, None
        return True, list(raw_items), extra

    if raw_items is not None and not isinstance(raw_items, (dict, bool)):
        return False, None, None
    return True, None, raw_items


def _matches_item_schema(
    elem: Any,
    schema: Any,
    root_doc: Optional[dict[str, Any]],
    *,
    bundled: Optional[dict[str, Any]] = None,
    field_name: str = "",
    sensitive: bool = False,
    _depth: int = 0,
    _seen_refs: Optional[frozenset[str]] = None,
) -> bool:
    """Validate an existing value against an item schema with cycle/depth/privilege checks."""
    if _depth > 5:
        return False
    if schema is True or schema is None:
        if sensitive:
            return _is_safe_unconstrained_sensitive_value(elem)
        return True
    if schema is False:
        return False
    if not isinstance(schema, dict):
        return False

    ancestor_refs = set(_seen_refs or ())
    ref = schema.get("$ref")
    if isinstance(ref, str) and ref in ancestor_refs:
        return False

    resolved, active_bundled, seen_refs = _resolve_local_ref(
        schema,
        root_doc,
        bundled=bundled,
        _seen=ancestor_refs,
    )
    if not isinstance(resolved, dict) or isinstance(resolved.get("$ref"), str):
        return False
    next_seen = frozenset(seen_refs)

    if isinstance(resolved.get("allOf"), list) and resolved["allOf"]:
        if not all(
            _matches_item_schema(
                elem,
                sub,
                root_doc,
                bundled=active_bundled,
                field_name=field_name,
                sensitive=sensitive,
                _depth=_depth + 1,
                _seen_refs=next_seen,
            )
            for sub in resolved["allOf"]
        ):
            return False

    if isinstance(resolved.get("anyOf"), list) and resolved["anyOf"]:
        if not any(
            _matches_item_schema(
                elem,
                sub,
                root_doc,
                bundled=active_bundled,
                field_name=field_name,
                sensitive=sensitive,
                _depth=_depth + 1,
                _seen_refs=next_seen,
            )
            for sub in resolved["anyOf"]
        ):
            return False

    if isinstance(resolved.get("oneOf"), list) and resolved["oneOf"]:
        matches = sum(
            1
            for sub in resolved["oneOf"]
            if _matches_item_schema(
                elem,
                sub,
                root_doc,
                bundled=active_bundled,
                field_name=field_name,
                sensitive=sensitive,
                _depth=_depth + 1,
                _seen_refs=next_seen,
            )
        )
        if matches != 1:
            return False

    if isinstance(resolved.get("enum"), list):
        elem_key = _json_schema_canonical_key(elem)
        if not any(_json_schema_canonical_key(v) == elem_key for v in resolved["enum"]):
            return False

    raw_type = resolved.get("type")
    allowed_types: Optional[set[str]] = None
    if isinstance(raw_type, list):
        allowed_types = {str(t).strip().lower() for t in raw_type}
    elif raw_type is not None:
        allowed_types = {str(raw_type).strip().lower()}

    if elem is None:
        return allowed_types is None or "null" in allowed_types
    if isinstance(elem, bool):
        if allowed_types is not None and "boolean" not in allowed_types:
            return False
        if sensitive and elem is True:
            return False
        return True
    if isinstance(elem, (int, float)):
        dec = _to_finite_decimal(elem)
        if dec is None:
            return False
        is_integral = dec == dec.to_integral_value()
        if allowed_types is not None:
            if "number" in allowed_types:
                type_is_int = False
            elif "integer" in allowed_types and is_integral:
                type_is_int = True
            else:
                return False
        else:
            type_is_int = False
        check_schema = dict(resolved)
        check_schema["enum"] = [elem]
        return (
            _synthesize_number_value(
                check_schema,
                is_int=type_is_int,
                sensitive=sensitive,
                root_doc=root_doc,
            )
            is not _BODY_GEN_FAILED
        )
    if isinstance(elem, str):
        if allowed_types is not None and "string" not in allowed_types:
            return False
        check_schema = dict(resolved)
        check_schema["enum"] = [elem]
        return (
            _synthesize_string_value(
                check_schema,
                field_name=field_name,
                sensitive=sensitive,
            )
            is not _BODY_GEN_FAILED
        )
    if isinstance(elem, list):
        if allowed_types is not None and "array" not in allowed_types:
            return False
        return _is_valid_array_candidate(
            elem,
            resolved,
            root_doc,
            bundled=active_bundled,
            field_name=field_name,
            sensitive=sensitive,
            _depth=_depth + 1,
            _seen_refs=next_seen,
        )
    if isinstance(elem, Mapping):
        if allowed_types is not None and "object" not in allowed_types:
            return False
        return _is_valid_object_candidate(
            elem,
            resolved,
            root_doc,
            bundled=active_bundled,
            field_name=field_name,
            sensitive=sensitive,
            _depth=_depth,
            _seen_refs=next_seen,
        )
    return False


def _is_valid_array_candidate(
    cand: Any,
    resolved: dict[str, Any],
    root_doc: Optional[dict[str, Any]],
    *,
    bundled: Optional[dict[str, Any]] = None,
    field_name: str = "",
    sensitive: bool = False,
    _depth: int = 0,
    _seen_refs: Optional[frozenset[str]] = None,
) -> bool:
    """Validate an array candidate against minItems, maxItems, uniqueItems, items/prefixItems, and privilege safety."""
    if not isinstance(cand, list) or _depth > 5:
        return False
    if any(k in resolved for k in ("contains", "minContains", "maxContains")):
        return False

    raw_min = resolved.get("minItems")
    if raw_min is not None:
        if isinstance(raw_min, bool) or not isinstance(raw_min, int) or raw_min < 0:
            return False
        min_items = raw_min
    else:
        min_items = 0

    raw_max = resolved.get("maxItems")
    if raw_max is not None:
        if isinstance(raw_max, bool) or not isinstance(raw_max, int) or raw_max < 0:
            return False
        max_items: Optional[int] = raw_max
    else:
        max_items = None

    if max_items is not None and min_items > max_items:
        return False
    if len(cand) < min_items or (max_items is not None and len(cand) > max_items):
        return False

    raw_unique = resolved.get("uniqueItems")
    if raw_unique is not None and not isinstance(raw_unique, bool):
        return False
    if raw_unique:
        seen_keys: set[Any] = set()
        for elem in cand:
            key = _json_schema_canonical_key(elem)
            if key in seen_keys:
                return False
            seen_keys.add(key)

    shape_ok, prefix_items, extra_item_schema = _resolve_array_tuple_shape(resolved, root_doc)
    if not shape_ok:
        return False

    for idx, elem in enumerate(cand):
        if prefix_items is not None and idx < len(prefix_items):
            elem_schema = prefix_items[idx]
        else:
            elem_schema = extra_item_schema
        if not _matches_item_schema(
            elem,
            elem_schema,
            root_doc,
            bundled=bundled,
            field_name=field_name,
            sensitive=sensitive,
            _depth=_depth,
            _seen_refs=_seen_refs,
        ):
            return False
    return True


def _synthesize_distinct_candidates(
    item_schema: Any,
    count: int,
    root_doc: Optional[dict[str, Any]],
    *,
    bundled: Optional[dict[str, Any]] = None,
    field_name: str = "",
    sensitive: bool = False,
    _depth: int = 0,
    _seen_refs: Optional[frozenset[str]] = None,
    forbidden_keys: Optional[set[Any]] = None,
) -> Any:
    """Synthesize *count* structurally unique items matching *item_schema*, or return _BODY_GEN_FAILED."""
    if count <= 0:
        return []
    if _depth > 5 or item_schema is False:
        return _BODY_GEN_FAILED

    used_keys: set[Any] = set(forbidden_keys or ())
    results: list[Any] = []

    def _try_add(val: Any) -> bool:
        if val is _BODY_GEN_FAILED:
            return False
        k = _json_schema_canonical_key(val)
        if k in used_keys:
            return False
        used_keys.add(k)
        results.append(val)
        return True

    if item_schema is True or item_schema is None:
        prefix = "user_item" if sensitive else "item"
        idx = 1
        while len(results) < count and idx <= 20:
            _try_add(f"{prefix}_{idx}")
            idx += 1
        return results if len(results) == count else _BODY_GEN_FAILED

    if not isinstance(item_schema, dict):
        return _BODY_GEN_FAILED

    ancestor_refs = set(_seen_refs or ())
    ref = item_schema.get("$ref")
    if isinstance(ref, str) and ref in ancestor_refs:
        return _BODY_GEN_FAILED

    resolved, active_bundled, seen_refs = _resolve_local_ref(
        item_schema,
        root_doc,
        bundled=bundled,
        _seen=ancestor_refs,
    )
    if not isinstance(resolved, dict) or isinstance(resolved.get("$ref"), str):
        return _BODY_GEN_FAILED
    next_seen = frozenset(seen_refs)

    primary = _synthesize_schema_value(
        item_schema,
        root_doc,
        bundled=bundled,
        field_name=field_name,
        sensitive=sensitive,
        _depth=_depth,
        _seen_refs=_seen_refs,
    )
    if primary is _BODY_GEN_FAILED:
        return _BODY_GEN_FAILED
    _try_add(primary)
    if len(results) >= count:
        return results[:count]

    for combiner in ("oneOf", "anyOf"):
        variants = resolved.get(combiner)
        if isinstance(variants, list) and variants:
            for variant in variants:
                if len(results) >= count:
                    break
                if isinstance(variant, dict) and str(variant.get("type") or "").strip().lower() == "null":
                    continue
                cand = _synthesize_schema_value(
                    variant,
                    root_doc,
                    bundled=active_bundled,
                    field_name=field_name,
                    sensitive=sensitive,
                    _depth=_depth + 1,
                    _seen_refs=next_seen,
                )
                _try_add(cand)
                if len(results) < count:
                    sub_more = _synthesize_distinct_candidates(
                        variant,
                        count - len(results),
                        root_doc,
                        bundled=active_bundled,
                        field_name=field_name,
                        sensitive=sensitive,
                        _depth=_depth + 1,
                        _seen_refs=next_seen,
                        forbidden_keys=used_keys,
                    )
                    if sub_more is not _BODY_GEN_FAILED:
                        for sub_item in sub_more:
                            _try_add(sub_item)
                            if len(results) >= count:
                                break
            return results[:count] if len(results) >= count else _BODY_GEN_FAILED

    enum_vals = resolved.get("enum")
    if isinstance(enum_vals, list) and enum_vals:
        for ev in enum_vals:
            if len(results) >= count:
                break
            probe_schema = dict(resolved)
            probe_schema["enum"] = [ev]
            cand = _synthesize_schema_value(
                probe_schema,
                root_doc,
                bundled=active_bundled,
                field_name=field_name,
                sensitive=sensitive,
                _depth=_depth,
                _seen_refs=_seen_refs,
            )
            _try_add(cand)
        return results[:count] if len(results) >= count else _BODY_GEN_FAILED

    raw_type = resolved.get("type")
    if isinstance(raw_type, list):
        cands = [str(t).strip().lower() for t in raw_type if str(t).strip().lower() != "null"]
        item_type = cands[0] if cands else "null"
    else:
        item_type = str(raw_type or "").strip().lower()
    if not item_type:
        if (
            isinstance(resolved.get("properties"), dict)
            or isinstance(resolved.get("required"), list)
            or any(
                k in resolved
                for k in ("minProperties", "maxProperties", "additionalProperties", "propertyNames")
            )
        ):
            item_type = "object"
        elif isinstance(resolved.get("items"), (dict, list)) or "prefixItems" in resolved:
            item_type = "array"
        elif any(k in resolved for k in ("minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf")):
            item_type = "number"

    if item_type == "boolean":
        if not sensitive:
            _try_add(True)
            _try_add(False)
        return results[:count] if len(results) >= count else _BODY_GEN_FAILED

    if item_type in ("integer", "number"):
        is_int = item_type == "integer"
        base_d = _to_finite_decimal(primary)
        mult_d = _to_finite_decimal(resolved.get("multipleOf"))
        if is_int:
            if mult_d is not None and mult_d > 0:
                step = Decimal(Fraction(mult_d).numerator)
            else:
                step = Decimal(1)
            steps = [step * i for i in range(1, 16)] + [-step * i for i in range(1, 16)]
        else:
            if mult_d is not None and mult_d > 0:
                steps = [mult_d * i for i in range(1, 16)] + [-mult_d * i for i in range(1, 16)]
            else:
                steps = [
                    Decimal("1"), Decimal("0.5"), Decimal("0.25"), Decimal("0.1"),
                    Decimal("0.01"), Decimal("0.001"),
                    Decimal("-1"), Decimal("-0.5"), Decimal("-0.1"), Decimal("-0.01"),
                ]
        if base_d is not None:
            for delta in steps:
                if len(results) >= count:
                    break
                probe_num = _normalize_numeric_output(base_d + delta, is_int=is_int)
                if probe_num is _BODY_GEN_FAILED:
                    continue
                probe_sch = dict(resolved)
                probe_sch["enum"] = [probe_num]
                cand = _synthesize_number_value(
                    probe_sch, is_int=is_int, sensitive=sensitive, root_doc=root_doc
                )
                _try_add(cand)
        return results[:count] if len(results) >= count else _BODY_GEN_FAILED

    if item_type == "string":
        fmt = str(resolved.get("format") or "").strip().lower()
        str_probes: list[str] = []
        if fmt == "uuid":
            str_probes.extend(f"{i}{i}{i}{i}{i}{i}{i}{i}-1111-1111-1111-111111111111" for i in range(2, 9))
        elif fmt == "email":
            str_probes.extend(f"user{i}@example.com" for i in range(1, 10))
        elif fmt in ("uri", "url"):
            str_probes.extend(f"https://example.com/{i}" for i in range(1, 10))
        elif fmt == "date":
            str_probes.extend(f"2026-01-0{i}" for i in range(2, 10))
        elif fmt in ("date-time", "datetime"):
            str_probes.extend(f"2026-01-0{i}T00:00:00Z" for i in range(2, 10))
        elif fmt == "byte":
            str_probes.extend(["dGVzdDE=", "dGVzdDI=", "dGVzdDM=", "dGVzdDQ=", "dGVzdDU="])
        elif isinstance(primary, str):
            base_str = primary
            for i in range(1, 10):
                str_probes.append(f"{base_str}_{i}")
                str_probes.append(f"item_{i}")
            if base_str:
                for idx in range(len(base_str)):
                    ch = base_str[idx]
                    alts = ("1", "2", "3", "4") if ch.isdigit() else (("B", "C", "D", "E") if ch.isupper() else ("b", "c", "d", "e"))
                    for alt in alts:
                        str_probes.append(base_str[:idx] + alt + base_str[idx + 1:])
                        if len(str_probes) >= 32:
                            break
                    if len(str_probes) >= 32:
                        break
        for sp in str_probes:
            if len(results) >= count:
                break
            probe_sch = dict(resolved)
            probe_sch["enum"] = [sp]
            cand = _synthesize_string_value(probe_sch, field_name=field_name, sensitive=sensitive)
            _try_add(cand)
        return results[:count] if len(results) >= count else _BODY_GEN_FAILED

    if item_type == "object" and isinstance(primary, dict):
        obj_props, _ = _collect_object_schema_shape(
            resolved, root_doc, bundled=active_bundled, _depth=_depth, _seen_refs=_seen_refs
        )
        if obj_props:
            for prop_k in sorted(primary.keys()):
                if prop_k not in obj_props or _is_sensitive_privilege_field(prop_k):
                    continue
                prop_alts = _synthesize_distinct_candidates(
                    obj_props[prop_k],
                    count,
                    root_doc,
                    bundled=active_bundled,
                    field_name=prop_k,
                    sensitive=sensitive,
                    _depth=_depth + 1,
                    _seen_refs=next_seen,
                )
                if prop_alts is not _BODY_GEN_FAILED and len(prop_alts) >= count:
                    for alt_v in prop_alts:
                        cloned = copy.deepcopy(primary)
                        cloned[prop_k] = copy.deepcopy(alt_v)
                        _try_add(cloned)
                        if len(results) >= count:
                            return results[:count]
        return results[:count] if len(results) >= count else _BODY_GEN_FAILED

    if item_type == "array" and isinstance(primary, list):
        raw_inner_min = resolved.get("minItems")
        inner_min = raw_inner_min if isinstance(raw_inner_min, int) and not isinstance(raw_inner_min, bool) and raw_inner_min >= 0 else 0
        raw_inner_max = resolved.get("maxItems")
        inner_max = raw_inner_max if isinstance(raw_inner_max, int) and not isinstance(raw_inner_max, bool) and raw_inner_max >= 0 else _MAX_ARRAY_MIN_ITEMS
        for target_len in range(inner_min + 1, min(_MAX_ARRAY_MIN_ITEMS, inner_max) + 1):
            if len(results) >= count:
                break
            varied_sch = dict(resolved)
            varied_sch["minItems"] = target_len
            cand = _synthesize_array_value(
                varied_sch,
                root_doc,
                bundled=active_bundled,
                field_name=field_name,
                sensitive=sensitive,
                _depth=_depth,
                _seen_refs=_seen_refs,
            )
            _try_add(cand)
        return results[:count] if len(results) >= count else _BODY_GEN_FAILED

    return _BODY_GEN_FAILED


def _synthesize_array_value(
    resolved: dict[str, Any],
    root_doc: Optional[dict[str, Any]],
    *,
    bundled: Optional[dict[str, Any]] = None,
    field_name: str = "",
    sensitive: bool = False,
    _depth: int = 0,
    _seen_refs: Optional[frozenset[str]] = None,
) -> Any:
    """Synthesize a bounded, schema-valid array satisfying minItems, maxItems, uniqueItems, and tuple/item schemas."""
    if any(k in resolved for k in ("contains", "minContains", "maxContains")):
        return _BODY_GEN_FAILED

    raw_min = resolved.get("minItems")
    if raw_min is not None:
        if isinstance(raw_min, bool) or not isinstance(raw_min, int) or raw_min < 0:
            return _BODY_GEN_FAILED
        min_items = raw_min
    else:
        min_items = 0

    raw_max = resolved.get("maxItems")
    if raw_max is not None:
        if isinstance(raw_max, bool) or not isinstance(raw_max, int) or raw_max < 0:
            return _BODY_GEN_FAILED
        max_items: Optional[int] = raw_max
    else:
        max_items = None

    if max_items is not None and min_items > max_items:
        return _BODY_GEN_FAILED
    if min_items > _MAX_ARRAY_MIN_ITEMS:
        return _BODY_GEN_FAILED

    raw_unique = resolved.get("uniqueItems")
    if raw_unique is not None and not isinstance(raw_unique, bool):
        return _BODY_GEN_FAILED
    unique_items = bool(raw_unique)

    shape_ok, prefix_items, extra_item_schema = _resolve_array_tuple_shape(resolved, root_doc)
    if not shape_ok:
        return _BODY_GEN_FAILED

    enum_vals = resolved.get("enum")
    if isinstance(enum_vals, list) and enum_vals:
        for cand in enum_vals:
            if _is_valid_array_candidate(
                cand,
                resolved,
                root_doc,
                bundled=bundled,
                field_name=field_name,
                sensitive=sensitive,
                _depth=_depth,
                _seen_refs=_seen_refs,
            ):
                return copy.deepcopy(cand)
        return _BODY_GEN_FAILED

    if not sensitive:
        for cand_key in ("default", "example"):
            cand = resolved.get(cand_key)
            if _is_valid_array_candidate(
                cand,
                resolved,
                root_doc,
                bundled=bundled,
                field_name=field_name,
                sensitive=False,
                _depth=_depth,
                _seen_refs=_seen_refs,
            ):
                return copy.deepcopy(cand)

    if min_items == 0:
        return []

    if prefix_items is not None:
        if extra_item_schema is False and min_items > len(prefix_items):
            return _BODY_GEN_FAILED
        out: list[Any] = []
        used_keys: set[Any] = set()
        for idx in range(min_items):
            elem_schema = prefix_items[idx] if idx < len(prefix_items) else extra_item_schema
            if elem_schema is False:
                return _BODY_GEN_FAILED
            if unique_items:
                distinct = _synthesize_distinct_candidates(
                    elem_schema,
                    1,
                    root_doc,
                    bundled=bundled,
                    field_name=field_name,
                    sensitive=sensitive,
                    _depth=_depth + 1,
                    _seen_refs=_seen_refs,
                    forbidden_keys=used_keys,
                )
                if distinct is _BODY_GEN_FAILED or not distinct:
                    return _BODY_GEN_FAILED
                elem_val = distinct[0]
                used_keys.add(_json_schema_canonical_key(elem_val))
            else:
                if elem_schema is True or elem_schema is None:
                    elem_val = "user" if sensitive else "sample_text"
                else:
                    elem_val = _synthesize_schema_value(
                        elem_schema,
                        root_doc,
                        bundled=bundled,
                        field_name=field_name,
                        _depth=_depth + 1,
                        _seen_refs=_seen_refs,
                    )
                if elem_val is _BODY_GEN_FAILED:
                    return _BODY_GEN_FAILED
            out.append(elem_val)
        return out

    if extra_item_schema is False:
        return _BODY_GEN_FAILED

    if unique_items and min_items >= 2:
        return _synthesize_distinct_candidates(
            extra_item_schema,
            min_items,
            root_doc,
            bundled=bundled,
            field_name=field_name,
            sensitive=sensitive,
            _depth=_depth + 1,
            _seen_refs=_seen_refs,
        )

    if extra_item_schema is True or extra_item_schema is None:
        item_val = "user" if sensitive else "sample_text"
    else:
        item_val = _synthesize_schema_value(
            extra_item_schema,
            root_doc,
            bundled=bundled,
            field_name=field_name,
            _depth=_depth + 1,
            _seen_refs=_seen_refs,
        )
        if item_val is _BODY_GEN_FAILED:
            return _BODY_GEN_FAILED
    return [copy.deepcopy(item_val) for _ in range(min_items)]


def _synthesize_schema_value(
    schema: Any,
    root_doc: Optional[dict[str, Any]],
    *,
    bundled: Optional[dict[str, Any]] = None,
    field_name: str = "",
    sensitive: bool = False,
    _depth: int = 0,
    _seen_refs: Optional[frozenset[str]] = None,
) -> Any:
    """Synthesize a schema-valid JSON value with cycle/depth guards and privilege safety."""
    if not isinstance(schema, dict) or _depth > 5:
        return _BODY_GEN_FAILED

    ancestor_refs = set(_seen_refs or ())
    ref = schema.get("$ref")
    if isinstance(ref, str) and ref in ancestor_refs:
        return _BODY_GEN_FAILED

    resolved, active_bundled, seen_refs = _resolve_local_ref(
        schema,
        root_doc,
        bundled=bundled,
        _seen=ancestor_refs,
    )
    if not isinstance(resolved, dict) or isinstance(resolved.get("$ref"), str):
        return _BODY_GEN_FAILED

    sensitive = sensitive or _is_sensitive_privilege_field(field_name)
    next_seen = frozenset(seen_refs)

    # Handle oneOf / anyOf deterministically by picking the first viable non-null branch
    for combiner in ("oneOf", "anyOf"):
        variants = resolved.get(combiner)
        if isinstance(variants, list) and variants:
            non_null_variants = [
                v for v in variants
                if not (isinstance(v, dict) and str(v.get("type") or "").strip().lower() == "null")
            ]
            for variant in non_null_variants or variants:
                cand = _synthesize_schema_value(
                    variant,
                    root_doc,
                    bundled=active_bundled,
                    field_name=field_name,
                    sensitive=sensitive,
                    _depth=_depth + 1,
                    _seen_refs=next_seen,
                )
                if cand is not _BODY_GEN_FAILED:
                    return cand
            return _BODY_GEN_FAILED

    # Handle allOf composition (object merge or single scalar variant)
    if isinstance(resolved.get("allOf"), list) and resolved["allOf"]:
        obj_props, _ = _collect_object_schema_shape(
            resolved,
            root_doc,
            bundled=active_bundled,
            _depth=_depth,
            _seen_refs=next_seen,
        )
        if obj_props is not None:
            return _synthesize_object_value(
                resolved,
                root_doc,
                bundled=active_bundled,
                field_name=field_name,
                sensitive=sensitive,
                _depth=_depth,
                _seen_refs=next_seen,
            )
        if len(resolved["allOf"]) == 1:
            return _synthesize_schema_value(
                resolved["allOf"][0],
                root_doc,
                bundled=active_bundled,
                field_name=field_name,
                sensitive=sensitive,
                _depth=_depth + 1,
                _seen_refs=next_seen,
            )
        return _BODY_GEN_FAILED

    raw_type = resolved.get("type")
    if isinstance(raw_type, list):
        candidates = [str(t).strip().lower() for t in raw_type if str(t).strip().lower() != "null"]
        schema_type = candidates[0] if candidates else "null"
    else:
        schema_type = str(raw_type or "").strip().lower()

    if not schema_type:
        if (
            isinstance(resolved.get("properties"), dict)
            or isinstance(resolved.get("required"), list)
            or any(
                k in resolved
                for k in ("minProperties", "maxProperties", "additionalProperties", "propertyNames")
            )
        ):
            schema_type = "object"
        elif (
            isinstance(resolved.get("items"), (dict, list))
            or "prefixItems" in resolved
            or any(k in resolved for k in ("minItems", "maxItems", "uniqueItems"))
        ):
            schema_type = "array"
        elif isinstance(resolved.get("enum"), list) and resolved["enum"]:
            enum_items = resolved["enum"]
            has_num_kw = any(
                k in resolved
                for k in ("minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf")
            )
            has_str_kw = any(
                k in resolved for k in ("minLength", "maxLength", "pattern", "format")
            )
            has_arr_kw = any(
                k in resolved for k in ("minItems", "maxItems", "uniqueItems", "items", "prefixItems")
            )
            kind_tags: set[str] = set()
            for item in enum_items:
                if isinstance(item, bool):
                    kind_tags.add("boolean")
                elif isinstance(item, int):
                    kind_tags.add("integer")
                elif isinstance(item, float):
                    kind_tags.add("number")
                elif isinstance(item, str):
                    kind_tags.add("string")
                elif item is None:
                    kind_tags.add("null")
                elif isinstance(item, list):
                    kind_tags.add("array")
                elif isinstance(item, dict):
                    kind_tags.add("object")

            if has_arr_kw or kind_tags == {"array"}:
                if "array" not in kind_tags:
                    return _BODY_GEN_FAILED
                return _synthesize_array_value(
                    resolved,
                    root_doc,
                    bundled=active_bundled,
                    field_name=field_name,
                    sensitive=sensitive,
                    _depth=_depth,
                    _seen_refs=next_seen,
                )
            if has_num_kw or kind_tags <= {"integer", "number"}:
                if not (kind_tags & {"integer", "number"}):
                    return _BODY_GEN_FAILED
                is_int_enum = (kind_tags & {"integer", "number"}) == {"integer"}
                return _synthesize_number_value(
                    resolved,
                    is_int=is_int_enum,
                    sensitive=sensitive,
                    root_doc=root_doc,
                )
            if has_str_kw or kind_tags == {"string"}:
                if "string" not in kind_tags:
                    return _BODY_GEN_FAILED
                return _synthesize_string_value(resolved, field_name=field_name, sensitive=sensitive)
            if kind_tags == {"object"}:
                return _synthesize_object_value(
                    resolved,
                    root_doc,
                    bundled=active_bundled,
                    field_name=field_name,
                    sensitive=sensitive,
                    _depth=_depth,
                    _seen_refs=next_seen,
                )
            if kind_tags == {"boolean"}:
                schema_type = "boolean"
            elif kind_tags == {"null"}:
                schema_type = "null"
            elif "string" in kind_tags:
                res = _synthesize_string_value(resolved, field_name=field_name, sensitive=sensitive)
                if res is not _BODY_GEN_FAILED:
                    return res
                return _BODY_GEN_FAILED
            elif "object" in kind_tags:
                res = _synthesize_object_value(
                    resolved,
                    root_doc,
                    bundled=active_bundled,
                    field_name=field_name,
                    sensitive=sensitive,
                    _depth=_depth,
                    _seen_refs=next_seen,
                )
                if res is not _BODY_GEN_FAILED:
                    return res
                return _BODY_GEN_FAILED
            elif "boolean" in kind_tags:
                schema_type = "boolean"
            else:
                return _BODY_GEN_FAILED
        elif any(
            k in resolved
            for k in ("minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf")
        ):
            schema_type = "number"
        else:
            return _BODY_GEN_FAILED

    if schema_type == "object":
        return _synthesize_object_value(
            resolved,
            root_doc,
            bundled=active_bundled,
            field_name=field_name,
            sensitive=sensitive,
            _depth=_depth,
            _seen_refs=next_seen,
        )

    if schema_type == "array":
        return _synthesize_array_value(
            resolved,
            root_doc,
            bundled=active_bundled,
            field_name=field_name,
            sensitive=sensitive,
            _depth=_depth,
            _seen_refs=next_seen,
        )

    if schema_type == "boolean":
        enum_vals = resolved.get("enum")
        if isinstance(enum_vals, list) and enum_vals:
            bool_enums = [v for v in enum_vals if isinstance(v, bool)]
            if not bool_enums:
                return _BODY_GEN_FAILED
            if sensitive:
                if False in bool_enums:
                    return False
                return _BODY_GEN_FAILED
            return bool_enums[0]
        if sensitive:
            return False
        for cand_key in ("default", "example"):
            cand = resolved.get(cand_key)
            if isinstance(cand, bool):
                return cand
        return False

    if schema_type in ("integer", "number"):
        return _synthesize_number_value(
            resolved,
            is_int=(schema_type == "integer"),
            sensitive=sensitive,
            root_doc=root_doc,
        )

    if schema_type == "string":
        return _synthesize_string_value(resolved, field_name=field_name, sensitive=sensitive)

    if schema_type == "null":
        return None

    return _BODY_GEN_FAILED


_MAX_OBJECT_MIN_PROPERTIES = 8


def _is_safe_unconstrained_sensitive_value(val: Any) -> bool:
    """Return False if an unconstrained schema=True/None value contains privileged signals."""
    if isinstance(val, str):
        return not _is_privileged_string_value(val)
    if isinstance(val, bool):
        return val is False
    if isinstance(val, (int, float)):
        return val == 0
    if isinstance(val, list):
        return all(_is_safe_unconstrained_sensitive_value(item) for item in val)
    if isinstance(val, Mapping):
        for k, v in val.items():
            if not _is_safe_unconstrained_sensitive_value(v):
                return False
        return True
    return True


def _extract_object_bounds(schema: dict[str, Any]) -> tuple[bool, int, Optional[int]]:
    """Validate and extract `(ok, min_properties, max_properties)` for an object schema."""
    raw_min = schema.get("minProperties")
    if "minProperties" in schema:
        if isinstance(raw_min, bool) or not isinstance(raw_min, int) or raw_min < 0:
            return False, 0, None
        min_props = raw_min
    else:
        min_props = 0

    raw_max = schema.get("maxProperties")
    if "maxProperties" in schema:
        if isinstance(raw_max, bool) or not isinstance(raw_max, int) or raw_max < 0:
            return False, 0, None
        max_props: Optional[int] = raw_max
    else:
        max_props = None

    if max_props is not None and min_props > max_props:
        return False, 0, None
    return True, min_props, max_props


def _is_valid_property_name(
    name: str,
    prop_names_schema: Any,
    root_doc: Optional[dict[str, Any]],
    *,
    bundled: Optional[dict[str, Any]] = None,
    _seen_refs: Optional[frozenset[str]] = None,
) -> bool:
    """Validate an object property name against a JSON Schema `propertyNames` constraint."""
    if prop_names_schema is None or prop_names_schema is True:
        return True
    if prop_names_schema is False or not isinstance(prop_names_schema, dict):
        return False

    resolved_pn, active_pn_bundled, pn_seen = _resolve_local_ref(
        prop_names_schema,
        root_doc,
        bundled=bundled,
        _seen=set(_seen_refs or ()),
    )
    if not isinstance(resolved_pn, dict) or isinstance(resolved_pn.get("$ref"), str):
        return False

    if "const" in resolved_pn and resolved_pn["const"] != name:
        return False

    return _matches_item_schema(
        name,
        prop_names_schema,
        root_doc,
        bundled=active_pn_bundled,
        field_name="",
        sensitive=False,
        _depth=0,
        _seen_refs=frozenset(pn_seen) if pn_seen else _seen_refs,
    )


def _synthesize_safe_property_names(
    prop_names_schema: Any,
    existing_keys: set[str],
    count_needed: int,
    root_doc: Optional[dict[str, Any]],
    *,
    bundled: Optional[dict[str, Any]] = None,
    _depth: int = 0,
    _seen_refs: Optional[frozenset[str]] = None,
) -> Any:
    """Generate *count_needed* distinct, non-sensitive keys matching `propertyNames`, or `_BODY_GEN_FAILED`."""
    if count_needed <= 0:
        return []
    if prop_names_schema is False:
        return _BODY_GEN_FAILED
    if prop_names_schema is not None and not isinstance(prop_names_schema, (bool, dict)):
        return _BODY_GEN_FAILED

    chosen: list[str] = []
    used = set(existing_keys)

    def _try_add(cand: Any) -> bool:
        if not isinstance(cand, str) or cand in used or _is_sensitive_privilege_field(cand):
            return False
        if not _is_valid_property_name(
            cand,
            prop_names_schema,
            root_doc,
            bundled=bundled,
            _seen_refs=_seen_refs,
        ):
            return False
        used.add(cand)
        chosen.append(cand)
        return True

    for prefix in ("prop", "extra", "field", "key"):
        for idx in range(1, count_needed + len(existing_keys) + 12):
            _try_add(f"{prefix}_{idx}")
            if len(chosen) >= count_needed:
                return chosen

    if isinstance(prop_names_schema, dict):
        resolved_pn, active_pn_bundled, pn_seen = _resolve_local_ref(
            prop_names_schema,
            root_doc,
            bundled=bundled,
            _seen=set(_seen_refs or ()),
        )
        if not isinstance(resolved_pn, dict) or isinstance(resolved_pn.get("$ref"), str):
            return _BODY_GEN_FAILED
        next_pn_seen = frozenset(pn_seen)

        enum_vals = resolved_pn.get("enum")
        if isinstance(enum_vals, list):
            for ev in enum_vals:
                _try_add(ev)
                if len(chosen) >= count_needed:
                    return chosen

        str_sch = dict(resolved_pn)
        if "type" not in str_sch:
            str_sch["type"] = "string"

        single = _synthesize_string_value(str_sch, field_name="", sensitive=False)
        _try_add(single)
        if len(chosen) >= count_needed:
            return chosen

        need = count_needed - len(chosen)
        forbidden = {_json_schema_canonical_key(k) for k in used}
        for req_count in (need + 4, need + 2, need):
            distinct = _synthesize_distinct_candidates(
                str_sch,
                req_count,
                root_doc,
                bundled=active_pn_bundled,
                field_name="",
                sensitive=False,
                _depth=_depth + 1,
                _seen_refs=next_pn_seen,
                forbidden_keys=forbidden,
            )
            if distinct is not _BODY_GEN_FAILED and isinstance(distinct, list):
                for item in distinct:
                    _try_add(item)
                    if len(chosen) >= count_needed:
                        return chosen
                break

    return chosen if len(chosen) >= count_needed else _BODY_GEN_FAILED


def _fill_object_to_min_properties(
    obj: dict[str, Any],
    props: dict[str, Any],
    min_properties: int,
    max_properties: Optional[int],
    root_doc: Optional[dict[str, Any]],
    *,
    bundled: Optional[dict[str, Any]] = None,
    additional_properties: Any = True,
    prop_names_schema: Any = None,
    sensitive: bool = False,
    _depth: int = 0,
    _seen_refs: Optional[frozenset[str]] = None,
    target_cap: Optional[int] = None,
) -> bool:
    """Populate safe optional/additional properties into *obj* to satisfy `minProperties`."""
    if max_properties is not None and len(obj) > max_properties:
        return False

    cap = target_cap if target_cap is not None else min_properties
    if max_properties is not None:
        cap = min(cap, max_properties)

    for prop_name, prop_schema in props.items():
        if prop_name in obj or len(obj) >= cap:
            continue
        if _is_sensitive_privilege_field(prop_name) or prop_schema is False:
            continue
        if not _is_valid_property_name(
            prop_name,
            prop_names_schema,
            root_doc,
            bundled=bundled,
            _seen_refs=_seen_refs,
        ):
            continue
        if prop_schema is True:
            val: Any = "sample_text"
        else:
            val = _synthesize_schema_value(
                prop_schema,
                root_doc,
                bundled=bundled,
                field_name=prop_name,
                sensitive=sensitive,
                _depth=_depth + 1,
                _seen_refs=_seen_refs,
            )
        if val is not _BODY_GEN_FAILED:
            obj[prop_name] = val

    if len(obj) >= min_properties:
        return True

    if additional_properties is False:
        return False

    needed = min_properties - len(obj)
    if max_properties is not None and len(obj) + needed > max_properties:
        return False

    if additional_properties is True:
        add_template: Any = "sample_text"
    elif isinstance(additional_properties, dict):
        add_template = _synthesize_schema_value(
            additional_properties,
            root_doc,
            bundled=bundled,
            field_name="",
            sensitive=sensitive,
            _depth=_depth + 1,
            _seen_refs=_seen_refs,
        )
        if add_template is _BODY_GEN_FAILED:
            return False
    else:
        return False

    gen_keys = _synthesize_safe_property_names(
        prop_names_schema,
        set(obj.keys()),
        needed,
        root_doc,
        bundled=bundled,
        _depth=_depth,
        _seen_refs=_seen_refs,
    )
    if gen_keys is _BODY_GEN_FAILED:
        return False

    for gen_k in gen_keys:
        obj[gen_k] = copy.deepcopy(add_template)

    return len(obj) >= min_properties and (max_properties is None or len(obj) <= max_properties)


def _is_valid_object_candidate(
    cand: Any,
    resolved: dict[str, Any],
    root_doc: Optional[dict[str, Any]],
    *,
    bundled: Optional[dict[str, Any]] = None,
    field_name: str = "",
    sensitive: bool = False,
    _depth: int = 0,
    _seen_refs: Optional[frozenset[str]] = None,
) -> bool:
    """Validate an object candidate against bounds, required, additionalProperties, propertyNames, and privilege safety."""
    if not isinstance(cand, Mapping) or _depth > 5:
        return False

    bounds_ok, min_props, max_props = _extract_object_bounds(resolved)
    if not bounds_ok:
        return False
    if len(cand) < min_props or (max_props is not None and len(cand) > max_props):
        return False

    if "additionalProperties" in resolved:
        add_props = resolved["additionalProperties"]
        if not isinstance(add_props, (bool, dict)):
            return False
    else:
        add_props = True

    if "propertyNames" in resolved:
        prop_names_schema = resolved["propertyNames"]
        if not isinstance(prop_names_schema, (bool, dict)):
            return False
    else:
        prop_names_schema = None

    obj_props, req_keys = _collect_object_schema_shape(
        resolved,
        root_doc,
        bundled=bundled,
        _depth=_depth,
        _seen_refs=_seen_refs,
    )
    if obj_props is None:
        return False

    if not all(isinstance(k, str) for k in cand.keys()):
        return False
    cand_keys = set(cand.keys())
    if not req_keys.issubset(cand_keys):
        return False

    if prop_names_schema is not None:
        for k_str in cand_keys:
            if not _is_valid_property_name(
                k_str,
                prop_names_schema,
                root_doc,
                bundled=bundled,
                _seen_refs=_seen_refs,
            ):
                return False

    for k_str, raw_v in cand.items():
        k_sens = sensitive or _is_sensitive_privilege_field(k_str)
        if k_str in obj_props:
            prop_sch = obj_props[k_str]
            if not _matches_item_schema(
                raw_v,
                prop_sch,
                root_doc,
                bundled=bundled,
                field_name=k_str,
                sensitive=k_sens,
                _depth=_depth + 1,
                _seen_refs=_seen_refs,
            ):
                return False
        else:
            if add_props is False:
                return False
            if not _matches_item_schema(
                raw_v,
                add_props,
                root_doc,
                bundled=bundled,
                field_name=k_str,
                sensitive=k_sens,
                _depth=_depth + 1,
                _seen_refs=_seen_refs,
            ):
                return False

    return True


def _synthesize_object_value(
    resolved: dict[str, Any],
    root_doc: Optional[dict[str, Any]],
    *,
    bundled: Optional[dict[str, Any]] = None,
    field_name: str = "",
    sensitive: bool = False,
    _depth: int = 0,
    _seen_refs: Optional[frozenset[str]] = None,
) -> Any:
    """Synthesize a schema-valid, privilege-safe object satisfying object-level constraints."""
    bounds_ok, min_props, max_props = _extract_object_bounds(resolved)
    if not bounds_ok or min_props > _MAX_OBJECT_MIN_PROPERTIES:
        return _BODY_GEN_FAILED

    if "additionalProperties" in resolved:
        add_props = resolved["additionalProperties"]
        if not isinstance(add_props, (bool, dict)):
            return _BODY_GEN_FAILED
    else:
        add_props = True

    if "propertyNames" in resolved:
        prop_names_schema = resolved["propertyNames"]
        if not isinstance(prop_names_schema, (bool, dict)):
            return _BODY_GEN_FAILED
    else:
        prop_names_schema = None

    obj_props, req_keys = _collect_object_schema_shape(
        resolved,
        root_doc,
        bundled=bundled,
        _depth=_depth,
        _seen_refs=_seen_refs,
    )
    if obj_props is None:
        return _BODY_GEN_FAILED
    if max_props is not None and len(req_keys) > max_props:
        return _BODY_GEN_FAILED

    if "enum" in resolved:
        enum_vals = resolved["enum"]
        if not isinstance(enum_vals, list) or not enum_vals:
            return _BODY_GEN_FAILED
        for cand in enum_vals:
            if _matches_item_schema(
                cand,
                resolved,
                root_doc,
                bundled=bundled,
                field_name=field_name,
                sensitive=sensitive,
                _depth=_depth,
                _seen_refs=_seen_refs,
            ):
                return copy.deepcopy(cand)
        return _BODY_GEN_FAILED

    for cand_key in ("default", "example"):
        cand = resolved.get(cand_key)
        if cand is not None and _matches_item_schema(
            cand,
            resolved,
            root_doc,
            bundled=bundled,
            field_name=field_name,
            sensitive=sensitive,
            _depth=_depth,
            _seen_refs=_seen_refs,
        ):
            return copy.deepcopy(cand)

    return _synthesize_object_from_shape(
        obj_props,
        req_keys,
        root_doc,
        bundled=bundled,
        sensitive=sensitive,
        _depth=_depth,
        _seen_refs=_seen_refs,
        additional_properties=add_props,
        min_properties=min_props,
        max_properties=max_props,
        property_names=prop_names_schema,
    )


def _synthesize_object_from_shape(
    props: dict[str, Any],
    required_keys: set[str],
    root_doc: Optional[dict[str, Any]],
    *,
    bundled: Optional[dict[str, Any]] = None,
    sensitive: bool = False,
    _depth: int = 0,
    _seen_refs: Optional[frozenset[str]] = None,
    additional_properties: Any = True,
    min_properties: int = 0,
    max_properties: Optional[int] = None,
    property_names: Any = None,
) -> Any:
    if max_properties is not None and len(required_keys) > max_properties:
        return _BODY_GEN_FAILED
    if max_properties is not None and min_properties > max_properties:
        return _BODY_GEN_FAILED
    if min_properties > _MAX_OBJECT_MIN_PROPERTIES:
        return _BODY_GEN_FAILED

    obj: dict[str, Any] = {}

    for req_key in sorted(required_keys):
        if not _is_valid_property_name(
            req_key,
            property_names,
            root_doc,
            bundled=bundled,
            _seen_refs=_seen_refs,
        ):
            return _BODY_GEN_FAILED

        req_sens = sensitive or _is_sensitive_privilege_field(req_key)
        if req_key in props:
            prop_sch = props[req_key]
            if prop_sch is False:
                return _BODY_GEN_FAILED
            if prop_sch is True:
                val: Any = "sample_text"
            else:
                val = _synthesize_schema_value(
                    prop_sch,
                    root_doc,
                    bundled=bundled,
                    field_name=req_key,
                    sensitive=req_sens,
                    _depth=_depth + 1,
                    _seen_refs=_seen_refs,
                )
            if val is _BODY_GEN_FAILED:
                return _BODY_GEN_FAILED
            obj[req_key] = val
        else:
            if additional_properties is False or _is_sensitive_privilege_field(req_key):
                return _BODY_GEN_FAILED
            if additional_properties is True:
                obj[req_key] = "sample_text"
            elif isinstance(additional_properties, dict):
                val = _synthesize_schema_value(
                    additional_properties,
                    root_doc,
                    bundled=bundled,
                    field_name=req_key,
                    sensitive=req_sens,
                    _depth=_depth + 1,
                    _seen_refs=_seen_refs,
                )
                if val is _BODY_GEN_FAILED:
                    return _BODY_GEN_FAILED
                obj[req_key] = val
            else:
                return _BODY_GEN_FAILED

    optional_budget = 4
    target_cap = max(len(required_keys) + optional_budget, min_properties)
    if max_properties is not None:
        target_cap = min(target_cap, max_properties)

    if not _fill_object_to_min_properties(
        obj,
        props,
        min_properties,
        max_properties,
        root_doc,
        bundled=bundled,
        additional_properties=additional_properties,
        prop_names_schema=property_names,
        sensitive=sensitive,
        _depth=_depth,
        _seen_refs=_seen_refs,
        target_cap=target_cap,
    ):
        return _BODY_GEN_FAILED

    return obj


def _is_explicit_non_object_schema(
    schema: Any,
    root_doc: Optional[dict[str, Any]],
    *,
    bundled: Optional[dict[str, Any]] = None,
) -> bool:
    """Return True only when *schema* resolves cleanly to a non-container JSON scalar/null type."""
    if not isinstance(schema, dict):
        return False
    resolved, _, _ = _resolve_local_ref(schema, root_doc, bundled=bundled)
    if not isinstance(resolved, dict) or isinstance(resolved.get("$ref"), str):
        return False
    if isinstance(resolved.get("properties"), dict):
        return False
    if "items" in resolved or "prefixItems" in resolved:
        return False
    raw_type = resolved.get("type")
    if isinstance(raw_type, list):
        types_lower = {str(t).strip().lower() for t in raw_type}
        return bool(types_lower) and "object" not in types_lower and "array" not in types_lower
    t_str = str(raw_type or "").strip().lower()
    return t_str in ("string", "integer", "number", "boolean", "null")


def _build_safe_json_body_sample(
    schema: dict[str, Any],
    root_doc: Optional[dict[str, Any]],
    *,
    bundled: Optional[dict[str, Any]] = None,
) -> Optional[Union[dict[str, Any], list[Any]]]:
    """Synthesize a safe, schema-valid JSON object or array body or return None on failure."""
    val = _synthesize_schema_value(schema, root_doc, bundled=bundled, field_name="", _depth=0)
    if val is _BODY_GEN_FAILED or not isinstance(val, (dict, list)):
        return None
    sanitized = _sanitize_strategy_body(val, schema, root_doc, bundled=bundled)
    if not isinstance(sanitized, (dict, list)):
        return None
    return sanitized


def _resolve_sanitize_object_shape(
    schema: Any,
    root_doc: Optional[dict[str, Any]],
    *,
    bundled: Optional[dict[str, Any]] = None,
    _seen_refs: Optional[frozenset[str]] = None,
    body_keys: Optional[set[str]] = None,
) -> tuple[dict[str, dict[str, Any]], set[str], Optional[dict[str, Any]], frozenset[str], bool]:
    """Resolve object properties and required keys for sanitization.

    Returns ``(obj_props, req_keys, active_bundled, next_seen, is_ambiguous)``.
    For ``oneOf``/``anyOf`` with multiple non-null object variants, only selects a branch
    when exactly one variant satisfies ``v_req <= body_keys <= v_props.keys()``;
    otherwise returns ``is_ambiguous=True`` with conservative empty ``obj_props`` and the
    union of required keys from candidate variants so required sensitive fields fail closed.
    """
    if not isinstance(schema, dict):
        return {}, set(), bundled, _seen_refs or frozenset(), False

    ancestor_refs = set(_seen_refs or ())
    ref = schema.get("$ref")
    if isinstance(ref, str) and ref in ancestor_refs:
        return {}, set(), bundled, frozenset(ancestor_refs), False

    resolved, active_bundled, seen_refs = _resolve_local_ref(
        schema,
        root_doc,
        bundled=bundled,
        _seen=ancestor_refs,
    )
    next_seen = frozenset(seen_refs)
    if not isinstance(resolved, dict) or isinstance(resolved.get("$ref"), str):
        return {}, set(), active_bundled, next_seen, False

    collected_props, collected_req = _collect_object_schema_shape(
        resolved,
        root_doc,
        bundled=active_bundled,
        _seen_refs=_seen_refs,
    )
    if collected_props is not None:
        return collected_props, collected_req, active_bundled, next_seen, False

    variant_shapes: list[tuple[dict[str, dict[str, Any]], set[str]]] = []
    for combiner in ("oneOf", "anyOf"):
        variants = resolved.get(combiner)
        if not isinstance(variants, list):
            continue
        for variant in variants:
            if isinstance(variant, dict) and str(variant.get("type") or "").strip().lower() == "null":
                continue
            v_props, v_req = _collect_object_schema_shape(
                variant,
                root_doc,
                bundled=active_bundled,
                _seen_refs=next_seen,
            )
            if v_props is not None:
                variant_shapes.append((v_props, v_req))

    if len(variant_shapes) == 1:
        v_props, v_req = variant_shapes[0]
        return v_props, v_req, active_bundled, next_seen, False

    if len(variant_shapes) > 1:
        compatible: list[tuple[dict[str, dict[str, Any]], set[str]]] = []
        if body_keys is not None:
            for v_props, v_req in variant_shapes:
                if v_req.issubset(body_keys) and body_keys.issubset(set(v_props.keys())):
                    compatible.append((v_props, v_req))
        if len(compatible) == 1:
            v_props, v_req = compatible[0]
            return v_props, v_req, active_bundled, next_seen, False

        req_source = compatible if compatible else variant_shapes
        ambiguous_req: set[str] = set()
        for _, v_req in req_source:
            ambiguous_req.update(v_req)
        return {}, ambiguous_req, active_bundled, next_seen, True

    return {}, set(), active_bundled, next_seen, False


def _sanitize_strategy_body(
    body: Any,
    schema: Optional[dict[str, Any]],
    root_doc: Optional[dict[str, Any]],
    *,
    bundled: Optional[dict[str, Any]] = None,
    sensitive: bool = False,
    _depth: int = 0,
    _seen_refs: Optional[frozenset[str]] = None,
    max_depth: int = 12,
) -> Any:
    """Recursively sanitize sensitive privilege fields across dicts and lists without mutating *body*.

    Returns ``None`` (fail closed) if a required or unverifiable sensitive field has no safe
    value or nesting exceeds ``max_depth``.
    """
    if isinstance(body, Mapping):
        if _depth > max_depth:
            return None

        obj_props, req_keys, active_bundled, next_seen, is_ambiguous = _resolve_sanitize_object_shape(
            schema,
            root_doc,
            bundled=bundled,
            _seen_refs=_seen_refs,
            body_keys={str(k) for k in body.keys()},
        )
        resolved_schema: Optional[dict[str, Any]] = None
        if isinstance(schema, dict) and not is_ambiguous:
            cand_res, _, cand_seen = _resolve_local_ref(
                schema,
                root_doc,
                bundled=bundled,
                _seen=set(_seen_refs or ()),
            )
            if (
                isinstance(cand_res, dict)
                and not isinstance(cand_res.get("$ref"), str)
                and not (isinstance(cand_res.get("oneOf"), list) and cand_res["oneOf"])
                and not (isinstance(cand_res.get("anyOf"), list) and cand_res["anyOf"])
            ):
                resolved_schema = cand_res
                next_seen = frozenset(cand_seen)

        add_props_spec: Any = True
        prop_names_spec: Any = None
        min_props = 0
        max_props: Optional[int] = None
        if resolved_schema is not None:
            bounds_ok, min_props, max_props = _extract_object_bounds(resolved_schema)
            if not bounds_ok:
                return None
            if "additionalProperties" in resolved_schema:
                raw_add = resolved_schema["additionalProperties"]
                if not isinstance(raw_add, (bool, dict)):
                    return None
                add_props_spec = raw_add
            if "propertyNames" in resolved_schema:
                raw_pn = resolved_schema["propertyNames"]
                if not isinstance(raw_pn, (bool, dict)):
                    return None
                prop_names_spec = raw_pn

        sanitized: dict[str, Any] = {}
        for raw_key, val in body.items():
            key = str(raw_key)
            if (
                prop_names_spec is not None
                and not _is_valid_property_name(
                    key,
                    prop_names_spec,
                    root_doc,
                    bundled=active_bundled,
                    _seen_refs=next_seen,
                )
            ):
                if key in req_keys:
                    return None
                continue

            has_declared = key in obj_props
            prop_schema = obj_props.get(key)
            if has_declared and prop_schema is False:
                if key in req_keys:
                    return None
                continue
            if (
                not has_declared
                and resolved_schema is not None
                and not is_ambiguous
                and add_props_spec is False
            ):
                if key in req_keys:
                    return None
                continue

            is_key_sensitive = sensitive or _is_sensitive_privilege_field(key)
            effective_schema = (
                prop_schema
                if isinstance(prop_schema, dict)
                else (
                    add_props_spec
                    if (not has_declared and isinstance(add_props_spec, dict) and not is_ambiguous)
                    else None
                )
            )
            if is_key_sensitive:
                if isinstance(effective_schema, dict):
                    safe_val = _synthesize_schema_value(
                        effective_schema,
                        root_doc,
                        bundled=active_bundled,
                        field_name=key,
                        sensitive=True,
                        _seen_refs=next_seen,
                    )
                    if safe_val is _BODY_GEN_FAILED:
                        if key in req_keys:
                            return None
                        continue
                    sanitized[key] = safe_val
                else:
                    if key in req_keys:
                        return None
                    if is_ambiguous:
                        # Ambiguous oneOf/anyOf optional sensitive field: omit rather than inject branch-unsafe values
                        continue
                    if isinstance(val, bool):
                        sanitized[key] = False
                    elif isinstance(val, list):
                        sanitized[key] = []
                    elif isinstance(val, (int, float)):
                        if obj_props:
                            continue
                        # No schema context for sensitive numeric field: fail closed instead of preserving or guessing
                        return None
                    elif isinstance(val, Mapping):
                        cleaned_nested = _sanitize_strategy_body(
                            val,
                            None,
                            root_doc,
                            bundled=active_bundled,
                            sensitive=True,
                            _depth=_depth + 1,
                            _seen_refs=None,
                            max_depth=max_depth,
                        )
                        if cleaned_nested is None:
                            return None
                        sanitized[key] = cleaned_nested
                    elif isinstance(val, str) and _is_privileged_string_value(val):
                        if obj_props:
                            continue
                        sanitized[key] = "user"
                    else:
                        sanitized[key] = copy.deepcopy(val)
            elif isinstance(val, (Mapping, list)):
                child_schema = effective_schema
                # Reset _seen_refs at data container boundary so recursive schemas (e.g. Node -> children -> Node)
                # preserve schema context on child nodes while _depth bounds recursion.
                cleaned_child = _sanitize_strategy_body(
                    val,
                    child_schema,
                    root_doc,
                    bundled=active_bundled,
                    sensitive=False,
                    _depth=_depth + 1,
                    _seen_refs=None,
                    max_depth=max_depth,
                )
                if cleaned_child is None:
                    return None
                sanitized[key] = cleaned_child
            else:
                sanitized[key] = copy.deepcopy(val)

        if resolved_schema is not None and not is_ambiguous:
            def _fallback_object() -> Any:
                if min_props > _MAX_OBJECT_MIN_PROPERTIES:
                    return None
                fb = _synthesize_schema_value(
                    schema,
                    root_doc,
                    bundled=bundled,
                    field_name="",
                    sensitive=sensitive,
                    _depth=0,
                    _seen_refs=_seen_refs,
                )
                if fb is _BODY_GEN_FAILED or not isinstance(fb, dict):
                    return None
                return fb

            if not req_keys.issubset(sanitized.keys()):
                return _fallback_object()

            if "enum" in resolved_schema:
                enum_vals = resolved_schema["enum"]
                if not isinstance(enum_vals, list) or not enum_vals:
                    return None
                san_key = _json_schema_canonical_key(sanitized)
                if not any(_json_schema_canonical_key(v) == san_key for v in enum_vals):
                    return _fallback_object()

            if max_props is not None and len(sanitized) > max_props:
                return _fallback_object()

            if len(sanitized) < min_props:
                if min_props > _MAX_OBJECT_MIN_PROPERTIES:
                    return None
                if not _fill_object_to_min_properties(
                    sanitized,
                    obj_props,
                    min_props,
                    max_props,
                    root_doc,
                    bundled=active_bundled,
                    additional_properties=add_props_spec,
                    prop_names_schema=prop_names_spec,
                    sensitive=sensitive,
                    _depth=0,
                    _seen_refs=next_seen,
                ):
                    return _fallback_object()

        return sanitized

    if isinstance(body, list):
        if _depth > max_depth:
            return None

        items_schema: Optional[dict[str, Any]] = None
        prefix_schemas: Optional[list[Any]] = None
        extra_item_spec: Any = None
        require_unique = False
        min_items = 0
        max_items: Optional[int] = None
        resolved_array_schema: Optional[dict[str, Any]] = None
        active_bundled = bundled
        if isinstance(schema, dict):
            ancestor_refs = set(_seen_refs or ())
            ref = schema.get("$ref")
            if isinstance(ref, str) and ref in ancestor_refs:
                return None
            resolved, active_bundled, _ = _resolve_local_ref(
                schema,
                root_doc,
                bundled=bundled,
                _seen=ancestor_refs,
            )
            if not isinstance(resolved, dict) or isinstance(resolved.get("$ref"), str):
                return None
            resolved_array_schema = resolved
            raw_type = resolved.get("type")
            if isinstance(raw_type, list):
                if "array" not in {str(t).strip().lower() for t in raw_type}:
                    return None
            elif raw_type is not None:
                if str(raw_type).strip().lower() != "array":
                    return None
            if any(k in resolved for k in ("contains", "minContains", "maxContains")):
                return None
            raw_min = resolved.get("minItems")
            if raw_min is not None:
                if isinstance(raw_min, bool) or not isinstance(raw_min, int) or raw_min < 0:
                    return None
                min_items = raw_min
            raw_max = resolved.get("maxItems")
            if raw_max is not None:
                if isinstance(raw_max, bool) or not isinstance(raw_max, int) or raw_max < 0:
                    return None
                max_items = raw_max
            if max_items is not None and min_items > max_items:
                return None
            raw_unique = resolved.get("uniqueItems")
            if raw_unique is not None and not isinstance(raw_unique, bool):
                return None
            require_unique = bool(raw_unique)
            shape_ok, resolved_prefix, resolved_extra = _resolve_array_tuple_shape(
                resolved, root_doc
            )
            if not shape_ok:
                return None
            prefix_schemas = resolved_prefix
            extra_item_spec = resolved_extra
            if isinstance(resolved_extra, dict):
                items_schema = resolved_extra

        sanitized_list: list[Any] = []
        for idx, elem in enumerate(body):
            if prefix_schemas is not None and idx < len(prefix_schemas):
                elem_spec = prefix_schemas[idx]
            else:
                elem_spec = extra_item_spec
            if elem_spec is False:
                return None
            elem_schema = elem_spec if isinstance(elem_spec, dict) else None
            if isinstance(elem, (Mapping, list)):
                if isinstance(elem, Mapping) and isinstance(elem_schema, dict):
                    res_elem, _, _ = _resolve_local_ref(elem_schema, root_doc, bundled=active_bundled)
                    if not isinstance(res_elem, dict) or isinstance(res_elem.get("$ref"), str):
                        return None
                    elem_raw_type = res_elem.get("type")
                    if isinstance(elem_raw_type, list):
                        if "object" not in {str(t).strip().lower() for t in elem_raw_type}:
                            return None
                    elif elem_raw_type is not None:
                        if str(elem_raw_type).strip().lower() != "object":
                            return None
                cleaned_elem = _sanitize_strategy_body(
                    elem,
                    elem_schema,
                    root_doc,
                    bundled=active_bundled,
                    sensitive=sensitive,
                    _depth=_depth + 1,
                    _seen_refs=None,
                    max_depth=max_depth,
                )
                if cleaned_elem is None:
                    return None
                sanitized_list.append(cleaned_elem)
            else:
                if sensitive:
                    if isinstance(elem_schema, dict):
                        final_elem = _synthesize_schema_value(
                            elem_schema,
                            root_doc,
                            bundled=active_bundled,
                            field_name="",
                            sensitive=True,
                            _depth=_depth + 1,
                        )
                        if final_elem is _BODY_GEN_FAILED:
                            return None
                    elif isinstance(elem, bool):
                        final_elem = False
                    elif isinstance(elem, (int, float)):
                        return None
                    elif isinstance(elem, str) and _is_privileged_string_value(elem):
                        final_elem = "user"
                    else:
                        final_elem = copy.deepcopy(elem)
                else:
                    final_elem = copy.deepcopy(elem)
                if isinstance(elem_schema, dict) and not _matches_item_schema(
                    final_elem,
                    elem_schema,
                    root_doc,
                    bundled=active_bundled,
                    sensitive=sensitive,
                    _depth=0,
                    _seen_refs=None,
                ):
                    return None
                sanitized_list.append(final_elem)

        if len(sanitized_list) < min_items or (max_items is not None and len(sanitized_list) > max_items):
            return None

        if require_unique:
            seen_elem_keys: set[Any] = set()
            for item in sanitized_list:
                key = _json_schema_canonical_key(item)
                if key in seen_elem_keys:
                    return None
                seen_elem_keys.add(key)

        if resolved_array_schema is not None and "enum" in resolved_array_schema:
            enum_vals = resolved_array_schema["enum"]
            if not isinstance(enum_vals, list) or not enum_vals:
                return None
            san_key = _json_schema_canonical_key(sanitized_list)
            if not any(_json_schema_canonical_key(v) == san_key for v in enum_vals):
                return None

        return sanitized_list

    return copy.deepcopy(body)


def _default_required_non_auth_params(op, root_doc: Optional[dict[str, Any]]) -> tuple[dict[str, Any], dict[str, str]]:
    """Build safe values for required non-auth query and header parameters."""
    query_defaults: dict[str, Any] = {}
    header_defaults: dict[str, str] = {}

    iter_params = getattr(op, "iter_parameters", None)
    if not callable(iter_params) or type(op).__name__ in ("Mock", "MagicMock", "NonCallableMock"):
        return query_defaults, header_defaults

    try:
        params_iter = list(iter_params())
    except Exception:
        return query_defaults, header_defaults

    for p in params_iter:
        p_name = getattr(p, "name", None)
        if not isinstance(p_name, str) or not p_name:
            continue
        loc = _normalize_location(getattr(p, "location", ""))
        if loc not in ("query", "header", "headers"):
            continue

        raw_def = getattr(p, "definition", {})
        p_def = raw_def if isinstance(raw_def, dict) else {}
        p_def, bundled, _ = _resolve_local_ref(p_def, root_doc)
        if not isinstance(p_def, dict):
            p_def = {}

        # Never synthesize auth/security/cookie credentials
        if (
            p_name.strip().lower() in _AUTH_PARAM_NAMES
            or "x-original-security-type" in p_def
        ):
            continue

        is_req = getattr(p, "is_required", None)
        if not isinstance(is_req, bool):
            is_req = bool(p_def.get("required", False))
        if not is_req:
            continue

        p_schema = p_def.get("schema") if isinstance(p_def.get("schema"), dict) else p_def
        val = _synthesize_schema_value(p_schema, root_doc, bundled=bundled, field_name=p_name)
        if val is _BODY_GEN_FAILED or val is None or isinstance(val, (dict, list)):
            raise ValueError(f"Cannot safely synthesize required non-auth {loc} parameter '{p_name}'")

        if loc == "query":
            query_defaults[p_name] = val
        else:
            if isinstance(val, bool):
                header_defaults[p_name] = "true" if val else "false"
            else:
                header_defaults[p_name] = str(val)

    return query_defaults, header_defaults


def _parse_body_path(target_param: str) -> Optional[list[tuple[str, Any]]]:
    """Parse a dot/bracket body path (e.g. ``user.email``, ``items[0].name``) into steps."""
    if not isinstance(target_param, str) or not target_param:
        return None

    steps: list[tuple[str, Any]] = []
    n = len(target_param)
    i = 0
    while i < n:
        ch = target_param[i]
        if ch == "[":
            close_idx = target_param.find("]", i + 1)
            if close_idx == -1:
                return None
            idx_str = target_param[i + 1 : close_idx]
            if not idx_str or not idx_str.isascii() or not idx_str.isdigit():
                return None
            steps.append(("index", int(idx_str)))
            i = close_idx + 1
            if i < n:
                nxt = target_param[i]
                if nxt == ".":
                    i += 1
                    if i >= n or target_param[i] in (".", "[", "]"):
                        return None
                elif nxt != "[":
                    return None
        elif ch in (".", "]"):
            return None
        else:
            end = i
            while end < n and target_param[end] not in (".", "[", "]"):
                end += 1
            if end < n and target_param[end] == "]":
                return None
            key = target_param[i:end]
            if not key:
                return None
            steps.append(("key", key))
            if end < n and target_param[end] == ".":
                i = end + 1
                if i >= n or target_param[i] in (".", "[", "]"):
                    return None
            else:
                i = end

    return steps or None


def _apply_body_mutation(body: Any, target_param: str, payload_value: Any) -> Any:
    """Return a deep-copied body with *payload_value* applied at *target_param*."""
    mutated = copy.deepcopy(body)

    if target_param == "":
        if isinstance(mutated, (str, int, float, bool)):
            return copy.deepcopy(payload_value)
        raise ValueError("Empty body target_param cannot mutate non-scalar body")

    steps = _parse_body_path(target_param)
    if not steps:
        raise ValueError(f"Invalid body target_param path: '{target_param}'")

    cur = mutated
    last_idx = len(steps) - 1
    for idx, (kind, token) in enumerate(steps):
        is_last = idx == last_idx
        if kind == "key":
            if not isinstance(cur, dict):
                raise ValueError(
                    f"Cannot apply key '{token}' on non-object container "
                    f"({type(cur).__name__}) for path '{target_param}'"
                )
            if is_last:
                cur[token] = copy.deepcopy(payload_value)
                return mutated
            if token not in cur:
                raise ValueError(
                    f"Intermediate key '{token}' not present in body for path '{target_param}'"
                )
            cur = cur[token]
        else:
            if not isinstance(cur, list):
                raise ValueError(
                    f"Cannot apply index [{token}] on non-array container "
                    f"({type(cur).__name__}) for path '{target_param}'"
                )
            if token < 0 or token >= len(cur):
                raise ValueError(
                    f"Array index [{token}] out of range (len={len(cur)}) for path '{target_param}'"
                )
            if is_last:
                cur[token] = copy.deepcopy(payload_value)
                return mutated
            cur = cur[token]

    return mutated


def _resolve_case_media_type(
    selected_json_entry: Optional[tuple[str, dict[str, Any], Optional[dict[str, Any]]]],
    baseline_case: Any,
    *,
    allow_non_json_baseline: bool = False,
) -> Optional[str]:
    if selected_json_entry is not None:
        return selected_json_entry[0]
    base_mt = getattr(baseline_case, "media_type", None) if baseline_case is not None else None
    if isinstance(base_mt, str) and base_mt.strip():
        if allow_non_json_baseline or _is_supported_mass_assignment_media_type(base_mt):
            return base_mt
    return None


def build_case(schema, op, payload: Payload, baseline_case=None):
    kwargs: dict[str, Any] = {"operation": op, "method": op.method, "path": op.path}
    loc = _normalize_location(payload.param_location)
    root_doc, body_entries, selected_json_entry = _select_json_body_entry(op)

    default_pp = _default_path_parameters(op)
    base_pp = _baseline_component(baseline_case, "path_parameters")
    if isinstance(base_pp, dict):
        default_pp.update({k: v for k, v in base_pp.items() if v not in (None, "")})
    if loc == "path":
        default_pp[payload.target_param] = payload.payload_value
    if default_pp:
        kwargs["path_parameters"] = default_pp

    base_query = _baseline_component(baseline_case, "query")
    base_headers = _baseline_component(baseline_case, "headers")
    base_cookies = _baseline_component(baseline_case, "cookies")
    base_body = _baseline_component(baseline_case, "body")

    if baseline_case is None:
        req_query, req_headers = _default_required_non_auth_params(op, root_doc)
        if req_query:
            if isinstance(base_query, dict):
                for k, v in req_query.items():
                    base_query.setdefault(k, v)
            else:
                base_query = dict(req_query)
        if req_headers:
            if isinstance(base_headers, dict):
                existing_lower = {k.lower() for k in base_headers}
                for k, v in req_headers.items():
                    if k.lower() not in existing_lower:
                        base_headers[k] = v
            else:
                base_headers = dict(req_headers)

    if isinstance(base_query, dict) and base_query:
        kwargs["query"] = base_query
    if isinstance(base_headers, dict) and base_headers:
        kwargs["headers"] = base_headers
    if isinstance(base_cookies, dict) and base_cookies:
        kwargs["cookies"] = base_cookies

    if loc == "path":
        pass
    elif loc == "query":
        values = base_query if isinstance(base_query, dict) else {}
        values[payload.target_param] = payload.payload_value
        kwargs["query"] = values
    elif loc in ("header", "headers"):
        values = base_headers if isinstance(base_headers, dict) else {}
        for existing_k in [k for k in values if k.lower() == payload.target_param.lower()]:
            values.pop(existing_k, None)
        values[payload.target_param] = str(payload.payload_value)
        kwargs["headers"] = values
    elif loc == "body":
        if body_entries and selected_json_entry is None:
            raise ValueError(
                f"No supported JSON media type declared for body payload on {op.method} {op.path}"
            )

        values = base_body
        if values is None:
            if selected_json_entry is not None:
                _, body_schema, bundled = selected_json_entry
                synthesized = _synthesize_schema_value(
                    body_schema, root_doc, bundled=bundled, field_name="", _depth=0
                )
                if synthesized is _BODY_GEN_FAILED or synthesized is None:
                    raise ValueError(
                        f"Cannot build body attack case for {op.method} {op.path}: "
                        "valid baseline body could not be synthesized"
                    )
                values = synthesized
            else:
                values = {}

        kwargs["body"] = _apply_body_mutation(values, payload.target_param, payload.payload_value)
        media_type = _resolve_case_media_type(selected_json_entry, baseline_case)
        if media_type is not None:
            kwargs["media_type"] = media_type
    elif loc in ("cookie", "cookies"):
        values = base_cookies if isinstance(base_cookies, dict) else {}
        values[payload.target_param] = str(payload.payload_value)
        kwargs["cookies"] = values
    else:
        raise ValueError(f"Unsupported param_location: {payload.param_location}")

    if loc != "body" and base_body is not None:
        kwargs["body"] = base_body
        media_type = _resolve_case_media_type(
            selected_json_entry, baseline_case, allow_non_json_baseline=True
        )
        if media_type is not None:
            kwargs["media_type"] = media_type

    try:
        return schema.make_case(**kwargs)
    except Exception as exc:
        if "media type" in str(exc).lower() and "media_type" not in kwargs:
            if selected_json_entry is not None:
                kwargs["media_type"] = selected_json_entry[0]
                return schema.make_case(**kwargs)
            if not body_entries:
                kwargs["media_type"] = "application/json"
                return schema.make_case(**kwargs)
        raise


def _default_path_parameters(op) -> dict[str, Any]:
    """Build schema-valid path parameters for every {param} template in op.path."""
    import re as _re

    template_params = _re.findall(r"\{([^}]+)\}", getattr(op, "path", "") or "")
    if not template_params:
        return {}

    param_defs: dict[str, dict[str, Any]] = {}
    iter_params = getattr(op, "iter_parameters", None)
    if callable(iter_params):
        try:
            for p in iter_params():
                p_name = getattr(p, "name", None)
                if p_name:
                    raw_def = getattr(p, "definition", {})
                    if isinstance(raw_def, dict):
                        param_defs[p_name] = raw_def.get("schema", raw_def)
        except Exception:
            pass

    defaults: dict[str, Any] = {}
    for p_name in template_params:
        p_schema = param_defs.get(p_name, {"type": "string"})
        sample = SemanticMutationEngine.generate_schema_valid_sample(p_schema)
        if sample in ("sample_text", "", None):
            sample = "1"
        defaults[p_name] = sample
    return defaults


def build_baseline_case(schema, op):
    """Generate a valid ordinary case from the operation schema."""
    op_raw = _extract_operation_dict(op)
    root_doc, body_entries, selected_json_entry = _select_json_body_entry(op, op_raw)
    expected_path_params = _default_path_parameters(op)

    case = None
    strategy = getattr(op, "as_strategy", None)
    if callable(strategy):
        try:
            case = strategy().example()
        except Exception as exc:
            logger.debug("Hypothesis strategy.example() failed on %s %s; falling back to make_case: %s", op.method, op.path, exc)

    if case is not None:
        base_body = _baseline_component(case, "body")
        sanitized_body = base_body
        body_changed = False

        if isinstance(base_body, (dict, list)) and selected_json_entry is not None:
            _, body_schema, bundled = selected_json_entry
            sanitized_body = _sanitize_strategy_body(base_body, body_schema, root_doc, bundled=bundled)
            if sanitized_body is None:
                raise ValueError(
                    f"Cannot build safe non-privileged baseline body for {op.method} {op.path}"
                )
            body_changed = sanitized_body != base_body
        elif base_body is None and selected_json_entry is not None:
            _, body_schema, bundled = selected_json_entry
            synthesized = _build_safe_json_body_sample(body_schema, root_doc, bundled=bundled)
            if synthesized is None:
                if _is_request_body_required(op, op_raw, root_doc, body_schema, bundled=bundled) and not _is_explicit_non_object_schema(body_schema, root_doc, bundled=bundled):
                    raise ValueError(
                        f"Cannot synthesize safe JSON baseline body for {op.method} {op.path}"
                    )
            else:
                sanitized_body = synthesized
                body_changed = True

        existing_pp = _baseline_component(case, "path_parameters")
        pp_missing = bool(
            expected_path_params
            and (
                not isinstance(existing_pp, dict)
                or any(k not in existing_pp or existing_pp[k] in (None, "") for k in expected_path_params)
            )
        )
        if not pp_missing and not body_changed:
            return case

        kwargs: dict[str, Any] = {
            "operation": op,
            "method": op.method,
            "path": op.path,
        }
        if expected_path_params:
            merged_pp = dict(expected_path_params)
            if isinstance(existing_pp, dict):
                for k, v in existing_pp.items():
                    if v not in (None, ""):
                        merged_pp[k] = v
            kwargs["path_parameters"] = merged_pp
        elif isinstance(existing_pp, dict) and existing_pp:
            kwargs["path_parameters"] = existing_pp

        for comp_src, comp_dst in (("query", "query"), ("headers", "headers"), ("cookies", "cookies")):
            val = _baseline_component(case, comp_src)
            if val is not None:
                kwargs[comp_dst] = val

        if sanitized_body is not None:
            kwargs["body"] = sanitized_body
            case_mt = getattr(case, "media_type", None)
            if isinstance(case_mt, str) and _is_supported_mass_assignment_media_type(case_mt):
                kwargs["media_type"] = case_mt
            elif selected_json_entry is not None:
                kwargs["media_type"] = selected_json_entry[0]
        return schema.make_case(**kwargs)

    kwargs: dict[str, Any] = {"operation": op, "method": op.method, "path": op.path}
    if expected_path_params:
        kwargs["path_parameters"] = expected_path_params

    req_query, req_headers = _default_required_non_auth_params(op, root_doc)
    if req_query:
        kwargs["query"] = req_query
    if req_headers:
        kwargs["headers"] = req_headers

    if selected_json_entry is not None:
        selected_mt, body_schema, bundled = selected_json_entry
        body_sample = _build_safe_json_body_sample(body_schema, root_doc, bundled=bundled)
        if body_sample is None:
            if _is_request_body_required(op, op_raw, root_doc, body_schema, bundled=bundled) and not _is_explicit_non_object_schema(body_schema, root_doc, bundled=bundled):
                raise ValueError(
                    f"Cannot synthesize safe JSON baseline body for {op.method} {op.path}"
                )
        else:
            kwargs["body"] = body_sample
            kwargs["media_type"] = selected_mt

    return schema.make_case(**kwargs)


class PreparedCase:
    """Resolved payload bound to its target, base_url, baseline Case, and attack Case."""
    __slots__ = ("fingerprint", "target_app", "base_url", "baseline_case", "case", "payload", "schema", "operation")

    def __init__(self, fingerprint, target_app, base_url, baseline_case, case, payload, schema=None, operation=None):
        self.fingerprint = fingerprint
        self.target_app = target_app
        self.base_url = base_url
        self.baseline_case = baseline_case
        self.case = case
        self.payload = payload
        self.schema = schema
        self.operation = operation


def prepare_cases(payloads: list[Payload], targets: dict[str, tuple]) -> list[PreparedCase]:
    prepared: list[PreparedCase] = []
    for payload in payloads:
        match = find_operation_multi(targets, payload)
        if match is None:
            print(f"[WARNING] Endpoint '{payload.method} {payload.endpoint}' "
                  f"not found in any loaded target ({sorted(targets)}) - skipping.",
                  file=sys.stderr)
            continue
        name, schema, base_url, op = match
        if payload.param_location == "schema":
            try:
                case = build_baseline_case(schema, op)
            except Exception as exc:
                print(f"[WARNING] Could not build schema case for {payload.endpoint} "
                      f"(target={name}): {exc}", file=sys.stderr)
                continue
            fp = fingerprint_of(
                name, payload.endpoint, payload.method, "",
                payload.attack_type, payload.mutation_family,
            )
            prepared.append(PreparedCase(fp, name, base_url, None, case, payload, schema=schema, operation=op))
            continue

        baseline_case = None
        try:
            baseline_case = build_baseline_case(schema, op)
        except Exception as exc:
            print(f"[WARNING] Could not build baseline case for {payload.endpoint} "
                  f"(target={name}); finding will not auto-confirm: {exc}",
                  file=sys.stderr)
        try:
            case = build_case(schema, op, payload, baseline_case)
        except Exception as exc:
            if baseline_case is not None:
                try:
                    case = build_case(schema, op, payload)
                    baseline_case = None
                except Exception:
                    print(f"[WARNING] Could not build attack case for {payload.endpoint} "
                          f"(target={name}): {exc}", file=sys.stderr)
                    continue
            else:
                print(f"[WARNING] Could not build attack case for {payload.endpoint} "
                      f"(target={name}): {exc}", file=sys.stderr)
                continue
        fp = fingerprint_of(name, payload.endpoint, payload.method,
                             payload.target_param, payload.attack_type,
                             payload.mutation_family)
        prepared.append(PreparedCase(fp, name, base_url, baseline_case, case, payload, schema=schema, operation=op))
    return prepared


_GENERIC_NON_EVIDENCE_TOKENS = frozenset({
    "admin", "administrator", "author", "boolean", "content", "created_at",
    "data", "deleted", "email", "error", "errors", "exception", "false",
    "id", "ids", "info", "invalid", "item", "items", "message", "name",
    "negative", "null", "ok", "overflow", "password", "product", "products",
    "required", "role", "roles", "status", "string", "success", "title",
    "token", "true", "unhandled", "user", "username", "users", "value",
})


def _is_generic_or_low_entropy_signal(signal: str) -> bool:
    """Return True if a signal is too generic or low-entropy to stand alone as evidence."""
    norm = signal.strip().lower()
    if not norm or len(norm) <= 2:
        return True
    if norm in _GENERIC_NON_EVIDENCE_TOKENS:
        return True
    if norm.isdigit() and len(norm) <= 3:
        return True
    return False


_MIN_REFLECTION_PAYLOAD_LEN = 4
_TRIVIAL_REFLECTION_TOKENS = frozenset({"true", "false", "null", "none"})


def _build_reflection_variants(payload_value: Any) -> list[str]:
    """Return lowercased deterministic payload encodings for reflection-span matching.

    Only non-trivial string payloads (len >= 4 after strip, excluding boolean/null
    literals) are eligible so numeric/boolean/short values never mask response text.
    """
    if not isinstance(payload_value, str):
        return []
    stripped = payload_value.strip()
    if len(stripped) < _MIN_REFLECTION_PAYLOAD_LEN or stripped.lower() in _TRIVIAL_REFLECTION_TOKENS:
        return []

    raw_variants: list[str] = [payload_value]
    try:
        json_utf8 = json.dumps(payload_value, ensure_ascii=False)[1:-1]
        json_ascii = json.dumps(payload_value, ensure_ascii=True)[1:-1]
        raw_variants.extend((json_utf8, json_ascii, json_utf8.replace("/", r"\/")))
        # HTML-safe JSON escaping used by some serializers (\u003c, \u003e, \u0026, \u0027)
        if any(ch in payload_value for ch in "<>&'"):
            raw_variants.append(
                json_utf8.replace("<", r"\u003c")
                .replace(">", r"\u003e")
                .replace("&", r"\u0026")
                .replace("'", r"\u0027")
            )
    except (TypeError, ValueError):
        pass

    raw_variants.extend((
        quote(payload_value, safe=""),
        quote_plus(payload_value),
        quote(payload_value, safe="/:"),
        quote(payload_value, safe=":"),
    ))

    html_quoted = html.escape(payload_value, quote=True)
    html_unquoted = html.escape(payload_value, quote=False)
    raw_variants.extend((html_quoted, html_unquoted))
    if "'" in payload_value:
        raw_variants.append(html_quoted.replace("&#x27;", "&#39;"))

    deduped: list[str] = []
    seen: set[str] = set()
    for item in raw_variants:
        lowered = item.lower()
        if len(lowered.strip()) >= _MIN_REFLECTION_PAYLOAD_LEN and lowered not in seen:
            seen.add(lowered)
            deduped.append(lowered)
    return deduped


def _find_reflected_spans(body_lower: str, payload_value: Any) -> list[tuple[int, int]]:
    """Locate sorted, merged [start, end) intervals where *payload_value* is reflected."""
    if not body_lower:
        return []
    variants = _build_reflection_variants(payload_value)
    if not variants:
        return []

    spans: list[tuple[int, int]] = []
    for variant in variants:
        v_len = len(variant)
        pos = 0
        while True:
            idx = body_lower.find(variant, pos)
            if idx == -1:
                break
            spans.append((idx, idx + v_len))
            pos = idx + v_len

    if not spans:
        return []

    spans.sort()
    merged: list[tuple[int, int]] = [spans[0]]
    for start, end in spans[1:]:
        prev_start, prev_end = merged[-1]
        if start <= prev_end:
            if end > prev_end:
                merged[-1] = (prev_start, end)
        else:
            merged.append((start, end))
    return merged


def _classify_signal_against_spans(
    body_lower: str,
    signal: str,
    reflected_spans: list[tuple[int, int]],
) -> tuple[bool, bool]:
    """Return ``(has_independent_occurrence, has_reflected_occurrence)`` for *signal*."""
    if not body_lower or not signal:
        return False, False
    if not reflected_spans:
        return (signal in body_lower), False

    sig_len = len(signal)
    pos = 0
    has_independent = False
    has_reflected = False
    while True:
        idx = body_lower.find(signal, pos)
        if idx == -1:
            break
        occ_end = idx + sig_len
        inside = any(span_start <= idx and occ_end <= span_end for span_start, span_end in reflected_spans)
        if inside:
            has_reflected = True
        else:
            has_independent = True
            if has_reflected:
                break
        pos = idx + 1
    return has_independent, has_reflected


_MIME_TYPE_RE = re.compile(r"^[a-z0-9!#$&^_.+-]+/[a-z0-9!#$&^_.+-]+$")
_HTML_STRUCTURE_RE = re.compile(r"<!doctype\s+html|<html[\s>]|<head[\s>]|<body[\s>]", re.IGNORECASE)
_HTML_TAG_PAIR_RE = re.compile(
    r"<(div|span|p|a|form|input|table|ul|ol|li|h[1-6]|title|meta|section|article|"
    r"main|header|footer|button|label|select|textarea|iframe|svg|img)\b",
    re.IGNORECASE,
)
_UNENCODED_HTML_MARKUP_RE = re.compile(r"<(?:[a-z!/])", re.IGNORECASE)
_SCRIPT_OPEN_RE = re.compile(r"<script(?:\s[^>]*)?>", re.IGNORECASE)
_SCRIPT_CLOSE_RE = re.compile(r"</script\s*>", re.IGNORECASE)
_EVENT_OR_URI_ATTR_RE = re.compile(r"(?:on[a-z]+\s*=|javascript:|vbscript:|data\s*:\s*text/html)", re.IGNORECASE)
_URI_ATTR_NAME_RE = re.compile(r"(?:^|[\s<])(href|src|action|formaction|data|poster|cite)\s*=\s*['\"]?$", re.IGNORECASE)


def _parse_content_type(headers: Any) -> tuple[str, str]:
    """Parse Content-Type into ``(normalized_media_type, category)``."""
    raw_ct = ""
    if headers:
        try:
            for k, v in headers.items():
                if str(k).strip().lower() == "content-type":
                    raw_ct = str(v or "")
                    break
        except AttributeError:
            raw_ct = ""

    if not raw_ct.strip():
        return "", "missing"

    essence = raw_ct.split(";", 1)[0].strip().lower()
    if not essence or not _MIME_TYPE_RE.match(essence):
        return essence or raw_ct.strip().lower(), "malformed"

    if essence in ("text/html", "application/xhtml+xml"):
        return essence, "html"
    if essence in ("application/json", "text/json") or (
        essence.startswith("application/") and essence.endswith("+json")
    ):
        return essence, "json"
    return essence, "other"


def _inspect_xss_body_shape(body_text: str) -> tuple[bool, bool]:
    """Return ``(looks_like_json, looks_like_html)`` without trusting a single marker."""
    stripped = (body_text or "").strip()
    if not stripped:
        return False, False

    looks_like_json = False
    if (stripped.startswith("{") and stripped.endswith("}")) or (
        stripped.startswith("[") and stripped.endswith("]")
    ):
        try:
            parsed = json.loads(stripped)
            looks_like_json = isinstance(parsed, (dict, list))
        except Exception:
            looks_like_json = False

    if looks_like_json:
        return True, False

    if _HTML_STRUCTURE_RE.search(stripped):
        return False, True
    distinct_tags = {m.lower() for m in _HTML_TAG_PAIR_RE.findall(stripped)}
    return False, len(distinct_tags) >= 2


def _find_html_escaped_spans(body_lower: str, payload_value: Any) -> list[tuple[int, int]]:
    """Locate spans in *body_lower* where *payload_value* appears HTML/JSON-escaped."""
    if not body_lower or not isinstance(payload_value, str):
        return []
    stripped = payload_value.strip()
    if len(stripped) < _MIN_REFLECTION_PAYLOAD_LEN:
        return []

    raw_lower = payload_value.lower()
    escaped_variants: list[str] = []
    for candidate in (
        html.escape(payload_value, quote=True),
        html.escape(payload_value, quote=False),
        html.escape(payload_value, quote=True).replace("&#x27;", "&#39;"),
    ):
        low = candidate.lower()
        if low != raw_lower and low not in escaped_variants:
            escaped_variants.append(low)

    try:
        json_utf8 = json.dumps(payload_value, ensure_ascii=False)[1:-1]
        if any(ch in payload_value for ch in "<>&'"):
            html_safe_json = (
                json_utf8.replace("<", r"\u003c")
                .replace(">", r"\u003e")
                .replace("&", r"\u0026")
                .replace("'", r"\u0027")
            ).lower()
            if html_safe_json != raw_lower and html_safe_json not in escaped_variants:
                escaped_variants.append(html_safe_json)
    except (TypeError, ValueError):
        pass

    spans: list[tuple[int, int]] = []
    for variant in escaped_variants:
        v_len = len(variant)
        pos = 0
        while True:
            idx = body_lower.find(variant, pos)
            if idx == -1:
                break
            spans.append((idx, idx + v_len))
            pos = idx + v_len

    if not spans:
        return []
    spans.sort()
    merged: list[tuple[int, int]] = [spans[0]]
    for start, end in spans[1:]:
        prev_start, prev_end = merged[-1]
        if start <= prev_end:
            if end > prev_end:
                merged[-1] = (prev_start, end)
        else:
            merged.append((start, end))
    return merged


def _classify_html_offset(body_lower: str, idx: int, matched_text: str) -> tuple[str, bool, str]:
    """Classify an unencoded reflection at *idx* inside an HTML response."""
    prefix = body_lower[:idx]

    last_comment_open = prefix.rfind("<!--")
    last_comment_close = prefix.rfind("-->")
    if last_comment_open > last_comment_close:
        if "-->" in matched_text:
            return "html_text", True, "unencoded HTML comment breakout in HTML response"
        return "html_comment", False, "reflection inside HTML comment without unencoded breakout"

    last_script_open_end = -1
    for m in _SCRIPT_OPEN_RE.finditer(prefix):
        last_script_open_end = m.end()
    last_script_close = -1
    for m in _SCRIPT_CLOSE_RE.finditer(prefix):
        last_script_close = m.start()

    if last_script_open_end > last_script_close:
        if any(ch in matched_text for ch in ("'", '"', ";", "(", ")", "<", ">", "`")):
            return "html_js_context", True, "unencoded reflection with JS syntax inside <script> context"
        return "html_js_context_inert", False, "reflection inside <script> block without JS breakout characters"

    last_lt = prefix.rfind("<")
    last_gt = prefix.rfind(">")
    if last_lt > last_gt:
        tag_fragment = prefix[last_lt:]
        eq_pos = tag_fragment.rfind("=")
        if eq_pos != -1:
            after_eq = tag_fragment[eq_pos + 1:].lstrip()
            quote_char = after_eq[0] if after_eq[:1] in ('"', "'") else ""
            if quote_char and quote_char in after_eq[1:]:
                quote_char = ""
            is_uri_attr = bool(_URI_ATTR_NAME_RE.search(tag_fragment[:eq_pos + 1]))
            has_uri_scheme = is_uri_attr and bool(
                re.search(r"^\s*(?:javascript|vbscript|data\s*:\s*text/html)\s*:", matched_text, re.IGNORECASE)
            )
            if quote_char:
                has_breakout = quote_char in matched_text
            else:
                has_breakout = any(ch.isspace() or ch in ("<", ">", "/") for ch in matched_text) or bool(
                    _EVENT_OR_URI_ATTR_RE.search(matched_text)
                )
            if has_breakout or has_uri_scheme:
                return "html_attribute", True, "unencoded reflection in HTML attribute context"
            return (
                "html_attribute_quoted",
                False,
                "reflection enclosed inside quoted HTML attribute without unencoded breakout characters",
            )

        if _EVENT_OR_URI_ATTR_RE.search(matched_text) or "<" in matched_text or ">" in matched_text:
            return "html_attribute", True, "unencoded reflection inside HTML tag structure"
        return "unknown", False, "reflection inside HTML tag without clear attribute context"

    if _UNENCODED_HTML_MARKUP_RE.search(matched_text):
        return "html_text", True, "unencoded HTML markup reflected in HTML text context"
    return "html_text_plain", False, "plain text reflection in HTML body without executable HTML markup"


def _is_xss_payload_signal(sig: str, payload_value: Any) -> bool:
    """Return True when *sig* corresponds to reflected *payload_value* rather than independent backend data."""
    if not isinstance(payload_value, str):
        return False
    low_payload = payload_value.lower()
    if sig in low_payload:
        return True
    for esc in (
        html.escape(payload_value, quote=True).lower(),
        html.escape(payload_value, quote=False).lower(),
    ):
        if sig in esc:
            return True
    return False


def _evaluate_xss_response_context(
    headers: Any,
    body_text: str,
    body_lower: str,
    payload_value: Any,
    sig: str,
) -> tuple[str, bool, str, str, Optional[str]]:
    """Classify XSS execution context for a reflected signal *sig*.

    Returns ``(xss_context, executable_candidate, detail_reason, media_type, mismatch)``.
    """
    media_type, header_kind = _parse_content_type(headers)
    looks_like_json, looks_like_html = _inspect_xss_body_shape(body_text)

    if header_kind == "json":
        if not looks_like_json and looks_like_html:
            return (
                "mismatch",
                False,
                f"Content-Type '{media_type}' mismatches HTML-like body; ambiguous execution context",
                media_type,
                "json_header_html_body",
            )
        return (
            "json_reflection",
            False,
            f"XSS payload reflected inside JSON response ({media_type}) — not an executable HTML context",
            media_type,
            None,
        )

    if header_kind == "html":
        if looks_like_json:
            return (
                "mismatch",
                False,
                f"Content-Type '{media_type}' mismatches JSON response body; ambiguous execution context",
                media_type,
                "html_header_json_body",
            )

        escaped_spans = _find_html_escaped_spans(body_lower, payload_value)
        sig_len = len(sig)
        pos = 0
        saw_escaped = False
        best_non_exec: Optional[tuple[str, str]] = None

        while True:
            idx = body_lower.find(sig, pos)
            if idx == -1:
                break
            occ_end = idx + sig_len
            if any(s_start <= idx and occ_end <= s_end for s_start, s_end in escaped_spans):
                saw_escaped = True
                pos = idx + 1
                continue
            ctx, is_exec, ctx_reason = _classify_html_offset(body_lower, idx, body_lower[idx:occ_end])
            if is_exec:
                return ctx, True, ctx_reason, media_type, None
            if best_non_exec is None:
                best_non_exec = (ctx, ctx_reason)
            pos = idx + 1

        if best_non_exec is not None:
            return best_non_exec[0], False, best_non_exec[1], media_type, None
        if saw_escaped or escaped_spans:
            return (
                "html_escaped",
                False,
                "XSS payload reflection is HTML/JSON-escaped in HTML response",
                media_type,
                None,
            )
        return "unknown", False, "XSS HTML reflection context could not be reliably determined", media_type, None

    if header_kind in ("missing", "malformed"):
        mismatch = "missing_header_html_body" if (header_kind == "missing" and looks_like_html) else None
        return (
            "unknown",
            False,
            f"Content-Type is {header_kind}; cannot establish executable HTML context",
            media_type or header_kind,
            mismatch,
        )

    # Other explicit non-HTML Content-Type (text/plain, application/xml, etc.)
    if looks_like_html:
        return (
            "mismatch",
            False,
            f"Content-Type '{media_type}' mismatches HTML-like body; ambiguous execution context",
            media_type,
            "non_html_header_html_body",
        )
    return (
        "non_html",
        False,
        f"XSS payload reflected in non-HTML response ({media_type}) — not an executable HTML context",
        media_type,
        None,
    )


def detect_response(
    resp,
    payload: Payload,
    rules: Optional[dict] = None,
    baseline_resp: Any = None,
    *,
    response_differences: Optional[dict[str, Any]] = None,
) -> tuple[DetectionResult, list[str]]:
    """Collect structured detection evidence comparing attack and baseline responses."""
    status = resp.status_code
    body_text = resp.text or ""
    body_lower = body_text.lower()
    attack_type = payload.attack_type.strip().upper()
    is_xss = attack_type == "XSS"

    has_baseline = baseline_resp is not None
    baseline_status = getattr(baseline_resp, "status_code", None) if has_baseline else None
    baseline_text_lower = (getattr(baseline_resp, "text", "") or "").lower() if has_baseline else ""
    baseline_elapsed_ms = extract_response_elapsed_ms(baseline_resp) if has_baseline else None
    baseline_limitation = (
        None if has_baseline
        else "Baseline response unavailable; pre-existing content could not be ruled out"
    )

    diffs = dict(response_differences or {})
    if has_baseline and not diffs:
        if baseline_status is not None and baseline_status != status:
            diffs["status_code"] = {"baseline": baseline_status, "attack": status}
        if baseline_text_lower != body_lower:
            diffs["body_changed"] = True

    expected_signals = list(dict.fromkeys(
        str(signal).strip().lower()
        for signal in payload.expected_signal
        if str(signal).strip()
    ))
    technical_catalog = [
        str(signal).strip().lower()
        for signal in DEFAULT_ERROR_SIGNALS
        if str(signal).strip()
    ]

    generic_signals: list[str] = []
    matched_cves: list[dict] = []
    if rules is not None:
        generic_signals = [
            str(signal).strip().lower()
            for signal in rules_engine.get_all_signals(rules)
            if str(signal).strip()
        ]
        # Only match CVEs when target technology fingerprint is known; avoid guessing CVEs by keyword alone.
        if payload.technology:
            matched_cves = rules_engine.match_cves_by_keyword(
                rules, payload.attack_type, payload.owasp_category,
                payload.technology,
            )

    cve_ids = [item["cve_id"] for item in matched_cves]

    reflected_spans = _find_reflected_spans(body_lower, payload.payload_value)
    payload_reflected = bool(reflected_spans)
    resp_headers = dict(getattr(resp, "headers", {}) or {})
    parsed_media_type, parsed_header_kind = _parse_content_type(resp_headers)
    xss_context: Optional[str] = None
    xss_context_reason: Optional[str] = None
    xss_mismatch: Optional[str] = None

    new_expected: list[str] = []
    preexisting_expected: list[str] = []
    ignored_generic: list[str] = []
    reflection_only: list[str] = []

    for sig in expected_signals:
        if sig not in body_lower:
            continue
        if _is_generic_or_low_entropy_signal(sig):
            ignored_generic.append(sig)
        elif has_baseline and sig in baseline_text_lower:
            preexisting_expected.append(sig)
        elif is_xss:
            is_payload_sig = _is_xss_payload_signal(sig, payload.payload_value)
            if not is_payload_sig and (
                not reflected_spans
                or _classify_signal_against_spans(body_lower, sig, reflected_spans)[0]
            ):
                new_expected.append(sig)
            else:
                ctx, exec_cand, ctx_reason, _, mismatch = _evaluate_xss_response_context(
                    resp_headers, body_text, body_lower, payload.payload_value, sig
                )
                xss_context = ctx
                xss_context_reason = ctx_reason
                xss_mismatch = mismatch
                if exec_cand:
                    new_expected.append(sig)
                elif sig not in reflection_only:
                    reflection_only.append(sig)
        elif reflected_spans:
            has_indep, has_refl = _classify_signal_against_spans(body_lower, sig, reflected_spans)
            if not has_indep and has_refl:
                if sig not in reflection_only:
                    reflection_only.append(sig)
            else:
                new_expected.append(sig)
        else:
            new_expected.append(sig)

    if is_xss and xss_context is None and payload_reflected and not preexisting_expected:
        ctx, _, ctx_reason, _, mismatch = _evaluate_xss_response_context(
            resp_headers, body_text, body_lower, payload.payload_value, str(payload.payload_value or "").lower()
        )
        xss_context = ctx
        xss_context_reason = ctx_reason
        xss_mismatch = mismatch

    technical_hits: list[str] = []
    new_technical_hits: list[str] = []
    for s in technical_catalog:
        if s not in body_lower:
            continue
        in_baseline = bool(has_baseline and s in baseline_text_lower)
        if reflected_spans and not in_baseline:
            has_indep, has_refl = _classify_signal_against_spans(body_lower, s, reflected_spans)
            if not has_indep and has_refl:
                if s not in reflection_only:
                    reflection_only.append(s)
                continue
        technical_hits.append(s)
        if not in_baseline:
            new_technical_hits.append(s)

    for sig in dict.fromkeys(generic_signals):
        if sig not in technical_catalog and sig not in expected_signals and sig in body_lower and sig not in ignored_generic:
            ignored_generic.append(sig)

    validation_barrier = False
    barrier_framework: Optional[str] = None
    barrier_details: list[str] = []
    if status in (400, 422):
        resp_headers = dict(getattr(resp, "headers", {}) or {})
        feedback = FeedbackAnalyzer.analyze_response(status, body_text, resp_headers)
        if feedback.is_validation_error:
            validation_barrier = True
            barrier_framework = feedback.framework_hint
            barrier_details = list(feedback.adaptive_recommendations[:2])

    anomalies: list[str] = []
    if status >= 500:
        anomalies.append(f"http_{status}")
    if "status_code" in diffs:
        anomalies.append("status_changed")
    if "body_hash" in diffs or diffs.get("body_changed"):
        anomalies.append("body_changed")

    elapsed_ms = extract_response_elapsed_ms(resp)
    latency_delta_ms: Optional[float] = None
    if elapsed_ms is not None and baseline_elapsed_ms is not None:
        latency_delta_ms = round(elapsed_ms - baseline_elapsed_ms, 1)
    if elapsed_ms is not None and elapsed_ms >= 3500:
        anomalies.append(f"time_delay_{round(elapsed_ms, 1)}ms")

    detection = DetectionResult(
        attack_type=attack_type,
        target_endpoint=payload.endpoint,
        has_baseline=has_baseline,
        baseline_limitation=baseline_limitation,
        status_code=status,
        baseline_status_code=baseline_status,
        response_differences=diffs,
        new_expected_signals=new_expected,
        preexisting_expected_signals=preexisting_expected,
        ignored_generic_signals=ignored_generic,
        technical_signals=technical_hits,
        new_technical_signals=new_technical_hits,
        payload_reflected=payload_reflected,
        reflection_only_signals=reflection_only,
        validation_barrier=validation_barrier,
        barrier_framework=barrier_framework,
        barrier_details=barrier_details,
        anomalies=anomalies,
        metadata={
            "elapsed_ms": round(elapsed_ms, 1) if elapsed_ms is not None else None,
            "baseline_elapsed_ms": round(baseline_elapsed_ms, 1) if baseline_elapsed_ms is not None else None,
            "latency_delta_ms": latency_delta_ms,
            "payload_preview": str(payload.payload_value)[:120],
            "content_type": parsed_media_type or parsed_header_kind,
            **({"xss_context": xss_context} if xss_context is not None else {}),
            **({"xss_context_reason": xss_context_reason} if xss_context_reason is not None else {}),
            **({"content_type_mismatch": xss_mismatch} if xss_mismatch is not None else {}),
        },
    )
    return detection, cve_ids


def decide_validation(detection: DetectionResult, payload: Payload) -> ValidationDecision:
    """Apply general false-positive policy over DetectionResult without specialized exploit proof."""
    status = detection.status_code or 0
    attack_type = detection.attack_type.upper()
    limitation_suffix = f" ({detection.baseline_limitation})" if detection.baseline_limitation else ""

    def _with_refs(*refs: str) -> list[str]:
        return [r for r in refs if r]

    def _decision(
        *,
        outcome: str,
        confidence: float,
        severity: str,
        reason: str,
        evidence_refs: list[str],
        is_confirmed: bool = False,
    ) -> ValidationDecision:
        verdict = normalize_validation_verdict(
            outcome=outcome,
            severity=severity,
            confidence=confidence,
            confirmed=is_confirmed,
            has_baseline=detection.has_baseline,
            has_independent_evidence=False,
        )
        return ValidationDecision(
            outcome=verdict.outcome,
            confidence=verdict.confidence,
            severity=verdict.severity,
            reason=reason,
            evidence_refs=evidence_refs,
            is_candidate=(verdict.outcome == "candidate"),
            is_confirmed=verdict.confirmed,
        )

    # 1. Invalid/rejected authorization probe is not evidence of a bypass.
    if attack_type in ("BOLA", "IDOR", "BFLA", "AUTH_BYPASS") and status in (400, 401, 403, 404):
        return _decision(
            outcome="rejected",
            confidence=0.10,
            severity="info",
            reason=f"HTTP {status}; authorization probe rejected or invalid; no bypass established",
            evidence_refs=_with_refs(f"http_{status}"),
        )

    # 1b. BOLA/IDOR HTTP 2xx requires dedicated authorization validator — keep inconclusive here.
    if attack_type in ("BOLA", "IDOR") and 200 <= status <= 299:
        return _decision(
            outcome="inconclusive",
            confidence=0.20,
            severity="info",
            reason=(
                f"HTTP {status}; BOLA/IDOR probe returned success; "
                "requires dedicated authorization validator for disposition"
            ),
            evidence_refs=_with_refs(f"http_{status}"),
        )

    relevant_tech = detection.new_technical_signals if detection.has_baseline else detection.technical_signals

    # 2. HTTP 400/422 validation barrier: generic errors cannot raise a candidate,
    # while preserving meaningful new canaries or technical backend faults.
    if detection.validation_barrier:
        if detection.new_expected_signals:
            return _decision(
                outcome="candidate",
                confidence=0.45 if detection.has_baseline else 0.30,
                severity="low",
                reason=(
                    f"HTTP {status}; new payload-specific signal inside error response: "
                    f"{detection.new_expected_signals[:3]}{limitation_suffix}"
                ),
                evidence_refs=detection.new_expected_signals[:3],
            )

        meaningful_tech = [
            s for s in relevant_tech
            if attack_type in ("SQLI", "SQL_INJECTION", "SQL INJECTION")
            or s in ("traceback", "stack trace", "unhandled exception", "internal server error")
        ]
        if meaningful_tech:
            return _decision(
                outcome="candidate",
                confidence=0.40 if detection.has_baseline else 0.30,
                severity="low",
                reason=(
                    f"HTTP {status}; technical backend error signal inside validation response: "
                    f"{meaningful_tech[:3]}{limitation_suffix}"
                ),
                evidence_refs=meaningful_tech[:3],
            )

        barrier_desc = "; ".join(detection.barrier_details) if detection.barrier_details else "input rejected"
        ignored_note = (
            f"; generic keywords ignored as insufficient evidence: {detection.ignored_generic_signals[:3]}"
            if detection.ignored_generic_signals
            else ""
        )
        refl_note = (
            f"; reflection-only signals ignored: {detection.reflection_only_signals[:3]}"
            if detection.reflection_only_signals
            else ""
        )
        xss_ctx = detection.metadata.get("xss_context")
        xss_ctx_reason = detection.metadata.get("xss_context_reason")
        ctx_note = f"; {xss_ctx_reason}" if (attack_type == "XSS" and xss_ctx_reason) else ""
        return _decision(
            outcome="rejected",
            confidence=0.15,
            severity="info",
            reason=f"HTTP {status}; Schema validation barrier ({detection.barrier_framework or 'generic'}): {barrier_desc}{ignored_note}{refl_note}{ctx_note}",
            evidence_refs=_with_refs(f"validation_barrier:{detection.barrier_framework or 'generic'}"),
        )

    # 3. Server 5xx errors warrant investigation unless baseline itself already returned 5xx with no new signals.
    # Unconfirmed 5xx candidates are capped at medium (with meaningful technical signals) or low (generic 5xx).
    if status >= 500:
        details = detection.new_expected_signals + detection.new_technical_signals
        if (
            detection.has_baseline
            and detection.baseline_status_code is not None
            and detection.baseline_status_code >= 500
            and not details
        ):
            return _decision(
                outcome="inconclusive",
                confidence=0.20,
                severity="info",
                reason=(
                    f"HTTP {status}; baseline also returned HTTP {detection.baseline_status_code} "
                    "without new payload-specific or technical error signals"
                ),
                evidence_refs=[f"baseline_http_{detection.baseline_status_code}", f"http_{status}"],
            )

        meaningful_5xx_signals = [s for s in details if s != "internal server error"]
        if meaningful_5xx_signals:
            return _decision(
                outcome="candidate",
                confidence=0.55 if detection.has_baseline else 0.40,
                severity="medium" if detection.has_baseline else "low",
                reason=(
                    f"HTTP {status}; server-error candidate with technical/payload signals: "
                    f"{meaningful_5xx_signals[:3]}{limitation_suffix}"
                ),
                evidence_refs=meaningful_5xx_signals[:3],
            )

        return _decision(
            outcome="candidate",
            confidence=0.40 if detection.has_baseline else 0.30,
            severity="low",
            reason=(
                f"HTTP {status}; generic server-error candidate without specific technical signals"
                f"{limitation_suffix}"
            ),
            evidence_refs=details[:3] or [f"http_{status}"],
        )

    # 4. Only non-generic, high-specificity signals NOT present in baseline may raise a candidate.
    if detection.new_expected_signals:
        xss_ctx = detection.metadata.get("xss_context") if attack_type == "XSS" else None
        xss_ctx_reason = detection.metadata.get("xss_context_reason") if attack_type == "XSS" else None
        ctx_suffix = f" ({xss_ctx}: {xss_ctx_reason})" if xss_ctx and xss_ctx_reason else ""
        refs = list(detection.new_expected_signals[:3])
        if xss_ctx:
            refs.append(f"xss_context:{xss_ctx}")
        return _decision(
            outcome="candidate",
            confidence=0.55 if detection.has_baseline else 0.35,
            severity="low",
            reason=f"HTTP {status}; new payload-specific signal: {detection.new_expected_signals[:3]}{ctx_suffix}{limitation_suffix}",
            evidence_refs=refs,
        )

    # 5. Technical SQL error signals on SQLi probes.
    if relevant_tech and attack_type in ("SQLI", "SQL_INJECTION", "SQL INJECTION"):
        return _decision(
            outcome="candidate",
            confidence=0.55 if detection.has_baseline else 0.35,
            severity="medium" if detection.has_baseline else "low",
            reason=f"HTTP {status}; technical SQL/error signal: {relevant_tech[:3]}{limitation_suffix}",
            evidence_refs=relevant_tech[:3],
        )

    # 6. Time-based blind injection latency anomaly (single-probe remains candidate/medium; requires significant delta when baseline latency is known).
    elapsed_ms = detection.metadata.get("elapsed_ms")
    latency_delta_ms = detection.metadata.get("latency_delta_ms")
    if elapsed_ms is not None and elapsed_ms >= 3500:
        is_time_attack = "TIME" in attack_type or any(
            k in str(payload.payload_value).lower()
            for k in ("sleep", "waitfor", "pg_sleep", "delay")
        )
        if is_time_attack:
            if detection.has_baseline and latency_delta_ms is not None and latency_delta_ms < 3500:
                return _decision(
                    outcome="inconclusive",
                    confidence=0.20,
                    severity="info",
                    reason=(
                        f"HTTP {status}; latency {elapsed_ms}ms >= 3500ms but baseline was also slow "
                        f"(delta={latency_delta_ms}ms < 3500ms)"
                    ),
                    evidence_refs=[f"time_delta_{latency_delta_ms}ms"],
                )
            return _decision(
                outcome="candidate",
                confidence=0.60 if detection.has_baseline else 0.40,
                severity="medium",
                reason=f"HTTP {status}; significant time delay observed ({elapsed_ms}ms >= 3500ms){limitation_suffix}",
                evidence_refs=[f"time_delay_{elapsed_ms}ms"],
            )

    # 7. Pre-existing signal already present in baseline is not evidence of injection/exploit.
    if detection.preexisting_expected_signals:
        return _decision(
            outcome="rejected",
            confidence=0.10,
            severity="info",
            reason=(
                f"HTTP {status}; signal already present in baseline response "
                f"(not introduced by payload): {detection.preexisting_expected_signals[:3]}"
            ),
            evidence_refs=detection.preexisting_expected_signals[:3],
        )

    # 7b. Context-aware XSS disposition when reflection lacks executable HTML evidence.
    if attack_type == "XSS" and detection.metadata.get("xss_context"):
        xss_ctx = str(detection.metadata["xss_context"])
        xss_ctx_reason = str(detection.metadata.get("xss_context_reason") or f"non-executable XSS context '{xss_ctx}'")
        refs = list(detection.reflection_only_signals[:3]) + [f"xss_context:{xss_ctx}"]
        if xss_ctx in ("mismatch", "unknown", "html_attribute_quoted", "html_comment", "html_js_context_inert"):
            return _decision(
                outcome="inconclusive",
                confidence=0.25 if xss_ctx == "mismatch" else 0.20,
                severity="info",
                reason=f"HTTP {status}; {xss_ctx_reason}{limitation_suffix}",
                evidence_refs=refs,
            )
        return _decision(
            outcome="rejected",
            confidence=0.10,
            severity="info",
            reason=f"HTTP {status}; {xss_ctx_reason}{limitation_suffix}",
            evidence_refs=refs,
        )

    # 7c. Signals appearing solely inside reflected payload input are not independent backend evidence.
    if detection.reflection_only_signals:
        return _decision(
            outcome="rejected",
            confidence=0.10,
            severity="info",
            reason=(
                f"HTTP {status}; matched signal(s) appeared only inside reflected payload "
                f"(not independent backend evidence): {detection.reflection_only_signals[:3]}{limitation_suffix}"
            ),
            evidence_refs=detection.reflection_only_signals[:3],
        )

    # 8. Generic or low-entropy keywords alone never create a candidate.
    if detection.ignored_generic_signals:
        return _decision(
            outcome="rejected",
            confidence=0.10,
            severity="info",
            reason=(
                f"HTTP {status}; generic keywords ignored as insufficient evidence: "
                f"{detection.ignored_generic_signals[:3]}{limitation_suffix}"
            ),
            evidence_refs=detection.ignored_generic_signals[:3],
        )

    # 9. Generic response/hash/status differences alone never establish vulnerability.
    if detection.response_differences:
        return _decision(
            outcome="rejected",
            confidence=0.15,
            severity="info",
            reason=(
                f"HTTP {status}; generic response difference without vulnerability evidence "
                f"({sorted(detection.response_differences.keys())}){limitation_suffix}"
            ),
            evidence_refs=sorted(detection.response_differences.keys()),
        )

    return _decision(
        outcome="rejected",
        confidence=0.10,
        severity="info",
        reason=f"HTTP {status}; no sufficiently specific vulnerability signal{limitation_suffix}",
        evidence_refs=[],
    )


def evaluate_response(
    resp,
    payload: Payload,
    rules: Optional[dict] = None,
    baseline_resp: Any = None,
) -> tuple[str, bool, str, list[str]]:
    """Evaluate attack response (and optional baseline) via DetectionResult + ValidationDecision."""
    detection, cve_ids = detect_response(resp, payload, rules, baseline_resp=baseline_resp)
    decision = decide_validation(detection, payload)
    return decision.severity, decision.is_candidate, decision.reason, cve_ids


# --------------------------------------------------------------------------
# 6. Main
# --------------------------------------------------------------------------

async def fire_case(client: "httpx.AsyncClient", case, base_url: str, headers: dict, *, strip_auth: bool = False):
    """Translate a Schemathesis Case into an async httpx request via as_transport_kwargs()."""
    kwargs = case.as_transport_kwargs(base_url=base_url)
    req_headers = dict(kwargs.get("headers", {}) or {})
    if strip_auth:
        auth_keys = {"authorization", "cookie", "x-api-key", "x-auth-token"}
        req_headers = {k: v for k, v in req_headers.items() if k.lower() not in auth_keys}
    if headers:
        req_headers.update(headers)
    if req_headers:
        kwargs["headers"] = req_headers
    elif "headers" in kwargs:
        kwargs["headers"] = {}
    if not kwargs.get("cookies"):  # httpx warns on empty cookies={}
        kwargs.pop("cookies", None)
    resp = await client.request(**kwargs)
    from core.http_client import observe_response_protocol
    op_id = f"{getattr(case, 'method', '')} {getattr(case, 'path', '')}".strip() or None
    observe_response_protocol(resp, target=str(kwargs.get("url", base_url)), module="rest", operation_id=op_id)
    return resp


_FATAL_PROGRAMMING_ERRORS = (
    AssertionError,
    AttributeError,
    ImportError,
    IndexError,
    KeyError,
    MemoryError,
    NameError,
    RecursionError,
    SyntaxError,
    TypeError,
    ZeroDivisionError,
)


def _extract_response_body(resp_obj: Any) -> Any:
    """Safely extract parsed JSON or raw text from an HTTP response."""
    if resp_obj is None:
        return None
    try:
        return resp_obj.json()
    except Exception:
        return getattr(resp_obj, "text", None)


async def _validate_bola(
    *,
    client: "httpx.AsyncClient",
    scheduler: RequestScheduler,
    pc: PreparedCase,
    attack_response: Any,
    attack_status: int,
    baseline_snapshot: Any,
    baseline_response: Any = None,
    user1_headers: Optional[dict],
    user2_headers: Optional[dict],
) -> Optional[Any]:
    """Delegate BOLA/IDOR validation to BolaValidator, firing unauthenticated control request."""
    from core.bola_validator import BolaValidator

    # Non-2xx → let BolaValidator handle via its own early exits; 5xx → return None to delegate
    if attack_status >= 500:
        return None  # Let decide_validation() handle server errors generically

    auth_mode = BolaValidator.detect_auth_mode(user1_headers, user2_headers)

    # Fire unauthenticated control request for dual-token or single-token modes with 2xx
    unauth_status: Optional[int] = None
    if 200 <= attack_status < 300 and auth_mode in ("dual_token", "single_token"):
        try:
            unauth_resp = await scheduler.request(
                pc.target_app,
                lambda: fire_case(client, pc.case, pc.base_url, {}, strip_auth=True),
            )
            unauth_status = unauth_resp.status_code if unauth_resp is not None else None
        except (asyncio.CancelledError, CircuitBreakerTrippedError):
            raise
        except Exception as exc:
            logger.debug("Unauthenticated BOLA control check failed on %s: %s", pc.payload.endpoint, exc)

    attack_body = _extract_response_body(attack_response)
    baseline_body = _extract_response_body(baseline_response)

    return BolaValidator.validate(
        attack_status=attack_status,
        baseline_status=baseline_snapshot.status_code if baseline_snapshot else None,
        unauth_status=unauth_status,
        attack_response_body=attack_body,
        baseline_response_body=baseline_body,
        user1_headers=user1_headers,
        user2_headers=user2_headers,
        resource_id=str(pc.payload.payload_value) if pc.payload.target_param else None,
        endpoint=pc.payload.endpoint,
        method=pc.payload.method,
    )


class _StaticTransportCase:
    """Minimal Case-compatible wrapper for follow-up differential probes."""

    def __init__(self, kwargs: dict[str, Any]):
        self._kwargs = kwargs

    def as_transport_kwargs(self, base_url: str = "") -> dict[str, Any]:
        return dict(self._kwargs)


def _replace_payload_in_obj(obj: Any, old_str: str, new_str: str) -> Any:
    if isinstance(obj, str):
        return obj.replace(old_str, new_str) if old_str in obj else obj
    if isinstance(obj, dict):
        return {k: _replace_payload_in_obj(v, old_str, new_str) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_replace_payload_in_obj(item, old_str, new_str) for item in obj]
    return obj


def _build_followup_case(pc: PreparedCase, new_payload_value: Any) -> Any:
    """Build a follow-up Schemathesis/transport Case with *new_payload_value*."""
    if pc.schema is not None and pc.operation is not None:
        try:
            updated_payload = pc.payload.model_copy(update={"payload_value": new_payload_value})
            return build_case(pc.schema, pc.operation, updated_payload, pc.baseline_case)
        except Exception as exc:
            logger.debug("build_case failed for follow-up probe on %s: %s", pc.payload.endpoint, exc)

    kwargs = pc.case.as_transport_kwargs(base_url=pc.base_url)
    old_str = str(pc.payload.payload_value)
    new_str = str(new_payload_value)
    mutated = _replace_payload_in_obj(kwargs, old_str, new_str)
    return _StaticTransportCase(mutated)


def _build_safe_curl_for_case(
    pc: PreparedCase,
    headers: dict[str, Any],
    user2_headers: Optional[dict[str, Any]] = None,
) -> Optional[str]:
    """Generate a secret-redacted cURL command from a PreparedCase."""
    try:
        kwargs = pc.case.as_transport_kwargs(base_url=pc.base_url)
        method = str(kwargs.get("method") or pc.payload.method or "GET").upper()
        url = str(kwargs.get("url") or f"{pc.base_url.rstrip('/')}/{pc.payload.endpoint.lstrip('/')}")

        is_bola = pc.payload.attack_type.upper() in ("BOLA", "IDOR")
        effective_auth = user2_headers if (is_bola and user2_headers) else headers

        raw_headers = dict(kwargs.get("headers") or {})
        if effective_auth:
            raw_headers.update(effective_auth)

        safe_headers: dict[str, Any] = {}
        secret_keys = {"authorization", "cookie", "x-api-key", "x-auth-token"}
        for hk, hv in raw_headers.items():
            kl = str(hk).lower()
            if kl in secret_keys:
                if kl == "authorization" and str(hv).lower().startswith("bearer "):
                    safe_headers[hk] = "Bearer <REDACTED>"
                else:
                    safe_headers[hk] = "<REDACTED>"
            elif kl.startswith("x-schemathesis-"):
                continue
            else:
                safe_headers[hk] = hv

        def _clean_opt(val: Any) -> Any:
            if val is None or type(val).__name__ == "NotSet":
                return None
            return val

        params = _clean_opt(kwargs.get("params"))
        json_data = _clean_opt(kwargs.get("json"))
        data = _clean_opt(kwargs.get("data"))
        raw_cookies = _clean_opt(kwargs.get("cookies"))
        safe_cookies = (
            {str(ck): "<REDACTED>" for ck in raw_cookies.keys()}
            if isinstance(raw_cookies, dict) and raw_cookies
            else None
        )

        return build_curl_command(
            method=method,
            url=url,
            headers=safe_headers or None,
            params=params if isinstance(params, dict) and params else None,
            data=data,
            json_data=json_data,
            cookies=safe_cookies,
        )
    except Exception as exc:
        logger.debug("Could not build cURL command for %s: %s", pc.payload.endpoint, exc)
        return None


async def _validate_ssti(
    *,
    client: "httpx.AsyncClient",
    scheduler: RequestScheduler,
    pc: PreparedCase,
    attack_response: Any,
    attack_status: int,
    baseline_response: Any,
    headers: dict[str, Any],
) -> Optional[Any]:
    """Delegate SSTI validation + differential confirmation to SstiValidator."""
    from core.ssti_validator import SstiValidator, build_differential_ssti_probes

    if attack_status >= 500 or attack_status in (400, 422):
        return None

    diff_probes = build_differential_ssti_probes(
        pc.payload.payload_value,
        pc.payload.expected_signal,
    )
    if diff_probes is None:
        return None

    attack_text = getattr(attack_response, "text", None)
    baseline_text = getattr(baseline_response, "text", None) if baseline_response is not None else None

    # First evaluate without follow-up requests; only re-probe if primary canary newly appeared.
    prelim = SstiValidator.validate(
        attack_status=attack_status,
        attack_body=attack_text,
        baseline_body=baseline_text,
        initial_payload=pc.payload.payload_value,
        initial_expected=diff_probes.initial_expected,
    )
    if prelim is None or prelim.outcome != "candidate":
        return prelim

    # Fire differential arithmetic probe + control literal probe
    sec_status: Optional[int] = None
    sec_body: Optional[str] = None
    ctrl_status: Optional[int] = None
    ctrl_body: Optional[str] = None

    try:
        sec_case = _build_followup_case(pc, diff_probes.secondary_payload)
        sec_resp = await scheduler.request(
            pc.target_app,
            lambda: fire_case(client, sec_case, pc.base_url, headers),
        )
        if sec_resp is not None:
            sec_status = sec_resp.status_code
            sec_body = getattr(sec_resp, "text", None)
    except (asyncio.CancelledError, CircuitBreakerTrippedError):
        raise
    except Exception as exc:
        logger.debug("Differential SSTI secondary probe failed on %s: %s", pc.payload.endpoint, exc)

    if sec_status is not None and 200 <= sec_status < 300:
        try:
            ctrl_case = _build_followup_case(pc, diff_probes.control_payload)
            ctrl_resp = await scheduler.request(
                pc.target_app,
                lambda: fire_case(client, ctrl_case, pc.base_url, headers),
            )
            if ctrl_resp is not None:
                ctrl_status = ctrl_resp.status_code
                ctrl_body = getattr(ctrl_resp, "text", None)
        except (asyncio.CancelledError, CircuitBreakerTrippedError):
            raise
        except Exception as exc:
            logger.debug("Differential SSTI control probe failed on %s: %s", pc.payload.endpoint, exc)

    return SstiValidator.validate(
        attack_status=attack_status,
        attack_body=attack_text,
        baseline_body=baseline_text,
        initial_payload=pc.payload.payload_value,
        initial_expected=diff_probes.initial_expected,
        secondary_status=sec_status,
        secondary_body=sec_body,
        secondary_expected=diff_probes.secondary_expected,
        control_status=ctrl_status,
        control_body=ctrl_body,
    )


def _validate_boundary(
    *,
    pc: PreparedCase,
    attack_response: Any,
    attack_status: int,
    baseline_snapshot: Any,
    baseline_response: Any = None,
) -> Optional[Any]:
    """Delegate numeric boundary / overflow HTTP 2xx validation to BoundaryValidator."""
    from core.boundary_validator import BoundaryValidator

    return BoundaryValidator.validate(
        attack_status=attack_status,
        baseline_status=baseline_snapshot.status_code if baseline_snapshot else None,
        attack_body=_extract_response_body(attack_response),
        baseline_body=_extract_response_body(baseline_response),
        param_name=pc.payload.target_param,
        param_location=pc.payload.param_location,
        payload_value=pc.payload.payload_value,
        method=pc.payload.method,
        endpoint=pc.payload.endpoint,
    )


async def process_fingerprint_group(
    client: "httpx.AsyncClient", scheduler: RequestScheduler,
    fp: str, group: list[PreparedCase], headers: dict,
    rules: Optional[dict], state: RunState, rate_limit_s: float,
    user2_headers: Optional[dict] = None,
    cleanup_tracker: Optional[CleanupTracker] = None,
    execution_errors: Optional[list[dict[str, Any]]] = None,
    skip_from_state: bool = False,
) -> list[Finding]:
    """Process one fingerprint group sequentially and aggregate all probe observations into one Finding."""
    tracker = cleanup_tracker or GLOBAL_CLEANUP_TRACKER

    if skip_from_state:
        if state.status(fp) == "confirmed":
            return []
        if state.attempts(fp) >= MAX_ATTEMPTS_PER_FINGERPRINT:
            return []

    observations: list[Observation] = []
    obs_to_pc: dict[str, PreparedCase] = {}
    cve_matches_acc: list[str] = []
    cve_match_type = ""
    cve_confidence = 0.0
    rep_pc: Optional[PreparedCase] = None
    bola_verdict = None  # Set per-probe by _validate_bola when attack_type is BOLA/IDOR
    boundary_verdict = None  # Set per-probe by _validate_boundary for numeric boundaries
    ssti_verdict = None  # Set per-probe by _validate_ssti for SSTI differential validation

    for idx, pc in enumerate(group):
        if rep_pc is None:
            rep_pc = pc

        payload_value = pc.payload.payload_value
        payload_hash = content_hash(payload_value)
        request_hash = content_hash({
            "target": pc.target_app,
            "method": pc.payload.method,
            "endpoint": pc.payload.endpoint,
            "parameter": pc.payload.target_param,
            "value": payload_value,
        })
        obs_timestamp = datetime.now(timezone.utc).isoformat()
        obs_id = f"OBS-{content_hash({'fp': fp, 'idx': idx, 'req': request_hash, 'ts': obs_timestamp})}"

        attack_response = None
        baseline_response = None
        result = None
        error_text: Optional[str] = None
        circuit_tripped = False
        bola_verdict = None
        boundary_verdict = None
        ssti_verdict = None
        mass_assignment_outcome: Optional[str] = None

        try:
            async def execute_baseline():
                return await scheduler.request(
                    pc.target_app,
                    lambda: fire_case(client, pc.baseline_case, pc.base_url, headers),
                )

            is_bola = pc.payload.attack_type.upper() in ("BOLA", "IDOR")
            attack_headers = user2_headers if (is_bola and user2_headers) else headers

            async def execute_attack():
                nonlocal attack_response
                attack_response = await scheduler.request(
                    pc.target_app,
                    lambda: fire_case(client, pc.case, pc.base_url, attack_headers),
                )
                return attack_response

            cve_ids_for_probe: list[str] = []

            def candidate_detector(attack_resp, baseline_resp=None):
                nonlocal cve_ids_for_probe, baseline_response
                baseline_response = baseline_resp
                detection, cve_ids_for_probe = detect_response(
                    attack_resp, pc.payload, rules, baseline_resp=baseline_resp
                )
                decision = decide_validation(detection, pc.payload)
                return detection, decision

            result = await ConfirmationEngine().confirm(
                candidate_detector,
                execute_baseline if pc.baseline_case is not None else None,
                execute_attack,
                snapshot_response,
            )
        except asyncio.CancelledError:
            raise
        except CircuitBreakerTrippedError as cb_exc:
            circuit_tripped = True
            error_text = str(cb_exc) or "Circuit breaker tripped"
            logger.warning("Circuit breaker tripped for fingerprint %s: %s", fp, error_text)
            if execution_errors is not None:
                execution_errors.append({
                    "fingerprint": fp,
                    "target": pc.target_app,
                    "type": "circuit_breaker",
                    "error": error_text,
                })
        except _FATAL_PROGRAMMING_ERRORS:
            raise
        except (httpx.HTTPError, TimeoutError, OSError, ValueError) as exc:
            attack_response = None
            result = None
            error_text = f"{type(exc).__name__}: {exc}"

        if rate_limit_s and not circuit_tripped:
            await asyncio.sleep(rate_limit_s)

        resp = attack_response
        if resp is None or result is None or getattr(result, "error", None):
            err_detail = error_text or (result.error if result and getattr(result, "error", None) else "No HTTP response received")
            observations.append(Observation(
                observation_id=obs_id,
                timestamp=obs_timestamp,
                role="error",
                payload=payload_value,
                payload_hash=payload_hash,
                request_hash=request_hash,
                status_code=None,
                response_time_ms=0.0,
                response_headers={},
                signals=[f"request error: {err_detail}"],
                differences={},
                baseline_status_code=result.baseline.status_code if result and result.baseline else None,
                baseline_response_time_ms=result.baseline.response_time_ms if result and result.baseline else None,
                outcome="error",
                severity="unknown",
                confidence=0.0,
                validation_result="error",
                error=err_detail,
            ))
            if circuit_tripped:
                break
            continue

        detection_obj = getattr(result, "detection", None)
        decision_obj = getattr(result, "decision", None)
        if detection_obj is not None and decision_obj is not None:
            severity = decision_obj.severity
            evidence = decision_obj.reason
            cve_ids = cve_ids_for_probe
            confidence = decision_obj.confidence
        else:
            severity, _, evidence, cve_ids = evaluate_response(resp, pc.payload, rules)
            confidence = result.confidence
        status_code = resp.status_code
        confirmed = result.confirmed
        confirmation_differences = result.evidence

        # BOLA / IDOR validation via dedicated BolaValidator
        if pc.payload.attack_type.upper() in ("BOLA", "IDOR"):
            bola_verdict = await _validate_bola(
                client=client,
                scheduler=scheduler,
                pc=pc,
                attack_response=resp,
                attack_status=status_code,
                baseline_snapshot=result.baseline,
                baseline_response=baseline_response,
                user1_headers=headers,
                user2_headers=user2_headers,
            )
            if bola_verdict is not None:
                confirmed = bola_verdict.outcome == "confirmed"
                confidence = bola_verdict.confidence
                severity = bola_verdict.severity
                evidence = bola_verdict.reason

        # Numeric Boundary / Integer Overflow validation via dedicated BoundaryValidator
        if pc.payload.attack_type.upper() in ("INTEGER_OVERFLOW", "BOUNDARY_ANALYSIS"):
            boundary_verdict = _validate_boundary(
                pc=pc,
                attack_response=resp,
                attack_status=status_code,
                baseline_snapshot=result.baseline,
                baseline_response=baseline_response,
            )
            if boundary_verdict is not None:
                confirmed = boundary_verdict.outcome == "confirmed"
                confidence = boundary_verdict.confidence
                severity = boundary_verdict.severity
                evidence = boundary_verdict.reason

        # SSTI differential validation via dedicated SstiValidator
        if pc.payload.attack_type.upper() == "SSTI":
            ssti_verdict = await _validate_ssti(
                client=client,
                scheduler=scheduler,
                pc=pc,
                attack_response=resp,
                attack_status=status_code,
                baseline_response=baseline_response,
                headers=headers,
            )
            if ssti_verdict is not None:
                confirmed = ssti_verdict.outcome == "confirmed"
                confidence = ssti_verdict.confidence
                severity = ssti_verdict.severity
                evidence = ssti_verdict.reason

        # Deep State Loopback Verification for Mass Assignment (API3:2023)
        if pc.payload.attack_type.upper() == "MASS_ASSIGNMENT" and status_code in (200, 201) and resp is not None:
            if pc.payload.target_param.lower() in ("is_admin", "admin") and payload_value is False:
                confirmed = False
                mass_assignment_outcome = "rejected"
                confidence = 0.10
                severity = "info"
                evidence = (
                    f"HTTP {status_code}; Boolean '{pc.payload.target_param}=False' "
                    "is not a privilege escalation probe"
                )
            else:
                loopback_url = None
                resp_headers = dict(resp.headers)
                loc_header = resp_headers.get("location") or resp_headers.get("Location")
                if loc_header:
                    loopback_url = str(loc_header)
                elif pc.payload.method.upper() in ("PUT", "PATCH"):
                    loopback_url = pc.payload.endpoint
                else:
                    try:
                        resp_json = resp.json()
                        if isinstance(resp_json, dict):
                            for id_k in ("id", "user_id", "userId", "uuid"):
                                if id_k in resp_json and resp_json[id_k] is not None:
                                    loopback_url = f"{pc.payload.endpoint.rstrip('/')}/{resp_json[id_k]}"
                                    break
                    except Exception as exc:
                        logger.debug("Could not parse JSON for mass-assignment loopback URL on %s: %s", pc.payload.endpoint, exc)

                if loopback_url:
                    full_get_url = loopback_url if loopback_url.startswith(("http://", "https://")) else f"{pc.base_url.rstrip('/')}/{loopback_url.lstrip('/')}"
                    try:
                        expected_val = "admin" if pc.payload.target_param == "role" else payload_value
                        is_persisted, verify_msg = verify_deep_state_persistence(
                            get_url=full_get_url,
                            expected_field=pc.payload.target_param,
                            expected_value=expected_val,
                            headers=headers,
                        )
                        if is_persisted:
                            confirmed = True
                            mass_assignment_outcome = "confirmed"
                            confidence = 0.98
                            severity = "critical" if pc.payload.target_param in ("role", "is_admin", "admin") else "high"
                            evidence = f"HTTP {status_code}; {verify_msg}"
                        else:
                            confirmed = False
                            mass_assignment_outcome = "rejected"
                            confidence = 0.10
                            severity = "info"
                            evidence = f"HTTP {status_code}; Loopback verification unpersisted: {verify_msg}"
                    except Exception as verify_err:
                        evidence += f" (Loopback check: {verify_err})"

        # Staging Safety: Record successful mutations in CleanupTracker
        if pc.payload.method.upper() in ("POST", "PUT", "PATCH") and status_code in (200, 201, 202, 204) and resp is not None:
            try:
                resp_data = None
                try:
                    resp_data = resp.json()
                except Exception:
                    resp_data = resp.text
                tracker.record_mutation(
                    method=pc.payload.method,
                    target_url=pc.base_url,
                    endpoint=pc.payload.endpoint,
                    status_code=status_code,
                    response_data=resp_data,
                    response_headers=dict(resp.headers),
                )
            except Exception as exc:
                logger.debug("CleanupTracker mutation recording failed on %s: %s", pc.payload.endpoint, exc)

        elapsed_ms = result.attack.response_time_ms if result and result.attack else 0.0
        if confirmed:
            outcome = "confirmed"
        elif mass_assignment_outcome is not None:
            outcome = mass_assignment_outcome
        elif bola_verdict is not None and pc.payload.attack_type.upper() in ("BOLA", "IDOR"):
            outcome = bola_verdict.outcome
        elif boundary_verdict is not None and pc.payload.attack_type.upper() in ("INTEGER_OVERFLOW", "BOUNDARY_ANALYSIS"):
            outcome = boundary_verdict.outcome
        elif ssti_verdict is not None and pc.payload.attack_type.upper() == "SSTI":
            outcome = ssti_verdict.outcome
        elif decision_obj is not None:
            outcome = decision_obj.outcome
        else:
            outcome = "candidate" if result.candidate else "rejected"

        has_baseline_obs = baseline_response is not None or (result is not None and result.baseline is not None)
        has_independent_obs = bool(
            (bola_verdict is not None and bola_verdict.outcome in ("confirmed", "candidate"))
            or (boundary_verdict is not None and boundary_verdict.outcome in ("confirmed", "candidate"))
            or (ssti_verdict is not None and ssti_verdict.outcome == "confirmed")
            or mass_assignment_outcome == "confirmed"
        )
        has_val_ev = bool(
            (bola_verdict is not None and bola_verdict.ownership_checked)
            or (boundary_verdict is not None and boundary_verdict.anomaly_kind is not None)
            or (ssti_verdict is not None and ssti_verdict.differential_verified)
            or mass_assignment_outcome == "confirmed"
        ) if outcome == "confirmed" else True

        normalized_verdict = normalize_validation_verdict(
            outcome=outcome,
            severity=severity,
            confidence=confidence,
            confirmed=confirmed,
            has_baseline=has_baseline_obs,
            has_independent_evidence=has_independent_obs,
            has_validation_evidence=has_val_ev,
        )
        outcome = normalized_verdict.outcome
        confirmed = normalized_verdict.confirmed
        severity = normalized_verdict.severity
        confidence = normalized_verdict.confidence

        if cve_ids and outcome in ("candidate", "confirmed") and pc.payload.technology:
            cve_matches_acc = list(dict.fromkeys(cve_matches_acc + cve_ids))
            curr_conf = 0.94
            if curr_conf >= cve_confidence:
                cve_confidence = curr_conf
                cve_match_type = "cpe"

        obs_obj = Observation(
            observation_id=obs_id,
            timestamp=obs_timestamp,
            role="attack",
            payload=payload_value,
            payload_hash=payload_hash,
            request_hash=request_hash,
            status_code=status_code,
            response_time_ms=round(elapsed_ms, 1),
            response_headers=redact_headers(dict(resp.headers)),
            signals=[evidence],
            differences=confirmation_differences,
            baseline_status_code=result.baseline.status_code if result.baseline else None,
            baseline_response_time_ms=result.baseline.response_time_ms if result.baseline else None,
            outcome=outcome,
            severity=severity,
            confidence=confidence,
            validation_result=outcome,
        )
        observations.append(obs_obj)
        obs_to_pc[obs_id] = pc

        if confirmed:
            break

    if not observations or rep_pc is None:
        return []

    rep_obs = max(
        observations,
        key=lambda obs: (
            LIFECYCLE_RANK.get(obs.outcome, 0),
            obs.confidence,
            1 if obs.status_code is not None else 0,
        ),
    )
    curl_pc = obs_to_pc.get(rep_obs.observation_id, rep_pc)
    curl_cmd = _build_safe_curl_for_case(curl_pc, headers, user2_headers=user2_headers)

    finding = build_finding_from_observations(
        finding_id=stable_finding_id(
            rep_pc.target_app,
            rep_pc.payload.method,
            rep_pc.payload.endpoint,
            rep_pc.payload.attack_type,
            rep_pc.payload.target_param,
        ),
        run_id=STATE_RUN_ID.get(),
        timestamp=datetime.now(timezone.utc).isoformat(),
        target_app=rep_pc.target_app,
        endpoint=rep_pc.payload.endpoint,
        method=rep_pc.payload.method,
        tool="schemathesis",
        attack_type=rep_pc.payload.attack_type,
        owasp_category=rep_pc.payload.owasp_category,
        fingerprint=fp,
        observations=observations,
        auth_context=redact_headers(headers),
        cve_matches=cve_matches_acc,
        cve_match_type=cve_match_type,
        cve_confidence=cve_confidence,
        curl_command=curl_cmd,
    )
    state.record(fp, finding.lifecycle)
    return [finding]


async def run_all(prepared: list[PreparedCase], headers: dict,
                   rules: Optional[dict], state: RunState, concurrency: int,
                   rate_limit_ms: int, global_rps: float = 0,
                   user2_headers: Optional[dict] = None,
                   proxy: Optional[str] = None,
                   insecure: bool = False,
                   session_keeper: Optional[Any] = None,
                   proxy_rotator: Optional[Any] = None,
                   auth_manager: Optional[Any] = None,
                   cleanup_tracker: Optional[CleanupTracker] = None,
                   execution_errors: Optional[list[dict[str, Any]]] = None,
                   skip_from_state: bool = False,
                   http_version: str = "http1") -> list[Finding]:
    groups: dict[str, list[PreparedCase]] = {}
    for pc in prepared:
        groups.setdefault(pc.fingerprint, []).append(pc)

    merged_headers = dict(headers or {})
    if auth_manager is not None:
        merged_headers.update(auth_manager.get_headers())
    merged_headers.update(get_audit_headers(STATE_RUN_ID.get() or "schemathesis-run"))

    scheduler = RequestScheduler(
        concurrency=concurrency,
        global_rps=global_rps,
        proxy_rotator=proxy_rotator,
        session_keeper=session_keeper,
    )
    from core.http_client import (
        HttpTransportConfig,
        create_async_client,
        protocol_collection_scope,
        save_scan_protocol_metadata,
    )

    proxy_url = proxy or os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY") or os.environ.get("ALL_PROXY")
    if not proxy_url and proxy_rotator is not None and proxy_rotator.has_proxies:
        proxy_url = await proxy_rotator.get_next_proxy()
    transport_cfg = HttpTransportConfig(
        http_version=http_version,
        timeout=20.0,
        proxy=proxy_url,
        verify_ssl=not (insecure or os.environ.get("PYTHONHTTPSVERIFY") == "0"),
        cert=auth_manager.get_httpx_cert() if auth_manager is not None else None,
    )

    fp_list = list(groups.keys())
    with protocol_collection_scope() as protocol_collector:
        try:
            async with create_async_client(transport_cfg) as client:
                tasks = [
                    process_fingerprint_group(
                        client, scheduler, fp, groups[fp], merged_headers,
                        rules, state, rate_limit_ms / 1000,
                        user2_headers=user2_headers,
                        cleanup_tracker=cleanup_tracker,
                        execution_errors=execution_errors,
                        skip_from_state=skip_from_state,
                    )
                    for fp in fp_list
                ]
                grouped_results = await asyncio.gather(*tasks, return_exceptions=True)
        finally:
            if protocol_collector:
                import uuid
                rest_scan_id = STATE_RUN_ID.get() or f"rest-{uuid.uuid4().hex[:8]}"
                save_scan_protocol_metadata(
                    state.path.parent,
                    protocol_collector,
                    scan_id=rest_scan_id,
                    prefix="rest",
                )

    all_findings: list[Finding] = []
    fatal_error: Optional[BaseException] = None
    for fp, item in zip(fp_list, grouped_results):
        if isinstance(item, asyncio.CancelledError):
            raise item
        if isinstance(item, _FATAL_PROGRAMMING_ERRORS):
            logger.exception("Fatal programming/system error in fingerprint group %s", fp, exc_info=item)
            if execution_errors is not None:
                execution_errors.append({
                    "fingerprint": fp,
                    "type": "fatal_error",
                    "error": f"{type(item).__name__}: {item}",
                })
            if fatal_error is None:
                fatal_error = item
            continue
        if isinstance(item, BaseException):
            logger.error("Fingerprint group %s failed: %s", fp, item, exc_info=item)
            if execution_errors is not None:
                execution_errors.append({
                    "fingerprint": fp,
                    "type": "group_error",
                    "error": f"{type(item).__name__}: {item}",
                })
            continue
        all_findings.extend(item)

    if fatal_error is not None:
        raise fatal_error
    return all_findings


def execute_rest_scan(
    *,
    targets: dict[str, tuple],
    targets_desc: str,
    headers: Optional[dict[str, str]] = None,
    user2_headers: Optional[dict[str, str]] = None,
    payloads_path: Optional[str] = None,
    rules_path: Optional[str | Path] = None,
    results_dir: Optional[str | Path] = None,
    concurrency: int = 10,
    rate_limit_ms: int = 200,
    global_rps: float = 0,
    proxy: Optional[str] = None,
    insecure: bool = False,
    session_keeper: Optional[Any] = None,
    proxy_rotator: Optional[Any] = None,
    auth_manager: Optional[Any] = None,
    seed_corpus: Optional[Any] = None,
    cleanup_tracker: Optional[CleanupTracker] = None,
    resume_state: bool = False,
    http_version: str = "http1",
) -> list[Finding]:
    """Execute REST fuzzing in-process with shared scheduler, session, and proxy hooks."""
    resolved_rules_path = PROJECT_PATHS.resolve(
        rules_path or (PROJECT_PATHS.config / "rules.json"),
        allow_outside=True,
    )
    rules = None
    if resolved_rules_path.exists():
        rules = rules_engine.load_rules(str(resolved_rules_path))
        n_cve = len(rules.get("cve_signals", []))
        last_upd = rules["meta"].get("cve_last_updated")
        print(
            f"[INFO] Loaded rules from {resolved_rules_path}: {n_cve} cached CVEs "
            f"(last updated: {last_upd or 'never'})."
        )
    else:
        print(
            f"[WARNING] Rules file not found at {resolved_rules_path} - using static signals.",
            file=sys.stderr,
        )

    result_manager = ResultManager(PROJECT_ROOT, results_dir=results_dir or PROJECT_PATHS.results)
    resolved_results_dir = result_manager.ensure_results_dir()
    run_id = result_manager.make_run_id(prefix="rest")
    token_reset = STATE_RUN_ID.set(run_id)
    try:
        state = RunState(resolved_results_dir / "state.json")
        tracker = cleanup_tracker or GLOBAL_CLEANUP_TRACKER
        tracker.run_id = run_id
        tracker.out_dir = resolved_results_dir

        payloads = (
            load_payloads(payloads_path)
            if payloads_path
            else schema_payloads(targets, seed_corpus=seed_corpus)
        )
        if not payloads_path:
            print(f"[INFO] Schema-only mode: generated {len(payloads)} cases from OpenAPI.")
        total_payloads = len(payloads)

        prepared = prepare_cases(payloads, targets)
        total_prepared = len(prepared)
        total_dropped_at_prepare = total_payloads - total_prepared

        execution_errors: list[dict[str, Any]] = []
        findings = asyncio.run(run_all(
            prepared,
            headers or {},
            rules,
            state,
            concurrency,
            rate_limit_ms,
            global_rps,
            user2_headers=user2_headers,
            proxy=proxy,
            insecure=insecure,
            session_keeper=session_keeper,
            proxy_rotator=proxy_rotator,
            auth_manager=auth_manager,
            cleanup_tracker=tracker,
            execution_errors=execution_errors,
            skip_from_state=resume_state,
            http_version=http_version,
        ))
        total_probes_fired = sum(max(f.observation_count, 1) for f in findings)
        total_findings_emitted = len(findings)
        total_probe_errors = sum(f.error_count for f in findings)
        unique_fps = {pc.fingerprint for pc in prepared}
        total_skipped_groups = max(0, len(unique_fps) - total_findings_emitted)
        has_cb = any(err.get("type") == "circuit_breaker" for err in execution_errors)
        if has_cb:
            scan_status = "aborted_circuit_breaker"
        elif execution_errors or total_probe_errors > 0:
            scan_status = "completed_with_errors"
        else:
            scan_status = "completed"

        result_manager.append_findings(
            findings,
            source="schemathesis",
            fieldnames=list(Finding.model_fields.keys()),
        )
        state.save()

        result_manager.append_run_summary({
            "run_id": run_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tool": "schemathesis",
            "targets": targets_desc,
            "total_payloads": total_payloads,
            "total_dropped_at_prepare": total_dropped_at_prepare,
            "total_fired": total_probes_fired,
            "total_skipped_dedup": total_skipped_groups,
            "total_confirmed": sum(1 for f in findings if f.confirmed),
            "llm_used": bool(payloads_path),
        }, [
            "run_id", "timestamp", "tool", "targets", "total_payloads",
            "total_dropped_at_prepare", "total_fired", "total_skipped_dedup",
            "total_confirmed", "llm_used",
        ])
        result_manager.write_manifest(
            targets_desc,
            run_id=run_id,
            metadata={
                "tool": "schemathesis",
                "status": scan_status,
                "total_payloads": total_payloads,
                "total_fired": total_probes_fired,
                "total_findings": total_findings_emitted,
                "total_probe_errors": total_probe_errors,
                "execution_errors": execution_errors,
                "total_confirmed": sum(1 for finding in findings if finding.confirmed),
                "payload_mode": "custom" if payloads_path else "openapi",
            },
        )

        try:
            manifest_path = tracker.write_manifest()
            if tracker.created_resources:
                print(
                    f"[STAGING SAFETY] Recorded {len(tracker.created_resources)} "
                    f"created resource(s) in {manifest_path.name}"
                )
        except Exception as exc:
            logger.warning("Failed to write cleanup manifest: %s", exc)

        status_label = "[DONE]" if scan_status == "completed" else f"[WARNING:{scan_status.upper()}]"
        print(
            f"{status_label} run_id={run_id} | prepared={total_prepared}/{total_payloads} "
            f"| probes={total_probes_fired} | findings={total_findings_emitted} "
            f"| errors={total_probe_errors + len(execution_errors)} | skipped_dedup={total_skipped_groups} "
            f"| confirmed={sum(1 for f in findings if f.confirmed)} "
            f"| log: {resolved_results_dir / 'vulnerabilities.csv'}"
        )
        return findings
    finally:
        STATE_RUN_ID.reset(token_reset)


# --------------------------------------------------------------------------
# 6. CLI Entrypoint
# --------------------------------------------------------------------------

def main(argv: Optional[list[str]] = None):
    ap = argparse.ArgumentParser(description="Schemathesis REST API Security Fuzzer (single and multi-target)")
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--spec", default=None,
                      help="Single-target mode: path/URL to one OpenAPI spec (.json/.yaml)")
    mode.add_argument("--targets", default=None,
                      help="Multi-target mode: comma-separated 'name=path' entries, "
                           "e.g. 'api1=openapi1.yaml,api2=openapi2.json'")
    ap.add_argument(
        "--payloads",
        default=None,
        help="Optional JSON payload file; without it, generate schema-valid cases from OpenAPI",
    )
    ap.add_argument("--base-url", default=None,
                    help="Override base_url for --spec mode")
    ap.add_argument("--base-urls", default=None,
                    help="Override per-target base_url for --targets mode, e.g. "
                         "'api1=http://localhost:8000,api2=http://localhost:8001'")
    ap.add_argument(
        "--allow-remote-schema",
        action="store_true",
        help="Explicitly allow loading an OpenAPI document from an HTTP(S) URL",
    )
    ap.add_argument("--auth-header", default=None,
                    help="Auth header (prefer FUZZ_AUTH_HEADER env var to avoid shell history leakage)")
    ap.add_argument("--results-dir", default=str(PROJECT_PATHS.results))
    ap.add_argument("--rate-limit-ms", type=int, default=200,
                    help="Delay in ms between requests within the same fingerprint group")
    ap.add_argument("--concurrency", type=int, default=10,
                    help="Maximum concurrent async requests")
    ap.add_argument("--global-rps", type=float, default=0,
                    help="Global requests-per-second limit (0 = unlimited)")
    ap.add_argument(
        "--rules",
        default=str(PROJECT_PATHS.config / "rules.json"),
        help="OWASP+CVE rules JSON file",
    )
    ap.add_argument("--proxy", default=None, help="Upstream HTTP/HTTPS proxy URL (e.g. http://127.0.0.1:8080)")
    ap.add_argument("--insecure", "-k", action="store_true", help="Disable SSL certificate verification")
    ap.add_argument("--http-version", choices=["http1", "http2", "auto"], default="http1", help="HTTP protocol version (default: http1)")
    ap.add_argument(
        "--resume",
        action="store_true",
        help="Skip fingerprints already confirmed or at max attempts in state.json",
    )
    args = ap.parse_args(argv)

    if args.spec:
        schema, base_url = load_schema(
            args.spec,
            args.base_url,
            allow_remote=args.allow_remote_schema,
        )
        target_name = Path(args.spec).stem.lower()
        targets = {target_name: (schema, base_url)}
        print(f"[INFO] Single-target mode: '{target_name}'")
        targets_desc = args.spec
    else:
        targets = load_targets(
            args.targets,
            args.base_urls,
            allow_remote_schema=args.allow_remote_schema,
        )
        print(f"[INFO] Multi-target mode: {sorted(targets)}")
        targets_desc = args.targets

    headers = {}
    auth_header = os.environ.get("FUZZ_AUTH_HEADER")
    if auth_header:
        print("[INFO] Loaded auth header from FUZZ_AUTH_HEADER environment variable.")
    elif args.auth_header:
        print("[WARNING] Passing --auth-header via CLI may expose tokens in shell history/ps. "
              "Prefer setting FUZZ_AUTH_HEADER in the environment.",
              file=sys.stderr)
        auth_header = args.auth_header
    if auth_header:
        k, _, v = auth_header.partition(":")
        headers[k.strip()] = v.strip()
    extra_json = os.environ.get("FUZZ_EXTRA_HEADERS_JSON")
    if extra_json:
        try:
            extra_map = json.loads(extra_json)
            if isinstance(extra_map, dict):
                for hk, hv in extra_map.items():
                    headers[str(hk).strip()] = str(hv).strip()
        except Exception as exc:
            logger.warning("Ignoring malformed FUZZ_EXTRA_HEADERS_JSON: %s", exc)

    user2_headers = {}
    auth_header_user2 = os.environ.get("FUZZ_AUTH_HEADER_USER2")
    if auth_header_user2:
        k2, _, v2 = auth_header_user2.partition(":")
        user2_headers[k2.strip()] = v2.strip()
        print("[INFO] Loaded secondary user auth header for cross-user BOLA/IDOR testing.")

    execute_rest_scan(
        targets=targets,
        targets_desc=targets_desc,
        headers=headers,
        user2_headers=user2_headers or None,
        payloads_path=args.payloads,
        rules_path=args.rules,
        results_dir=args.results_dir,
        concurrency=args.concurrency,
        rate_limit_ms=args.rate_limit_ms,
        global_rps=args.global_rps,
        proxy=args.proxy,
        insecure=args.insecure,
        resume_state=args.resume,
    )
