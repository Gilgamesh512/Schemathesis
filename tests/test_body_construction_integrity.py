"""Regression tests for AUD-02B-I: REST Request Body Construction & Baseline Integrity."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
import schemathesis

from modules.rest import run_schemathesis1 as rest


def _make_ma_payload(endpoint: str, method: str = "PUT", target_param: str = "role", payload_value="admin") -> rest.Payload:
    return rest.Payload(
        endpoint=endpoint,
        method=method,
        target_param=target_param,
        param_location="body",
        attack_type="MASS_ASSIGNMENT",
        payload_value=payload_value,
        owasp_category="API3:2023",
        context="schema_conformant",
    )


def test_strategy_failure_synthesizes_required_body_and_preserves_siblings_and_nested_objects():
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "Profile API", "version": "1.0.0"},
        "paths": {
            "/users/{id}/profile": {
                "put": {
                    "parameters": [
                        {"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}}
                    ],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["display_name", "age", "prefs"],
                                    "properties": {
                                        "display_name": {"type": "string", "minLength": 3},
                                        "age": {"type": "integer", "minimum": 18, "maximum": 120},
                                        "prefs": {
                                            "type": "object",
                                            "required": ["theme"],
                                            "properties": {
                                                "theme": {"type": "string", "enum": ["light", "dark"]},
                                            },
                                        },
                                    },
                                }
                            }
                        },
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            }
        },
    }

    schema = schemathesis.openapi.from_dict(spec)
    op = rest.find_operation(schema, "/users/{id}/profile", "PUT")
    assert op is not None

    with patch.object(op, "as_strategy", side_effect=RuntimeError("strategy failed")):
        baseline = rest.build_baseline_case(schema, op)

    assert isinstance(baseline.body, dict)
    assert baseline.media_type == "application/json"
    assert isinstance(baseline.body["display_name"], str)
    assert len(baseline.body["display_name"]) >= 3
    assert isinstance(baseline.body["age"], int)
    assert 18 <= baseline.body["age"] <= 120
    assert baseline.body["prefs"] == {"theme": "light"}

    snapshot_before = {
        "display_name": baseline.body["display_name"],
        "age": baseline.body["age"],
        "prefs": dict(baseline.body["prefs"]),
    }

    attack_role = rest.build_case(
        schema, op, _make_ma_payload("/users/{id}/profile", "PUT", "role", "admin"), baseline_case=baseline
    )
    attack_admin = rest.build_case(
        schema, op, _make_ma_payload("/users/{id}/profile", "PUT", "is_admin", True), baseline_case=baseline
    )

    # Sibling and nested required fields survive attack construction
    assert attack_role.body["display_name"] == snapshot_before["display_name"]
    assert attack_role.body["age"] == snapshot_before["age"]
    assert attack_role.body["prefs"] == {"theme": "light"}
    assert attack_role.body["role"] == "admin"
    assert "is_admin" not in attack_role.body

    assert attack_admin.body["display_name"] == snapshot_before["display_name"]
    assert attack_admin.body["prefs"] == {"theme": "light"}
    assert attack_admin.body["is_admin"] is True
    assert "role" not in attack_admin.body

    # Mutating nested dict in attack case does not contaminate baseline
    attack_role.body["prefs"]["theme"] = "mutated"
    assert baseline.body == snapshot_before
    assert "role" not in baseline.body
    assert "is_admin" not in baseline.body


def test_baseline_privilege_safety_blocks_unsafe_defaults_examples_and_enums():
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "Privilege Safety API", "version": "1.0.0"},
        "paths": {
            "/users": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": [
                                        "username",
                                        "is_admin",
                                        "role",
                                        "tier_role",
                                        "permissions",
                                    ],
                                    "properties": {
                                        "username": {"type": "string"},
                                        "is_admin": {"type": "boolean", "default": True, "example": True},
                                        "role": {"type": "string", "enum": ["admin", "superuser", "member"]},
                                        "tier_role": {"type": "string", "default": "administrator", "example": "root"},
                                        "permissions": {
                                            "type": "array",
                                            "default": ["manage_users"],
                                            "items": {"type": "string"},
                                        },
                                    },
                                }
                            }
                        },
                    },
                    "responses": {"201": {"description": "Created"}},
                }
            },
            "/impossible-priv": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["role"],
                                    "properties": {
                                        "role": {"type": "string", "enum": ["admin", "superuser"]},
                                    },
                                }
                            }
                        },
                    },
                    "responses": {"201": {"description": "Created"}},
                }
            },
            "/impossible-bool": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["is_admin"],
                                    "properties": {
                                        "is_admin": {"type": "boolean", "enum": [True]},
                                    },
                                }
                            }
                        },
                    },
                    "responses": {"201": {"description": "Created"}},
                }
            },
        },
    }

    schema = schemathesis.openapi.from_dict(spec)

    op_users = rest.find_operation(schema, "/users", "POST")
    assert op_users is not None
    baseline = rest.build_baseline_case(schema, op_users)
    assert baseline.body["is_admin"] is False
    assert baseline.body["role"] == "member"
    assert baseline.body["tier_role"] == "user"
    assert baseline.body["permissions"] == []

    # Even if strategy().example() succeeds and emits privileged values, baseline sanitizes them
    priv_strategy_case = schema.make_case(
        operation=op_users,
        method="POST",
        path="/users",
        body={
            "username": "alice",
            "is_admin": True,
            "role": "admin",
            "tier_role": "administrator",
            "permissions": ["manage_users"],
        },
        media_type="application/json",
    )
    mock_strategy = MagicMock()
    mock_strategy.return_value.example.return_value = priv_strategy_case
    with patch.object(op_users, "as_strategy", mock_strategy):
        sanitized_baseline = rest.build_baseline_case(schema, op_users)
    assert sanitized_baseline.body["username"] == "alice"
    assert sanitized_baseline.body["is_admin"] is False
    assert sanitized_baseline.body["role"] == "member"
    assert sanitized_baseline.body["tier_role"] == "user"
    assert sanitized_baseline.body["permissions"] == []

    # Required privilege fields with NO safe value must fail baseline construction cleanly
    for ep in ("/impossible-priv", "/impossible-bool"):
        op_bad = rest.find_operation(schema, ep, "POST")
        assert op_bad is not None
        with pytest.raises(ValueError):
            rest.build_baseline_case(schema, op_bad)


def test_ref_x_bundled_allof_oneof_anyof_and_cycle_failure():
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "Composition API", "version": "1.0.0"},
        "components": {
            "schemas": {
                "Base": {
                    "type": "object",
                    "required": ["account_name"],
                    "properties": {"account_name": {"type": "string"}},
                },
                "Address": {
                    "type": "object",
                    "required": ["city"],
                    "properties": {"city": {"type": "string"}},
                },
                "AllOfPayload": {
                    "allOf": [
                        {"$ref": "#/components/schemas/Base"},
                        {
                            "type": "object",
                            "required": ["address"],
                            "properties": {"address": {"$ref": "#/components/schemas/Address"}},
                        },
                    ]
                },
                "UnionPayload": {
                    "oneOf": [
                        {
                            "type": "object",
                            "required": ["email"],
                            "properties": {"email": {"type": "string", "format": "email"}},
                        },
                        {
                            "type": "object",
                            "required": ["phone"],
                            "properties": {"phone": {"type": "string"}},
                        },
                    ]
                },
                "NullableAnyOf": {
                    "anyOf": [
                        {"type": "null"},
                        {"$ref": "#/components/schemas/Address"},
                    ]
                },
            }
        },
        "paths": {
            "/allof": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {"application/json": {"schema": {"$ref": "#/components/schemas/AllOfPayload"}}},
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            },
            "/oneof": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {"application/json": {"schema": {"$ref": "#/components/schemas/UnionPayload"}}},
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            },
            "/anyof": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {"application/json": {"schema": {"$ref": "#/components/schemas/NullableAnyOf"}}},
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            },
        },
    }

    schema = schemathesis.openapi.from_dict(spec)

    # allOf + x-bundled nested $ref
    op_allof = rest.find_operation(schema, "/allof", "POST")
    assert op_allof is not None
    b_allof = rest.build_baseline_case(schema, op_allof)
    assert b_allof.body["account_name"] == "sample_text"
    assert b_allof.body["address"] == {"city": "sample_text"}

    # oneOf selects a single deterministic branch without merging branches
    op_oneof = rest.find_operation(schema, "/oneof", "POST")
    assert op_oneof is not None
    b_oneof = rest.build_baseline_case(schema, op_oneof)
    assert set(b_oneof.body.keys()) == {"email"}
    assert "phone" not in b_oneof.body

    # anyOf skips null and builds Address object
    op_anyof = rest.find_operation(schema, "/anyof", "POST")
    assert op_anyof is not None
    b_anyof = rest.build_baseline_case(schema, op_anyof)
    assert b_anyof.body == {"city": "sample_text"}

    # Cycle, depth overflow, and unresolved $ref must return None (never silently {})
    cyclic_bundled = {
        "$ref": "#/x-bundled/s1",
        "x-bundled": {
            "s1": {"$ref": "#/x-bundled/s2"},
            "s2": {"$ref": "#/x-bundled/s1"},
        },
    }
    unresolved_ref = {"$ref": "#/components/schemas/DoesNotExist"}
    deep_chain = {
        "type": "object",
        "required": ["a"],
        "properties": {
            "a": {
                "type": "object",
                "required": ["b"],
                "properties": {
                    "b": {
                        "type": "object",
                        "required": ["c"],
                        "properties": {
                            "c": {
                                "type": "object",
                                "required": ["d"],
                                "properties": {
                                    "d": {
                                        "type": "object",
                                        "required": ["e"],
                                        "properties": {
                                            "e": {"type": "object", "required": ["f"], "properties": {"f": {"type": "string"}}}
                                        },
                                    }
                                },
                            }
                        },
                    }
                },
            }
        },
    }
    assert rest._build_safe_json_body_sample(cyclic_bundled, {}) is None
    assert rest._build_safe_json_body_sample(unresolved_ref, {}) is None
    assert rest._build_safe_json_body_sample(deep_chain, {}) is None

    # Required broken schema refuses to emit incomplete attack body even when baseline_case=None
    broken_spec = {
        "openapi": "3.0.3",
        "info": {"title": "Broken", "version": "1.0.0"},
        "paths": {
            "/broken": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["role"],
                                    "properties": {"role": {"type": "string", "enum": ["admin"]}},
                                }
                            }
                        },
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            }
        },
    }
    broken_schema = schemathesis.openapi.from_dict(broken_spec)
    broken_op = rest.find_operation(broken_schema, "/broken", "POST")
    assert broken_op is not None
    with pytest.raises(ValueError):
        rest.build_case(broken_schema, broken_op, _make_ma_payload("/broken", "POST"), baseline_case=None)


def test_media_type_consistency_and_never_forcing_undeclared_application_json():
    body_obj = {
        "type": "object",
        "required": ["title"],
        "properties": {"title": {"type": "string"}},
    }
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "Media Consistency", "version": "1.0.0"},
        "paths": {
            "/prefer-json": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/merge-patch+json": {"schema": body_obj},
                            "application/json": {"schema": body_obj},
                        },
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            },
            "/xml-and-merge-patch": {
                "patch": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/xml": {"schema": body_obj},
                            "application/merge-patch+json": {"schema": body_obj},
                        },
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            },
            "/text-json-only": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "text/json": {"schema": body_obj},
                        },
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            },
            "/text-plain-only": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "text/plain": {"schema": body_obj},
                        },
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            },
        },
    }
    schema = schemathesis.openapi.from_dict(spec)

    # 1. Prefers application/json over other JSON subtypes
    op_pref = rest.find_operation(schema, "/prefer-json", "POST")
    b_pref = rest.build_baseline_case(schema, op_pref)
    a_pref = rest.build_case(schema, op_pref, _make_ma_payload("/prefer-json", "POST"), baseline_case=b_pref)
    assert b_pref.media_type == "application/json"
    assert a_pref.media_type == "application/json"
    assert b_pref.as_transport_kwargs(base_url="http://api.test")["headers"]["Content-Type"] == "application/json"
    assert a_pref.as_transport_kwargs(base_url="http://api.test")["headers"]["Content-Type"] == "application/json"

    # 2. Multi-media-type (xml + merge-patch+json) selects merge-patch+json and NEVER forces application/json
    op_mp = rest.find_operation(schema, "/xml-and-merge-patch", "PATCH")
    b_mp = rest.build_baseline_case(schema, op_mp)
    a_mp = rest.build_case(schema, op_mp, _make_ma_payload("/xml-and-merge-patch", "PATCH"), baseline_case=b_mp)
    assert b_mp.media_type == "application/merge-patch+json"
    assert a_mp.media_type == "application/merge-patch+json"
    assert b_mp.as_transport_kwargs(base_url="http://api.test")["headers"]["Content-Type"] == "application/merge-patch+json"
    assert a_mp.as_transport_kwargs(base_url="http://api.test")["headers"]["Content-Type"] == "application/merge-patch+json"

    # 3. text/json only
    op_tj = rest.find_operation(schema, "/text-json-only", "POST")
    b_tj = rest.build_baseline_case(schema, op_tj)
    a_tj = rest.build_case(schema, op_tj, _make_ma_payload("/text-json-only", "POST"), baseline_case=b_tj)
    assert b_tj.media_type == "text/json"
    assert a_tj.media_type == "text/json"

    # 4. Unsupported media type only (text/plain) refuses MA body construction
    op_tp = rest.find_operation(schema, "/text-plain-only", "POST")
    with pytest.raises(ValueError):
        rest.build_case(schema, op_tp, _make_ma_payload("/text-plain-only", "POST"), baseline_case=None)


def test_required_non_auth_query_header_params_and_auth_untouched():
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "Params & Auth API", "version": "1.0.0"},
        "components": {
            "securitySchemes": {
                "bearerAuth": {"type": "http", "scheme": "bearer"},
                "apiKeyHeader": {"type": "apiKey", "in": "header", "name": "X-API-Key"},
                "apiKeyQuery": {"type": "apiKey", "in": "query", "name": "api_key"},
            }
        },
        "security": [{"bearerAuth": []}, {"apiKeyHeader": []}, {"apiKeyQuery": []}],
        "paths": {
            "/orders": {
                "post": {
                    "parameters": [
                        {"name": "dry_run", "in": "query", "required": True, "schema": {"type": "boolean"}},
                        {"name": "optional_tag", "in": "query", "required": False, "schema": {"type": "string"}},
                        {"name": "X-Tenant-Id", "in": "header", "required": True, "schema": {"type": "string"}},
                    ],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["item"],
                                    "properties": {"item": {"type": "string"}},
                                }
                            }
                        },
                    },
                    "responses": {"201": {"description": "Created"}},
                }
            },
            "/no-body-ping": {
                "get": {
                    "responses": {"200": {"description": "OK"}},
                }
            },
        },
    }

    schema = schemathesis.openapi.from_dict(spec)
    op_orders = rest.find_operation(schema, "/orders", "POST")
    baseline = rest.build_baseline_case(schema, op_orders)
    attack = rest.build_case(schema, op_orders, _make_ma_payload("/orders", "POST"), baseline_case=baseline)

    b_kw = baseline.as_transport_kwargs(base_url="http://api.test")
    a_kw = attack.as_transport_kwargs(base_url="http://api.test")

    # Required non-auth query and header populated; optional query omitted
    assert b_kw["params"]["dry_run"] is False
    assert a_kw["params"]["dry_run"] is False
    assert "optional_tag" not in b_kw["params"]
    assert b_kw["headers"]["X-Tenant-Id"] == "sample_text"
    assert a_kw["headers"]["X-Tenant-Id"] == "sample_text"

    # Auth headers/query parameters must NOT be fabricated
    for hdr_map in (b_kw["headers"], a_kw["headers"]):
        lower_hdrs = {k.lower() for k in hdr_map}
        assert "authorization" not in lower_hdrs
        assert "x-api-key" not in lower_hdrs
    assert "api_key" not in b_kw["params"]
    assert "api_key" not in a_kw["params"]

    # Existing no-body operation retains compatible behavior
    op_ping = rest.find_operation(schema, "/no-body-ping", "GET")
    b_ping = rest.build_baseline_case(schema, op_ping)
    assert type(b_ping.body).__name__ == "NotSet"


def test_build_case_minimal_mock_without_baseline_remains_compatible():
    mock_op = MagicMock()
    mock_op.path = "/mock/items"
    mock_op.method = "POST"
    mock_op.definition.raw = None

    mock_schema = MagicMock()
    mock_schema.make_case.side_effect = lambda **kw: SimpleNamespace(**kw)

    case = rest.build_case(mock_schema, mock_op, _make_ma_payload("/mock/items", "POST"), baseline_case=None)
    assert case.body == {"role": "admin"}


def test_recursive_strategy_sanitization_nested_arrays_enums_and_immutability():
    import copy

    spec = {
        "openapi": "3.0.3",
        "info": {"title": "Recursive Sanitize API", "version": "1.0.0"},
        "components": {
            "schemas": {
                "MemberItem": {
                    "type": "object",
                    "required": ["username", "role", "is_admin"],
                    "properties": {
                        "username": {"type": "string"},
                        "role": {"type": "string", "enum": ["admin", "member", "user"]},
                        "is_admin": {"type": "boolean"},
                    },
                },
                "GroupEntry": {
                    "allOf": [
                        {
                            "type": "object",
                            "required": ["members"],
                            "properties": {
                                "members": {
                                    "type": "array",
                                    "items": {"$ref": "#/components/schemas/MemberItem"},
                                }
                            },
                        }
                    ]
                },
                "UsersBatch": {
                    "type": "object",
                    "required": ["users"],
                    "properties": {
                        "users": {
                            "type": "array",
                            "items": {"$ref": "#/components/schemas/MemberItem"},
                        },
                        "groups": {
                            "type": "array",
                            "items": {
                                "type": "array",
                                "items": {"$ref": "#/components/schemas/GroupEntry"},
                            },
                        },
                    },
                },
            }
        },
        "paths": {
            "/batch": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/UsersBatch"}
                            }
                        },
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            },
            "/req-unsafe-array": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["users"],
                                    "properties": {
                                        "users": {
                                            "type": "array",
                                            "items": {
                                                "type": "object",
                                                "required": ["username", "role"],
                                                "properties": {
                                                    "username": {"type": "string"},
                                                    "role": {"type": "string", "enum": ["admin", "superuser"]},
                                                },
                                            },
                                        }
                                    },
                                }
                            }
                        },
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            },
            "/opt-unsafe-array": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["users"],
                                    "properties": {
                                        "users": {
                                            "type": "array",
                                            "items": {
                                                "type": "object",
                                                "required": ["username"],
                                                "properties": {
                                                    "username": {"type": "string"},
                                                    "role": {"type": "string", "enum": ["admin", "superuser"]},
                                                },
                                            },
                                        }
                                    },
                                }
                            }
                        },
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            },
        },
    }

    schema = schemathesis.openapi.from_dict(spec)

    # 1-4 & 8. Nested array of objects (role=admin, is_admin=True), multi-level nested arrays,
    # safe enum selection, and original strategy body immutability
    op_batch = rest.find_operation(schema, "/batch", "POST")
    assert op_batch is not None
    raw_strategy_body = {
        "users": [
            {"username": "alice", "role": "admin", "is_admin": False},
            {"username": "bob", "role": "member", "is_admin": True},
        ],
        "groups": [
            [
                {
                    "members": [
                        {"username": "carol", "role": "superuser", "is_admin": True}
                    ]
                }
            ]
        ],
    }
    original_snapshot = copy.deepcopy(raw_strategy_body)

    strategy_case = schema.make_case(
        operation=op_batch,
        method="POST",
        path="/batch",
        body=raw_strategy_body,
        media_type="application/json",
    )
    mock_strategy = MagicMock()
    mock_strategy.return_value.example.return_value = strategy_case
    with patch.object(op_batch, "as_strategy", mock_strategy):
        baseline = rest.build_baseline_case(schema, op_batch)

    assert baseline.body["users"][0]["role"] in ("user", "member")
    assert baseline.body["users"][0]["is_admin"] is False
    assert baseline.body["users"][1]["role"] in ("user", "member")
    assert baseline.body["users"][1]["is_admin"] is False
    assert baseline.body["groups"][0][0]["members"][0]["role"] in ("user", "member")
    assert baseline.body["groups"][0][0]["members"][0]["is_admin"] is False
    # Original input body must not be mutated in-place
    assert raw_strategy_body == original_snapshot

    # 5. Unsafe enum on required sensitive field inside nested array must fail baseline construction
    op_req_unsafe = rest.find_operation(schema, "/req-unsafe-array", "POST")
    assert op_req_unsafe is not None
    unsafe_req_body = {"users": [{"username": "alice", "role": "admin"}]}
    unsafe_req_snapshot = copy.deepcopy(unsafe_req_body)
    req_strategy_case = schema.make_case(
        operation=op_req_unsafe,
        method="POST",
        path="/req-unsafe-array",
        body=unsafe_req_body,
        media_type="application/json",
    )
    mock_req_strategy = MagicMock()
    mock_req_strategy.return_value.example.return_value = req_strategy_case
    with patch.object(op_req_unsafe, "as_strategy", mock_req_strategy):
        with pytest.raises(ValueError):
            rest.build_baseline_case(schema, op_req_unsafe)
    assert unsafe_req_body == unsafe_req_snapshot

    # 6. Unsafe enum on optional sensitive field inside nested array is safely omitted
    op_opt_unsafe = rest.find_operation(schema, "/opt-unsafe-array", "POST")
    assert op_opt_unsafe is not None
    opt_strategy_case = schema.make_case(
        operation=op_opt_unsafe,
        method="POST",
        path="/opt-unsafe-array",
        body={"users": [{"username": "alice", "role": "admin"}]},
        media_type="application/json",
    )
    mock_opt_strategy = MagicMock()
    mock_opt_strategy.return_value.example.return_value = opt_strategy_case
    with patch.object(op_opt_unsafe, "as_strategy", mock_opt_strategy):
        opt_baseline = rest.build_baseline_case(schema, op_opt_unsafe)
    assert opt_baseline.body == {"users": [{"username": "alice"}]}

    # 7. Recursion/depth guard fails closed (returns None) without partially sanitized output
    deep_body = {"a": [{"b": [{"role": "admin"}]}]}
    assert rest._sanitize_strategy_body(deep_body, None, None, max_depth=2) is None
    assert deep_body == {"a": [{"b": [{"role": "admin"}]}]}

    # Also verify x-bundled array-item schema resolution directly
    bundled_schema = {
        "$ref": "#/x-bundled/root",
        "x-bundled": {
            "item": {
                "type": "object",
                "required": ["username", "role"],
                "properties": {
                    "username": {"type": "string"},
                    "role": {"type": "string", "enum": ["admin", "superuser"]},
                },
            },
            "root": {
                "type": "object",
                "required": ["items"],
                "properties": {
                    "items": {"type": "array", "items": {"$ref": "#/x-bundled/item"}}
                },
            },
        },
    }
    assert rest._sanitize_strategy_body({"items": [{"username": "u", "role": "admin"}]}, bundled_schema, None) is None


def test_recursive_ref_preserves_schema_context_and_enum_constraints():
    from unittest.mock import MagicMock, patch
    import pytest

    safe_spec = {
        "openapi": "3.0.3",
        "info": {"title": "RecursiveRefSafe", "version": "1.0.0"},
        "components": {
            "schemas": {
                "Node": {
                    "type": "object",
                    "required": ["name", "role"],
                    "properties": {
                        "name": {"type": "string"},
                        "role": {"type": "string", "enum": ["admin", "member"]},
                        "children": {
                            "type": "array",
                            "items": {"$ref": "#/components/schemas/Node"},
                        },
                    },
                }
            }
        },
        "paths": {
            "/nodes": {
                "put": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/Node"}
                            }
                        },
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            }
        },
    }

    schema = schemathesis.openapi.from_dict(safe_spec)
    op = rest.find_operation(schema, "/nodes", "PUT")
    assert op is not None

    dirty_tree = {
        "name": "root",
        "role": "admin",
        "children": [
            {
                "name": "child-1",
                "role": "admin",
                "children": [
                    {
                        "name": "grandchild-1",
                        "role": "admin",
                    }
                ],
            }
        ],
    }

    # Direct recursive $ref sanitization across 3 levels preserves enum constraints
    # at root, child, and grandchild (does not degrade to heuristic "user").
    sanitized_direct = rest._sanitize_strategy_body(
        dirty_tree,
        {"$ref": "#/components/schemas/Node"},
        safe_spec,
    )
    assert sanitized_direct == {
        "name": "root",
        "role": "member",
        "children": [
            {
                "name": "child-1",
                "role": "member",
                "children": [
                    {
                        "name": "grandchild-1",
                        "role": "member",
                    }
                ],
            }
        ],
    }

    # Schemathesis unrolls one level of recursion in op.definition.raw for /nodes,
    # so root and child-1 preserve the Node enum through build_baseline_case().
    strategy_mock = MagicMock()
    strategy_mock.example.return_value = schema.make_case(
        operation=op,
        body={
            "name": "root",
            "role": "admin",
            "children": [{"name": "child-1", "role": "admin"}],
        },
        media_type="application/json",
    )
    with patch.object(op, "as_strategy", return_value=strategy_mock):
        baseline_case = rest.build_baseline_case(schema, op)

    assert baseline_case.body == {
        "name": "root",
        "role": "member",
        "children": [
            {
                "name": "child-1",
                "role": "member",
            }
        ],
    }

    # Recursive descendant with an unsafe-only required enum must fail closed rather than
    # falling back to heuristic values because the same $ref already appeared in an ancestor.
    unsafe_descendant_spec = {
        "openapi": "3.0.3",
        "info": {"title": "RecursiveRefUnsafeDescendant", "version": "1.0.0"},
        "components": {
            "schemas": {
                "ChildNode": {
                    "type": "object",
                    "required": ["name", "role"],
                    "properties": {
                        "name": {"type": "string"},
                        "role": {"type": "string", "enum": ["admin", "superuser"]},
                        "children": {
                            "type": "array",
                            "items": {"$ref": "#/components/schemas/ChildNode"},
                        },
                    },
                },
                "Wrapper": {
                    "type": "object",
                    "required": ["title", "nodes"],
                    "properties": {
                        "title": {"type": "string"},
                        "nodes": {
                            "type": "array",
                            "items": {"$ref": "#/components/schemas/ChildNode"},
                        },
                    },
                },
            }
        },
        "paths": {
            "/tree": {
                "put": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/Wrapper"}
                            }
                        },
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            }
        },
    }

    unsafe_schema = schemathesis.openapi.from_dict(unsafe_descendant_spec)
    unsafe_op = rest.find_operation(unsafe_schema, "/tree", "PUT")
    assert unsafe_op is not None

    # Direct recursive check at depth 2: Root ChildNode (sanitizable if not unsafe) vs unsafe ChildNode
    assert (
        rest._sanitize_strategy_body(
            {
                "title": "org",
                "nodes": [
                    {
                        "name": "n1",
                        "role": "admin",
                        "children": [{"name": "n2", "role": "superuser"}],
                    }
                ],
            },
            {"$ref": "#/components/schemas/Wrapper"},
            unsafe_descendant_spec,
        )
        is None
    )

    # Also prove build_baseline_case fails closed when strategy returns recursive unsafe descendant
    # on a schema where Wrapper allows building only after strategy fallback isn't allowed.
    strategy_mock_unsafe = MagicMock()
    strategy_mock_unsafe.example.return_value = unsafe_schema.make_case(
        operation=unsafe_op,
        body={
            "title": "org",
            "nodes": [
                {
                    "name": "n1",
                    "role": "admin",
                    "children": [{"name": "n2", "role": "admin"}],
                }
            ],
        },
        media_type="application/json",
    )
    with patch.object(unsafe_op, "as_strategy", return_value=strategy_mock_unsafe):
        with pytest.raises(ValueError, match="Cannot build safe non-privileged baseline body"):
            rest.build_baseline_case(unsafe_schema, unsafe_op)


def test_sensitive_numeric_fields_without_schema_fail_closed():
    from unittest.mock import MagicMock, patch
    import pytest

    # Non-sensitive numeric fields without schema are preserved; sensitive numeric fields fail closed.
    assert rest._sanitize_strategy_body({"username": "alice", "age": 42}, None, None) == {
        "username": "alice",
        "age": 42,
    }
    assert rest._sanitize_strategy_body(
        {"username": "alice", "access_level": 99, "age": 42},
        None,
        None,
    ) is None
    assert rest._sanitize_strategy_body(
        {"users": [{"username": "alice", "access_level": 99}]},
        None,
        None,
    ) is None

    # With a schema where obj_props is known: undeclared optional sensitive numeric is omitted,
    # whereas declared required sensitive numeric without prop_schema fails closed.
    schema_with_extra = {
        "type": "object",
        "required": ["username"],
        "properties": {"username": {"type": "string"}},
    }
    assert rest._sanitize_strategy_body(
        {"username": "alice", "access_level": 99},
        schema_with_extra,
        None,
    ) == {"username": "alice"}

    schema_req_missing_prop = {
        "type": "object",
        "required": ["username", "access_level"],
        "properties": {"username": {"type": "string"}},
    }
    assert rest._sanitize_strategy_body(
        {"username": "alice", "access_level": 99},
        schema_req_missing_prop,
        None,
    ) is None

    # Through build_baseline_case with an unconstrained object schema (no properties defined):
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "FreeformObj", "version": "1.0.0"},
        "paths": {
            "/freeform": {
                "put": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {"type": "object"}
                            }
                        },
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            }
        },
    }
    schema = schemathesis.openapi.from_dict(spec)
    op = rest.find_operation(schema, "/freeform", "PUT")
    assert op is not None
    strategy_mock = MagicMock()
    strategy_mock.example.return_value = schema.make_case(
        operation=op,
        body={"username": "alice", "access_level": 99},
        media_type="application/json",
    )
    with patch.object(op, "as_strategy", return_value=strategy_mock):
        with pytest.raises(ValueError, match="Cannot build safe non-privileged baseline body"):
            rest.build_baseline_case(schema, op)


def test_ambiguous_oneof_anyof_branches_fail_closed_or_omit_safely():
    ambiguous_schema = {
        "oneOf": [
            {
                "type": "object",
                "required": ["username", "email"],
                "properties": {
                    "username": {"type": "string"},
                    "email": {"type": "string"},
                    "role": {"type": "string", "enum": ["user", "admin"]},
                },
            },
            {
                "type": "object",
                "required": ["username", "phone", "role"],
                "properties": {
                    "username": {"type": "string"},
                    "phone": {"type": "string"},
                    "role": {"type": "string", "enum": ["admin", "superuser"]},
                },
            },
        ]
    }

    # Partial overlap ("username" only, missing both "email" and "phone") is ambiguous.
    # Because "role" is required in a candidate branch, sanitizer must fail closed rather than
    # selecting Branch 1 from partial key overlap.
    assert (
        rest._sanitize_strategy_body(
            {"username": "alice", "role": "admin"},
            ambiguous_schema,
            None,
        )
        is None
    )

    # Unambiguous full structural match with Branch 1 selects Branch 1 and sanitizes role -> "user".
    assert rest._sanitize_strategy_body(
        {"username": "alice", "email": "alice@example.com", "role": "admin"},
        ambiguous_schema,
        None,
    ) == {"username": "alice", "email": "alice@example.com", "role": "user"}

    # Two compatible branches both match body keys where sensitive fields are optional:
    # ambiguous resolution must omit sensitive fields rather than retaining privileged values.
    overlapping_optional_schema = {
        "anyOf": [
            {
                "type": "object",
                "required": ["username"],
                "properties": {
                    "username": {"type": "string"},
                    "role": {"type": "string", "enum": ["user", "admin"]},
                    "is_admin": {"type": "boolean"},
                },
            },
            {
                "type": "object",
                "required": ["username"],
                "properties": {
                    "username": {"type": "string"},
                    "role": {"type": "string", "enum": ["member", "admin"]},
                    "is_admin": {"type": "boolean"},
                },
            },
        ]
    }
    assert rest._sanitize_strategy_body(
        {"username": "alice", "role": "admin", "is_admin": True},
        overlapping_optional_schema,
        None,
    ) == {"username": "alice"}


def test_build_baseline_safe_parent_fails_closed_on_unsafe_descendant():
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "SafeParentUnsafeChild", "version": "1.0.0"},
        "components": {
            "schemas": {
                "SafeParent": {
                    "type": "object",
                    "required": ["name", "role"],
                    "properties": {
                        "name": {"type": "string"},
                        "role": {"type": "string", "enum": ["admin", "member"]},
                    },
                },
                "UnsafeChild": {
                    "type": "object",
                    "required": ["name", "role"],
                    "properties": {
                        "name": {"type": "string"},
                        "role": {"type": "string", "enum": ["admin", "superuser"]},
                    },
                },
                "ParentWithChildren": {
                    "type": "object",
                    "required": ["name", "role", "children"],
                    "properties": {
                        "name": {"type": "string"},
                        "role": {"type": "string", "enum": ["admin", "member"]},
                        "children": {
                            "type": "array",
                            "items": {"$ref": "#/components/schemas/UnsafeChild"},
                        },
                    },
                },
            }
        },
        "paths": {
            "/parent-only": {
                "put": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/SafeParent"}
                            }
                        },
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            },
            "/parent-with-child": {
                "put": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/ParentWithChildren"}
                            }
                        },
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            },
        },
    }

    schema = schemathesis.openapi.from_dict(spec)
    op_parent = rest.find_operation(schema, "/parent-only", "PUT")
    op_parent_child = rest.find_operation(schema, "/parent-with-child", "PUT")
    assert op_parent is not None
    assert op_parent_child is not None

    # 1. Parent alone produces a valid safe baseline ("role" -> "member") via both strategy and fallback.
    strat_parent = MagicMock()
    strat_parent.example.return_value = schema.make_case(
        operation=op_parent,
        body={"name": "parent", "role": "admin"},
        media_type="application/json",
    )
    with patch.object(op_parent, "as_strategy", return_value=strat_parent):
        parent_baseline = rest.build_baseline_case(schema, op_parent)
    assert parent_baseline.body == {"name": "parent", "role": "member"}

    with patch.object(op_parent, "as_strategy", side_effect=RuntimeError("strategy failed")):
        fallback_parent_baseline = rest.build_baseline_case(schema, op_parent)
    assert fallback_parent_baseline.body["role"] == "member"

    # 2. On the parent-child operation itself, empty children succeeds (parent schema is safe),
    # whereas an UnsafeChild descendant fails closed with ValueError.
    strat_no_child = MagicMock()
    strat_no_child.example.return_value = schema.make_case(
        operation=op_parent_child,
        body={"name": "parent", "role": "admin", "children": []},
        media_type="application/json",
    )
    with patch.object(op_parent_child, "as_strategy", return_value=strat_no_child):
        empty_child_baseline = rest.build_baseline_case(schema, op_parent_child)
    assert empty_child_baseline.body == {"name": "parent", "role": "member", "children": []}

    strat_with_unsafe_child = MagicMock()
    strat_with_unsafe_child.example.return_value = schema.make_case(
        operation=op_parent_child,
        body={
            "name": "parent",
            "role": "admin",
            "children": [{"name": "child-1", "role": "admin"}],
        },
        media_type="application/json",
    )
    with patch.object(op_parent_child, "as_strategy", return_value=strat_with_unsafe_child):
        with pytest.raises(ValueError, match="Cannot build safe non-privileged baseline body"):
            rest.build_baseline_case(schema, op_parent_child)


def test_build_baseline_case_handles_ambiguous_oneof_anyof_variants():
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "AmbiguousCombinersAPI", "version": "1.0.0"},
        "paths": {
            "/oneof-required-ambiguous": {
                "put": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "oneOf": [
                                        {
                                            "type": "object",
                                            "required": ["username", "email"],
                                            "properties": {
                                                "username": {"type": "string"},
                                                "email": {"type": "string"},
                                                "role": {"type": "string", "enum": ["user", "admin"]},
                                            },
                                        },
                                        {
                                            "type": "object",
                                            "required": ["username", "phone", "role"],
                                            "properties": {
                                                "username": {"type": "string"},
                                                "phone": {"type": "string"},
                                                "role": {"type": "string", "enum": ["admin", "superuser"]},
                                            },
                                        },
                                    ]
                                }
                            }
                        },
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            },
            "/anyof-optional-ambiguous": {
                "put": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "anyOf": [
                                        {
                                            "type": "object",
                                            "required": ["username"],
                                            "properties": {
                                                "username": {"type": "string"},
                                                "role": {"type": "string", "enum": ["user", "admin"]},
                                                "is_admin": {"type": "boolean"},
                                            },
                                        },
                                        {
                                            "type": "object",
                                            "required": ["username"],
                                            "properties": {
                                                "username": {"type": "string"},
                                                "role": {"type": "string", "enum": ["member", "admin"]},
                                                "is_admin": {"type": "boolean"},
                                            },
                                        },
                                    ]
                                }
                            }
                        },
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            },
        },
    }

    schema = schemathesis.openapi.from_dict(spec)
    op_req = rest.find_operation(schema, "/oneof-required-ambiguous", "PUT")
    op_opt = rest.find_operation(schema, "/anyof-optional-ambiguous", "PUT")
    assert op_req is not None
    assert op_opt is not None

    # 1. Ambiguous required sensitive field fails closed through build_baseline_case()
    strat_req = MagicMock()
    strat_req.example.return_value = schema.make_case(
        operation=op_req,
        body={"username": "alice", "role": "admin"},
        media_type="application/json",
    )
    with patch.object(op_req, "as_strategy", return_value=strat_req):
        with pytest.raises(ValueError, match="Cannot build safe non-privileged baseline body"):
            rest.build_baseline_case(schema, op_req)

    # 2. Ambiguous optional sensitive fields are safely omitted through build_baseline_case()
    strat_opt = MagicMock()
    strat_opt.example.return_value = schema.make_case(
        operation=op_opt,
        body={"username": "alice", "role": "admin", "is_admin": True},
        media_type="application/json",
    )
    with patch.object(op_opt, "as_strategy", return_value=strat_opt):
        baseline_opt = rest.build_baseline_case(schema, op_opt)
    assert baseline_opt.body == {"username": "alice"}


def test_nested_dot_and_bracket_body_mutation_preserves_siblings_and_baseline():
    import copy

    spec = {
        "openapi": "3.0.3",
        "info": {"title": "NestedBodyAPI", "version": "1.0.0"},
        "paths": {
            "/accounts": {
                "put": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["tenant", "user", "items"],
                                    "properties": {
                                        "tenant": {"type": "string"},
                                        "user": {
                                            "type": "object",
                                            "required": ["name", "email"],
                                            "properties": {
                                                "name": {"type": "string"},
                                                "email": {"type": "string"},
                                            },
                                        },
                                        "items": {
                                            "type": "array",
                                            "minItems": 2,
                                            "items": {
                                                "type": "object",
                                                "required": ["name", "qty"],
                                                "properties": {
                                                    "name": {"type": "string"},
                                                    "qty": {"type": "integer"},
                                                },
                                            },
                                        },
                                    },
                                }
                            }
                        },
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            }
        },
    }

    schema = schemathesis.openapi.from_dict(spec)
    op = rest.find_operation(schema, "/accounts", "PUT")
    assert op is not None

    baseline_body = {
        "tenant": "acme",
        "user": {"name": "alice", "email": "alice@example.com"},
        "items": [
            {"name": "widget", "qty": 2},
            {"name": "gadget", "qty": 5},
        ],
    }
    baseline = schema.make_case(
        operation=op,
        method="PUT",
        path="/accounts",
        body=copy.deepcopy(baseline_body),
        media_type="application/json",
    )

    # 1. Nested dot-path mutation
    dot_payload = rest.Payload(
        endpoint="/accounts",
        method="PUT",
        target_param="user.email",
        param_location="body",
        attack_type="SQL_INJECTION",
        payload_value="' OR '1'='1",
    )
    dot_case = rest.build_case(schema, op, dot_payload, baseline_case=baseline)
    assert "user.email" not in dot_case.body
    assert dot_case.body["user"] == {"name": "alice", "email": "' OR '1'='1"}
    assert dot_case.body["tenant"] == "acme"
    assert dot_case.body["items"] == baseline_body["items"]

    # 2. Nested bracket/index mutation
    bracket_payload = rest.Payload(
        endpoint="/accounts",
        method="PUT",
        target_param="items[0].name",
        param_location="body",
        attack_type="XSS",
        payload_value="<script>alert(1)</script>",
    )
    bracket_case = rest.build_case(schema, op, bracket_payload, baseline_case=baseline)
    assert "items[0].name" not in bracket_case.body
    assert bracket_case.body["items"][0] == {"name": "<script>alert(1)</script>", "qty": 2}
    assert bracket_case.body["items"][1] == {"name": "gadget", "qty": 5}
    assert bracket_case.body["user"] == {"name": "alice", "email": "alice@example.com"}

    # Mutating attack cases and baseline immutability
    dot_case.body["items"][0]["qty"] = 999
    assert baseline.body == baseline_body
    assert bracket_case.body["items"][0]["qty"] == 2


def test_non_object_json_bodies_array_and_scalar_preserved_and_guarded():
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "NonObjectBodyAPI", "version": "1.0.0"},
        "paths": {
            "/batch-items": {
                "post": {
                    "parameters": [{"name": "dry_run", "in": "query", "required": True, "schema": {"type": "boolean"}}],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "array",
                                    "items": {
                                        "type": "object",
                                        "required": ["name", "qty"],
                                        "properties": {
                                            "name": {"type": "string"},
                                            "qty": {"type": "integer"},
                                        },
                                    },
                                }
                            }
                        },
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            },
            "/scalar-str": {
                "post": {
                    "parameters": [{"name": "tag", "in": "query", "required": False, "schema": {"type": "string"}}],
                    "requestBody": {
                        "required": True,
                        "content": {"application/json": {"schema": {"type": "string"}}},
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            },
            "/scalar-num": {
                "post": {
                    "parameters": [{"name": "mode", "in": "query", "required": False, "schema": {"type": "string"}}],
                    "requestBody": {
                        "required": True,
                        "content": {"application/json": {"schema": {"type": "integer"}}},
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            },
            "/scalar-bool": {
                "post": {
                    "parameters": [{"name": "mode", "in": "query", "required": False, "schema": {"type": "string"}}],
                    "requestBody": {
                        "required": True,
                        "content": {"application/json": {"schema": {"type": "boolean"}}},
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            },
        },
    }

    schema = schemathesis.openapi.from_dict(spec)

    # 1. Array body preservation on both body-index and query attacks
    op_arr = rest.find_operation(schema, "/batch-items", "POST")
    assert op_arr is not None
    arr_baseline_body = [{"name": "alpha", "qty": 1}, {"name": "beta", "qty": 2}]
    arr_baseline = schema.make_case(
        operation=op_arr,
        method="POST",
        path="/batch-items",
        query={"dry_run": False},
        body=[dict(x) for x in arr_baseline_body],
        media_type="application/json",
    )

    arr_body_attack = rest.build_case(
        schema,
        op_arr,
        rest.Payload(
            endpoint="/batch-items",
            method="POST",
            target_param="[0].name",
            param_location="body",
            attack_type="SSTI",
            payload_value="{{9187*8431}}",
        ),
        baseline_case=arr_baseline,
    )
    assert isinstance(arr_body_attack.body, list)
    assert arr_body_attack.body == [{"name": "{{9187*8431}}", "qty": 1}, {"name": "beta", "qty": 2}]
    assert arr_baseline.body == arr_baseline_body

    arr_query_attack = rest.build_case(
        schema,
        op_arr,
        rest.Payload(
            endpoint="/batch-items",
            method="POST",
            target_param="dry_run",
            param_location="query",
            attack_type="SQL_INJECTION",
            payload_value="1' OR '1'='1",
        ),
        baseline_case=arr_baseline,
    )
    assert arr_query_attack.body == arr_baseline_body
    assert arr_query_attack.as_transport_kwargs(base_url="http://api.test")["json"] == arr_baseline_body

    # Object-field mutation on array body must fail cleanly instead of coercing to {}
    with pytest.raises(ValueError):
        rest.build_case(
            schema,
            op_arr,
            _make_ma_payload("/batch-items", "POST", "role", "admin"),
            baseline_case=arr_baseline,
        )

    # 2. Scalar bodies (str, int, bool) preserved across query mutation & whole-scalar replacement,
    #    and reject object/nested mutations cleanly.
    for ep, param, init_val, new_val in (
        ("/scalar-str", "tag", "hello", "injected"),
        ("/scalar-num", "mode", 42, 99),
        ("/scalar-bool", "mode", True, False),
    ):
        op_s = rest.find_operation(schema, ep, "POST")
        assert op_s is not None
        s_baseline = schema.make_case(
            operation=op_s,
            method="POST",
            path=ep,
            query={param: "v1"},
            body=init_val,
            media_type="application/json",
        )
        q_attack = rest.build_case(
            schema,
            op_s,
            rest.Payload(
                endpoint=ep,
                method="POST",
                target_param=param,
                param_location="query",
                attack_type="XSS",
                payload_value="<script>alert(1)</script>",
            ),
            baseline_case=s_baseline,
        )
        assert q_attack.body == init_val
        assert type(q_attack.body) is type(init_val)
        assert q_attack.as_transport_kwargs(base_url="http://api.test")["json"] == init_val

        whole_attack = rest.build_case(
            schema,
            op_s,
            rest.Payload(
                endpoint=ep,
                method="POST",
                target_param="",
                param_location="body",
                attack_type="BOUNDARY_ANALYSIS",
                payload_value=new_val,
            ),
            baseline_case=s_baseline,
        )
        assert whole_attack.body == new_val

        with pytest.raises(ValueError):
            rest.build_case(
                schema,
                op_s,
                _make_ma_payload(ep, "POST", "user.role", "admin"),
                baseline_case=s_baseline,
            )


def test_required_non_auth_query_headers_preserved_on_baseline_none_and_fallback():
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "FallbackSiblingsAPI", "version": "1.0.0"},
        "components": {
            "securitySchemes": {
                "bearerAuth": {"type": "http", "scheme": "bearer"},
                "apiKeyHeader": {"type": "apiKey", "in": "header", "name": "X-API-Key"},
                "apiKeyQuery": {"type": "apiKey", "in": "query", "name": "api_key"},
            }
        },
        "security": [{"bearerAuth": []}, {"apiKeyHeader": []}, {"apiKeyQuery": []}],
        "paths": {
            "/items/{id}": {
                "put": {
                    "parameters": [
                        {"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}},
                        {"name": "dry_run", "in": "query", "required": True, "schema": {"type": "boolean"}},
                        {"name": "filter", "in": "query", "required": True, "schema": {"type": "string"}},
                        {"name": "optional_q", "in": "query", "required": False, "schema": {"type": "string"}},
                        {"name": "X-Tenant-Id", "in": "header", "required": True, "schema": {"type": "string"}},
                    ],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["title"],
                                    "properties": {"title": {"type": "string"}},
                                }
                            }
                        },
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            }
        },
    }

    schema = schemathesis.openapi.from_dict(spec)
    op = rest.find_operation(schema, "/items/{id}", "PUT")
    assert op is not None

    # 1. Direct build_case(..., baseline_case=None) preserves required non-auth query/headers
    #    and overwrites target header case-insensitively without duplicate header entries.
    hdr_payload = rest.Payload(
        endpoint="/items/{id}",
        method="PUT",
        target_param="x-tenant-id",
        param_location="header",
        attack_type="SQL_INJECTION",
        payload_value="1' OR '1'='1",
    )
    hdr_case = rest.build_case(schema, op, hdr_payload, baseline_case=None)
    hdr_kw = hdr_case.as_transport_kwargs(base_url="http://api.test")
    assert hdr_kw["params"]["dry_run"] is False
    assert hdr_kw["params"]["filter"] == "sample_text"
    assert "optional_q" not in hdr_kw["params"]
    assert "api_key" not in hdr_kw["params"]
    tenant_keys = [k for k in hdr_kw["headers"] if k.lower() == "x-tenant-id"]
    assert tenant_keys == ["x-tenant-id"]
    assert hdr_kw["headers"]["x-tenant-id"] == "1' OR '1'='1"
    lower_hdrs = {k.lower() for k in hdr_kw["headers"]}
    assert "authorization" not in lower_hdrs
    assert "x-api-key" not in lower_hdrs

    # 2. prepare_cases() fallback to build_case(..., baseline_case=None) preserves required siblings
    targets = {"api": (schema, "http://api.test")}
    body_payload = _make_ma_payload("/items/{id}", "PUT", "role", "admin")
    body_payload.target_app = "api"
    query_payload = rest.Payload(
        endpoint="/items/{id}",
        method="PUT",
        target_param="filter",
        param_location="query",
        attack_type="XSS",
        payload_value="<script>alert(1)</script>",
        target_app="api",
    )

    with patch.object(rest, "build_baseline_case", side_effect=RuntimeError("baseline failed")):
        prepared = rest.prepare_cases([body_payload, query_payload], targets)

    assert len(prepared) == 2
    assert prepared[0].baseline_case is None
    b_kw = prepared[0].case.as_transport_kwargs(base_url="http://api.test")
    assert b_kw["params"] == {"dry_run": False, "filter": "sample_text"}
    assert b_kw["headers"]["X-Tenant-Id"] == "sample_text"
    assert b_kw["json"] == {"title": "sample_text", "role": "admin"}
    assert "authorization" not in {k.lower() for k in b_kw["headers"]}
    assert "x-api-key" not in {k.lower() for k in b_kw["headers"]}

    q_kw = prepared[1].case.as_transport_kwargs(base_url="http://api.test")
    assert q_kw["params"] == {"dry_run": False, "filter": "<script>alert(1)</script>"}
    assert q_kw["headers"]["X-Tenant-Id"] == "sample_text"


def test_invalid_nested_body_paths_fail_controlled_without_flattening_or_corrupting():
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "InvalidNestedPathAPI", "version": "1.0.0"},
        "paths": {
            "/profiles": {
                "put": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["user", "items"],
                                    "properties": {
                                        "user": {"type": "string"},
                                        "items": {
                                            "type": "array",
                                            "minItems": 1,
                                            "items": {"type": "string"},
                                        },
                                    },
                                }
                            }
                        },
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            }
        },
    }

    schema = schemathesis.openapi.from_dict(spec)
    op = rest.find_operation(schema, "/profiles", "PUT")
    assert op is not None
    baseline_body = {"user": "alice", "items": ["first"]}
    baseline = schema.make_case(
        operation=op,
        method="PUT",
        path="/profiles",
        body=dict(baseline_body),
        media_type="application/json",
    )

    invalid_paths = [
        "",
        ".user",
        "user.",
        "user..email",
        "items[]",
        "items[-1]",
        "items[abc]",
        "items[0",
        "items[0]name",
        "user.email",       # container mismatch (user is str, not dict)
        "items[0].name",    # container mismatch (items[0] is str, not dict)
        "items[5]",         # out of bounds
        "missing.email",    # missing intermediate key
    ]

    payloads = []
    for bad_path in invalid_paths:
        p = _make_ma_payload("/profiles", "PUT", bad_path, "admin")
        p.target_app = "api"
        payloads.append(p)
        with pytest.raises(ValueError):
            rest.build_case(schema, op, p, baseline_case=baseline)

    # prepare_cases() skips all invalid paths safely without flattening keys or mutating baseline
    prepared = rest.prepare_cases(payloads, {"api": (schema, "http://api.test")})
    assert prepared == []
    assert baseline.body == baseline_body


def test_string_constraint_synthesis_pattern_format_length_and_examples():
    import jsonschema

    def _validate(instance, sch):
        jsonschema.Draft202012Validator(
            sch, format_checker=jsonschema.Draft202012Validator.FORMAT_CHECKER
        ).validate(instance)

    # 1. Valid default / example satisfying pattern (and invalid default skipped)
    sch_default_ok = {
        "type": "string",
        "pattern": r"^[A-Z]{3}-[0-9]{4}$",
        "default": "XYZ-9876",
    }
    val = rest._synthesize_string_value(sch_default_ok, field_name="code", sensitive=False)
    assert val == "XYZ-9876"
    _validate(val, sch_default_ok)

    sch_bad_default_good_example = {
        "type": "string",
        "pattern": r"^[A-Z]{3}-[0-9]{4}$",
        "default": "not-valid",
        "example": "ABC-1234",
    }
    val = rest._synthesize_string_value(sch_bad_default_good_example, field_name="code", sensitive=False)
    assert val == "ABC-1234"
    _validate(val, sch_bad_default_good_example)

    # Invalid default and invalid example are both rejected; deterministic synthesis succeeds
    sch_both_bad = {
        "type": "string",
        "pattern": r"^[A-Z]{3}-[0-9]{4}$",
        "default": "bad-1",
        "example": "bad-2",
    }
    val = rest._synthesize_string_value(sch_both_bad, field_name="code", sensitive=False)
    assert val == "AAA-0000"
    assert val not in ("bad-1", "bad-2")
    _validate(val, sch_both_bad)

    # 2. Deterministic generation for common safe regexes without default/example
    for pat in (
        r"^[A-Z]{3}-[0-9]{4}$",
        r"^[a-z0-9_]+$",
        r"^[a-z]+-[0-9]+$",
        r"^(?:foo|bar)[0-9]{2}$",
    ):
        sch = {"type": "string", "pattern": pat}
        v1 = rest._synthesize_string_value(sch, field_name="token_tag", sensitive=False)
        v2 = rest._synthesize_string_value(sch, field_name="token_tag", sensitive=False)
        assert v1 is not rest._BODY_GEN_FAILED
        assert v1 == v2
        _validate(v1, sch)

    # 3. pattern + minLength / maxLength combined (anchored vs unanchored)
    sch_len_pat = {
        "type": "string",
        "pattern": r"^[a-z0-9_]+$",
        "minLength": 6,
        "maxLength": 10,
    }
    v_len = rest._synthesize_string_value(sch_len_pat, field_name="slug", sensitive=False)
    assert isinstance(v_len, str) and 6 <= len(v_len) <= 10
    _validate(v_len, sch_len_pat)

    sch_range_pat = {
        "type": "string",
        "pattern": r"^[A-Z]{2,4}-[0-9]{2}$",
        "minLength": 7,
        "maxLength": 7,
    }
    v_range = rest._synthesize_string_value(sch_range_pat, field_name="ref_id", sensitive=False)
    assert v_range == "AAAA-00"
    _validate(v_range, sch_range_pat)

    sch_unanchored_pad = {
        "type": "string",
        "pattern": r"[A-Z]{3}",
        "minLength": 5,
    }
    v_unanchored = rest._synthesize_string_value(sch_unanchored_pad, field_name="tag", sensitive=False)
    assert v_unanchored == "AAAxx"
    _validate(v_unanchored, sch_unanchored_pad)

    # 4. format + pattern combined (email + URI prefix pattern)
    sch_email_pat = {
        "type": "string",
        "format": "email",
        "pattern": r"^user_[a-z]+@corp\.com$",
    }
    v_email = rest._synthesize_string_value(sch_email_pat, field_name="contact", sensitive=False)
    assert v_email == "user_a@corp.com"
    _validate(v_email, sch_email_pat)

    sch_uri_pat = {
        "type": "string",
        "format": "uri",
        "pattern": r"^https://api\.example\.com/[a-z0-9_-]+$",
    }
    v_uri = rest._synthesize_string_value(sch_uri_pat, field_name="callback", sensitive=False)
    assert v_uri == "https://api.example.com/a"
    _validate(v_uri, sch_uri_pat)

    sch_email_example = {
        "type": "string",
        "format": "email",
        "pattern": r"@internal\.local$",
        "default": "not-an-email-internal.local",
        "example": "alice@internal.local",
    }
    v_email_ex = rest._synthesize_string_value(sch_email_example, field_name="contact", sensitive=False)
    assert v_email_ex == "alice@internal.local"
    _validate(v_email_ex, sch_email_example)

    # enum filtered against pattern + length (not accepted blindly)
    sch_enum = {
        "type": "string",
        "enum": ["bad", "OK_1", "GOOD_99"],
        "pattern": r"^[A-Z]+_[0-9]{2}$",
        "minLength": 6,
    }
    v_enum = rest._synthesize_string_value(sch_enum, field_name="code", sensitive=False)
    assert v_enum == "GOOD_99"
    _validate(v_enum, sch_enum)

    # End-to-end baseline + attack body synthesis passes jsonschema
    body_schema = {
        "type": "object",
        "required": ["order_code", "corp_email", "slug"],
        "properties": {
            "order_code": {"type": "string", "pattern": r"^[A-Z]{3}-[0-9]{4}$"},
            "corp_email": {"type": "string", "format": "email", "pattern": r"^user_[a-z]+@corp\.com$"},
            "slug": {"type": "string", "pattern": r"^[a-z0-9_]+$", "minLength": 5, "maxLength": 12},
        },
    }
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "StringConstraintsAPI", "version": "1.0.0"},
        "paths": {
            "/orders": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {"application/json": {"schema": body_schema}},
                    },
                    "responses": {"201": {"description": "Created"}},
                }
            }
        },
    }
    schema = schemathesis.openapi.from_dict(spec)
    op = rest.find_operation(schema, "/orders", "POST")
    assert op is not None
    with patch.object(op, "as_strategy", side_effect=RuntimeError("strategy failed")):
        baseline = rest.build_baseline_case(schema, op)
    _validate(baseline.body, body_schema)


def test_string_constraint_synthesis_fail_closed_and_privilege_safety():
    # 1. Invalid regexes fail closed
    for bad_regex in ("[unclosed", "(?invalid", "[z-a]", "*abc", 123):
        assert (
            rest._synthesize_string_value(
                {"type": "string", "pattern": bad_regex},
                field_name="code",
                sensitive=False,
            )
            is rest._BODY_GEN_FAILED
        )

    # 2. Unsupported regex constructs fail closed
    for unsupported in (
        r"^a(?=b)c$",
        r"^foo(?!bar)$",
        r"(?<=a)b",
        r"^(a+)\1$",
        r"\bword\b",
        r"^[a]{300}$",
    ):
        assert (
            rest._synthesize_string_value(
                {"type": "string", "pattern": unsupported},
                field_name="code",
                sensitive=False,
            )
            is rest._BODY_GEN_FAILED
        )

    # 3. Unsatisfiable / conflicting constraints fail closed
    unsatisfiable_schemas = [
        {"type": "string", "pattern": r"^[a-z]{3}$", "minLength": 5},
        {"type": "string", "pattern": r"^foo$", "minLength": 5},
        {"type": "string", "pattern": r"^(?:ab){2}$", "maxLength": 3},
        {"type": "string", "minLength": 6, "maxLength": 4},
        {"type": "string", "format": "email", "pattern": r"^[A-Z]{3}$"},
        {"type": "string", "format": "uuid", "maxLength": 10},
        {"type": "string", "enum": ["abc", "def"], "pattern": r"^[0-9]+$"},
    ]
    for sch in unsatisfiable_schemas:
        assert (
            rest._synthesize_string_value(sch, field_name="field", sensitive=False)
            is rest._BODY_GEN_FAILED
        )

    # 4. Privilege-sensitive candidates remain rejected
    assert (
        rest._synthesize_string_value(
            {
                "type": "string",
                "pattern": r"^(admin|superuser)$",
                "default": "admin",
                "example": "superuser",
            },
            field_name="role",
            sensitive=True,
        )
        is rest._BODY_GEN_FAILED
    )
    assert (
        rest._synthesize_string_value(
            {
                "type": "string",
                "pattern": r"^(admin|user)_[0-9]{2}$",
                "default": "admin_99",
            },
            field_name="role",
            sensitive=True,
        )
        == "user_00"
    )
    assert (
        rest._synthesize_string_value(
            {
                "type": "string",
                "enum": ["admin", "root", "member"],
                "pattern": r"^[a-z]+$",
                "minLength": 4,
            },
            field_name="role",
            sensitive=True,
        )
        == "member"
    )


def test_string_regex_safety_gate_and_input_bounds():
    import re as _re

    # 1. Nested quantifiers, ambiguous repeated alternations, unsafe repeated groups,
    #    overlapping sequential variable repeats, and over-limit patterns are rejected
    #    BEFORE re.compile() is ever invoked.
    unsafe_patterns = [
        r"^(a+)+$",
        r"^([a-z]+)*$",
        r"^(a*)+$",
        r"^([a-z]{1,5})+$",
        r"^(a|aa)+$",
        r"^(ab|a)*$",
        r"^([a-z]|a)+$",
        r"^(?:foo|bar)+$",
        r"^.*.*$",
        r"^[a-z]+[a-z]+$",
        r"^[a-z]+a[a-z]+$",
        r"^\w+\d+$",
        r"^[a]+-[b]+-[c]+-[d]+-[e]+$",  # exceeds _MAX_VARIABLE_REPEATS
        "a" * 600,                       # exceeds _MAX_PATTERN_LEN
    ]

    with patch("modules.rest.run_schemathesis1.re.compile", wraps=_re.compile) as compile_spy:
        for pat in unsafe_patterns:
            assert (
                rest._synthesize_string_value(
                    {"type": "string", "pattern": pat, "default": "a" * 40},
                    field_name="code",
                    sensitive=False,
                )
                is rest._BODY_GEN_FAILED
            )
    assert compile_spy.call_count == 0

    # 2. Over-limit enum / default / example candidates are skipped WITHOUT regex matching
    search_inputs: list[str] = []
    real_compiled = _re.compile(r"^[a-z]+$")

    class _PatternSpy:
        def search(self, text: str):
            search_inputs.append(text)
            return real_compiled.search(text)

    long_val = "a" * 300
    with patch("modules.rest.run_schemathesis1.re.compile", return_value=_PatternSpy()):
        res = rest._synthesize_string_value(
            {
                "type": "string",
                "pattern": r"^[a-z]+$",
                "enum": [long_val, "valid"],
                "default": long_val,
                "example": long_val,
            },
            field_name="code",
            sensitive=False,
        )
        assert res == "valid"
        assert long_val not in search_inputs

        search_inputs.clear()
        res_all_long = rest._synthesize_string_value(
            {
                "type": "string",
                "pattern": r"^[a-z]+$",
                "default": long_val,
                "example": long_val,
            },
            field_name="code",
            sensitive=False,
        )
        assert res_all_long == "a"
        assert long_val not in search_inputs

    # 3. End-anchored pattern with unreachable minLength does not emit padded candidate to search()
    anchored_searches: list[str] = []
    real_foo = _re.compile(r"^foo$")

    class _FooSpy:
        def search(self, text: str):
            anchored_searches.append(text)
            return real_foo.search(text)

    with patch("modules.rest.run_schemathesis1.re.compile", return_value=_FooSpy()):
        assert (
            rest._synthesize_string_value(
                {"type": "string", "pattern": r"^foo$", "minLength": 5},
                field_name="code",
                sensitive=False,
            )
            is rest._BODY_GEN_FAILED
        )
    assert all(not s.endswith("xx") for s in anchored_searches)


def test_numeric_constraint_synthesis_multiple_of_bounds_and_dialects():
    import json
    import math
    from decimal import Decimal
    import jsonschema

    # 1. Integer and decimal multipleOf (0.1, 0.25, 0.3) + combined bounds & exclusive bounds
    sch_int_mult = {"type": "integer", "minimum": 1, "multipleOf": 5}
    v_int = rest._synthesize_number_value(sch_int_mult, is_int=True, sensitive=False)
    assert type(v_int) is int and v_int == 5
    jsonschema.Draft202012Validator(sch_int_mult).validate(v_int)

    sch_01 = {"type": "number", "minimum": 0.1, "exclusiveMinimum": True, "maximum": 0.5, "multipleOf": 0.1}
    v_01 = rest._synthesize_number_value(sch_01, is_int=False, sensitive=False, root_doc={"openapi": "3.0.3"})
    assert v_01 == 0.2
    jsonschema.Draft4Validator(sch_01).validate(v_01)

    sch_025 = {"type": "number", "minimum": 0.1, "maximum": 0.5, "multipleOf": 0.25}
    v_025 = rest._synthesize_number_value(sch_025, is_int=False, sensitive=False, root_doc={"openapi": "3.1.0"})
    assert v_025 == 0.25
    jsonschema.Draft202012Validator(sch_025).validate(v_025)

    sch_03 = {"type": "number", "minimum": 0.2, "maximum": 0.5, "multipleOf": 0.3}
    v_03 = rest._synthesize_number_value(sch_03, is_int=False, sensitive=False, root_doc={"openapi": "3.1.0"})
    assert v_03 == 0.3 and Decimal(str(v_03)) % Decimal("0.3") == 0
    jsonschema.Draft202012Validator(sch_03).validate(v_03)

    # Decimal 0.3 multipleOf 0.1 in default is accepted using Decimal precision (no binary float drift)
    sch_03_01 = {"type": "number", "default": 0.3, "minimum": 0.3, "maximum": 0.3, "multipleOf": 0.1}
    v_03_01 = rest._synthesize_number_value(sch_03_01, is_int=False, sensitive=False)
    assert v_03_01 == 0.3 and Decimal(str(v_03_01)) % Decimal("0.1") == 0

    # Integer schema with decimal multipleOf 1.5 -> valid multiples are multiples of 3
    sch_int_dec_mult = {"type": "integer", "minimum": 1, "multipleOf": 1.5}
    v_idm = rest._synthesize_number_value(sch_int_dec_mult, is_int=True, sensitive=False)
    assert type(v_idm) is int and v_idm == 3
    jsonschema.Draft202012Validator(sch_int_dec_mult).validate(v_idm)

    # 2. OAS 3.0 / Swagger 2.0 boolean exclusive bounds vs OAS 3.1 numeric exclusive bounds
    oas30_root = {"openapi": "3.0.3"}
    sw20_root = {"swagger": "2.0"}
    oas31_root = {"openapi": "3.1.0"}

    sch_oas30 = {"type": "integer", "minimum": 1, "exclusiveMinimum": True, "maximum": 3, "exclusiveMaximum": True}
    for root in (oas30_root, sw20_root):
        v30 = rest._synthesize_number_value(sch_oas30, is_int=True, sensitive=False, root_doc=root)
        assert v30 == 2
        jsonschema.Draft4Validator(sch_oas30).validate(v30)
    # OAS 3.1 rejects boolean exclusiveMinimum
    assert rest._synthesize_number_value(sch_oas30, is_int=True, sensitive=False, root_doc=oas31_root) is rest._BODY_GEN_FAILED

    sch_oas31_narrow = {"type": "number", "exclusiveMinimum": 1.0, "maximum": 1.2}
    v31 = rest._synthesize_number_value(sch_oas31_narrow, is_int=False, sensitive=False, root_doc=oas31_root)
    assert isinstance(v31, float) and 1.0 < v31 <= 1.2
    jsonschema.Draft202012Validator(sch_oas31_narrow).validate(v31)
    # OAS 3.0 rejects numeric exclusiveMinimum
    assert rest._synthesize_number_value(sch_oas31_narrow, is_int=False, sensitive=False, root_doc=oas30_root) is rest._BODY_GEN_FAILED

    # 3. Fail-closed on infeasible multiples, invalid multipleOf, contradictory/malformed bounds, NaN/Inf, bool
    fail_cases = [
        ({"type": "integer", "minimum": 1, "maximum": 4, "multipleOf": 5}, True, None),
        ({"type": "number", "minimum": 0.4, "maximum": 0.5, "multipleOf": 0.3}, False, None),
        ({"type": "integer", "minimum": 1, "maximum": 2, "multipleOf": 1.5}, True, None),
        ({"type": "integer", "multipleOf": 0}, True, None),
        ({"type": "integer", "multipleOf": -2}, True, None),
        ({"type": "integer", "multipleOf": True}, True, None),
        ({"type": "number", "multipleOf": float("nan")}, False, None),
        ({"type": "number", "multipleOf": float("inf")}, False, None),
        ({"type": "integer", "minimum": 5, "maximum": 2}, True, None),
        ({"type": "integer", "minimum": 5, "maximum": 5, "exclusiveMinimum": True}, True, oas30_root),
        ({"type": "integer", "exclusiveMinimum": 5, "maximum": 5}, True, oas31_root),
        ({"type": "integer", "exclusiveMinimum": 1, "exclusiveMaximum": 2}, True, oas31_root),
        ({"type": "integer", "exclusiveMinimum": True}, True, oas30_root),
        ({"type": "integer", "minimum": True}, True, None),
        ({"type": "integer", "minimum": float("nan")}, True, None),
        ({"type": "number", "minimum": float("inf")}, False, None),
        ({"type": "number", "maximum": float("-inf")}, False, None),
        ({"type": "number", "exclusiveMinimum": 1.0, "exclusiveMaximum": 1.0 + 1e-16}, False, oas31_root),
    ]
    for sch, is_int, root in fail_cases:
        assert rest._synthesize_number_value(sch, is_int=is_int, sensitive=False, root_doc=root) is rest._BODY_GEN_FAILED

    # 4. Negative zero normalization and JSON serialization safety
    v_neg0 = rest._synthesize_number_value({"type": "number", "default": -0.0, "maximum": -0.0}, is_int=False, sensitive=False)
    assert v_neg0 == 0.0 and math.copysign(1.0, v_neg0) > 0
    assert json.dumps(v_neg0) == "0.0"


def test_numeric_candidates_enum_bool_mixed_and_end_to_end_baseline():
    import math
    import jsonschema

    # 1. Invalid default / example rejected in favor of valid candidate or synthesized fallback
    sch_def_ex = {
        "type": "integer",
        "minimum": 5,
        "multipleOf": 5,
        "default": 3,     # violates minimum & multipleOf
        "example": 10,    # valid
    }
    assert rest._synthesize_number_value(sch_def_ex, is_int=True, sensitive=False) == 10

    sch_both_bad = {"type": "integer", "minimum": 5, "multipleOf": 5, "default": 7, "example": 2}
    assert rest._synthesize_number_value(sch_both_bad, is_int=True, sensitive=False) == 5

    # 2. Integral float in enum/default/example for integer schema -> normalized to int
    v_int_enum = rest._synthesize_number_value(
        {"type": "integer", "enum": [True, 2.5, 2.0, 4.0], "minimum": 2},
        is_int=True,
        sensitive=False,
    )
    assert type(v_int_enum) is int and v_int_enum == 2

    v_int_def = rest._synthesize_number_value(
        {"type": "integer", "default": 4.0, "multipleOf": 2},
        is_int=True,
        sensitive=False,
    )
    assert type(v_int_def) is int and v_int_def == 4

    # bool rejected as numeric
    assert rest._synthesize_number_value({"type": "integer", "enum": [True, False]}, is_int=True, sensitive=False) is rest._BODY_GEN_FAILED
    assert rest._synthesize_number_value({"type": "number", "enum": [True]}, is_int=False, sensitive=False) is rest._BODY_GEN_FAILED

    # enum violating bounds/multipleOf fails closed
    assert rest._synthesize_number_value({"type": "integer", "enum": [1, 3], "multipleOf": 5}, is_int=True, sensitive=False) is rest._BODY_GEN_FAILED
    assert rest._synthesize_number_value({"type": "integer", "enum": [1, 4], "minimum": 5}, is_int=True, sensitive=False) is rest._BODY_GEN_FAILED

    # 3. Typeless mixed enum preserves JSON type distinctions
    assert rest._synthesize_schema_value({"enum": [True, 10], "minimum": 5}, None) == 10
    assert rest._synthesize_schema_value({"enum": ["bad", 10], "minimum": 5}, None) == 10
    assert rest._synthesize_schema_value({"enum": [1, 2.5], "minimum": 2}, None) == 2.5
    assert rest._synthesize_schema_value({"enum": [True, 1], "minimum": 5}, None) is rest._BODY_GEN_FAILED

    # 4. Sensitive numeric field handling: ignores unsafe default/example, prefers closest to zero, fails closed
    assert rest._synthesize_number_value({"type": "integer", "default": 99, "minimum": 5, "multipleOf": 5}, is_int=True, sensitive=True) == 5
    assert rest._synthesize_number_value({"type": "integer", "enum": [-5, 0, 99], "multipleOf": 5}, is_int=True, sensitive=True) == 0
    assert rest._synthesize_number_value({"type": "integer", "minimum": -10, "maximum": 10, "multipleOf": 5}, is_int=True, sensitive=True) == 0
    assert rest._synthesize_number_value({"type": "integer", "minimum": 1, "maximum": 4, "multipleOf": 5}, is_int=True, sensitive=True) is rest._BODY_GEN_FAILED

    # 5. End-to-end build_baseline_case() for OAS 3.0 (Draft 4) and OAS 3.1 (Draft 2020-12)
    oas30_spec = {
        "openapi": "3.0.3",
        "info": {"title": "NumericOAS30", "version": "1.0.0"},
        "paths": {
            "/items": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["batch_size", "discount", "access_level"],
                                    "properties": {
                                        "batch_size": {"type": "integer", "minimum": 1, "exclusiveMinimum": True, "multipleOf": 5},
                                        "discount": {"type": "number", "minimum": 0.0, "exclusiveMinimum": True, "maximum": 0.5, "multipleOf": 0.25},
                                        "access_level": {"type": "integer", "default": 99, "enum": [0, 10, 99], "multipleOf": 5},
                                    },
                                }
                            }
                        },
                    },
                    "responses": {"201": {"description": "Created"}},
                }
            }
        },
    }
    s30 = schemathesis.openapi.from_dict(oas30_spec)
    op30 = rest.find_operation(s30, "/items", "POST")
    assert op30 is not None
    with patch.object(op30, "as_strategy", side_effect=RuntimeError("strategy failed")):
        b30 = rest.build_baseline_case(s30, op30)
    assert b30.body == {"batch_size": 5, "discount": 0.25, "access_level": 0}
    jsonschema.Draft4Validator(
        oas30_spec["paths"]["/items"]["post"]["requestBody"]["content"]["application/json"]["schema"]
    ).validate(b30.body)

    oas31_spec = {
        "openapi": "3.1.0",
        "info": {"title": "NumericOAS31", "version": "1.0.0"},
        "paths": {
            "/items": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["step", "ratio", "tier"],
                                    "properties": {
                                        "step": {"type": "integer", "exclusiveMinimum": 5, "maximum": 15, "multipleOf": 5},
                                        "ratio": {"type": "number", "exclusiveMinimum": 1.0, "maximum": 1.2},
                                        "tier": {"type": "integer", "default": 99, "minimum": 5, "multipleOf": 5},
                                    },
                                }
                            }
                        },
                    },
                    "responses": {"201": {"description": "Created"}},
                }
            }
        },
    }
    s31 = schemathesis.openapi.from_dict(oas31_spec)
    op31 = rest.find_operation(s31, "/items", "POST")
    assert op31 is not None
    with patch.object(op31, "as_strategy", side_effect=RuntimeError("strategy failed")):
        b31 = rest.build_baseline_case(s31, op31)
    assert b31.body["step"] == 10
    assert 1.0 < b31.body["ratio"] <= 1.2 and math.isfinite(b31.body["ratio"])
    assert b31.body["tier"] == 5
    jsonschema.Draft202012Validator(
        oas31_spec["paths"]["/items"]["post"]["requestBody"]["content"]["application/json"]["schema"]
    ).validate(b31.body)


def test_array_constraint_synthesis_bounds_unique_items_and_equality():
    import jsonschema

    def _v20(val, sch):
        jsonschema.Draft202012Validator(
            sch, format_checker=jsonschema.Draft202012Validator.FORMAT_CHECKER
        ).validate(val)

    # 1. minItems / maxItems valid & invalid / fail-closed
    sch_bounds = {"type": "array", "minItems": 2, "maxItems": 4, "items": {"type": "string"}}
    v_b = rest._synthesize_schema_value(sch_bounds, None)
    assert isinstance(v_b, list) and len(v_b) == 2
    _v20(v_b, sch_bounds)

    for bad_arr_sch in (
        {"type": "array", "minItems": 3, "maxItems": 1, "items": {"type": "string"}},
        {"type": "array", "minItems": True, "items": {"type": "string"}},
        {"type": "array", "maxItems": False, "items": {"type": "string"}},
        {"type": "array", "minItems": -1, "items": {"type": "string"}},
        {"type": "array", "maxItems": -2, "items": {"type": "string"}},
        {"type": "array", "minItems": "2", "items": {"type": "string"}},
        {"type": "array", "minItems": 6, "items": {"type": "integer"}},
        {"type": "array", "uniqueItems": "yes", "items": {"type": "string"}},
        {"type": "array", "contains": {"type": "string"}},
        {"type": "array", "minItems": 1, "items": False},
    ):
        assert rest._synthesize_schema_value(bad_arr_sch, None) is rest._BODY_GEN_FAILED

    # 2. uniqueItems across string, number, boolean, enum, object, and nested array
    unique_schemas = [
        {"type": "array", "minItems": 3, "uniqueItems": True, "items": {"type": "string"}},
        {"type": "array", "minItems": 3, "uniqueItems": True, "items": {"type": "string", "pattern": r"^[A-Z]{2}-[0-9]{2}$"}},
        {"type": "array", "minItems": 3, "uniqueItems": True, "items": {"type": "integer", "minimum": 1, "multipleOf": 5}},
        {"type": "array", "minItems": 3, "uniqueItems": True, "items": {"type": "number", "minimum": 0.1, "maximum": 1.0, "multipleOf": 0.25}},
        {"type": "array", "minItems": 2, "uniqueItems": True, "items": {"type": "boolean"}},
        {"type": "array", "minItems": 2, "uniqueItems": True, "items": {"type": "string", "enum": ["alpha", "beta", "gamma"]}},
        {
            "type": "array",
            "minItems": 2,
            "uniqueItems": True,
            "items": {
                "type": "object",
                "required": ["id", "tag"],
                "properties": {"id": {"type": "integer"}, "tag": {"type": "string"}},
            },
        },
        {
            "type": "array",
            "minItems": 3,
            "uniqueItems": True,
            "items": {"type": "array", "minItems": 0, "maxItems": 3, "items": {"type": "integer"}},
        },
    ]
    for sch in unique_schemas:
        res = rest._synthesize_schema_value(sch, None)
        assert isinstance(res, list) and len(res) == sch["minItems"]
        _v20(res, sch)

    # 3. JSON Schema canonical equality semantics (True != 1, 1 == 1.0, -0.0 == 0)
    assert rest._json_schema_canonical_key(True) != rest._json_schema_canonical_key(1)
    assert rest._json_schema_canonical_key(False) != rest._json_schema_canonical_key(0)
    assert rest._json_schema_canonical_key(1) == rest._json_schema_canonical_key(1.0)
    assert rest._json_schema_canonical_key(-0.0) == rest._json_schema_canonical_key(0)

    # enum [True, 1] has 2 distinct JSON values -> succeeds; [1, 1.0] has only 1 -> fails closed
    sch_bool_vs_int = {"type": "array", "minItems": 2, "uniqueItems": True, "items": {"enum": [True, 1]}}
    res_bi = rest._synthesize_schema_value(sch_bool_vs_int, None)
    assert res_bi == [True, 1]
    _v20(res_bi, sch_bool_vs_int)

    sch_1_vs_1_0 = {"type": "array", "minItems": 2, "uniqueItems": True, "items": {"enum": [1, 1.0]}}
    assert rest._synthesize_schema_value(sch_1_vs_1_0, None) is rest._BODY_GEN_FAILED

    # 4. Impossible uniqueItems arrays fail closed
    for impossible_unique in (
        {"type": "array", "minItems": 3, "uniqueItems": True, "items": {"type": "boolean"}},
        {"type": "array", "minItems": 2, "uniqueItems": True, "items": {"type": "string", "enum": ["only"]}},
        {"type": "array", "minItems": 2, "uniqueItems": True, "items": {"type": "integer", "minimum": 1, "maximum": 1}},
        {"type": "array", "minItems": 2, "uniqueItems": True, "items": {"type": "string", "pattern": r"^fixed$"}},
    ):
        assert rest._synthesize_schema_value(impossible_unique, None) is rest._BODY_GEN_FAILED

    # 5. Depth limit fail-closed for deeply nested arrays
    deep_arr = {"type": "array", "minItems": 1, "items": {"type": "string"}}
    for _ in range(6):
        deep_arr = {"type": "array", "minItems": 1, "items": deep_arr}
    assert rest._synthesize_schema_value(deep_arr, None) is rest._BODY_GEN_FAILED


def test_array_candidates_tuples_dialects_sensitive_and_sanitize():
    import jsonschema

    # 1. Array enum, default, example valid/invalid + typeless array enum
    sch_enum = {"type": "array", "minItems": 2, "uniqueItems": True, "enum": [["dup", "dup"], ["a", "b"], ["c"]]}
    v_enum = rest._synthesize_schema_value(sch_enum, None)
    assert v_enum == ["a", "b"]
    jsonschema.Draft202012Validator(sch_enum).validate(v_enum)

    sch_enum_bad = {"type": "array", "minItems": 3, "enum": [["a", "b"], ["c"]]}
    assert rest._synthesize_schema_value(sch_enum_bad, None) is rest._BODY_GEN_FAILED

    sch_bad_def_good_ex = {
        "type": "array",
        "minItems": 2,
        "maxItems": 3,
        "uniqueItems": True,
        "items": {"type": "integer", "minimum": 1},
        "default": [1, 1],     # violates uniqueItems
        "example": [2, 3],     # valid
    }
    v_ex = rest._synthesize_schema_value(sch_bad_def_good_ex, None)
    assert v_ex == [2, 3]
    jsonschema.Draft202012Validator(sch_bad_def_good_ex).validate(v_ex)

    sch_bad_both = {
        "type": "array",
        "minItems": 2,
        "maxItems": 2,
        "uniqueItems": True,
        "items": {"type": "integer"},
        "default": [0],        # too short
        "example": [1, 1],     # non-unique
    }
    v_fb = rest._synthesize_schema_value(sch_bad_both, None)
    assert len(v_fb) == 2 and len(set(v_fb)) == 2
    jsonschema.Draft202012Validator(sch_bad_both).validate(v_fb)

    assert rest._synthesize_schema_value({"enum": [["x", "y"]]}, None) == ["x", "y"]

    # 2. Tuple items (Draft 4 / OAS 3.0) with additionalItems
    oas30 = {"openapi": "3.0.3"}
    sch_tuple4 = {
        "type": "array",
        "minItems": 3,
        "items": [{"type": "string", "pattern": r"^[A-Z]{2}$"}, {"type": "integer", "minimum": 10}],
        "additionalItems": {"type": "boolean"},
    }
    v_t4 = rest._synthesize_schema_value(sch_tuple4, oas30)
    assert v_t4 == ["AA", 10, False]
    jsonschema.Draft4Validator(sch_tuple4).validate(v_t4)

    sch_tuple4_closed = {
        "type": "array",
        "minItems": 3,
        "items": [{"type": "string"}, {"type": "integer"}],
        "additionalItems": False,
    }
    assert rest._synthesize_schema_value(sch_tuple4_closed, oas30) is rest._BODY_GEN_FAILED
    assert rest._synthesize_schema_value(
        {"type": "array", "prefixItems": [{"type": "string"}]},
        oas30,
    ) is rest._BODY_GEN_FAILED

    # 3. prefixItems (Draft 2020-12 / OAS 3.1) with items: False and items: {...}
    oas31 = {"openapi": "3.1.0"}
    sch_prefix_open = {
        "type": "array",
        "minItems": 3,
        "prefixItems": [{"type": "string", "minLength": 4}, {"type": "integer", "multipleOf": 5}],
        "items": {"type": "integer", "minimum": 10},
    }
    v_p20 = rest._synthesize_schema_value(sch_prefix_open, oas31)
    assert isinstance(v_p20[0], str) and len(v_p20[0]) >= 4 and v_p20[1] == 5 and v_p20[2] == 10
    jsonschema.Draft202012Validator(sch_prefix_open).validate(v_p20)

    sch_prefix_closed_ok = {
        "type": "array",
        "minItems": 2,
        "prefixItems": [{"type": "string"}, {"type": "integer"}],
        "items": False,
    }
    v_pc = rest._synthesize_schema_value(sch_prefix_closed_ok, oas31)
    assert v_pc == ["sample_text", 1]
    jsonschema.Draft202012Validator(sch_prefix_closed_ok).validate(v_pc)

    sch_prefix_closed_fail = {
        "type": "array",
        "minItems": 3,
        "prefixItems": [{"type": "string"}, {"type": "integer"}],
        "items": False,
    }
    assert rest._synthesize_schema_value(sch_prefix_closed_fail, oas31) is rest._BODY_GEN_FAILED
    assert rest._synthesize_schema_value(
        {"type": "array", "items": [{"type": "string"}]},
        oas31,
    ) is rest._BODY_GEN_FAILED

    # 4. Sensitive arrays (permissions, roles) preserve safety & fail closed when insufficient safe unique items
    assert (
        rest._synthesize_schema_value(
            {"type": "array", "default": ["manage_users"], "items": {"type": "string"}},
            None,
            field_name="permissions",
        )
        == []
    )
    assert (
        rest._synthesize_schema_value(
            {"type": "array", "enum": [["admin"], ["member"]], "items": {"type": "string"}},
            None,
            field_name="roles",
        )
        == ["member"]
    )
    assert (
        rest._synthesize_schema_value(
            {
                "type": "array",
                "minItems": 2,
                "uniqueItems": True,
                "items": {"type": "string", "enum": ["admin", "user", "member"]},
            },
            None,
            field_name="roles",
        )
        == ["user", "member"]
    )
    assert (
        rest._synthesize_schema_value(
            {
                "type": "array",
                "minItems": 2,
                "uniqueItems": True,
                "items": {"type": "string", "enum": ["admin", "superuser", "user"]},
            },
            None,
            field_name="roles",
        )
        is rest._BODY_GEN_FAILED
    )
    assert (
        rest._synthesize_schema_value(
            {"type": "array", "minItems": 2, "uniqueItems": True, "items": {"type": "boolean"}},
            None,
            field_name="permissions",
        )
        is rest._BODY_GEN_FAILED
    )

    # 5. _sanitize_strategy_body() with tuple prefixItems & uniqueItems collision on sensitive objects
    tuple_obj_schema = {
        "type": "array",
        "prefixItems": [
            {
                "type": "object",
                "required": ["name", "role"],
                "properties": {"name": {"type": "string"}, "role": {"type": "string", "enum": ["admin", "member"]}},
            }
        ],
    }
    sanitized_tuple = rest._sanitize_strategy_body(
        [{"name": "alice", "role": "admin"}],
        tuple_obj_schema,
        oas31,
    )
    assert sanitized_tuple == [{"name": "alice", "role": "member"}]

    unique_obj_schema = {
        "type": "array",
        "uniqueItems": True,
        "items": {
            "type": "object",
            "required": ["name", "role"],
            "properties": {"name": {"type": "string"}, "role": {"type": "string", "enum": ["admin", "superuser", "member"]}},
        },
    }
    # Distinct raw objects collapse to identical sanitized objects -> fail closed (None) under uniqueItems
    assert (
        rest._sanitize_strategy_body(
            [{"name": "alice", "role": "admin"}, {"name": "alice", "role": "superuser"}],
            unique_obj_schema,
            oas31,
        )
        is None
    )


def test_object_constraint_synthesis_bounds_additional_and_property_names():
    import jsonschema

    def _validate2020(instance, sch):
        jsonschema.Draft202012Validator(
            sch, format_checker=jsonschema.Draft202012Validator.FORMAT_CHECKER
        ).validate(instance)

    # 1. Property counts: minProperties, maxProperties, optional cap, deterministic bound cap
    min_only_schema = {
        "type": "object",
        "minProperties": 6,
        "properties": {
            f"f{i}": {"type": "string"} for i in range(1, 8)
        },
        "additionalProperties": False,
    }
    res_min_6 = rest._synthesize_schema_value(min_only_schema, None)
    assert isinstance(res_min_6, dict) and len(res_min_6) >= 6
    _validate2020(res_min_6, min_only_schema)

    max_clamped_schema = {
        "type": "object",
        "maxProperties": 2,
        "properties": {
            "a": {"type": "string"},
            "b": {"type": "string"},
            "c": {"type": "string"},
            "d": {"type": "string"},
        },
    }
    res_max_2 = rest._synthesize_schema_value(max_clamped_schema, None)
    assert isinstance(res_max_2, dict) and len(res_max_2) <= 2
    _validate2020(res_max_2, max_clamped_schema)

    # Reject min > max, required > max, bool/negative bounds, minProperties > _MAX_OBJECT_MIN_PROPERTIES
    assert (
        rest._synthesize_schema_value(
            {"type": "object", "minProperties": 4, "maxProperties": 2, "properties": {"a": {"type": "string"}}},
            None,
        )
        is rest._BODY_GEN_FAILED
    )
    assert (
        rest._synthesize_schema_value(
            {
                "type": "object",
                "required": ["a", "b", "c"],
                "maxProperties": 2,
                "properties": {"a": {"type": "string"}, "b": {"type": "string"}, "c": {"type": "string"}},
            },
            None,
        )
        is rest._BODY_GEN_FAILED
    )
    for bad_bounds in (
        {"type": "object", "minProperties": True},
        {"type": "object", "maxProperties": False},
        {"type": "object", "minProperties": -1},
        {"type": "object", "maxProperties": -2},
        {"type": "object", "minProperties": 1.5},
        {"type": "object", "minProperties": rest._MAX_OBJECT_MIN_PROPERTIES + 1},
    ):
        assert rest._synthesize_schema_value(bad_bounds, None) is rest._BODY_GEN_FAILED

    # 2. additionalProperties: true, false, schema dict + undeclared required keys
    add_typed_req = {
        "type": "object",
        "required": ["count"],
        "minProperties": 3,
        "properties": {"label": {"type": "string"}},
        "additionalProperties": {"type": "integer", "minimum": 10},
    }
    res_add_typed = rest._synthesize_schema_value(add_typed_req, None)
    assert isinstance(res_add_typed, dict)
    assert res_add_typed["count"] >= 10
    assert len(res_add_typed) >= 3
    _validate2020(res_add_typed, add_typed_req)

    # Optional declared safe props must be prioritized before generated keys
    assert "label" in res_add_typed
    for k in res_add_typed:
        assert not rest._is_sensitive_privilege_field(k)

    # Undeclared required key with additionalProperties: false fails closed
    assert (
        rest._synthesize_schema_value(
            {"type": "object", "required": ["undeclared"], "additionalProperties": False},
            None,
        )
        is rest._BODY_GEN_FAILED
    )
    # minProperties unreachable under additionalProperties: false fails closed
    assert (
        rest._synthesize_schema_value(
            {
                "type": "object",
                "minProperties": 3,
                "properties": {"a": {"type": "string"}, "b": {"type": "string"}},
                "additionalProperties": False,
            },
            None,
        )
        is rest._BODY_GEN_FAILED
    )
    # additionalProperties schema that fails closed also fails object synthesis
    assert (
        rest._synthesize_schema_value(
            {
                "type": "object",
                "minProperties": 2,
                "additionalProperties": {"type": "integer", "minimum": 10, "maximum": 5},
            },
            None,
        )
        is rest._BODY_GEN_FAILED
    )

    # 3. propertyNames: regex, enum, collision avoidance, sensitive filtering, invalid required key
    pn_regex_schema = {
        "type": "object",
        "minProperties": 3,
        "properties": {"x_a": {"type": "string"}},
        "propertyNames": {"pattern": "^x_[a-z]+$"},
        "additionalProperties": {"type": "string"},
    }
    res_pn_regex = rest._synthesize_schema_value(pn_regex_schema, None)
    assert isinstance(res_pn_regex, dict) and len(res_pn_regex) == 3
    assert "x_a" in res_pn_regex
    _validate2020(res_pn_regex, pn_regex_schema)

    pn_enum_schema = {
        "type": "object",
        "minProperties": 2,
        "propertyNames": {"enum": ["role", "is_admin", "k_alpha", "k_beta"]},
        "additionalProperties": {"type": "string"},
    }
    res_pn_enum = rest._synthesize_schema_value(pn_enum_schema, None)
    assert res_pn_enum is not rest._BODY_GEN_FAILED
    assert set(res_pn_enum.keys()) == {"k_alpha", "k_beta"}
    _validate2020(res_pn_enum, pn_enum_schema)

    # Only sensitive propertyNames available -> fail closed
    assert (
        rest._synthesize_schema_value(
            {
                "type": "object",
                "minProperties": 1,
                "propertyNames": {"enum": ["role", "is_admin"]},
                "additionalProperties": {"type": "string"},
            },
            None,
        )
        is rest._BODY_GEN_FAILED
    )
    # Invalid required key violating propertyNames -> fail closed
    assert (
        rest._synthesize_schema_value(
            {"type": "object", "required": ["badName"], "propertyNames": {"pattern": "^x_[a-z]+$"}},
            None,
        )
        is rest._BODY_GEN_FAILED
    )
    # Unsupported/pathological propertyNames regex -> fail closed
    assert (
        rest._synthesize_schema_value(
            {"type": "object", "minProperties": 1, "propertyNames": {"pattern": "^(a+)+$"}},
            None,
        )
        is rest._BODY_GEN_FAILED
    )


def test_object_candidates_sensitivity_typeless_booleans_and_arrays():
    import jsonschema

    def _validate2020(instance, sch):
        jsonschema.Draft202012Validator(
            sch, format_checker=jsonschema.Draft202012Validator.FORMAT_CHECKER
        ).validate(instance)

    # 1. Object enum (typed + typeless, privilege filtering, fail closed when all unsafe)
    typed_enum_schema = {
        "type": "object",
        "minProperties": 2,
        "enum": [
            {"name": "too_small"},
            {"name": "alice", "role": "admin"},
            {"name": "bob", "role": "member"},
        ],
    }
    res_typed_enum = rest._synthesize_schema_value(typed_enum_schema, None)
    assert res_typed_enum == {"name": "bob", "role": "member"}
    _validate2020(res_typed_enum, typed_enum_schema)

    typeless_enum_schema = {"enum": [{"mode": "basic", "limit": 10}]}
    res_typeless_enum = rest._synthesize_schema_value(typeless_enum_schema, None)
    assert res_typeless_enum == {"mode": "basic", "limit": 10}
    _validate2020(res_typeless_enum, typeless_enum_schema)

    assert (
        rest._synthesize_schema_value(
            {"type": "object", "enum": [{"role": "admin", "name": "alice"}]},
            None,
        )
        is rest._BODY_GEN_FAILED
    )

    # 2. default / example validated against all constraints & safety
    default_valid_schema = {
        "type": "object",
        "default": {"kind": "standard", "count": 5},
        "properties": {"kind": {"type": "string"}, "count": {"type": "integer"}},
    }
    assert rest._synthesize_schema_value(default_valid_schema, None) == {"kind": "standard", "count": 5}

    # Unsafe default skipped in favor of safe valid example
    unsafe_def_safe_ex = {
        "type": "object",
        "default": {"name": "alice", "role": "admin"},
        "example": {"name": "bob", "role": "member"},
        "properties": {"name": {"type": "string"}, "role": {"type": "string"}},
    }
    res_ex = rest._synthesize_schema_value(unsafe_def_safe_ex, None)
    assert res_ex == {"name": "bob", "role": "member"}
    _validate2020(res_ex, unsafe_def_safe_ex)

    # Invalid default/example respecting bounds -> ignored, falls back to valid synthesis
    invalid_def_schema = {
        "type": "object",
        "minProperties": 2,
        "default": {"a": "only_one"},
        "properties": {"a": {"type": "string"}, "b": {"type": "integer"}},
    }
    res_fb = rest._synthesize_schema_value(invalid_def_schema, None)
    assert len(res_fb) == 2
    _validate2020(res_fb, invalid_def_schema)

    # 3. Privilege safety propagation through required sensitive parent object
    nested_priv_schema = {
        "type": "object",
        "required": ["permissions"],
        "properties": {
            "permissions": {
                "type": "object",
                "required": ["level", "scopes"],
                "properties": {
                    "level": {"type": "string", "enum": ["admin", "read"]},
                    "scopes": {
                        "type": "array",
                        "minItems": 1,
                        "items": {"type": "string", "enum": ["write_all", "read_profile"]},
                    },
                },
            }
        },
    }
    res_nested_priv = rest._synthesize_schema_value(nested_priv_schema, None)
    assert res_nested_priv == {"permissions": {"level": "read", "scopes": ["read_profile"]}}
    _validate2020(res_nested_priv, nested_priv_schema)

    # Never synthesize optional sensitive keys just to hit minProperties
    assert (
        rest._synthesize_schema_value(
            {
                "type": "object",
                "minProperties": 2,
                "properties": {
                    "name": {"type": "string"},
                    "role": {"type": "string"},
                    "is_admin": {"type": "boolean"},
                },
                "additionalProperties": False,
            },
            None,
        )
        is rest._BODY_GEN_FAILED
    )

    # 4. Boolean property subschemas: false vs true
    assert (
        rest._synthesize_schema_value(
            {"type": "object", "required": ["allowed"], "properties": {"allowed": False}},
            None,
        )
        is rest._BODY_GEN_FAILED
    )
    bool_prop_schema = {
        "type": "object",
        "minProperties": 1,
        "properties": {"forbidden": False, "allowed": True},
        "additionalProperties": False,
    }
    res_bool_prop = rest._synthesize_schema_value(bool_prop_schema, None)
    assert res_bool_prop == {"allowed": "sample_text"}
    _validate2020(res_bool_prop, bool_prop_schema)

    # 5. Typeless object inference (required, minProperties, additionalProperties)
    for typeless_sch in (
        {"required": ["id", "name"]},
        {"minProperties": 2, "additionalProperties": {"type": "string", "minLength": 3}},
    ):
        res_tl = rest._synthesize_schema_value(typeless_sch, None)
        assert isinstance(res_tl, dict)
        _validate2020(res_tl, typeless_sch)

    # 6. Recursive depth > 5 fails closed cleanly
    deep_sch = {"type": "object", "required": ["leaf"], "properties": {"leaf": {"type": "string"}}}
    for _ in range(5):
        deep_sch = {"type": "object", "required": ["next"], "properties": {"next": deep_sch}}
    assert rest._synthesize_schema_value(deep_sch, None) is rest._BODY_GEN_FAILED

    # 7. Array uniqueItems + constrained object validation
    unique_constrained_arr = {
        "type": "array",
        "minItems": 2,
        "uniqueItems": True,
        "items": {
            "type": "object",
            "minProperties": 1,
            "maxProperties": 1,
            "properties": {"id": {"type": "integer"}, "tag": {"type": "string"}},
        },
    }
    res_arr = rest._synthesize_schema_value(unique_constrained_arr, None)
    assert res_arr == [{"id": 1}, {"id": 2}]
    _validate2020(res_arr, unique_constrained_arr)

    assert rest._matches_item_schema(
        {"a": 1},
        {"type": "object", "minProperties": 2, "additionalProperties": {"type": "integer"}},
        None,
    ) is False


def test_object_sanitization_and_end_to_end_baseline_case_constraints():
    from unittest.mock import patch
    import jsonschema
    import pytest
    import schemathesis

    # 1. _sanitize_strategy_body keeps minProperties valid or fails closed when unreachable
    repairable_min_schema = {
        "type": "object",
        "minProperties": 2,
        "properties": {"name": {"type": "string"}, "role": {"type": "string", "enum": ["admin"]}},
    }
    repaired = rest._sanitize_strategy_body(
        {"name": "alice", "role": "admin"},
        repairable_min_schema,
        None,
    )
    assert isinstance(repaired, dict) and len(repaired) >= 2 and "role" not in repaired
    jsonschema.Draft202012Validator(repairable_min_schema).validate(repaired)

    unreachable_min_schema = dict(repairable_min_schema, additionalProperties=False)
    assert (
        rest._sanitize_strategy_body({"name": "alice", "role": "admin"}, unreachable_min_schema, None)
        is None
    )

    # Enum broken by role sanitization recovers to safe enum member or fails closed
    obj_enum_sanitize = {
        "type": "object",
        "enum": [{"name": "alice", "role": "member"}, {"name": "bob", "role": "admin"}],
        "properties": {"name": {"type": "string"}, "role": {"type": "string"}},
    }
    assert rest._sanitize_strategy_body(
        {"name": "bob", "role": "admin"},
        obj_enum_sanitize,
        None,
    ) == {"name": "alice", "role": "member"}

    assert (
        rest._sanitize_strategy_body(
            {"name": "bob", "role": "admin"},
            {"type": "object", "enum": [{"name": "bob", "role": "admin"}]},
            None,
        )
        is None
    )

    # additionalProperties: false and propertyNames preserved by sanitizer
    assert (
        rest._sanitize_strategy_body(
            {"x_ok": "v", "bad_key": "v"},
            {"type": "object", "minProperties": 2, "propertyNames": {"pattern": "^x_[a-z]+$"}, "additionalProperties": False},
            None,
        )
        is None
    )

    # 2. End-to-end build_baseline_case() & build_case() with constrained object OpenAPI schema
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "ObjectConstraints", "version": "1.0.0"},
        "paths": {
            "/items": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["code", "permissions"],
                                    "minProperties": 3,
                                    "maxProperties": 4,
                                    "properties": {
                                        "code": {"type": "string", "pattern": "^ITM-[0-9]{3}$"},
                                        "permissions": {
                                            "type": "object",
                                            "required": ["level"],
                                            "properties": {
                                                "level": {"type": "string", "enum": ["admin", "read"]}
                                            },
                                        },
                                        "note": {"type": "string"},
                                    },
                                    "additionalProperties": {"type": "string"},
                                }
                            }
                        },
                    },
                    "responses": {"201": {"description": "Created"}},
                }
            }
        },
    }
    schema = schemathesis.openapi.from_dict(spec)
    op = rest.find_operation(schema, "/items", "POST")
    assert op is not None

    with patch.object(op, "as_strategy", side_effect=RuntimeError("strategy disabled")):
        baseline_case = rest.build_baseline_case(schema, op)

    assert isinstance(baseline_case.body, dict)
    assert baseline_case.body["permissions"] == {"level": "read"}
    assert 3 <= len(baseline_case.body) <= 4
    body_schema = spec["paths"]["/items"]["post"]["requestBody"]["content"]["application/json"]["schema"]
    jsonschema.Draft4Validator(body_schema).validate(baseline_case.body)

    attack_payload = _make_ma_payload("/items", "POST", "permissions.level", "admin")
    attack_case = rest.build_case(schema, op, attack_payload, baseline_case=baseline_case)
    assert attack_case.body["permissions"] == {"level": "admin"}
    assert attack_case.body["code"] == baseline_case.body["code"]
    assert baseline_case.body["permissions"] == {"level": "read"}

    # Unsatisfiable minProperties on required object body fails closed on baseline & build_case
    unsat_spec = {
        "openapi": "3.0.3",
        "info": {"title": "UnsatObj", "version": "1.0.0"},
        "paths": {
            "/unsat": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["name"],
                                    "minProperties": 3,
                                    "properties": {
                                        "name": {"type": "string"},
                                        "role": {"type": "string"},
                                    },
                                    "additionalProperties": False,
                                }
                            }
                        },
                    },
                    "responses": {"201": {"description": "Created"}},
                }
            }
        },
    }
    unsat_schema = schemathesis.openapi.from_dict(unsat_spec)
    unsat_op = rest.find_operation(unsat_schema, "/unsat", "POST")
    assert unsat_op is not None
    with patch.object(unsat_op, "as_strategy", side_effect=RuntimeError("strategy disabled")):
        with pytest.raises(ValueError, match="Cannot synthesize safe JSON baseline body"):
            rest.build_baseline_case(unsat_schema, unsat_op)
    with pytest.raises(ValueError, match="valid baseline body could not be synthesized"):
        rest.build_case(unsat_schema, unsat_op, _make_ma_payload("/unsat", "POST", "name", "x"), baseline_case=None)


def test_top_level_array_baseline_strategy_and_synthesis_integrity():
    from types import SimpleNamespace
    from unittest.mock import patch
    import jsonschema
    import pytest
    import schemathesis

    spec = {
        "openapi": "3.0.3",
        "info": {"title": "ArrayBaselineAPI", "version": "1.0.0"},
        "components": {
            "schemas": {
                "UserItem": {
                    "type": "object",
                    "required": ["name", "role"],
                    "properties": {
                        "name": {"type": "string"},
                        "note": {"type": "string"},
                        "role": {"type": "string", "enum": ["admin", "member"]},
                    },
                },
                "UserBatch": {
                    "type": "array",
                    "minItems": 2,
                    "maxItems": 4,
                    "uniqueItems": True,
                    "items": {"$ref": "#/components/schemas/UserItem"},
                },
            }
        },
        "paths": {
            "/users/batch": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/UserBatch"}
                            }
                        },
                    },
                    "responses": {"201": {"description": "Created"}},
                }
            },
            "/users/unsat-array": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "array",
                                    "minItems": 1,
                                    "items": {
                                        "type": "object",
                                        "required": ["role"],
                                        "properties": {
                                            "role": {"type": "string", "enum": ["admin"]}
                                        },
                                    },
                                }
                            }
                        },
                    },
                    "responses": {"201": {"description": "Created"}},
                }
            },
            "/users/impossible-unique": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "array",
                                    "minItems": 3,
                                    "uniqueItems": True,
                                    "items": {"type": "boolean"},
                                }
                            }
                        },
                    },
                    "responses": {"201": {"description": "Created"}},
                }
            },
            "/users/object-regression": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/UserItem"}
                            }
                        },
                    },
                    "responses": {"201": {"description": "Created"}},
                }
            },
        },
    }

    schema = schemathesis.openapi.from_dict(spec)
    op_batch = rest.find_operation(schema, "/users/batch", "POST")
    assert op_batch is not None

    # 1. Strategy output top-level array with nested sensitive role=admin and non-sensitive values
    raw_strategy_body = [
        {"name": "alice", "note": "keep-alpha", "role": "admin"},
        {"name": "bob", "note": "keep-beta", "role": "member"},
    ]
    fake_strategy_case = schema.make_case(
        operation=op_batch,
        method="POST",
        path="/users/batch",
        body=[dict(x) for x in raw_strategy_body],
        media_type="application/json",
    )
    with patch.object(op_batch, "as_strategy", return_value=SimpleNamespace(example=lambda: fake_strategy_case)):
        baseline_from_strategy = rest.build_baseline_case(schema, op_batch)

    assert isinstance(baseline_from_strategy.body, list)
    assert baseline_from_strategy.body == [
        {"name": "alice", "note": "keep-alpha", "role": "member"},
        {"name": "bob", "note": "keep-beta", "role": "member"},
    ]
    assert raw_strategy_body[0]["role"] == "admin"

    # 2. Synthesis fallback for top-level array with $ref, minItems, and uniqueItems
    with patch.object(op_batch, "as_strategy", side_effect=RuntimeError("strategy disabled")):
        baseline_from_synth = rest.build_baseline_case(schema, op_batch)

    assert isinstance(baseline_from_synth.body, list)
    assert 2 <= len(baseline_from_synth.body) <= 4
    assert all(item.get("role") == "member" for item in baseline_from_synth.body)
    assert len({rest._json_schema_canonical_key(item) for item in baseline_from_synth.body}) == len(baseline_from_synth.body)

    # 3. uniqueItems collision after sanitization in strategy output fails closed
    colliding_body = [
        {"name": "alice", "role": "admin"},
        {"name": "alice", "role": "member"},
    ]
    colliding_case = schema.make_case(
        operation=op_batch,
        method="POST",
        path="/users/batch",
        body=colliding_body,
        media_type="application/json",
    )
    with patch.object(op_batch, "as_strategy", return_value=SimpleNamespace(example=lambda: colliding_case)):
        with pytest.raises(ValueError, match="Cannot build safe non-privileged baseline body"):
            rest.build_baseline_case(schema, op_batch)

    # 4. Strategy output violating minItems fails closed
    short_case = schema.make_case(
        operation=op_batch,
        method="POST",
        path="/users/batch",
        body=[{"name": "only-one", "role": "member"}],
        media_type="application/json",
    )
    with patch.object(op_batch, "as_strategy", return_value=SimpleNamespace(example=lambda: short_case)):
        with pytest.raises(ValueError, match="Cannot build safe non-privileged baseline body"):
            rest.build_baseline_case(schema, op_batch)

    # 5. Unsatisfiable required arrays fail closed on synthesis fallback
    for unsat_path in ("/users/unsat-array", "/users/impossible-unique"):
        op_unsat = rest.find_operation(schema, unsat_path, "POST")
        assert op_unsat is not None
        with patch.object(op_unsat, "as_strategy", side_effect=RuntimeError("strategy disabled")):
            with pytest.raises(ValueError, match="Cannot synthesize safe JSON baseline body"):
                rest.build_baseline_case(schema, op_unsat)

    # 6. Tuple / prefixItems schema (OpenAPI 3.1) baseline generation & extra-item rejection
    oas31_tuple_spec = {
        "openapi": "3.1.0",
        "info": {"title": "TupleBaselineAPI", "version": "1.0.0"},
        "paths": {
            "/tuple-batch": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "array",
                                    "minItems": 2,
                                    "prefixItems": [
                                        {
                                            "type": "object",
                                            "required": ["label", "role"],
                                            "properties": {
                                                "label": {"type": "string"},
                                                "role": {"type": "string", "enum": ["admin", "viewer"]},
                                            },
                                        },
                                        {"type": "integer", "minimum": 1},
                                    ],
                                    "items": False,
                                }
                            }
                        },
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            }
        },
    }
    tuple_schema = schemathesis.openapi.from_dict(oas31_tuple_spec)
    op_tuple = rest.find_operation(tuple_schema, "/tuple-batch", "POST")
    assert op_tuple is not None

    with patch.object(op_tuple, "as_strategy", side_effect=RuntimeError("strategy disabled")):
        tuple_synth_case = rest.build_baseline_case(tuple_schema, op_tuple)

    assert isinstance(tuple_synth_case.body, list)
    assert len(tuple_synth_case.body) == 2
    assert tuple_synth_case.body[0]["role"] == "viewer"
    assert isinstance(tuple_synth_case.body[1], int) and tuple_synth_case.body[1] >= 1
    tuple_raw_schema = oas31_tuple_spec["paths"]["/tuple-batch"]["post"]["requestBody"]["content"]["application/json"]["schema"]
    jsonschema.Draft202012Validator(tuple_raw_schema).validate(tuple_synth_case.body)

    bad_tuple_case = tuple_schema.make_case(
        operation=op_tuple,
        method="POST",
        path="/tuple-batch",
        body=[{"label": "ok", "role": "admin"}, 5, "extra-disallowed"],
        media_type="application/json",
    )
    with patch.object(op_tuple, "as_strategy", return_value=SimpleNamespace(example=lambda: bad_tuple_case)):
        with pytest.raises(ValueError, match="Cannot build safe non-privileged baseline body"):
            rest.build_baseline_case(tuple_schema, op_tuple)

    # 7. Existing object-body regression behavior preserved
    op_obj = rest.find_operation(schema, "/users/object-regression", "POST")
    assert op_obj is not None
    obj_strategy_case = schema.make_case(
        operation=op_obj,
        method="POST",
        path="/users/object-regression",
        body={"name": "carol", "note": "keep-obj", "role": "admin"},
        media_type="application/json",
    )
    with patch.object(op_obj, "as_strategy", return_value=SimpleNamespace(example=lambda: obj_strategy_case)):
        obj_baseline = rest.build_baseline_case(schema, op_obj)
    assert obj_baseline.body == {"name": "carol", "note": "keep-obj", "role": "member"}


def test_strategy_case_with_none_body_triggers_safe_synthesis_and_fail_closed():
    from types import SimpleNamespace
    from unittest.mock import patch
    import jsonschema
    import pytest
    import schemathesis

    spec = {
        "openapi": "3.0.3",
        "info": {"title": "StrategyNoneBodyAPI", "version": "1.0.0"},
        "paths": {
            "/batch": {
                "post": {
                    "parameters": [
                        {"name": "dry_run", "in": "query", "required": True, "schema": {"type": "boolean"}}
                    ],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "array",
                                    "minItems": 2,
                                    "uniqueItems": True,
                                    "items": {
                                        "type": "object",
                                        "required": ["name", "role"],
                                        "properties": {
                                            "name": {"type": "string"},
                                            "role": {"type": "string", "enum": ["admin", "member"]},
                                        },
                                    },
                                }
                            }
                        },
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            },
            "/batch-unsat": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "array",
                                    "minItems": 1,
                                    "items": {
                                        "type": "object",
                                        "required": ["role"],
                                        "properties": {
                                            "role": {"type": "string", "enum": ["admin"]},
                                        },
                                    },
                                }
                            }
                        },
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            },
            "/item-obj": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["name", "role"],
                                    "properties": {
                                        "name": {"type": "string"},
                                        "role": {"type": "string", "enum": ["admin", "member"]},
                                    },
                                }
                            }
                        },
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            },
        },
    }

    schema = schemathesis.openapi.from_dict(spec)

    # 1. Required top-level array: strategy returns non-None case with body=None -> synthesized & retained
    op_batch = rest.find_operation(schema, "/batch", "POST")
    assert op_batch is not None
    empty_body_case = schema.make_case(
        operation=op_batch,
        method="POST",
        path="/batch",
        query={"dry_run": False},
    )
    assert rest._baseline_component(empty_body_case, "body") is None
    with patch.object(op_batch, "as_strategy", return_value=SimpleNamespace(example=lambda: empty_body_case)):
        baseline_arr = rest.build_baseline_case(schema, op_batch)

    assert isinstance(baseline_arr.body, list)
    assert len(baseline_arr.body) == 2
    assert all(item.get("role") == "member" for item in baseline_arr.body)
    assert baseline_arr.query == {"dry_run": False}
    assert baseline_arr.media_type == "application/json"
    batch_raw_schema = spec["paths"]["/batch"]["post"]["requestBody"]["content"]["application/json"]["schema"]
    jsonschema.Draft4Validator(batch_raw_schema).validate(baseline_arr.body)

    # 2. Required top-level array with impossible safe synthesis: strategy case with body=None -> ValueError
    op_unsat = rest.find_operation(schema, "/batch-unsat", "POST")
    assert op_unsat is not None
    unsat_empty_case = schema.make_case(
        operation=op_unsat,
        method="POST",
        path="/batch-unsat",
    )
    with patch.object(op_unsat, "as_strategy", return_value=SimpleNamespace(example=lambda: unsat_empty_case)):
        with pytest.raises(ValueError, match="Cannot synthesize safe JSON baseline body"):
            rest.build_baseline_case(schema, op_unsat)

    # 3. Object-body regression when strategy returns non-None case with body=None
    op_obj = rest.find_operation(schema, "/item-obj", "POST")
    assert op_obj is not None
    obj_empty_case = schema.make_case(
        operation=op_obj,
        method="POST",
        path="/item-obj",
    )
    with patch.object(op_obj, "as_strategy", return_value=SimpleNamespace(example=lambda: obj_empty_case)):
        baseline_obj = rest.build_baseline_case(schema, op_obj)

    assert isinstance(baseline_obj.body, dict)
    assert baseline_obj.body.get("role") == "member"
    obj_raw_schema = spec["paths"]["/item-obj"]["post"]["requestBody"]["content"]["application/json"]["schema"]
    jsonschema.Draft4Validator(obj_raw_schema).validate(baseline_obj.body)


def test_array_sanitizer_depth_beyond_five_max_items_scalar_and_draft4_tuple():
    from types import SimpleNamespace
    from unittest.mock import patch
    import pytest
    import schemathesis

    # 1. Deeply nested array/object beyond depth 5 (7 levels) within max_depth=12 succeeds and sanitizes
    deep_spec = {
        "openapi": "3.0.3",
        "info": {"title": "DeepArrayAPI", "version": "1.0.0"},
        "paths": {
            "/deep": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "array",
                                    "maxItems": 2,
                                    "items": {
                                        "type": "array",
                                        "items": {
                                            "type": "array",
                                            "items": {
                                                "type": "array",
                                                "items": {
                                                    "type": "array",
                                                    "items": {
                                                        "type": "array",
                                                        "items": {
                                                            "type": "object",
                                                            "required": ["role"],
                                                            "properties": {
                                                                "role": {"type": "string", "enum": ["admin", "viewer"]}
                                                            },
                                                        },
                                                    },
                                                },
                                            },
                                        },
                                    },
                                }
                            }
                        },
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            },
            "/scalar-items": {
                "post": {
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "array",
                                    "minItems": 1,
                                    "maxItems": 2,
                                    "items": {"type": "integer", "minimum": 10},
                                }
                            }
                        },
                    },
                    "responses": {"200": {"description": "OK"}},
                }
            },
        },
    }
    schema = schemathesis.openapi.from_dict(deep_spec)
    op_deep = rest.find_operation(schema, "/deep", "POST")
    assert op_deep is not None
    deep_body = [[[[[[{"role": "admin"}]]]]]]
    deep_case = schema.make_case(operation=op_deep, method="POST", path="/deep", body=deep_body, media_type="application/json")
    with patch.object(op_deep, "as_strategy", return_value=SimpleNamespace(example=lambda: deep_case)):
        res = rest.build_baseline_case(schema, op_deep)
    assert res.body == [[[[[[{"role": "viewer"}]]]]]]
    assert deep_body == [[[[[[{"role": "admin"}]]]]]]

    # 2. maxItems and scalar element schema violations fail closed
    op_scalar = rest.find_operation(schema, "/scalar-items", "POST")
    assert op_scalar is not None
    for bad_body in ([10, 20, 30], [5], ["not-an-int"]):
        bad_case = schema.make_case(operation=op_scalar, method="POST", path="/scalar-items", body=bad_body, media_type="application/json")
        with patch.object(op_scalar, "as_strategy", return_value=SimpleNamespace(example=lambda c=bad_case: c)):
            with pytest.raises(ValueError, match="Cannot build safe non-privileged baseline body"):
                rest.build_baseline_case(schema, op_scalar)

    # 3. Draft-4 tuple (items list + additionalItems: False) rejects extra elements
    draft4_doc = {"$schema": "http://json-schema.org/draft-04/schema#"}
    draft4_tuple = {
        "type": "array",
        "items": [{"type": "string"}, {"type": "integer"}],
        "additionalItems": False,
    }
    assert rest._sanitize_strategy_body(["ok", 42], draft4_tuple, draft4_doc) == ["ok", 42]
    assert rest._sanitize_strategy_body(["ok", 42, "extra"], draft4_tuple, draft4_doc) is None


def test_array_sanitizer_canonical_uniqueness_refs_and_scalar_constraints():
    # 1. uniqueItems with semantically duplicate objects (key-order independence) and nested arrays
    unique_obj_arr = {"type": "array", "uniqueItems": True, "items": {"type": "object"}}
    assert rest._sanitize_strategy_body([{"a": 1, "b": 2}, {"b": 2, "a": 1}], unique_obj_arr, None) is None
    assert rest._sanitize_strategy_body([{"a": 1, "b": 2}, {"a": 1, "b": 3}], unique_obj_arr, None) == [
        {"a": 1, "b": 2},
        {"a": 1, "b": 3},
    ]

    unique_nested_arr = {"type": "array", "uniqueItems": True, "items": {"type": "array"}}
    assert rest._sanitize_strategy_body([[{"a": 1, "b": 2}], [{"b": 2, "a": 1}]], unique_nested_arr, None) is None

    # 2. Boolean vs numeric equality under uniqueItems (True != 1, 1 == 1.0)
    unique_any = {"type": "array", "uniqueItems": True}
    assert rest._sanitize_strategy_body([True, 1], unique_any, None) == [True, 1]
    assert rest._sanitize_strategy_body([1, 1.0], unique_any, None) is None

    # 3. Unresolved $ref and genuine $ref cycles fail closed on array sanitizer
    assert rest._sanitize_strategy_body(["x"], {"$ref": "#/components/schemas/MissingArray"}, {"components": {"schemas": {}}}) is None
    cyclic_doc = {
        "components": {
            "schemas": {
                "CycleA": {"$ref": "#/components/schemas/CycleB"},
                "CycleB": {"$ref": "#/components/schemas/CycleA"},
            }
        }
    }
    assert rest._sanitize_strategy_body(["x"], {"$ref": "#/components/schemas/CycleA"}, cyclic_doc) is None

    # 4. Scalar enum and string pattern/minLength constraints enforced in array sanitizer
    enum_arr = {"type": "array", "items": {"type": "string", "enum": ["alpha", "beta"]}}
    assert rest._sanitize_strategy_body(["alpha", "beta"], enum_arr, None) == ["alpha", "beta"]
    assert rest._sanitize_strategy_body(["alpha", "gamma"], enum_arr, None) is None

    pattern_arr = {"type": "array", "items": {"type": "string", "minLength": 5, "pattern": r"^[A-Z]{2}-[0-9]{2}$"}}
    assert rest._sanitize_strategy_body(["AB-12"], pattern_arr, None) == ["AB-12"]
    assert rest._sanitize_strategy_body(["ab-12"], pattern_arr, None) is None
    assert rest._sanitize_strategy_body(["A-1"], pattern_arr, None) is None
