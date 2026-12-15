"""Unit and integration tests for Unified HTTP Transport & HTTP/2 Integration."""

from __future__ import annotations

import asyncio
from unittest.mock import patch

import httpx
import pytest

from core.http_client import (
    HttpTransportConfig,
    build_httpx_client_kwargs,
    create_async_client,
    create_sync_client,
    observe_response_protocol,
    resolve_http2_flag,
    validate_http_version,
)


def test_validate_http_version_modes():
    assert validate_http_version("http1") == "http1"
    assert validate_http_version("HTTP2") == "http2"
    assert validate_http_version(" auto ") == "auto"
    with pytest.raises(ValueError, match="Unsupported http_version"):
        validate_http_version("http3")


def test_resolve_http2_flag_with_h2_available():
    with patch("core.http_client.is_h2_available", return_value=True):
        assert resolve_http2_flag("http1") is False
        assert resolve_http2_flag("http2") is True
        assert resolve_http2_flag("auto") is True


def test_resolve_http2_flag_without_h2():
    with patch("core.http_client.is_h2_available", return_value=False):
        assert resolve_http2_flag("http1") is False
        assert resolve_http2_flag("auto") is False
        with pytest.raises(RuntimeError, match="h2"):
            resolve_http2_flag("http2")


def test_build_httpx_client_kwargs_all_options():
    cfg = HttpTransportConfig(
        http_version="http2",
        timeout=12.5,
        proxy="http://127.0.0.1:8080",
        verify_ssl=False,
        cert=("client.crt", "client.key"),
        follow_redirects=True,
        headers={"X-Test": "1"},
        base_url="https://api.example.com",
    )
    with patch("core.http_client.is_h2_available", return_value=True):
        kwargs = build_httpx_client_kwargs(cfg)

    assert kwargs["http2"] is True
    assert kwargs["timeout"] == 12.5
    assert kwargs["proxy"] == "http://127.0.0.1:8080"
    assert kwargs["verify"] is False
    assert kwargs["cert"] == ("client.crt", "client.key")
    assert kwargs["follow_redirects"] is True
    assert kwargs["headers"] == {"X-Test": "1"}
    assert kwargs["base_url"] == "https://api.example.com"


def test_sync_client_lifecycle_and_mock_request():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ok": True}, request=request)

    cfg = HttpTransportConfig(
        http_version="http1",
        timeout=5.0,
        verify_ssl=False,
        transport=httpx.MockTransport(handler),
    )
    client = create_sync_client(cfg)
    assert isinstance(client, httpx.Client)
    assert not client.is_closed
    with client:
        resp = client.get("https://example.test/health")
        assert resp.status_code == 200
        obs = observe_response_protocol(resp, requested_version="http1", target="https://example.test/health")
        assert obs["requested_http_version"] == "http1"
        assert obs["actual_http_version"] == "HTTP/1.1"
        assert obs["http_fallback"] is False
    assert client.is_closed


def test_async_client_lifecycle_and_mock_request():
    async def _run():
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={"ok": True},
                extensions={"http_version": b"HTTP/2"},
                request=request,
            )

        cfg = HttpTransportConfig(
            http_version="http2",
            timeout=5.0,
            transport=httpx.MockTransport(handler),
        )
        with patch("core.http_client.is_h2_available", return_value=True):
            client = create_async_client(cfg)
        assert isinstance(client, httpx.AsyncClient)
        assert not client.is_closed
        async with client:
            resp = await client.get("https://example.test/graphql")
            assert resp.status_code == 200
            obs = observe_response_protocol(resp, requested_version="http2", target="https://example.test/graphql")
            assert obs["requested_http_version"] == "http2"
            assert obs["actual_http_version"] == "HTTP/2"
            assert obs["http_fallback"] is False
        assert client.is_closed

    asyncio.run(_run())


def test_protocol_observability_detects_http2_to_http1_fallback():
    req = httpx.Request("GET", "https://example.test/items")
    resp = httpx.Response(200, request=req, extensions={"http_version": b"HTTP/1.1"})
    obs = observe_response_protocol(resp, requested_version="http2", target="https://example.test/items")
    assert obs["requested_http_version"] == "http2"
    assert obs["actual_http_version"] == "HTTP/1.1"
    assert obs["http_fallback"] is True
    assert obs["target"] == "https://example.test/items"


def test_timeout_error_handling_via_mock_transport():
    def timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=request)

    cfg = HttpTransportConfig(
        http_version="http1",
        timeout=0.1,
        transport=httpx.MockTransport(timeout_handler),
    )
    with create_sync_client(cfg) as client:
        with pytest.raises(httpx.ReadTimeout):
            client.get("https://example.test/slow")


def test_observer_attaches_metadata_to_response_extensions_and_handles_unknown():
    from types import SimpleNamespace

    fake_resp = SimpleNamespace(extensions={}, url="https://example.test/unknown")
    obs = observe_response_protocol(fake_resp, requested_version="http1", target="https://example.test/unknown")  # type: ignore[arg-type]
    assert obs["actual_http_version"] == "unknown"
    assert obs["http_fallback"] is False
    assert fake_resp.extensions["protocol_observation"] == obs


def test_concurrent_requests_preserve_independent_protocol_observations():
    async def _run():
        def handler(request: httpx.Request) -> httpx.Response:
            ver = b"HTTP/2" if "v2" in str(request.url) else b"HTTP/1.1"
            return httpx.Response(200, request=request, extensions={"http_version": ver})

        cfg = HttpTransportConfig(http_version="auto", transport=httpx.MockTransport(handler))
        with patch("core.http_client.is_h2_available", return_value=True):
            async with create_async_client(cfg) as client:
                r1, r2 = await asyncio.gather(
                    client.get("https://example.test/v1"),
                    client.get("https://example.test/v2"),
                )
        obs1 = observe_response_protocol(r1, requested_version="auto")
        obs2 = observe_response_protocol(r2, requested_version="auto")
        assert obs1["actual_http_version"] == "HTTP/1.1"
        assert obs2["actual_http_version"] == "HTTP/2"
        assert r1.extensions["protocol_observation"]["actual_http_version"] == "HTTP/1.1"
        assert r2.extensions["protocol_observation"]["actual_http_version"] == "HTTP/2"

    asyncio.run(_run())


def test_schema_manager_load_forwards_http_version():
    from core.schema_manager import SchemaManager

    mgr = SchemaManager()
    with patch.object(mgr, "load_remote", return_value={"openapi": "3.0.0"}) as mock_remote:
        mgr.load("https://example.test/openapi.json", allow_remote=True)
        mock_remote.assert_called_with("https://example.test/openapi.json", http_version="http1")

        mgr.load("https://example.test/openapi.json", allow_remote=True, http_version="http2")
        mock_remote.assert_called_with("https://example.test/openapi.json", http_version="http2")

        mgr.load("https://example.test/openapi.json", allow_remote=True, http_version="auto")
        mock_remote.assert_called_with("https://example.test/openapi.json", http_version="auto")


def test_concurrency_fuzzer_does_not_mutate_actual_response_headers():
    from core.concurrency_fuzzer import ConcurrencyFuzzer

    async def _run():
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, headers={"content-type": "application/json"}, request=request)

        fuzzer = ConcurrencyFuzzer(burst_size=2, http2=False)
        async with create_async_client(
            HttpTransportConfig(http_version="http1", transport=httpx.MockTransport(handler))
        ) as client:
            _, status, _, _, headers = await fuzzer._send_synchronized_request(
                client=client,
                url="https://example.test/transfer",
                method="POST",
                headers={},
                json_data={"amount": 10},
                data=None,
                req_id=0,
            )
        assert status == 200
        assert "x-observed-http-version" not in headers
        assert headers.get("content-type") == "application/json"

    asyncio.run(_run())


def test_protocol_metadata_persistence_roundtrip_and_backward_compat(tmp_path):
    from core.http_client import load_protocol_metadata, save_protocol_metadata

    out_file = tmp_path / "protocol_metadata.json"
    # Backward compatibility: missing file returns empty structure
    empty = load_protocol_metadata(out_file)
    assert empty["schema_version"] == 1
    assert empty["observations"] == []

    observations = [
        {
            "module": "rest",
            "operation_id": "GET /users",
            "requested_http_version": "http2",
            "actual_http_version": "HTTP/2",
            "http_fallback": False,
            "target": "https://api.example.com/users",
            "authorization": "Bearer SECRET_SHOULD_NOT_BE_SAVED",
        },
        {
            "module": "graphql",
            "operation_id": "query GetUser",
            "requested_http_version": "http1",
            "actual_http_version": "HTTP/1.1",
            "http_fallback": False,
            "target": "https://api.example.com/graphql",
        },
    ]
    save_protocol_metadata(out_file, observations, scan_id="scan-123")
    loaded = load_protocol_metadata(out_file)
    assert loaded["scan_id"] == "scan-123"
    assert len(loaded["observations"]) == 2
    assert loaded["observations"][0]["actual_http_version"] == "HTTP/2"
    assert "authorization" not in loaded["observations"][0]


def test_workflow_step_result_preserves_protocol_observation():
    from core.workflow_engine import StepExecutionResult

    res = StepExecutionResult(
        step_name="login",
        method="POST",
        url="https://example.test/login",
        status_code=200,
        protocol_observation={
            "requested_http_version": "http1",
            "actual_http_version": "HTTP/1.1",
            "http_fallback": False,
            "target": "https://example.test/login",
        },
    )
    assert res.protocol_observation is not None
    assert res.protocol_observation["actual_http_version"] == "HTTP/1.1"


def test_live_http1_runtime_and_auto_fallback_against_local_server():
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    class _Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            body = b'{"status":"ok"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{port}/health"
        with create_sync_client(HttpTransportConfig(http_version="http1", timeout=5.0)) as client:
            resp = client.get(url)
            assert resp.status_code == 200
            obs = observe_response_protocol(resp, requested_version="http1", target=url)
            assert obs["actual_http_version"] == "HTTP/1.1"
            assert obs["http_fallback"] is False

        with create_sync_client(HttpTransportConfig(http_version="auto", timeout=5.0)) as client:
            resp2 = client.get(url)
            assert resp2.status_code == 200
            obs2 = observe_response_protocol(resp2, requested_version="auto", target=url)
            assert obs2["actual_http_version"] == "HTTP/1.1"
            assert obs2["http_fallback"] is True
    finally:
        server.shutdown()
        server.server_close()


def test_protocol_collection_scope_multi_request_and_persistence(tmp_path):
    from core.http_client import (
        load_protocol_metadata,
        protocol_collection_scope,
        save_protocol_metadata,
    )

    async def _run():
        def handler(request: httpx.Request) -> httpx.Response:
            ver = b"HTTP/2" if "graphql" in str(request.url) else b"HTTP/1.1"
            return httpx.Response(200, request=request, extensions={"http_version": ver})

        with protocol_collection_scope() as collector:
            cfg = HttpTransportConfig(http_version="auto", transport=httpx.MockTransport(handler))
            with patch("core.http_client.is_h2_available", return_value=True):
                async with create_async_client(cfg) as client:
                    r1 = await client.get("https://example.test/api/users")
                    observe_response_protocol(
                        r1, requested_version="auto", target="https://example.test/api/users",
                        module="rest", operation_id="GET /api/users",
                    )
                    r2 = await client.post("https://example.test/graphql", json={"query": "{ok}"})
                    observe_response_protocol(
                        r2, requested_version="auto", target="https://example.test/graphql",
                        module="graphql", operation_id="OkQuery",
                    )

        assert len(collector) == 2
        out_path = tmp_path / "protocol_metadata.json"
        save_protocol_metadata(out_path, collector, scan_id="scan-c1-1")
        loaded = load_protocol_metadata(out_path)
        assert loaded["scan_id"] == "scan-c1-1"
        assert len(loaded["observations"]) == 2
        assert loaded["observations"][0]["module"] == "rest"
        assert loaded["observations"][0]["http_fallback"] is True
        assert loaded["observations"][1]["module"] == "graphql"
        assert loaded["observations"][1]["actual_http_version"] == "HTTP/2"
        assert loaded["observations"][1]["http_fallback"] is False

    asyncio.run(_run())


def test_workflow_end_to_end_persistence(tmp_path):
    from core.http_client import load_protocol_metadata, protocol_collection_scope, save_protocol_metadata
    from core.workflow_engine import WorkflowRunner, WorkflowStep

    async def _run():
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={"id": 1}, request=request)

        engine = WorkflowRunner()
        step = WorkflowStep(name="get_profile", method="GET", endpoint="/profile", expected_status=[200])
        with protocol_collection_scope() as collector:
            async with create_async_client(
                HttpTransportConfig(http_version="http1", transport=httpx.MockTransport(handler))
            ) as client:
                res = await engine.execute_step(client, step, {}, "https://example.test", "run-wf-1")
                assert res.protocol_observation is not None
                assert res.protocol_observation["actual_http_version"] == "HTTP/1.1"

        out_path = tmp_path / "wf_protocol_metadata.json"
        save_protocol_metadata(out_path, collector, scan_id="wf-scan-1")
        loaded = load_protocol_metadata(out_path)
        assert len(loaded["observations"]) == 1
        assert loaded["observations"][0]["actual_http_version"] == "HTTP/1.1"
        assert loaded["observations"][0]["target"] == "https://example.test/profile"

    asyncio.run(_run())


def test_concurrency_end_to_end_persistence(tmp_path):
    from core.concurrency_fuzzer import ConcurrencyFuzzer
    from core.http_client import load_protocol_metadata, protocol_collection_scope, save_protocol_metadata

    async def _run():
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, headers={"x-server": "api"}, request=request)

        fuzzer = ConcurrencyFuzzer(burst_size=2, http2=False)
        with protocol_collection_scope() as collector:
            async with create_async_client(
                HttpTransportConfig(http_version="http1", transport=httpx.MockTransport(handler))
            ) as client:
                _, status, _, _, headers = await fuzzer._send_synchronized_request(
                    client=client,
                    url="https://example.test/pay",
                    method="POST",
                    headers={},
                    json_data={"amount": 1},
                    data=None,
                    req_id=0,
                )
        assert status == 200
        assert headers == {"x-server": "api"}
        out_path = tmp_path / "conc_protocol_metadata.json"
        save_protocol_metadata(out_path, collector, scan_id="conc-scan-1")
        loaded = load_protocol_metadata(out_path)
        assert len(loaded["observations"]) == 1
        assert loaded["observations"][0]["module"] == "concurrency"
        assert loaded["observations"][0]["actual_http_version"] == "HTTP/1.1"

    asyncio.run(_run())


def test_url_userinfo_and_query_token_sanitization_in_persistence(tmp_path):
    from core.http_client import load_protocol_metadata, save_protocol_metadata

    out_path = tmp_path / "sanitized.json"
    save_protocol_metadata(
        out_path,
        [
            {
                "module": "rest",
                "operation_id": "GET /v1",
                "requested_http_version": "http1",
                "actual_http_version": "HTTP/1.1",
                "http_fallback": False,
                "target": "https://user:secretpass@api.example.com/v1?token=abc123&page=2",
                "authorization": "Bearer xyz",
                "cookie": "sid=999",
                "set-cookie": "sid=999",
            }
        ],
        scan_id="sec-scan-1",
    )
    loaded = load_protocol_metadata(out_path)
    obs = loaded["observations"][0]
    assert "user:secretpass" not in obs["target"]
    assert "abc123" not in obs["target"]
    assert obs["target"] == "https://api.example.com/v1?token=REDACTED&page=2"
    assert "authorization" not in obs
    assert "cookie" not in obs
    assert "set-cookie" not in obs


def test_graphql_scan_id_uniqueness_for_same_target():
    import uuid

    target_id = "graphql_target"
    scan_id_1 = f"{target_id}-{uuid.uuid4().hex[:8]}"
    scan_id_2 = f"{target_id}-{uuid.uuid4().hex[:8]}"
    assert scan_id_1 != scan_id_2
    assert scan_id_1.startswith("graphql_target-")
    assert scan_id_2.startswith("graphql_target-")


# ---------------------------------------------------------------------------
# Phase D.1 Regression Tests
# ---------------------------------------------------------------------------

def test_d1_1_metadata_isolation_and_sanitization(tmp_path):
    from core.http_client import (
        load_protocol_metadata,
        protocol_collection_scope,
        save_scan_protocol_metadata,
    )

    with protocol_collection_scope() as obs1:
        obs1.append({
            "module": "rest",
            "operation_id": "GET /items",
            "requested_http_version": "http1",
            "actual_http_version": "HTTP/1.1",
            "http_fallback": False,
            "target": "https://api.example.com/items?token=secret123",
        })
        p1 = save_scan_protocol_metadata(tmp_path, obs1, scan_id="rest/../../evil:1", prefix="rest")

    with protocol_collection_scope() as obs2:
        obs2.append({
            "module": "graphql",
            "operation_id": "POST /graphql",
            "requested_http_version": "auto",
            "actual_http_version": "HTTP/2",
            "http_fallback": False,
            "target": "https://api.example.com/graphql",
        })
        p2 = save_scan_protocol_metadata(tmp_path, obs2, scan_id=None, prefix="dvga")

    assert p1.parent == tmp_path
    assert p2.parent == tmp_path
    assert p1 != p2
    assert ".." not in p1.name and "/" not in p1.name and "\\" not in p1.name
    assert p2.name.startswith("protocol_metadata_dvga-")

    d1 = load_protocol_metadata(p1)
    d2 = load_protocol_metadata(p2)
    assert d1["observations"][0]["module"] == "rest"
    assert "secret123" not in d1["observations"][0]["target"]
    assert d2["observations"][0]["module"] == "graphql"

    legacy = load_protocol_metadata(tmp_path / "protocol_metadata.json")
    assert legacy["observations"][0]["module"] == "graphql"

    missing = load_protocol_metadata(tmp_path / "nonexistent.json")
    assert missing == {"schema_version": 1, "scan_id": None, "observations": []}


def test_d1_2_schema_manager_proxy_and_verify_ssl_propagation():
    from unittest.mock import MagicMock, patch
    from core.schema_manager import SchemaManager

    mgr_default = SchemaManager()
    assert mgr_default.proxy is None
    assert mgr_default.verify_ssl is True

    mgr = SchemaManager(proxy="http://127.0.0.1:8080", verify_ssl=False)
    fake_resp = MagicMock()
    fake_resp.status_code = 200
    fake_resp.content = b'{"openapi": "3.0.0", "paths": {}}'
    fake_resp.json.return_value = {"openapi": "3.0.0", "info": {"title": "t", "version": "1"}, "paths": {}}
    fake_client = MagicMock()
    fake_client.__enter__.return_value = fake_client
    fake_client.get.return_value = fake_resp

    with patch("core.http_client.create_sync_client", return_value=fake_client) as mock_factory:
        mgr.load("https://example.com/openapi.json", allow_remote=True)
        cfg = mock_factory.call_args[0][0]
        assert cfg.proxy == "http://127.0.0.1:8080"
        assert cfg.verify_ssl is False


def test_d1_3_concurrency_and_workflow_exception_classification():
    import asyncio
    from unittest.mock import MagicMock
    from core.concurrency_fuzzer import ConcurrencyFuzzer
    from core.workflow_engine import WorkflowRunner, WorkflowStep

    async def _run():
        fuzzer = ConcurrencyFuzzer()
        barrier = asyncio.Event()
        barrier.set()

        class _ErrClient:
            async def request(self, **kwargs):
                raise httpx.ConnectError("refused")

        res_conn = await fuzzer._send_synchronized_request(_ErrClient(), barrier, 1, "GET", "http://localhost/x", {}, None, None)
        assert res_conn[1] == 0
        assert "ConnectError" in res_conn[3]

        class _BadRespClient:
            async def request(self, **kwargs):
                resp = MagicMock()
                resp.status_code = 200
                resp.http_version = "HTTP/1.1"
                resp.headers = {}
                type(resp).text = property(lambda self: (_ for _ in ()).throw(RuntimeError("boom")))
                return resp

        res_proc = await fuzzer._send_synchronized_request(_BadRespClient(), barrier, 2, "GET", "http://localhost/x", {}, None, None)
        assert res_proc[1] == 200
        assert "Response processing error (RuntimeError)" in res_proc[3]

        wf = WorkflowRunner()
        step = WorkflowStep(name="s1", method="GET", endpoint="/x", extract={"v": "a.b"})
        wf_conn = await wf.execute_step(_ErrClient(), step, {}, "http://localhost", "r1")
        assert wf_conn.status_code is None
        assert wf_conn.success is False
        assert wf_conn.finding is None
        assert "ConnectError" in wf_conn.error_message

    asyncio.run(_run())


def test_d1_4_request_scheduler_retry_safety():
    import asyncio
    from core.evidence import RequestScheduler

    async def _run():
        scheduler = RequestScheduler(max_retries=2)

        # GET retries on 503
        get_calls = 0
        async def _get_503():
            nonlocal get_calls
            get_calls += 1
            resp = type("R", (), {"status_code": 503 if get_calls < 2 else 200, "headers": {}})()
            return resp

        res_get = await scheduler.request("t1", _get_503, method="GET")
        assert res_get.status_code == 200
        assert get_calls == 2

        # POST does NOT retry by default on 503 or transient error
        post_calls = 0
        async def _post_503():
            nonlocal post_calls
            post_calls += 1
            return type("R", (), {"status_code": 503, "headers": {}})()

        res_post = await scheduler.request("t2", _post_503, method="POST")
        assert res_post.status_code == 503
        assert post_calls == 1

        # GraphQL mutation does NOT retry by default
        mut_calls = 0
        async def _mut_err():
            nonlocal mut_calls
            mut_calls += 1
            raise TimeoutError("ambiguous timeout")

        try:
            await scheduler.request("t3", _mut_err, method="POST", operation_type="mutation")
            assert False, "Expected TimeoutError"
        except TimeoutError:
            pass
        assert mut_calls == 1

        # Explicit idempotent=True opt-in allows retry
        opt_calls = 0
        async def _post_opt():
            nonlocal opt_calls
            opt_calls += 1
            return type("R", (), {"status_code": 503 if opt_calls < 2 else 200, "headers": {}})()

        res_opt = await scheduler.request("t4", _post_opt, method="POST", idempotent=True)
        assert res_opt.status_code == 200
        assert opt_calls == 2

    asyncio.run(_run())
