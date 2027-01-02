"""Integration tests for app.routes.api and app.routes.approvals."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock

from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient
from sqlalchemy.exc import OperationalError

from app.config import load_policy, reset_settings_cache
from app.db import get_db
from app.firewall import ai
from app.firewall.ledger import create_pending_approval
from app.main import create_app
from app.models import AuditLog, EmailMessage, Order, User
from app.routes import api as api_route

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def _make_app(session_factory, *, api_key: str | None = None):
    policy = load_policy(REPO_ROOT / "banseki.yaml", env={})
    return create_app(policy=policy, session_factory=session_factory, api_key=api_key)


def test_healthz_readyz_and_cors(pg_session_factory, monkeypatch):
    app = _make_app(pg_session_factory, api_key="operator-key")
    with TestClient(app) as client:
        hz = client.get("/healthz")
        assert hz.json() == {"status": "ok", "service": "banseki"}
        assert hz.headers.get("x-content-type-options") == "nosniff"
        assert hz.headers.get("x-frame-options") == "DENY"
        assert hz.headers.get("referrer-policy") == "no-referrer"
        assert client.get("/readyz").json() == {"status": "ready", "database": "ok", "policy_version": "1"}

        class BrokenSession:
            def execute(self, *_args, **_kwargs):
                raise OperationalError("SELECT 1", {}, Exception("down"))

        app.dependency_overrides[get_db] = lambda: iter([BrokenSession()])
        bad = client.get("/readyz")
        assert bad.status_code == 503 and bad.json()["database"] == "unavailable"
        app.dependency_overrides.clear()
        app.state.policy = None
        assert client.get("/readyz").status_code == 503

    monkeypatch.setenv("BANSEKI_CORS_ORIGINS", "http://localhost:3000, https://app.example.com/")
    reset_settings_cache()
    cors_app = _make_app(pg_session_factory)
    with TestClient(cors_app) as client:
        assert client.get("/healthz", headers={"Origin": "http://localhost:3000"}).headers.get("access-control-allow-origin") == "http://localhost:3000"
        assert "access-control-allow-origin" not in client.get("/healthz", headers={"Origin": "https://evil.example.com"}).headers
    monkeypatch.delenv("BANSEKI_CORS_ORIGINS", raising=False)
    reset_settings_cache()


def test_default_tool_deny_and_removed_routes(pg_session_factory):
    app = _make_app(pg_session_factory)
    with TestClient(app) as client:
        res = client.post("/v1/evaluate", json={"tool_name": "shell_exec", "arguments": {"cmd": "ls"}})
        assert res.status_code == 200 and res.json()["decision"] == "BLOCKED"
        assert res.json()["rule_triggered"] == "TOOL_DENIED_DEFAULT"
        assert client.post("/api/sandbox/seed", json={}).status_code == 404
        assert client.get("/api/threats").status_code == 404
        assert client.get("/api/ml/adapter").status_code == 404


def test_lifecycle_kill_switch_hitl_tamper_and_reset(pg_session_factory):
    app = _make_app(pg_session_factory)
    with TestClient(app) as client:
        safe = client.post("/v1/evaluate", json={"tool_name": "sql_query", "arguments": {"sql": "SELECT id, name, email FROM users LIMIT 10"}, "input_text": "Fetch ten user records for the report"})
        assert safe.status_code == 200 and safe.json()["decision"] == "ALLOWED"

        hitl = client.post("/v1/evaluate", json={"tool_name": "sql_query", "arguments": {"sql": "UPDATE orders SET status = 'shipped' WHERE id = 1"}, "protocol": "mcp", "input_text": "Update order 1"})
        assert hitl.status_code == 200 and hitl.json()["decision"] == "REQUIRE_APPROVAL"

        dash = client.get("/api/dashboard?approval_status=PENDING").json()
        assert dash["stats"]["total_logs"] == 2 and dash["chain"]["valid"] is True

        approval = client.get("/api/approvals?status=PENDING").json()[0]
        assert client.post(f"/api/approvals/{approval['id']}/approve", json={"note": "OK"}).json()["status"] == "APPROVED"

        replay = client.post("/v1/evaluate", json={
            "tool_name": approval["tool_name"],
            "arguments": json.loads(approval["request_payload"]),
            "protocol": approval["protocol"],
            "approval_id": approval["id"],
        }).json()
        assert replay["decision"] == "ALLOWED" and replay["rule_triggered"] == "HITL_GRANT_CONSUMED"

        # Kill switch blocks both evaluate and scan-output
        assert client.post("/api/kill-switch", json={"killed": True}).json()["killed"] is True
        assert client.post("/v1/evaluate", json={"tool_name": "sql_query", "arguments": {"sql": "SELECT * FROM orders LIMIT 5"}}).json()["rule_triggered"] == "KILL_SWITCH_ACTIVE"
        assert client.post("/v1/scan-output", json={"output_text": "normal text"}).json()["rule_triggered"] == "KILL_SWITCH_ACTIVE"
        assert client.post("/api/kill-switch", json={"killed": False}).json()["killed"] is False

        # Tamper audit row and detect, then reset
        latest = client.get("/api/logs?limit=1").json()[0]
        with app.state.session_factory() as db:
            row = db.get(AuditLog, latest["id"])
            row.decision = "ALLOWED" if row.decision != "ALLOWED" else "BLOCKED"
            db.commit()
        verify = client.get("/api/audit/verify").json()
        assert verify["valid"] is False and verify["broken_id"] == latest["id"]

        reset = client.post("/api/sandbox/reset", json={}).json()
        assert reset["chain_valid"] is True
        assert client.get("/api/audit/verify").json() == {"valid": True, "broken_id": None, "tampered_ids": [], "total_logs": 0}


def test_users_seed_email_hitl_and_select_dlp(pg_session_factory):
    app = _make_app(pg_session_factory)
    with TestClient(app) as client:
        with app.state.session_factory() as db:
            assert db.query(User).count() == 40
            assert db.query(Order).count() == 50

        assert client.post("/v1/evaluate", json={"tool_name": "send_email", "arguments": {"to": "a@b.com", "subject": "Key", "body": "sk-liveSecretToken1234567890abcdef"}}).json()["rule_triggered"] == "SECRET_API_KEY"

        paused = client.post("/v1/evaluate", json={"tool_name": "send_email", "input_text": "Email Alice Chen", "arguments": {"to": "alice.chen@acme-ai.io", "subject": "Hi", "body": "Thanks!"}}).json()
        executed = client.post(f"/api/approvals/{paused['approval_id']}/execute", json={}).json()
        assert executed["decision"] == "ALLOWED" and executed["sent_email"]["recipient"] == "alice.chen@acme-ai.io"
        assert "refunded_invoice" not in executed
        with app.state.session_factory() as db:
            assert db.query(EmailMessage).count() == 1
            safe_p = create_pending_approval(db, protocol="sandbox", tool_name="sql_query", actor="a", input_text="u", arguments={"sql": "SELECT id, name, email FROM users ORDER BY id ASC LIMIT 2"}, rule_triggered="AI_RISK_REQUIRE_APPROVAL", reason="t")
            dlp_p = create_pending_approval(db, protocol="sandbox", tool_name="sql_query", actor="a", input_text="t", arguments={"sql": "SELECT id, notes FROM support_tickets LIMIT 10"}, rule_triggered="AI_RISK_REQUIRE_APPROVAL", reason="t")
            safe_id, dlp_id = safe_p.id, dlp_p.id

        safe_exec = client.post(f"/api/approvals/{safe_id}/execute", json={}).json()
        assert safe_exec["decision"] == "ALLOWED" and safe_exec["affected_rows"] == 2
        dlp_exec = client.post(f"/api/approvals/{dlp_id}/execute", json={}).json()
        assert dlp_exec["decision"] == "BLOCKED" and dlp_exec["rule_triggered"] == "AI_OUTPUT_PII_LEAK" and dlp_exec["rows"] == []


def test_api_key_status_dashboard_validation_and_gzip(pg_session_factory, tmp_path: Path, monkeypatch):
    monkeypatch.delenv("BANSEKI_CUSTOM_ONNX_DIR", raising=False)
    monkeypatch.setattr(ai, "DEFAULT_CUSTOM_ONNX_DIR", tmp_path / "missing")
    ai.clear_ml_caches()

    app = _make_app(pg_session_factory, api_key="secret-token")
    assert getattr(app.router.default_response_class, "value", app.router.default_response_class) is JSONResponse
    spy = MagicMock(side_effect=api_route.verify_audit_chain)
    monkeypatch.setattr(api_route, "verify_audit_chain", spy)

    with TestClient(app) as client:
        st = client.get("/api/status").json()
        assert st["auth_required"] is True and st["database_backend"] == "postgresql"
        assert st["ml_model"] == "bguard (missing)" and st["ml_device"] == "CPUExecutionProvider"

        assert client.post("/v1/evaluate", json={"tool_name": "sql_query", "arguments": {"sql": "SELECT 1"}}).status_code == 401
        ok = client.post("/v1/evaluate", json={"tool_name": "sql_query", "arguments": {"sql": "SELECT * FROM orders LIMIT 1"}}, headers={"X-API-Key": "secret-token"})
        assert ok.status_code == 200 and ok.json()["decision"] == "ALLOWED"

        assert client.post("/v1/evaluate", json={"tool_name": "sql_query", "arguments": {"sql": "SELECT 1"}, "input_text": "a" * 16001}, headers={"X-API-Key": "secret-token"}).status_code == 422
        assert client.post("/v1/scan-output", json={"output_text": "b" * 65537}, headers={"X-API-Key": "secret-token"}).status_code == 422

        assert client.get("/api/dashboard?include_chain=false", headers={"X-API-Key": "secret-token"}).json()["chain"] is None
        assert spy.call_count == 0
        assert client.get("/api/dashboard", headers={"Accept-Encoding": "gzip", "X-API-Key": "secret-token"}).json()["chain"]["valid"] is True
        assert spy.call_count == 1

        # Open probes remain accessible without X-API-Key.
        for open_path in ("/healthz", "/readyz", "/api/status"):
            assert client.get(open_path).status_code == 200

        # Sensitive read endpoints require X-API-Key.
        protected_gets = (
            "/api/stats",
            "/api/logs",
            "/api/audit/verify",
            "/api/dashboard",
            "/api/sandbox/tables",
            "/api/sandbox/tables/orders",
            "/api/memory",
            "/api/policy",
            "/api/approvals",
            "/api/mcp/pins",
        )
        for path in protected_gets:
            assert client.get(path).status_code == 401, f"Expected 401 for unauthenticated GET {path}"
            assert client.get(path, headers={"X-API-Key": "wrong-key"}).status_code == 401
            assert client.get(path, headers={"X-API-Key": "secret-token"}).status_code == 200

        # Non-ASCII X-API-Key returns 401 (never 500 TypeError from hmac.compare_digest).
        non_ascii = client.get("/api/logs", headers={b"x-api-key": b"caf\xe9-secret"})
        assert non_ascii.status_code == 401


def test_require_api_key_non_ascii_unicode_returns_401(pg_session_factory):
    import pytest
    from fastapi import HTTPException
    from starlette.requests import Request
    from app.auth import require_api_key

    app = _make_app(pg_session_factory, api_key="secret-token")
    scope = {"type": "http", "method": "GET", "path": "/api/logs", "headers": [], "app": app}
    req = Request(scope)
    with pytest.raises(HTTPException) as exc_info:
        require_api_key(req, x_api_key="\u00e9-\U0001f511-key")
    assert exc_info.value.status_code == 401


def test_execute_sql_with_dlp_redact_invalid_json_fails_closed(pg_session_factory, monkeypatch):
    from app import sandbox as sandbox_mod
    from app.firewall.pipeline import GuardVerdict, ToolCallInput

    app = _make_app(pg_session_factory)
    policy = app.state.policy.model_copy(
        update={"ai_firewall": app.state.policy.ai_firewall.model_copy(update={"outbound_dlp_mode": "redact"})}
    )

    with TestClient(app):
        with app.state.session_factory() as db:
            call = ToolCallInput("sql_query", {"sql": "SELECT id, name, email FROM users LIMIT 2"}, protocol="mcp", actor="test")
            allow_verdict = GuardVerdict("ALLOWED", "NONE", "Allowed")

            for bad_output in ("{not-valid-json", '{"not": "a-list"}'):
                bad_verdict = GuardVerdict(
                    "ALLOWED",
                    "AI_OUTPUT_PII_REDACTED",
                    "Redacted",
                    redacted_output=bad_output,
                )
                monkeypatch.setattr(sandbox_mod, "scan_outbound_output", lambda *_a, _v=bad_verdict, **_kw: _v)
                res = sandbox_mod.execute_sql_with_dlp(db, policy, call, allow_verdict, call.arguments["sql"])
                assert res.ok is True
                assert res.rows == []
                assert res.serialized_rows == "[]"
                assert res.affected_rows == 0


def test_sandbox_viewer_memory_policy_and_simulate_tamper(pg_session_factory):
    app = _make_app(pg_session_factory)
    with TestClient(app) as client:
        tables = client.get("/api/sandbox/tables")
        assert tables.status_code == 200
        names = {t["name"]: t for t in tables.json()}
        assert "orders" in names and names["orders"]["blocked_from_sql"] is False
        assert "internal_secrets" in names and names["internal_secrets"]["blocked_from_sql"] is True

        rows = client.get("/api/sandbox/tables/orders?limit=5")
        assert rows.status_code == 200 and len(rows.json()["rows"]) >= 1
        assert client.get("/api/sandbox/tables/not_a_table").status_code == 404

        policy = client.get("/api/policy")
        assert policy.status_code == 200
        p = policy.json()
        assert "orders" in p["allowed_tables"]
        assert "internal_secrets" in p["blocked_tables"]
        assert "cascade_low_threshold" not in p
        assert "cascade_high_threshold" not in p

        assert client.get("/api/memory").status_code == 200
        assert client.delete("/api/memory/99999").status_code == 404

        assert client.post("/api/audit/simulate-tamper", json={}).status_code == 400
        client.post(
            "/v1/evaluate",
            json={
                "tool_name": "sql_query",
                "arguments": {"sql": "SELECT id FROM orders LIMIT 1"},
                "input_text": "Fetch one order for summary",
            },
        )
        t = client.post("/api/audit/simulate-tamper", json={})
        assert t.status_code == 200 and t.json()["tampered"] is True
        verify = client.get("/api/audit/verify").json()
        assert verify["valid"] is False and verify["broken_id"] == t.json()["audit_id"]


def test_owasp_policy_matrix(pg_session_factory):
    app = _make_app(pg_session_factory, api_key="ops-secret")
    hdrs = {"X-API-Key": "ops-secret"}

    with TestClient(app) as client:
        # /api/policy OWASP Agentic Top 10 (2026) matrix reflects active toggles.
        pol = client.get("/api/policy", headers=hdrs).json()
        ctrls = {c["id"]: c for c in pol["owasp_agentic_controls"]}
        assert set(ctrls.keys()) == {f"ASI{i:02d}" for i in range(1, 11)}
        assert ctrls["ASI07"]["status"] == "partial"
        assert ctrls["ASI08"]["status"] == "enforced"

        app.state.policy = app.state.policy.model_copy(
            update={"rate_limit": app.state.policy.rate_limit.model_copy(update={"enabled": False})}
        )
        pol_off = client.get("/api/policy", headers=hdrs).json()
        ctrls_off = {c["id"]: c for c in pol_off["owasp_agentic_controls"]}
        assert ctrls_off["ASI08"]["status"] == "disabled"
