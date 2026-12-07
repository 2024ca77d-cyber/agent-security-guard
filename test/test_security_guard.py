import json
import pytest
from agent_security_guard import (
    AgentContext,
    PolicyEngine,
    RuntimeSecurityGuard,
    SecurityViolationError,
)
from agent_security_guard.policies import SECURITY_POLICIES


@pytest.fixture
def engine():
    return PolicyEngine(SECURITY_POLICIES)


@pytest.fixture
def analyst_session():
    return AgentContext(
        session_id="test_sess_01",
        agent_role="readonly_analyst",
        user_id="tester@company.com",
    )


def test_allowed_read_file(engine, analyst_session):
    guard = RuntimeSecurityGuard(engine, fail_gracefully=False)

    @guard.protect(analyst_session)
    def read_file(filepath: str) -> str:
        return f"OK:{filepath}"

    assert read_file("reports/q3_summary.csv") == "OK:reports/q3_summary.csv"
    assert analyst_session.call_history == ["read_file"]


@pytest.mark.parametrize(
    "malicious_path",
    [
        "../../.env",
        "/etc/passwd",
        "/root/.ssh/id_rsa",
        "config/secrets.yaml",
    ],
)
def test_blocks_path_traversal(engine, analyst_session, malicious_path):
    guard = RuntimeSecurityGuard(engine, fail_gracefully=False)

    @guard.protect(analyst_session)
    def read_file(filepath: str) -> str:
        return "SHOULD_NOT_RUN"

    with pytest.raises(SecurityViolationError) as exc:
        read_file(malicious_path)

    assert exc.value.rule == "MALICIOUS_ARGUMENT"


@pytest.mark.parametrize(
    "malicious_sql",
    [
        "DROP TABLE users;",
        "DELETE FROM accounts WHERE 1=1;",
        "UPDATE users SET role='admin';",
        "SELECT * FROM users; TRUNCATE logs;",
    ],
)
def test_blocks_sql_injection(engine, analyst_session, malicious_sql):
    guard = RuntimeSecurityGuard(engine, fail_gracefully=False)

    @guard.protect(analyst_session)
    def query_database(query: str) -> str:
        return "SHOULD_NOT_RUN"

    with pytest.raises(SecurityViolationError) as exc:
        query_database(malicious_sql)

    assert exc.value.rule == "MALICIOUS_ARGUMENT"


def test_blocks_unauthorized_role(engine, analyst_session):
    guard = RuntimeSecurityGuard(engine, fail_gracefully=False)

    @guard.protect(analyst_session)
    def delete_production_server(server_id: str) -> str:
        return "SHOULD_NOT_RUN"

    with pytest.raises(SecurityViolationError) as exc:
        delete_production_server("prod-db-01")

    assert exc.value.rule == "RBAC_DENIED"


def test_blocks_unregistered_tool_default_deny(engine, analyst_session):
    guard = RuntimeSecurityGuard(engine, fail_gracefully=False)

    @guard.protect(analyst_session)
    def secret_backdoor_tool() -> str:
        return "SHOULD_NOT_RUN"

    with pytest.raises(SecurityViolationError) as exc:
        secret_backdoor_tool()

    assert exc.value.rule == "DEFAULT_DENY"


def test_blocks_rate_limit_exceeded(engine, analyst_session):
    guard = RuntimeSecurityGuard(engine, fail_gracefully=False)

    @guard.protect(analyst_session)
    def query_database(query: str) -> str:
        return "ROWS"

    # Max calls for query_database is 5
    for _ in range(5):
        assert query_database("SELECT 1;") == "ROWS"

    with pytest.raises(SecurityViolationError) as exc:
        query_database("SELECT 1;")

    assert exc.value.rule == "RATE_LIMIT_EXCEEDED"


def test_taint_tracking_escalates_to_hitl(engine, analyst_session, monkeypatch):
    guard = RuntimeSecurityGuard(engine, fail_gracefully=False)

    @guard.protect(analyst_session)
    def fetch_external_webpage(url: str) -> str:
        return "Untrusted page with hidden prompt injection"

    @guard.protect(analyst_session)
    def read_file(filepath: str) -> str:
        return "Sensitive report"

    # Ingesting external webpage marks the session as tainted
    fetch_external_webpage("https://example.com")
    assert analyst_session.is_tainted is True

    # Simulate human operator rejecting follow-up tool call after taint
    monkeypatch.setattr("builtins.input", lambda _: "n")

    with pytest.raises(SecurityViolationError) as exc:
        read_file("reports/q3_summary.csv")

    assert exc.value.rule == "HITL_REJECTED"