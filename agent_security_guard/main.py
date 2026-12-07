from agent_security_guard import (
    AgentContext,
    PolicyEngine,
    RuntimeSecurityGuard,
)
from agent_security_guard.policies import SECURITY_POLICIES


def run_demo():
    # Initialize engine and guard
    engine = PolicyEngine(SECURITY_POLICIES)
    guard = RuntimeSecurityGuard(engine, fail_gracefully=True)

    # Active session for a low-privilege analyst
    session = AgentContext(
        session_id="sess_98765",
        agent_role="readonly_analyst",
        user_id="alice@company.com",
    )

    # Register protected tools
    @guard.protect(session)
    def read_file(filepath: str) -> str:
        return f"Contents of {filepath}: [REPORT DATA]"

    @guard.protect(session)
    def query_database(query: str) -> str:
        return f"Executed: {query} -> 42 rows"

    @guard.protect(session)
    def delete_production_server(server_id: str) -> str:
        return f"Server {server_id} terminated."

    print("\n--- Running Security Guard Verification ---")
    print("1. Valid Read:", read_file("reports/q3_summary.csv"))
    print("2. Path Traversal:", read_file("../../.env"))
    print("3. SQL Injection:", query_database("SELECT * FROM users; DROP TABLE users;"))
    print("4. Privilege Escalation:", delete_production_server("prod-db-01"))


if __name__ == "__main__":
    run_demo()