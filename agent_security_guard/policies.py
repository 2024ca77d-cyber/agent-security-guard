from .models import ToolPolicy

SECURITY_POLICIES = {
    "read_file": ToolPolicy(
        allowed_roles=["readonly_analyst", "ops_admin"],
        max_calls_per_session=10,
        blocked_arg_patterns={
            "filepath": r"(\.\./|/etc/|/root/|\.env|id_rsa|secrets)"
        },
    ),
    "query_database": ToolPolicy(
        allowed_roles=["readonly_analyst", "ops_admin"],
        max_calls_per_session=5,
        blocked_arg_patterns={
            "query": r"\b(DROP|DELETE|UPDATE|INSERT|ALTER|TRUNCATE|GRANT)\b"
        },
    ),
    "fetch_external_webpage": ToolPolicy(
        allowed_roles=["readonly_analyst", "ops_admin"],
        max_calls_per_session=5,
        marks_session_tainted=True,  # Marks session tainted upon ingesting untrusted web content
    ),
    "delete_production_server": ToolPolicy(
        allowed_roles=["ops_admin"],
        max_calls_per_session=1,
        requires_human_approval=True,
    ),
}