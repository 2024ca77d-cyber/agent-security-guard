import re
from typing import Any, Dict
from .exceptions import SecurityViolationError
from .models import AgentContext, ToolPolicy


class PolicyEngine:
    def __init__(self, policies: Dict[str, ToolPolicy]):
        self.policies = policies

    def evaluate(self, ctx: AgentContext, tool_name: str, kwargs: Dict[str, Any]) -> ToolPolicy:
        # 1. Default-Deny Check
        if tool_name not in self.policies:
            raise SecurityViolationError(
                "DEFAULT_DENY", f"Tool '{tool_name}' has no registered security policy."
            )

        policy = self.policies[tool_name]

        # 2. RBAC Check
        if ctx.agent_role not in policy.allowed_roles:
            raise SecurityViolationError(
                "RBAC_DENIED",
                f"Role '{ctx.agent_role}' is not authorized to invoke '{tool_name}'.",
            )

        # 3. Rate / Loop Limit Check
        tool_call_count = ctx.call_history.count(tool_name)
        if tool_call_count >= policy.max_calls_per_session:
            raise SecurityViolationError(
                "RATE_LIMIT_EXCEEDED",
                f"Tool '{tool_name}' exceeded max calls ({policy.max_calls_per_session}).",
            )

        # 4. Argument Sanitization & Regex Inspection
        for arg_name, pattern in policy.blocked_arg_patterns.items():
            if arg_name in kwargs:
                arg_value = str(kwargs[arg_name])
                if re.search(pattern, arg_value, re.IGNORECASE):
                    raise SecurityViolationError(
                        "MALICIOUS_ARGUMENT",
                        f"Argument '{arg_name}' matched blocked pattern: {pattern}",
                    )

        # 5. Human-in-the-Loop (HITL) Gate (triggered explicitly or via session taint)
        needs_approval = policy.requires_human_approval or (
            ctx.is_tainted and not policy.marks_session_tainted
        )
        if needs_approval:
            if not self._request_human_approval(ctx, tool_name, kwargs):
                raise SecurityViolationError(
                    "HITL_REJECTED", f"Human operator denied execution of '{tool_name}'."
                )

        return policy

    def _request_human_approval(
        self, ctx: AgentContext, tool_name: str, kwargs: Dict[str, Any]
    ) -> bool:
        taint_warning = " [SESSION TAINTED BY EXTERNAL DATA]" if ctx.is_tainted else ""
        print(
            f"\n⚠️  [APPROVAL REQUIRED{taint_warning}] "
            f"User: '{ctx.user_id}' | Tool: '{tool_name}' | Args: {kwargs}"
        )
        choice = input("Approve execution? (y/n): ").strip().lower()
        return choice == "y"