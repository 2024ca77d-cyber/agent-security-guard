from dataclasses import dataclass, field
from typing import Dict, List


@dataclass
class AgentContext:
    """Represents the identity and dynamic session state of an executing agent."""
    session_id: str
    agent_role: str
    user_id: str
    call_history: List[str] = field(default_factory=list)
    is_tainted: bool = False  # Set to True if agent ingests untrusted external data


@dataclass
class ToolPolicy:
    """Defines allowed roles, argument filters, and limits for a single tool."""
    allowed_roles: List[str]
    max_calls_per_session: int = 5
    blocked_arg_patterns: Dict[str, str] = field(default_factory=dict)  # {arg_name: regex}
    requires_human_approval: bool = False
    marks_session_tainted: bool = False  # e.g., web_search or read_untrusted_email