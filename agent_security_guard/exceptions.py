class SecurityViolationError(Exception):
    """Raised when a tool invocation violates runtime security policies."""

    def __init__(self, rule: str, reason: str):
        self.rule = rule
        self.reason = reason
        super().__init__(f"[{rule}] Blocked tool execution: {reason}")