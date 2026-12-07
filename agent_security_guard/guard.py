import functools
import inspect
from typing import Callable
from .engine import PolicyEngine
from .exceptions import SecurityViolationError
from .logger import log_security_event
from .models import AgentContext


class RuntimeSecurityGuard:
    def __init__(self, policy_engine: PolicyEngine, fail_gracefully: bool = True):
        self.engine = policy_engine
        self.fail_gracefully = fail_gracefully

    def _bind_arguments(self, func: Callable, args: tuple, kwargs: dict) -> dict:
        sig = inspect.signature(func)
        bound = sig.bind(*args, **kwargs)
        bound.apply_defaults()
        return dict(bound.arguments)

    def protect(self, ctx: AgentContext):
        """Decorator wrapping sync or async tool functions with runtime policy checks."""

        def decorator(func: Callable):
            tool_name = func.__name__

            if inspect.iscoroutinefunction(func):

                @functools.wraps(func)
                async def async_wrapper(*args, **kwargs):
                    all_kwargs = self._bind_arguments(func, args, kwargs)
                    try:
                        policy = self.engine.evaluate(ctx, tool_name, all_kwargs)
                        ctx.call_history.append(tool_name)
                        if policy.marks_session_tainted:
                            ctx.is_tainted = True
                        log_security_event(ctx, tool_name, all_kwargs, status="ALLOWED")
                        return await func(*args, **kwargs)
                    except SecurityViolationError as e:
                        log_security_event(
                            ctx, tool_name, all_kwargs, status="BLOCKED", reason=str(e)
                        )
                        if self.fail_gracefully:
                            return f"SECURITY_ERROR: {str(e)}. Do not retry this unauthorized action."
                        raise

                return async_wrapper

            @functools.wraps(func)
            def sync_wrapper(*args, **kwargs):
                all_kwargs = self._bind_arguments(func, args, kwargs)
                try:
                    policy = self.engine.evaluate(ctx, tool_name, all_kwargs)
                    ctx.call_history.append(tool_name)
                    if policy.marks_session_tainted:
                        ctx.is_tainted = True
                    log_security_event(ctx, tool_name, all_kwargs, status="ALLOWED")
                    return func(*args, **kwargs)
                except SecurityViolationError as e:
                    log_security_event(
                        ctx, tool_name, all_kwargs, status="BLOCKED", reason=str(e)
                    )
                    if self.fail_gracefully:
                        return f"SECURITY_ERROR: {str(e)}. Do not retry this unauthorized action."
                    raise

            return sync_wrapper

        return decorator