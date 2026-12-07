import hashlib
import json
import logging
import time
from pathlib import Path
from typing import Any, Dict
from .models import AgentContext

LOG_FILE = Path("security_audit.jsonl")

logging.basicConfig(level=logging.INFO, format="%(asctime)s [AUDIT] %(message)s")
_audit_logger = logging.getLogger("RuntimeSecurityGuard")


def _get_last_hash() -> str:
    if not LOG_FILE.exists():
        return "0" * 64
    lines = [line for line in LOG_FILE.read_text(encoding="utf-8").splitlines() if line.strip()]
    if not lines:
        return "0" * 64
    try:
        return json.loads(lines[-1]).get("entry_hash", "0" * 64)
    except json.JSONDecodeError:
        return "CORRUPTED_CHAIN"


def log_security_event(
    ctx: AgentContext,
    tool_name: str,
    args: Dict[str, Any],
    status: str,
    reason: str = "",
) -> None:
    """Emits a tamper-evident, hash-chained JSON audit log entry."""
    prev_hash = _get_last_hash()
    event = {
        "timestamp": time.time(),
        "session_id": ctx.session_id,
        "user_id": ctx.user_id,
        "role": ctx.agent_role,
        "is_tainted": ctx.is_tainted,
        "tool": tool_name,
        "args": args,
        "status": status,
        "reason": reason,
        "prev_hash": prev_hash,
    }
    raw_payload = json.dumps(event, sort_keys=True)
    event["entry_hash"] = hashlib.sha256(raw_payload.encode("utf-8")).hexdigest()

    serialized = json.dumps(event)
    _audit_logger.info(serialized)

    with LOG_FILE.open("a", encoding="utf-8") as f:
        f.write(serialized + "\n")