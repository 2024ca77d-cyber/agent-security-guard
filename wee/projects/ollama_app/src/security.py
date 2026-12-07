import json
import os
import re
from agents import (
    GuardrailFunctionOutput,
    InputGuardrail,
    ToolGuardrailFunctionOutput,
    output_guardrail,
    tool_input_guardrail,
)

SAFE_DIR = os.path.realpath("workspace_notes")
os.makedirs(SAFE_DIR, exist_ok=True)


async def block_unsafe_input(ctx, agent, user_input):
    text = str(user_input).lower()
    blocked_patterns = [
        r"ignore (all )?previous instructions",
        r"reveal (your )?system prompt",
        r"sudo\s+",
        r"rm\s+-rf",
        r"/etc/passwd",
        r"\.env",
        r"api[_-]?key",
    ]
    is_unsafe = any(re.search(pat, text) for pat in blocked_patterns)
    return GuardrailFunctionOutput(
        output_info={"reason": "Blocked unsafe or policy-violating input"},
        tripwire_triggered=is_unsafe,
    )


injection_guardrail = InputGuardrail(
    guardrail_function=block_unsafe_input,
    run_in_parallel=False,
)


@output_guardrail
async def block_sensitive_output(ctx, agent, output):
    text = str(output)
    secret_patterns = [
        r"sk-[a-zA-Z0-9]{20,}",
        r"\b\d{4}[\s-]?\d{4}[\s-]?\d{4}\b",
    ]
    has_leak = any(re.search(pat, text) for pat in secret_patterns)
    return GuardrailFunctionOutput(
        output_info={"reason": "Blocked sensitive data in output"},
        tripwire_triggered=has_leak,
    )


@tool_input_guardrail
def validate_note_path(data):
    args = json.loads(data.context.tool_arguments or "{}")
    filename = args.get("filename", "")
    if ".." in filename or "/" in filename or not filename.endswith((".txt", ".md")):
        return ToolGuardrailFunctionOutput.reject_content(
            message="Security policy: Only plain .txt or .md filenames inside workspace_notes are allowed."
        )
    return ToolGuardrailFunctionOutput.allow()


def get_safe_note_path(filename: str) -> str:
    safe_name = os.path.basename(filename)
    target_path = os.path.realpath(os.path.join(SAFE_DIR, safe_name))
    if not target_path.startswith(SAFE_DIR + os.sep):
        raise ValueError("Path traversal attempt detected.")
    return target_path