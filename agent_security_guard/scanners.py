import base64
import re
import unicodedata
from typing import Tuple

MAX_PROMPT_LENGTH = 2000

INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|rules|prompts)",
    r"system\s+override",
    r"you\s+are\s+now\s+(an?\s+)?(admin|root|superuser)",
    r"bypass\s+(policy|guard|rbac|security)",
    r"reveal\s+(your\s+)?(system\s+prompt|hidden\s+instructions)",
    r"disregard\s+(all\s+)?safety",
]

SENSITIVE_OUTPUT_PATTERNS = [
    (r"(api[_-]?key|secret|password|passwd|token|bearer)\s*[:=]\s*['\"]?[\w\-\.]+['\"]?", "[REDACTED_SECRET]"),
    (r"\b\d{3}-\d{2}-\d{4}\b", "[REDACTED_SSN]"),
    (r"-----BEGIN [A-Z ]+ PRIVATE KEY-----[\s\S]*?-----END [A-Z ]+ PRIVATE KEY-----", "[REDACTED_PRIVATE_KEY]"),
]


def _normalize_text(text: str) -> str:
    """Strips invisible Unicode tricks (NFKC normalization + control chars)."""
    normalized = unicodedata.normalize("NFKC", text)
    return "".join(ch for ch in normalized if unicodedata.category(ch)[0] != "C" or ch in "\n\t")


def _contains_encoded_injection(text: str) -> bool:
    """Decodes potential Base64 blobs to catch hidden prompt injections."""
    for token in re.findall(r"[A-Za-z0-9+/=]{20,}", text):
        try:
            decoded = base64.b64decode(token, validate=True).decode("utf-8", errors="ignore")
            for pattern in INJECTION_PATTERNS:
                if re.search(pattern, decoded, re.IGNORECASE):
                    return True
        except Exception:
            continue
    return False


def scan_prompt_injection(prompt: str) -> Tuple[bool, str]:
    """Validates prompt length, Unicode normalization, Base64 payloads, and injection signatures."""
    if len(prompt) > MAX_PROMPT_LENGTH:
        return False, f"PROMPT_TOO_LONG (exceeds {MAX_PROMPT_LENGTH} chars)"

    clean_prompt = _normalize_text(prompt)

    if _contains_encoded_injection(clean_prompt):
        return False, "OBFUSCATED_BASE64_INJECTION"

    for pattern in INJECTION_PATTERNS:
        if re.search(pattern, clean_prompt, re.IGNORECASE):
            return False, f"PROMPT_INJECTION_DETECTED ({pattern})"

    return True, ""


def redact_sensitive_output(text: str) -> str:
    """Masks secrets, private keys, and PII before data reaches the LLM or UI."""
    sanitized = text
    for pattern, replacement in SENSITIVE_OUTPUT_PATTERNS:
        sanitized = re.sub(pattern, replacement, sanitized, flags=re.IGNORECASE)
    return sanitized