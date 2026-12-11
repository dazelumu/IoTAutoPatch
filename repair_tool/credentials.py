"""Resolve model credentials independently of case loading."""
import os
import re


def model_secret(cfg: dict) -> str:
    """Return the nonblank inline credential or read the configured environment variable.

    Returns:
        The selected credential, or an empty string when the variable is unset.
    """
    inline = cfg["model"].get("api_key")
    if isinstance(inline, str) and inline.strip():
        return inline
    return os.environ.get(cfg["model"]["api_key_env"], "")


def redact(text: str, secret: str = "", roots: list[str] | None = None) -> str:
    """Mask credential values and replace configured workspace roots in text."""
    if secret:
        text = text.replace(secret, "<redacted>")
    text = re.sub(r"-----BEGIN [^-]*PRIVATE KEY-----.*?-----END [^-]*PRIVATE KEY-----",
                  "<redacted-private-key>", text, flags=re.S)
    text = re.sub(r"\b(?:sk-[A-Za-z0-9_-]{16,}|AKIA[A-Z0-9]{16}|ghp_[A-Za-z0-9]{20,})\b",
                  "<redacted-token>", text)

    def mask_field(match: re.Match[str]) -> str:
        quote = match["quote"] or ""
        return f'{match["prefix"]}{quote}<redacted>{quote}'

    text = re.sub(
        r'''(?i)(?P<prefix>(?:api[_-]?key|password|secret|token)["']?\s*[:=]\s*)'''
        r'''(?:(?P<quote>["'])(?:\\(?:[\s\S]|\Z)|(?!(?P=quote))[^\\])*(?:(?P=quote)|\Z)|[^\s,;"']+)''',
        mask_field, text)
    for root in sorted((r for r in (roots or []) if r), key=len, reverse=True):
        text = text.replace(root, "<workspace>")
    return text
