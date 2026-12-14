"""Format-string vulnerability detection, equivalence probes, and repair guidance."""
from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlparse

PRINTF_FORMAT_CALLEES = frozenset({
    "printf", "fprintf", "sprintf", "snprintf",
    "vprintf", "vfprintf", "vsprintf", "vsnprintf",
    "syslog", "dprintf", "asprintf", "vasprintf",
})

_FORMAT_WRITE_RE = re.compile(
    r"%(?:\d+\$)?[#0\- +']*(?:\d+|\*)?(?:\.(?:\d+|\*))?(?:hh|ll|[hljzt])?n"
)
_FORMAT_SPEC_RE = re.compile(
    r"%(?:\d+\$)?[#0\- +']*(?:\d+|\*)?(?:\.(?:\d+|\*))?(?:hh|ll|[hljzt])?"
    r"(?:[sSpPn]|x(?![0-9A-Fa-f])|X(?![0-9A-Fa-f]))"
)


def is_format_string_payload(value: object) -> bool:
    """Return True when value carries format-string attack specifiers rather than URL escaping."""
    if not isinstance(value, str) or "%" not in value:
        return False
    if _FORMAT_WRITE_RE.search(value):
        return True
    return len(_FORMAT_SPEC_RE.findall(value)) >= 2


def _iter_request_strings(request: object) -> list[str]:
    if not isinstance(request, dict):
        return []
    values: list[str] = []
    path = request.get("path")
    if isinstance(path, str):
        values.append(path)
        parsed = urlparse(path)
        for _key, val in parse_qsl(parsed.query, keep_blank_values=True):
            values.append(val)
    form = request.get("form")
    if isinstance(form, dict):
        for val in form.values():
            if isinstance(val, str):
                values.append(val)
    for key in ("xml_body", "soap_action"):
        val = request.get(key)
        if isinstance(val, str):
            values.append(val)
    return values


def plan_has_format_string_trigger(
        plan: dict | None,
        reproduction: dict | None = None) -> bool:
    """Return True when the confirmed trigger request contains format specifiers."""
    confirmed: set[str] = set()
    if isinstance(reproduction, dict):
        confirmed.update(
            item for item in (reproduction.get("confirmed_ids") or [])
            if isinstance(item, str)
        )
        for item in reproduction.get("detail", []):
            if not isinstance(item, dict):
                continue
            if confirmed and item.get("id") not in confirmed:
                continue
            if not confirmed and item.get("status") != "fault_confirmed":
                continue
            for text in _iter_request_strings(item.get("request")):
                if is_format_string_payload(text):
                    return True
    if isinstance(plan, dict):
        plan_conf = set(
            item for item in (plan.get("confirmations") or [])
            if isinstance(item, str)
        )
        for item in plan.get("requests", []):
            if not isinstance(item, dict):
                continue
            if plan_conf and item.get("id") not in plan_conf:
                continue
            if not plan_conf and item.get("expect") != "fatal_exit":
                continue
            for text in _iter_request_strings(item):
                if is_format_string_payload(text):
                    return True
    return False


def format_string_attack_variants() -> list[tuple[str, str]]:
    """Return compact short-input format-string attack payloads for equivalence checks."""
    return [
        ("format_str_n", "%n%n%n%n"),
        ("format_str_s", "%s%s%s%s%s%s%s%s"),
        ("format_str_mixed", "ID_%x_%p_%s_%n"),
        ("format_str_width", "%99999s%n"),
    ]


def _is_printf_callee(callee: object) -> bool:
    if not isinstance(callee, str) or not callee:
        return False
    tokens = [tok for tok in re.split(r"[^a-z0-9]+", callee.lower()) if tok]
    return any(tok in PRINTF_FORMAT_CALLEES for tok in tokens)


def format_string_repair_guidance(
        selected_sites: list[dict],
        plan: dict | None,
        reproduction: dict | None) -> dict | None:
    """Return concise repair constraints when the confirmed fault is a *printf format bug."""
    if not plan_has_format_string_trigger(plan, reproduction):
        return None
    printf_sites = [
        site.get("site_hex") or f"0x{site['site']:08x}"
        for site in selected_sites
        if isinstance(site, dict)
        and isinstance(site.get("site"), int)
        and _is_printf_callee(site.get("callee"))
    ]
    if not printf_sites:
        return None
    return {
        "fault_class": "uncontrolled_format_string",
        "printf_sites": printf_sites,
        "rule": (
            "The confirmed trigger crashes via a format-string specifier (%s/%n) "
            "even on short inputs. Never allow '%' interpretation in the format "
            "argument, and do not rely on a length-only gate that lets short %n/%s "
            "inputs reach *printf. At a direct snprintf/sprintf(dst, ..., fmt_arg) "
            "or sprintf(dst, fmt_arg) sink where the format parameter comes from "
            "user input with no fixed format string, prefer mode=leaf copying "
            "bytes literally up to capacity-1 with NUL termination (matching "
            "snprintf(dst, cap, \"%s\", src) length semantics) without calling "
            "libc or placing literals in .rodata."
        ),
    }
