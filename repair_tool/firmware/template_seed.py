"""Rootfs web-template seeding when confirmed HTTP field literals live outside the ELF."""
from __future__ import annotations

import re
import os
import stat
from pathlib import Path
from urllib.parse import parse_qsl, urlparse

from ..paths import RepairError, resolve_under
from .webroots import WEBROOT_DIRS

_TEMPLATE_DIRS = WEBROOT_DIRS
_TEMPLATE_DIRECTIVE_RE = re.compile(
    r"(<%.*?%>|<#.*?#>|<!--#.*?-->)", re.DOTALL
)
_STRING_LITERAL_RE = re.compile(r'["\']([A-Za-z0-9_./:-]{2,64})["\']')
_CALL_IDENT_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]{1,48})\s*\(")
_BINARY_TOKEN_RE = re.compile(rb"[A-Za-z0-9_./-]{2,64}")
_HTML_NOISE_TOKENS = frozenset({
    "html", "head", "body", "meta", "script", "title", "style", "table",
    "tbody", "thead", "tr", "td", "th", "div", "span", "form", "input",
    "button", "select", "option", "text", "http", "https", "utf", "utf-8",
    "charset", "content", "width", "height", "align", "valign", "border",
    "cellpadding", "cellspacing", "type", "value", "name", "hidden", "submit",
})
_MAX_TEMPLATE_BYTES = 262144
_MAX_SCAN_FILES = 2000


def _resolve_rootfs_dir(cfg: dict) -> Path | None:
    fw = cfg.get("firmware") if isinstance(cfg, dict) else None
    if not isinstance(fw, dict):
        return None
    raw = fw.get("rootfs")
    if not isinstance(raw, str) or not raw:
        return None
    path = Path(raw)
    if not path.is_absolute():
        cfg_path = cfg.get("config_path", ".")
        base = Path(cfg_path).resolve().parent if isinstance(cfg_path, str) else Path(".")
        path = base / path
    resolved = path.resolve()
    return resolved if resolved.is_dir() else None


def _extract_route_context(
        fault: dict,
        plan: dict | None,
        reproduction: dict | None) -> tuple[list[str], list[str]]:
    """Return (route_basenames, request_fields) from the confirmed fault trigger."""
    basenames: list[str] = []
    fields: list[str] = []
    candidates: list[dict] = []
    if isinstance(fault.get("request"), dict):
        candidates.append(fault["request"])
    if isinstance(reproduction, dict):
        for item in reproduction.get("detail", []):
            if isinstance(item, dict) and item.get("status") in {
                "fault_confirmed", "marker_created",
            } and isinstance(item.get("request"), dict):
                candidates.append(item["request"])
    if isinstance(plan, dict):
        for item in plan.get("requests", []):
            if isinstance(item, dict) and item.get("expect") in {
                "fatal_exit", "marker_created",
            }:
                candidates.append(item)

    for req in candidates:
        path = req.get("path")
        if isinstance(path, str) and path:
            parsed = urlparse(path)
            name = parsed.path.rsplit("/", 1)[-1]
            if name and "." in name and len(name) <= 96 and name not in basenames:
                basenames.append(name)
            for key, _val in parse_qsl(parsed.query, keep_blank_values=True):
                if key and len(key) <= 96 and key not in fields:
                    fields.append(key)
        form = req.get("form")
        if isinstance(form, dict):
            for key in form:
                if isinstance(key, str) and key and len(key) <= 96 and key not in fields:
                    fields.append(key)
    return basenames, fields


def _find_template_files(rootfs: Path, basenames: list[str]) -> list[Path]:
    target_names = set(basenames)
    visited: set[Path] = set()

    def scan(start_dirs: tuple[str, ...]) -> list[Path]:
        matches: list[Path] = []
        for rel_dir in start_dirs:
            try:
                directory = resolve_under(rootfs, rel_dir) if rel_dir else rootfs
                info = directory.lstat()
            except (RepairError, RuntimeError, OSError, ValueError):
                continue
            if not stat.S_ISDIR(info.st_mode):
                continue
            for current, dirs, names in os.walk(directory, followlinks=False):
                dirs[:] = sorted(name for name in dirs if not (Path(current) / name).is_symlink())
                for name in sorted(names):
                    candidate = Path(current) / name
                    if candidate in visited:
                        continue
                    if len(visited) >= _MAX_SCAN_FILES:
                        return matches
                    visited.add(candidate)
                    try:
                        relative = candidate.relative_to(rootfs).as_posix()
                        safe = resolve_under(rootfs, relative)
                        file_info = safe.lstat()
                    except (RepairError, RuntimeError, OSError, ValueError):
                        continue
                    if not stat.S_ISREG(file_info.st_mode) or file_info.st_size > _MAX_TEMPLATE_BYTES:
                        continue
                    if safe.name in target_names:
                        matches.append(safe)
                        if len(matches) >= 4:
                            return matches
        return matches

    preferred = scan(_TEMPLATE_DIRS)
    return preferred if preferred else scan(("",))


def _extract_binary_template_tokens(
        raw: bytes, fields: list[str]) -> tuple[list[str], list[str]]:
    ascii_tokens = [
        item.decode("ascii", errors="ignore")
        for item in _BINARY_TOKEN_RE.findall(raw)
    ]
    if not ascii_tokens:
        return [], []
    if fields and not any(
            field == tok or field in tok
            for field in fields for tok in ascii_tokens):
        return [], []
    field_set = set(fields)
    magic = ascii_tokens[0] if re.fullmatch(r"[A-Za-z]{2,16}", ascii_tokens[0]) else None
    preferred: list[str] = []
    if magic and magic not in field_set:
        preferred.append(magic)
    for tok in ascii_tokens:
        if tok in field_set or tok.lower() in _HTML_NOISE_TOKENS:
            continue
        if any(ch in tok for ch in ("-", "_", "/")) and tok not in preferred:
            preferred.append(tok)
    if len(preferred) < 6:
        for tok in ascii_tokens:
            if (tok not in field_set and tok.lower() not in _HTML_NOISE_TOKENS
                    and re.search(r"[A-Za-z]", tok) and tok not in preferred):
                preferred.append(tok)
            if len(preferred) >= 6:
                break
    selected = preferred[:6]
    if not selected:
        return [], []
    directive = f"binary template (magic={magic!r}, tokens={selected!r})"
    return [directive], selected


def _extract_template_tokens(text: str, fields: list[str]) -> tuple[list[str], list[str]]:
    directives: list[str] = []
    tokens: list[str] = []
    field_set = set(fields)
    for match in _TEMPLATE_DIRECTIVE_RE.finditer(text):
        snippet = " ".join(match.group(1).split())
        if not snippet:
            continue
        if field_set and not any(field in snippet for field in field_set):
            continue
        if len(directives) < 8:
            directives.append(snippet[:240])
        for tok in _STRING_LITERAL_RE.findall(snippet):
            if tok not in field_set and len(tok) >= 2 and tok not in tokens:
                tokens.append(tok)
        for ident in _CALL_IDENT_RE.findall(snippet):
            if ident not in field_set and len(ident) >= 2 and ident not in tokens:
                tokens.append(ident)
    return directives, tokens[:6]


def seed_rootfs_template_context(
        session,
        *,
        cfg: dict,
        fault: dict,
        plan: dict | None,
        reproduction: dict | None) -> dict | None:
    """Seed neutral ELF lookups from rootfs web templates when HTTP fields are absent from ELF.

    If a web server dispatches ASP/SSI/HTML template handlers (for example
    ``<% Uy("chk-gw", "Sip"); %>``), the parameter name ``Sip`` may appear in
    the template file on rootfs rather than as a literal in the binary.  When
    ``ascii_search`` on the request parameter returns no ELF match, this helper
    surfaces the neutral template directive and seeds ``ascii_search`` /
    ``data_references`` / ``containing_function`` for its extracted handler
    tokens without suggesting any patch site.
    """
    rootfs = _resolve_rootfs_dir(cfg)
    if rootfs is None:
        return None
    basenames, fields = _extract_route_context(fault, plan, reproduction)
    if not basenames or not fields:
        return None

    files = _find_template_files(rootfs, basenames)
    if not files:
        return None

    all_directives: list[str] = []
    all_tokens: list[str] = []
    seeded_files: list[str] = []
    for template_file in files:
        try:
            with template_file.open("rb") as stream:
                raw = stream.read(_MAX_TEMPLATE_BYTES + 1)
            if len(raw) > _MAX_TEMPLATE_BYTES:
                continue
        except OSError:
            continue
        if b"\x00" in raw:
            directives, tokens = _extract_binary_template_tokens(raw, fields)
        else:
            content = raw.decode("utf-8", errors="replace")
            directives, tokens = _extract_template_tokens(content, fields)
        if not directives and not tokens:
            continue
        seeded_files.append(template_file.relative_to(rootfs).as_posix())
        all_directives.extend(directives[:8 - len(all_directives)])
        for token in tokens:
            if token not in all_tokens:
                all_tokens.append(token)

    if not all_tokens and not all_directives:
        return None

    analysis = getattr(session, "analysis", None)
    for field in fields[:4]:
        if hasattr(analysis, "ascii_search"):
            if analysis.ascii_search(field, limit=10):
                return None
        else:
            check = session.controller_seed({
                "op": "ascii_search", "text": field, "limit": 10,
            })
            if check.get("matches"):
                return None

    answers: list[dict] = []

    seen_ref_addrs: set[int] = set()
    for token in all_tokens[:6]:
        query = {"op": "ascii_search", "text": token, "limit": 20}
        answer = session.controller_seed(query)
        answers.append({"query": query, "answer": answer})
        for match in (answer.get("matches") or [])[:4]:
            addr = match.get("address") if isinstance(match, dict) else None
            if not isinstance(addr, int):
                continue
            aligned = addr & ~3
            if aligned in seen_ref_addrs:
                continue
            seen_ref_addrs.add(aligned)
            ref_q = {"op": "data_references", "address": aligned, "limit": 24}
            ref_ans = session.controller_seed(ref_q)
            answers.append({"query": ref_q, "answer": ref_ans})
            for ref in (ref_ans.get("references") or [])[:6]:
                vaddr = ref.get("vaddr") if isinstance(ref, dict) else None
                if not isinstance(vaddr, int):
                    continue
                fn_q = (
                    {"op": "data_table_context", "address": vaddr}
                    if ref.get("kind") == "word"
                    else {"op": "containing_function", "address": vaddr}
                )
                fn_ans = session.controller_seed(fn_q)
                answers.append({"query": fn_q, "answer": fn_ans})

    return {
        "provenance": "controller_rootfs_template_context",
        "purpose": (
            "Neutral web-template directives found in rootfs when request "
            "parameter literals were absent from the binary; inspect "
            "referenced handlers with function_calls and call_arguments before "
            "register_patch_site"
        ),
        "template_files": seeded_files,
        "missing_elf_fields": fields[:4],
        "directives": all_directives,
        "seeded_tokens": all_tokens[:6],
        "answers": answers,
    }
