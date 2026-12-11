"""Address and trigger-request primitives.

Pure helpers shared by the crash-route builder, the marker gate and the
capacity probes.  They never touch the evidence ledger or the live session.

``loop.py`` re-exports every name as a ``@staticmethod`` on
``FirmwareWorkflow`` for backward compatibility, so model/test call sites
keep using ``FirmwareWorkflow._query_address`` unchanged.
"""
from __future__ import annotations

import re


def query_address(value: object) -> int | None:
    """Return a positive int address from an int or ``0x`` hex string."""
    if type(value) is int and value > 0:
        return value
    if isinstance(value, str) and re.fullmatch(r"0x[0-9a-fA-F]+", value):
        return int(value, 16)
    return None
