"""Architecture backend registry contracts."""
from __future__ import annotations

import pytest

from repair_tool.arch.mips32 import MIPS32BE_BACKEND, MIPS32LE_BACKEND
from repair_tool.arch.registry import (architecture_backend,
                                      architecture_names, capability_report,
                                      get_architecture_backend,
                                      supports_architecture,
                                      validate_capability_report)
from repair_tool.config import RepairError


def test_mips32_backends_are_registered() -> None:
    assert architecture_names() == ("mips32be", "mips32le")
    assert architecture_backend("mips32be") is MIPS32BE_BACKEND
    assert get_architecture_backend("mips32be") is MIPS32BE_BACKEND
    assert architecture_backend("mips32le") is MIPS32LE_BACKEND


def test_mips32be_capability_report_is_explicit() -> None:
    report = capability_report("mips32be")
    assert report["elf"]["endianness"] == "big"
    assert report["compiler"]["target"] == "mips-linux-gnu"
    assert "-EB" in report["compiler"]["flags"]
    assert report["repair"]["redirect_encoder"] is True


def test_mips32le_capability_report_is_explicit() -> None:
    report = capability_report("mips32le")
    assert report["elf"]["endianness"] == "little"
    assert report["compiler"]["target"] == "mipsel-linux-gnu"
    assert "-EL" in report["compiler"]["flags"]
    assert report["repair"]["redirect_encoder"] is True


@pytest.mark.parametrize(
    "architecture", ["arm32", "aarch64", "mips", "MIPS32BE", ""])
def test_unregistered_architectures_fail_explicitly(architecture: str) -> None:
    with pytest.raises(RepairError) as caught:
        architecture_backend(architecture)
    assert caught.value.status == "unsupported_architecture"


def test_supports_architecture_does_not_register_or_dispatch() -> None:
    assert supports_architecture("mips32be")
    assert supports_architecture("mips32le")
    assert not any(supports_architecture(name)
                   for name in ("arm32", "aarch64"))
    assert not supports_architecture(None)


def test_registry_is_closed_for_mutation() -> None:
    from repair_tool.arch.registry import ARCHITECTURE_BACKENDS

    with pytest.raises(TypeError):
        ARCHITECTURE_BACKENDS["arm32"] = object()
    assert architecture_names() == ("mips32be", "mips32le")


def test_capability_reports_are_detached_and_validated() -> None:
    report = capability_report("mips32le")
    report["repair"]["redirect_encoder"] = False
    with pytest.raises(RepairError, match="Architecture capability mismatch"):
        validate_capability_report(report)
    assert capability_report("mips32le")["repair"]["redirect_encoder"] is True
