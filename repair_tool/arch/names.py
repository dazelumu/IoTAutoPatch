"""Stable architecture identifiers shared without pulling ELF dependencies."""

ARCHITECTURE_CAPABILITY_SCHEMA = "architecture-capability-v1"
MIPS32BE = "mips32be"
MIPS32LE = "mips32le"
ARM32LE = "arm32le"
MIPS32BE_E_FLAGS_ABI_MASK = 0x0000F000
MIPS32BE_E_FLAGS_ABI_O32 = 0x00001000
MIPS32BE_E_FLAGS_MICROMIPS = 0x02000000
ARM_E_FLAGS_ABI_MASK = 0xFF000000
ARM_E_FLAGS_EABI5 = 0x05000000
ARM_E_FLAGS_BE8 = 0x00800000


def architecture_names() -> tuple[str, ...]:
    """Closed architecture names without importing ELF analysis code."""
    return (MIPS32BE, MIPS32LE, ARM32LE)
