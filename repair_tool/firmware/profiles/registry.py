"""Closed device-profile registry.

A profile is the device-specific bring-up contract. Core session/runtime code
must not import a profile directly; it resolves one through this registry.
The legacy ``firmware.adapter`` value remains a compatibility alias while
generated cases migrate to explicit profile identities.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from ...errors import RepairError
from .auto_profile_schema import load_auto_profile


@dataclass(frozen=True)
class DeviceProfile:
    """Describe a registered device profile, target and supported request protocols."""
    name: str
    aliases: tuple[str, ...]
    runtime: str
    architecture: str
    protocol: str
    target: str
    supervisor_module: str
    brand: str
    model: str
    firmware_version: str
    protocols: tuple[str, ...] = ()
    process_target: str = ""
    source: str = "builtin"
    profile_artifact: str | None = None
    supervisor_template: str | None = None
    supervisor_config: dict | None = None

    def supported_protocols(self) -> tuple[str, ...]:
        """Return the primary and additional protocols once each in declaration order."""
        items = [self.protocol, *self.protocols]
        if "http-ascii-hnap-soapaction-port80" in items:
            items.append("http-ascii-hnap-session-port80")
        if any(str(item).startswith("http-") for item in items):
            items.append("http-generic")
        return tuple(dict.fromkeys(items))


DIR825_B_2_03 = DeviceProfile(
    name="dlink/dir825b-2.03",
    aliases=("dir825",),
    runtime="native-proot-mips32be",
    architecture="mips32be",
    protocol="http-ascii-get-head-port80",
    protocols=("http-ascii-auth-form-multi-step-port80",),
    target="sbin/httpd",
    supervisor_module="repair_tool.firmware.profiles.dlink.dir825b_2_03.device_supervisor",
    brand="dlink",
    model="dir825b",
    firmware_version="2.03",
)

GO_RT_AC750_A1_1_01B03 = DeviceProfile(
    name="dlink/go-rt-ac750-reva-1.01b03",
    aliases=("go-rt-ac750", "gort-ac750"),
    runtime="native-proot-mips32be",
    architecture="mips32be",
    protocol="http-ascii-hnap-soapaction-port80",
    protocols=(
        "http-ascii-auth-form-multi-step-port80",
        "http-ascii-get-head-port80",
    ),
    target="htdocs/cgibin",
    supervisor_module="repair_tool.firmware.profiles.dlink.go_rt_ac750_1_01b03.device_supervisor",
    brand="dlink",
    model="go-rt-ac750",
    firmware_version="1.01b03",
)

_PROFILES = (DIR825_B_2_03, GO_RT_AC750_A1_1_01B03)
_BY_NAME = {profile.name: profile for profile in _PROFILES}
_BY_ALIAS = {
    alias: profile
    for profile in _PROFILES
    for alias in (*profile.aliases, profile.name)
}


def profile_names() -> tuple[str, ...]:
    """Return canonical names of the installed profiles."""
    return tuple(profile.name for profile in _PROFILES)


def resolve_profile(value: str) -> DeviceProfile:
    """Resolve a builtin profile or a verified case-local automatic profile."""
    if value.startswith("auto:"):
        return _resolve_auto_profile(value.split(":", 1)[1],
                                     verified_only=False)
    try:
        return _BY_ALIAS[value]
    except KeyError as exc:
        raise ValueError(
            f"unsupported firmware profile {value!r}; registered profiles: "
            f"{list(profile_names())}"
        ) from exc


def _resolve_auto_profile(path_text: str, *, verified_only: bool = True) -> DeviceProfile:
    try:
        artifact = load_auto_profile(
            Path(path_text), require_boot_trial=verified_only)
    except (OSError, ValueError) as exc:
        raise RepairError("preparation_failed",
                          f"Invalid automatic profile path: {path_text}") from exc
    config = artifact["supervisor_config"]
    return DeviceProfile(
        name=artifact["profile_name"],
        aliases=(artifact["firmware_sha256"],),
        runtime=artifact["runtime"],
        architecture=artifact["architecture"],
        protocol=artifact["protocol"],
        protocols=tuple(artifact.get("protocols", ())),
        target=artifact["target"],
        process_target=artifact.get("process_target", artifact["target"]),
        supervisor_module="repair_tool.firmware.profiles.generic_daemon",
        brand=artifact["brand"],
        model=artifact["brand"] + "-auto",
        firmware_version="auto",
        source="auto",
        profile_artifact=str(Path(path_text).resolve()),
        supervisor_template=artifact["supervisor_template"],
        supervisor_config=config,
    )
