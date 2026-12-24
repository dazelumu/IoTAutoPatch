# FirmAE live regression on Ubuntu

Use an unprivileged account on a Linux host with network namespaces, TUN/TAP,
`ip`, `setpriv`, GNU coreutils and the system emulator and kernel for the case.
The account needs noninteractive `sudo -n` access for the namespace operations.
Each boot creates a new namespace containing loopback and one TAP with no uplink.
QEMU and the request workers drop privileges inside the namespace.

Use only trusted local artifacts. The automatic disk backend prefers libguestfs
when its tools and a usable kernel or configured backend are present. The fallback
mounts raw partitions with the host kernel and uses privileged loop, mount,
sync and file operations. Tar imports also need `sfdisk`, `mkfs.ext2` and GNU tar.
Select `mount_backend="libguestfs"` explicitly to require the appliance.
Keep the sandbox path short enough for a Linux Unix socket.

Use a prepared image with FirmAE guest files, networking metadata and a working
second serial port that accepts the collector requests. A root filesystem archive
alone cannot supply missing guest initialization or serial support. The session
does not install a guest shell. Use images with network debug services disabled.
Only the sandbox owner should have access to the raw QEMU serial and monitor
sockets. The Python telemetry interface accepts four fixed read-only operations.
An unavailable serial responder prevents successful live digest verification.
The digest identifies a guest file. Process liveness is a separate observation.

## Targeted tests

Run these from the PR checkout using its development Python environment.

```bash
python -m pytest -q -rs tests/test_pr2_firmae_authoritative.py \
  tests/test_pr_a_firmae_live.py tests/test_architecture_guards.py tests/test_docs.py \
  tests/test_firmware_runtime_capabilities.py tests/test_firmware_doctor_capabilities.py
```

Check the skip report for the real ext2 test. It probes the available Linux
backends independently. The local worker tests use socket pairs.

## Live boot, replacement and rollback

Run once for each prepared architecture. Supply the existing FirmAE export
directory, kernel directory, relative target path and a compatible local test
binary in the four environment variables below. The export must declare its
guest address in `run.sh`. The following check uses the default HTTP endpoint.
It creates a temporary sandbox and removes it on exit.

```bash
python - <<'PY'
from contextlib import closing
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from repair_tool.firmware.runtimes.firmae_authoritative import load_firmae_case_config
from repair_tool.firmware.runtimes.firmae_live import FirmAELiveSession

cfg = load_firmae_case_config(Path(os.environ["FIRMAE_CASE_DIR"]),
                              kernel_dir=Path(os.environ["FIRMAE_KERNEL_DIR"]))
target = os.environ["FIRMAE_TARGET_REL"]
candidate = Path(os.environ["FIRMAE_CANDIDATE"])
sandbox = Path("/tmp") / f"firmae-{uuid4().hex}"
with TemporaryDirectory(dir="/tmp") as temp:
    with closing(FirmAELiveSession(cfg, sandbox, cleanup=True)) as vm:
        baseline = vm.extract_target_and_webroot(target, Path(temp) / "files")
        vm.start()
        print(cfg.arch, vm.check_service_alive().to_dict())
        print("NVRAM complete", vm.snapshot_nvram().complete)
        replacement = vm.replace_target_and_reboot(target, candidate)
        print("Replacement verified", replacement["sha256"])
        restored = vm.rollback_and_reboot(target)
        if restored["sha256"] != baseline["target_sha256"]:
            raise SystemExit("Restored target differs from the original")
        print("Rollback verified", restored["sha256"])
PY
```

## Continue an existing Ubuntu case

The runtime registry entry leaves the current case profile selection unchanged.
After deploying the reviewed version to the fixed installation, supply
`CASE_CONFIG` as the absolute path of the existing case YAML. This starts a
new repair task only when the doctor reports readiness. Historical results stay
in place.

```bash
(
  set -e
  : "${CASE_CONFIG:?Set CASE_CONFIG to the existing absolute case.yaml path}"
  cd "$HOME/tools/project-vuln-repair"
  source .venv/bin/activate
  python - "$CASE_CONFIG" <<'PY'
import getpass
import os
import subprocess
import sys
from repair_tool.config import load_config
from repair_tool.credentials import model_secret

path = sys.argv[1]
cfg = load_config(path)
if not model_secret(cfg).strip():
    key = getpass.getpass("Model API key: ").strip()
    if not key:
        raise SystemExit("Missing model credential")
    os.environ[cfg["model"]["api_key_env"]] = key
subprocess.run(["repair", "doctor", "--config", path], check=True)
subprocess.run(["repair", "run", "--config", path], check=True)
PY
)
```
