"""Vendor-provided service initialization for a private firmware session."""
from __future__ import annotations

import os
import subprocess
import time
from pathlib import PurePosixPath
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .generic_daemon import GenericDaemonSupervisor, TargetStartError


def run_vendor_service_chain(supervisor: GenericDaemonSupervisor,
                             start_error: type[TargetStartError]) -> None:
    """Run the vendor's own service start chain inside the session.

    ``svchlper`` is the vendor implementation of ``service X start``:
    it renders ``/etc/services/X.php`` into a start script with
    ``xmldbc -P`` and runs it.  This method reproduces those two steps
    with the same tools from the rootfs, then reads the daemon launch
    line out of the rendered script so the daemon itself is still
    started by this supervisor in the foreground.  Keeping the launch
    here preserves PID binding, exit attribution and fault collection;
    the vendor script starts it as a background daemon instead.
    """
    # Tests and legacy sessions build the supervisor without running
    # __init__; no chain is declared for those.
    spec = getattr(supervisor, "vendor_service", None)
    if spec is None:
        return
    root = supervisor.root
    database = spec["database"]
    for guest_path in (database["program"], spec["default_value"]):
        host = root.joinpath(*PurePosixPath(guest_path).parts[1:])
        if host.is_symlink() or not host.is_file():
            raise start_error("Vendor service dependency missing", {
                "kind": "dependency_start_failed",
                "reason": f"vendor service file is missing: {guest_path}"})
    # proot translates a Unix socket bind unreliably: the same
    # launch lands the socket in the session or in the host's
    # /var/run depending on timing.  /tmp is already a session-owned
    # binding and the vendor binaries let both sides name the socket,
    # so the database listens on /tmp/xmldb_sock and every client call
    # is routed there by a wrapper that replaces the xmldbc symlink in
    # the private rootfs copy only.  The vendor image is untouched.
    # supervisor.runtime is bound over the guest's /tmp (see supervisor.prefix),
    # so a socket at /tmp/xmldb_sock lands directly in supervisor.runtime.
    socket_guest = "/tmp/xmldb_sock"
    socket_host = supervisor.runtime / "xmldb_sock"
    supervisor._install_xmldbc_wrapper()
    var_root = supervisor.runtime / "var"
    for sub in ("run", "servd", "tmp", "log", "sealpac/wizard",
                "htdocs/upnp", "htdocs/web"):
        (var_root / sub).mkdir(parents=True, exist_ok=True)
    var_binding = f"{var_root}:/var"
    insert_at = supervisor.prefix.index("-w")
    if var_binding not in supervisor.prefix:
        supervisor.prefix[insert_at:insert_at] = ["-b", var_binding]
        insert_at += 2
    # Vendor-declared runtime directories and CGI symlinks that live
    # under /var are recreated inside the bound directory so the
    # daemon sees them; their targets stay in the rootfs copy.
    config = supervisor.profile.get("supervisor_config", {})
    for item in config.get("runtime_dirs", []):
        if isinstance(item, str) and item.startswith("/var/"):
            (var_root.joinpath(*PurePosixPath(item).parts[2:])).mkdir(
                parents=True, exist_ok=True)
    for item in config.get("runtime_symlinks", []):
        if (isinstance(item, dict)
                and str(item.get("link", "")).startswith("/var/")):
            supervisor._create_runtime_symlink(
                {**item, "link": item["link"][len("/var"): ]},
                link_root=var_root)
    console = var_root.joinpath(
        *PurePosixPath(spec["console_log"]).parts[2:])
    console.parent.mkdir(parents=True, exist_ok=True)
    console.write_bytes(b"")
    # The vendor helper redirects everything to /dev/console; expose
    # the session's own log file there instead of a real console.
    console_binding = f"{console}:/dev/console"
    if console_binding not in supervisor.prefix:
        insert_at = supervisor.prefix.index("-w")
        supervisor.prefix[insert_at:insert_at] = ["-b", console_binding]
    supervisor.event("vendor_var_bound", host=str(var_root),
               database_socket=socket_guest)
    supervisor.report["guest_path_bindings"] = {
        "/tmp": str(supervisor.runtime), "/var": str(var_root)}
    supervisor.event("vendor_var_bound", host=str(var_root))
    root_name = root.joinpath(
        *PurePosixPath(database["root_name_file"]).parts[1:]
    ).read_text(encoding="utf-8", errors="replace").strip()
    if not root_name or "\n" in root_name:
        raise start_error("Vendor service root name invalid", {
            "kind": "dependency_start_failed",
            "reason": "image_sign is empty or multi-line"})
    database_log = supervisor.out / "vendor-xmldb.log"
    supervisor.event("vendor_database_start", program=database["program"],
               log=str(database_log), root_name=root_name)
    # The init line is ``xmldb -n $image_sign -t``; the variable is
    # the file's content, in the same argument position.
    database_argv = [root_name if item.startswith("$") else item
                     for item in database["argv"]]
    database_argv += ["-s", socket_guest, "-p", "/tmp/xmldb.pid"]
    if root_name not in database_argv:
        raise start_error("Vendor database root argument missing", {
            "kind": "dependency_start_failed",
            "reason": "init script does not pass the root name to xmldb"})
    trace_db = (supervisor.out / "vendor-xmldb.strace").exists() or \
        bool(os.environ.get("REPAIR_VENDOR_STRACE"))
    db_prefix = list(supervisor.prefix)
    if trace_db:
        qi = db_prefix.index("-q") + 1
        db_prefix[qi] = db_prefix[qi] + " -strace"
    process = supervisor._spawn_vendor_process(
        db_prefix + [database["program"], *database_argv], database_log)
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise start_error("Vendor database exited", {
                "kind": "dependency_start_failed",
                "reason": f"vendor database exited with {process.returncode}",
                "log": str(database_log)})
        if socket_host.exists():
            break
        time.sleep(0.1)
    else:
        raise start_error("Vendor database socket missing", {
            "kind": "dependency_start_failed",
            "reason": "/tmp/xmldb_sock was not created",
            "log": str(database_log)})
    supervisor.prestart_processes.append(process)
    # ``xmldbc`` is a symlink to ``xmldb`` (same binary, argv[0]
    # dispatch).  Resolve it and require a regular file in the rootfs.
    xmldbc = root / "usr" / "sbin" / "xmldbc"
    try:
        resolved_client = xmldbc.resolve(strict=True)
        client_ok = (resolved_client.is_file()
                     and resolved_client.is_relative_to(root.resolve())
                     and not resolved_client.is_symlink())
    except OSError:
        client_ok = False
    if not client_ok:
        raise start_error("Vendor xmldbc missing", {
            "kind": "dependency_start_failed",
            "reason": "/usr/sbin/xmldbc is missing or escapes the rootfs"})
    client_log = supervisor.out / "vendor-xmldbc.log"
    def client(*arguments: str) -> None:
        with client_log.open("ab") as handle:
            result = subprocess.run(
                supervisor.prefix + ["/usr/sbin/xmldbc", *arguments],
                stdout=handle, stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL, env=supervisor.env, timeout=60)
        if result.returncode != 0:
            raise start_error("Vendor service step failed", {
                "kind": "dependency_start_failed",
                "reason": "xmldbc " + " ".join(arguments),
                "exit_code": result.returncode,
                "log": str(client_log)})
    supervisor.event("vendor_default_value_load", path=spec["default_value"])
    client("-L", spec["default_value"])
    seed = spec.get("runtime_seed")
    if seed:
        for node in seed["nodes"]:
            client("-s", node["path"], node["value"])
        supervisor.event("vendor_runtime_seed_written", interface=seed["interface"],
                   nodes=len(seed["nodes"]))
    # Services whose start scripts must run before the target
    # service: they register runtime nodes and CGI symlinks the
    # target's rendered configuration depends on.  Each one is
    # rendered and executed exactly like the target service, except
    # that the daemon launch line of the *target* is not expected in
    # them.  A prerequisite that itself ends with ``service <target>
    # restart`` is run in full; the restart is reproduced below by
    # re-rendering the target service.
    for prerequisite in spec.get("prerequisites", []):
        supervisor._run_vendor_prerequisite(client, prerequisite)
    supervisor.event("vendor_start_script_render", service=spec["name"],
               path=spec["start_script"])
    client("-P", f"/etc/services/{spec['name']}.php",
           "-V", f"START={spec['start_script']}",
           "-V", f"STOP={spec['stop_script']}")
    rendered = (supervisor.runtime / "var").joinpath(
        *PurePosixPath(spec["start_script"]).parts[2:])
    if not rendered.is_file() or rendered.stat().st_size == 0:
        raise start_error("Vendor start script not rendered", {
            "kind": "dependency_start_failed",
            "reason": f"{spec['start_script']} is empty or missing"})
    script_text = rendered.read_text(encoding="utf-8", errors="replace")
    prelude, launch = supervisor._vendor_daemon_launch(script_text)
    if launch is None:
        raise start_error("Vendor daemon launch line not found", {
            "kind": "dependency_start_failed",
            "reason": "rendered start script has no launch line for "
                      "the process target"})
    # The vendor start script renders the daemon configuration on the
    # lines before the daemon itself.  Run exactly those lines (and
    # skip everything from the daemon line on) so the configuration
    # the daemon reads is the vendor's own render, then start the
    # daemon in the foreground under this supervisor.
    if prelude:
        # supervisor.runtime is bound to the guest's /tmp, so the prelude is
        # visible to the guest at a fixed path.
        prelude_path = supervisor.runtime / "vendor-start-prelude.sh"
        prelude_path.write_text(
            "#!/bin/sh\n" + "\n".join(prelude) + "\n", encoding="utf-8")
        prelude_log = supervisor.out / "vendor-prelude.log"
        with prelude_log.open("wb") as handle:
            result = subprocess.run(
                supervisor.prefix + ["/bin/sh", "/tmp/vendor-start-prelude.sh"],
                stdout=handle, stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL, env=supervisor.env, timeout=120)
        if result.returncode != 0:
            raise start_error("Vendor start prelude failed", {
                "kind": "dependency_start_failed",
                "reason": f"start script prelude exited {result.returncode}",
                "log": str(prelude_log)})
        supervisor.event("vendor_start_prelude_done", lines=len(prelude))
    supervisor._bind_vendor_interfaces(launch)
    supervisor._export_cgi_headers(launch)
    supervisor.argv = launch
    supervisor.event("vendor_daemon_launch", argv=launch,
               source=spec["start_script"])
