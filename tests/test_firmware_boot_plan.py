"""Generic boot-plan inference tests."""
from __future__ import annotations

import json
import sys
import struct
from pathlib import Path

import pytest

from repair_tool.cli import main
from repair_tool.firmware.profiles.boot_plan import infer_boot_plan


def elf32(machine: int = 8, *, big_endian: bool = True,
          e_flags: int = 0x1000) -> bytes:
    endian = ">" if big_endian else "<"
    ident = b"\x7fELF" + bytes((1, 2 if big_endian else 1, 1)) + b"\0" * 9
    header = struct.pack(
        endian + "HHIIIIIHHHHHH",
        2, machine, 1, 0x400000, 52, 0, e_flags,
        52, 32, 0, 0, 0, 0,
    )
    return ident + header + b"\0" * 12


def write_rootfs(tmp_path: Path) -> Path:
    rootfs = tmp_path / "rootfs"
    (rootfs / "sbin").mkdir(parents=True)
    (rootfs / "usr/sbin").mkdir(parents=True)
    (rootfs / "etc/init.d").mkdir(parents=True)
    (rootfs / "www").mkdir()
    (rootfs / "sbin/httpd").write_bytes(elf32())
    (rootfs / "usr/sbin/lighttpd").write_bytes(elf32())
    (rootfs / "sbin/rc").write_text("#!/bin/sh\n", encoding="utf-8")
    (rootfs / "etc/init.d/S80httpd").write_text(
        "#!/bin/sh\nhttpd -f\n", encoding="utf-8")
    return rootfs


VENDOR_LIGHTTPD_CONF = """server.modules = ("mod_setenv", "mod_fastcgi", "mod_cgi")
server.document-root = "/etc_ro/lighttpd/www/web"
server.port = 80
server.use-ipv6 = "enable"
server.pid-file = "/var/run/lighttpd.pid"
server.errorlog = "/var/log/lighttpd/error.log"
server.upload-dirs = ( "/var/run" )
$SERVER["socket"] == "0.0.0.0:80" {
        # listen on all ipv4 interfaces.
}
fastcgi.server = (
  "/HNAP1/" => ((
    "socket" => "/var/prog.fcgi.socket-0",
    "check-local" => "enable",
    "bin-path" => "/etc_ro/lighttpd/www/web/HNAP1/prog.fcgi",
    "min-procs" => 1, "max-procs" => 2)),
  "/common/" => ((
    "socket" => "/var/myinfo.fcgi.socket-0",
    "bin-path" => "/sbin/myinfo.cgi"))
)
$SERVER["socket"] == "0.0.0.0:443" {
       ssl.engine = "enable"
       ssl.pemfile = "/var/private/lighttpd.pem"
       server.document-root = "/etc_ro/lighttpd/www/web"
}
alias.url += ( "/HNAP1" => "/etc_ro/lighttpd/www/web/HNAP1" )
static-file.exclude-extensions = ( ".php", ".pl", ".fcgi" )
fastcgi.map-extensions = ( ".htm" => ".fcgi", ".html" => ".fcgi" )
$SERVER["socket"] == ":49152" {
       server.document-root = "/etc/linuxigd0"
}
"""


def write_fastcgi_rootfs(tmp_path: Path) -> Path:
    """Mirror a lighttpd + mod_fastcgi layout (Realtek/OpenWrt style)."""
    rootfs = tmp_path / "rootfs"
    for d in ("bin", "etc_ro/lighttpd/lib", "etc_ro/lighttpd/www/web/HNAP1",
              "etc/init.d", "sbin"):
        (rootfs / d).mkdir(parents=True)
    (rootfs / "bin/lighttpd").write_bytes(elf32(big_endian=False))
    (rootfs / "bin/prog.cgi").write_bytes(elf32(big_endian=False))
    (rootfs / "sbin/myinfo.cgi").write_bytes(elf32(big_endian=False))
    (rootfs / "etc_ro/lighttpd/lib/mod_fastcgi.so").write_bytes(b"\0")
    (rootfs / "etc_ro/lighttpd/www/web/HNAP1/prog.fcgi").symlink_to("/bin/prog.cgi")
    # index file is mapped to FastCGI; app.js is served statically
    (rootfs / "etc_ro/lighttpd/www/web/Index.html").write_text(
        "<html>index</html>", encoding="utf-8")
    (rootfs / "etc_ro/lighttpd/www/web/app.js").write_text(
        "console.log('ready')", encoding="utf-8")
    (rootfs / "etc_ro/lighttpd/lighttpd.conf").write_text(
        VENDOR_LIGHTTPD_CONF, encoding="utf-8")
    (rootfs / "etc/init.d/lighttpd").write_text(
        "#!/bin/sh /etc/rc.common\nPROG=/bin/lighttpd\n"
        "LIGHTTPD_CONF=/etc_ro/lighttpd/lighttpd.conf\n"
        "PATH_LIB=/etc_ro/lighttpd/lib/\n", encoding="utf-8")
    return rootfs


def test_bin_lighttpd_is_a_registered_boot_target(tmp_path: Path) -> None:
    rootfs = write_fastcgi_rootfs(tmp_path)
    plan = infer_boot_plan(rootfs, (), {})
    paths = {item["path"] for item in plan["targets"]}
    assert "bin/lighttpd" in paths


def test_lighttpd_vendor_config_with_fastcgi_is_launched_as_shipped(
        tmp_path: Path) -> None:
    """A vendor config that routes CGI through mod_fastcgi must not be
    replaced by the static-only controlled minimal configuration."""
    rootfs = write_fastcgi_rootfs(tmp_path)
    plan = infer_boot_plan(rootfs, ("bin/prog.cgi",),
                           {"bin/prog.cgi": "http-ascii-hnap-soapaction-port80"})
    daemon = next(item for item in plan["targets"]
                  if item["path"] == "bin/lighttpd")
    launch = daemon["launch"]
    assert launch["mode"] == "daemon-with-config"
    assert launch["argv"] == [
        "/bin/lighttpd", "-f", "/tmp/lighttpd.conf",
        "-m", "/etc_ro/lighttpd/lib/", "-D"]
    assert launch["port"] == 80
    # Readiness must not land on the FastCGI-mapped index file.
    assert launch["readiness_path"] == "/app.js"
    assert launch["runtime_config"] == {
        "vendor_config": "/etc_ro/lighttpd/lighttpd.conf"}
    # pid-file / socket / error-log / upload parents + /tmp/log are vendor runtime dirs.
    assert launch["runtime_dirs"] == [
        "/tmp/log", "/var", "/var/log/lighttpd", "/var/run"]
    assert any("mod_fastcgi" in line for line in daemon["launch_evidence"])
    assert any("prog.fcgi" in line for line in daemon["launch_evidence"])
    assert any("TLS" in line for line in daemon["launch_evidence"])
    assert any("readiness path /app.js" in line
               for line in daemon["launch_evidence"])
    # The FastCGI binary is a per-request target served by the daemon.
    cgi = next(item for item in plan["targets"] if item["path"] == "bin/prog.cgi")
    assert cgi["served_by"] == "bin/lighttpd"
    # The daemon execs the symlink named by ``bin-path``; runtime identity
    # matching must accept that path as the same program.
    assert cgi["served_as"] == [
        "/etc_ro/lighttpd/www/web/HNAP1/prog.fcgi"]


def test_lighttpd_vendor_config_session_copy_drops_only_tls_blocks(
        tmp_path) -> None:
    """The supervisor keeps the vendor routing but removes TLS blocks."""
    from repair_tool.firmware.profiles.generic_daemon import (
        GenericDaemonSupervisor)

    rootfs = write_fastcgi_rootfs(tmp_path)
    text = GenericDaemonSupervisor._lighttpd_vendor_config(
        rootfs, {"vendor_config": "/etc_ro/lighttpd/lighttpd.conf"})
    # Routing is kept verbatim.
    assert '"mod_fastcgi"' in text
    assert '"bin-path" => "/etc_ro/lighttpd/www/web/HNAP1/prog.fcgi"' in text
    assert '"/HNAP1/" =>' in text
    assert 'server.document-root = "/etc_ro/lighttpd/www/web"' in text
    # The TLS block is gone, including its nested document-root line.
    assert "ssl.engine" not in text
    assert "lighttpd.pem" not in text
    # Runtime paths are redirected into the session's private /tmp.
    assert 'server.pid-file = "/tmp/lighttpd.pid"' in text
    assert 'server.errorlog = "/tmp/error.log"' in text
    assert 'server.upload-dirs = ("/tmp")' in text
    assert 'server.use-ipv6 = "disable"' in text
    # The TLS block's document-root is gone; the top-level and :49152 ones stay.
    assert text.count("server.document-root") == 2
    assert 'server.document-root = "/etc/linuxigd0"' in text
    # The redundant 0.0.0.0:80 block (same as server.port) is dropped; the
    # unrelated :49152 block survives.
    assert "0.0.0.0:80" not in text
    assert "listen on all ipv4 interfaces" not in text
    assert text.count("$SERVER") == 1
    assert ':49152' in text


def test_lighttpd_vendor_config_keeps_plain_conditional_sockets(tmp_path) -> None:
    """A non-TLS ``$SERVER["socket"]`` block must survive."""
    from repair_tool.firmware.profiles.generic_daemon import (
        GenericDaemonSupervisor)

    rootfs = write_fastcgi_rootfs(tmp_path)
    (rootfs / "etc_ro/lighttpd/lighttpd.conf").write_text(
        'server.modules = ("mod_fastcgi")\n'
        '$SERVER["socket"] == ":49152" {\n'
        '  server.document-root = "/etc/linuxigd0"\n'
        '}\n', encoding="utf-8")
    text = GenericDaemonSupervisor._lighttpd_vendor_config(
        rootfs, {"vendor_config": "/etc_ro/lighttpd/lighttpd.conf"})
    assert '$SERVER["socket"] == ":49152"' in text
    assert "/etc/linuxigd0" in text


def test_lighttpd_readiness_falls_back_to_root_without_static_file(
        tmp_path) -> None:
    """If every file is taken over by CGI, readiness stays at ``/``."""
    rootfs = write_fastcgi_rootfs(tmp_path)
    (rootfs / "etc_ro/lighttpd/www/web/app.js").unlink()
    plan = infer_boot_plan(rootfs, ("bin/prog.cgi",),
                           {"bin/prog.cgi": "http-ascii-hnap-soapaction-port80"})
    daemon = next(item for item in plan["targets"]
                  if item["path"] == "bin/lighttpd")
    assert daemon["launch"]["readiness_path"] == "/"


def test_lighttpd_vendor_config_rejects_unsafe_path(tmp_path) -> None:
    from repair_tool.firmware.profiles.generic_daemon import (
        GenericDaemonSupervisor)

    rootfs = write_fastcgi_rootfs(tmp_path)
    with pytest.raises(RuntimeError):
        GenericDaemonSupervisor._lighttpd_vendor_config(
            rootfs, {"vendor_config": "/etc_ro/../etc_ro/lighttpd/lighttpd.conf"})


def test_lighttpd_static_vendor_config_keeps_controlled_minimal_config(
        tmp_path: Path) -> None:
    """Without CGI modules the controlled minimal configuration is kept."""
    rootfs = write_fastcgi_rootfs(tmp_path)
    (rootfs / "etc_ro/lighttpd/lighttpd.conf").write_text(
        'server.modules = ("mod_indexfile")\n'
        'server.document-root = "/etc_ro/lighttpd/www/web"\n', encoding="utf-8")
    plan = infer_boot_plan(rootfs, (), {})
    daemon = next(item for item in plan["targets"]
                  if item["path"] == "bin/lighttpd")
    assert daemon["launch"]["mode"] == "daemon-with-generated-config"


def test_lighttpd_fastcgi_config_without_module_dir_falls_back(
        tmp_path: Path) -> None:
    import shutil

    rootfs = write_fastcgi_rootfs(tmp_path)
    shutil.rmtree(rootfs / "etc_ro/lighttpd/lib")
    (rootfs / "etc/init.d/lighttpd").write_text("#!/bin/sh\nlighttpd -D\n",
                                                encoding="utf-8")
    plan = infer_boot_plan(rootfs, (), {})
    daemon = next(item for item in plan["targets"]
                  if item["path"] == "bin/lighttpd")
    assert daemon["launch"]["mode"] == "daemon-with-generated-config"


def test_boot_plan_recovers_builtin_prefix_cgi_binding(tmp_path: Path) -> None:
    """A daemon that dispatches ``/name/`` through ``runcgi`` without an
    httpd.ini still binds ``web/cgi-bin/name/*.cgi`` to itself."""
    rootfs = tmp_path / "rootfs"
    (rootfs / "web/cgi-bin/localrecording").mkdir(parents=True)
    (rootfs / "web/cgi-bin/other").mkdir(parents=True)
    (rootfs / "web/cgi-bin/localrecording/setconf.cgi").write_bytes(elf32())
    (rootfs / "web/cgi-bin/other/notes.txt").write_text("x", encoding="utf-8")
    httpd = bytearray(elf32())
    httpd += b"runcgi\x00/localrecording/\x00/videostorage/\x00/greece/\x00"
    httpd += b"/hnap/hnap_service\x00/mnt/flash/config/x.ini\x00"
    (rootfs / "web/httpd").write_bytes(bytes(httpd))
    from repair_tool.firmware.profiles.boot_plan import _httpd_cgi_map

    mapping = _httpd_cgi_map(rootfs)
    assert mapping == {"web/cgi-bin/localrecording/setconf.cgi": "web/httpd"}
    plan = infer_boot_plan(rootfs, ("web/cgi-bin/localrecording/setconf.cgi",),
                           {"web/cgi-bin/localrecording/setconf.cgi":
                            "http-ascii-auth-form-multi-step-port80"})
    cgi = next(item for item in plan["targets"]
               if item["path"] == "web/cgi-bin/localrecording/setconf.cgi")
    assert cgi["served_by"] == "web/httpd"
    assert any("CGI spawned per request" in reason for reason in cgi["reasons"])


def test_boot_plan_ignores_builtin_prefix_without_runcgi_or_directory(
        tmp_path: Path) -> None:
    rootfs = tmp_path / "rootfs"
    (rootfs / "web/cgi-bin/localrecording").mkdir(parents=True)
    (rootfs / "web/cgi-bin/localrecording/setconf.cgi").write_bytes(elf32())
    (rootfs / "web/httpd").write_bytes(
        elf32() + b"/localrecording/\x00")
    from repair_tool.firmware.profiles.boot_plan import _httpd_cgi_map
    assert _httpd_cgi_map(rootfs) == {}
    (rootfs / "web/httpd").write_bytes(
        elf32() + b"runcgi\x00/nonexistent/\x00")
    assert _httpd_cgi_map(rootfs) == {}


def test_boot_plan_ranks_init_referenced_http_target(tmp_path: Path) -> None:
    plan = infer_boot_plan(write_rootfs(tmp_path))

    assert plan["schema"] == "candidate-boot-plan-v1"
    assert plan["status"] == "candidates_found"
    assert plan["targets"][0]["path"] == "sbin/httpd"
    assert plan["targets"][0]["architecture"]["candidate"] == "mips32be"
    assert plan["targets"][0]["architecture"]["registered"] is True
    assert plan["targets"][0]["protocol"] == "http-ascii-get-head-port80"
    assert plan["targets"][0]["protocol_registered"] is True
    assert plan["targets"][0]["init_references"] == ["etc/init.d/S80httpd"]
    assert {item["path"] for item in plan["init_candidates"]} == {
        "sbin/rc", "etc/init.d/S80httpd"}
    assert all(item["requires_validation"] for item in plan["launch_modes"])


def test_boot_plan_accepts_future_architecture_as_unauthorized_candidate(
        tmp_path: Path) -> None:
    rootfs = tmp_path / "rootfs"
    (rootfs / "usr/sbin").mkdir(parents=True)
    (rootfs / "usr/sbin/future_httpd").write_bytes(elf32(machine=40, big_endian=False, e_flags=0x05000400))

    plan = infer_boot_plan(rootfs, ["usr/sbin/future_httpd"])

    assert len(plan["targets"]) == 1
    assert plan["targets"][0]["path"] == "usr/sbin/future_httpd"
    assert plan["targets"][0]["source"] == "explicit-hint"
    assert plan["targets"][0]["protocol"] is None
    assert plan["targets"][0]["architecture"]["candidate"] == "arm32"
    assert plan["targets"][0]["architecture"]["registered"] is False
    assert plan["targets"][0]["protocol_registered"] is False
    assert plan["authorization"].startswith("candidate-only")


def test_boot_plan_requires_regular_elf_target(tmp_path: Path) -> None:
    rootfs = tmp_path / "rootfs"
    (rootfs / "sbin").mkdir(parents=True)
    (rootfs / "sbin/httpd").write_text("not an ELF", encoding="utf-8")

    plan = infer_boot_plan(rootfs)

    assert plan["status"] == "insufficient_evidence"
    assert plan["targets"] == []


def test_boot_plan_discovers_alphapd_standalone_web_server(tmp_path: Path) -> None:
    rootfs = tmp_path / "rootfs"
    (rootfs / "bin").mkdir(parents=True)
    (rootfs / "bin/alphapd").write_bytes(
        elf32(machine=8, big_endian=False, e_flags=0x1000))
    (rootfs / "bin/nvram_daemon").write_bytes(
        elf32(machine=8, big_endian=False, e_flags=0x1000))

    plan = infer_boot_plan(rootfs)

    assert plan["status"] == "candidates_found"
    assert plan["targets"][0]["path"] == "bin/alphapd"
    assert plan["targets"][0]["source"] == "common-service-path"
    assert plan["targets"][0]["protocol"] == "http-ascii-auth-form-multi-step-port80"
    assert plan["targets"][0]["protocol_registered"] is True
    assert plan["targets"][0]["architecture"]["candidate"] == "mips32le"
    assert plan["targets"][0]["launch"]["mode"] == "direct-daemon"
    assert plan["targets"][0]["launch"]["readiness_path"] == "/home.htm"
    assert plan["targets"][0]["launch"]["prestart"] == ["/bin/nvram_daemon"]


def thttpd_rootfs(root: Path) -> Path:
    """DIR-865L shape: a PHP service script renders the daemon config."""
    rootfs = root / "rootfs"
    (rootfs / "sbin").mkdir(parents=True)
    (rootfs / "etc/services/HTTP").mkdir(parents=True)
    (rootfs / "htdocs/cgibin").parent.mkdir(parents=True)
    (rootfs / "htdocs/web").mkdir(parents=True)
    (rootfs / "sbin/httpd").write_bytes(
        elf32() + b"usage: %s [ -ndvt ] [ -f configuration_file ]\0")
    (rootfs / "htdocs/cgibin").write_bytes(elf32())
    (rootfs / "etc/services/HTTP.php").write_text(r"""<?
$httpd_conf = "/var/run/httpd.conf";
fwrite("a",$START, "xmldbc -P /etc/services/HTTP/httpcfg.php > ".$httpd_conf."\n");
fwrite("a",$START, "httpd -f ".$httpd_conf."\n");
?>
""", encoding="utf-8")
    (rootfs / "etc/services/HTTP/httpcfg.php").write_text(r"""Umask 026
PIDFile /var/run/httpd.pid

Tuning
{
	NumConnections 128
	BufSize 12288
	Timeout 30
}

Control
{
	Types
	{
		text/html	{ html htm }
	}
}

<?
function webaccess_server($sname)
{
	echo
		"Server".									"\n".
		"{".										"\n".
		"	Control".								"\n".
		"	{".										"\n".
		"		Alias /dws".							"\n".
		"		Location /htdocs/fileaccess.cgi".		"\n".
		"	}".										"\n".
		"}".										"\n".
		"\n";
}

function http_server($sname)
{
	echo
		"Server".									"\n".
		"{".										"\n".
		"	ServerName \"".$sname."\"".				"\n".
		"	Family inet".							"\n".
		"	Address 0.0.0.0".						"\n".
		"	Port 80".								"\n".
		"	Virtual".								"\n".
		"	{".										"\n".
		"		AnyHost".							"\n".
		"		Priority 1".						"\n".
		"		Control".							"\n".
		"		{".									"\n".
		"			Alias /".						"\n".
		"			Location /htdocs/web".			"\n".
		"			IndexNames { index.php }".		"\n".
		"		}".									"\n".
		"		Control".							"\n".
		"		{".									"\n".
		"			Alias /upnp".					"\n".
		"			Location /htdocs/upnp".		"\n".
		"			PathInfo On".					"\n".
		"			External".						"\n".
		"			{".								"\n".
		"				/htdocs/cgibin { cgi }".	"\n".
		"			}".								"\n".
		"		}".									"\n".
		"	}".										"\n".
		"}".										"\n".
		"\n";
}

$mode = "HTTP";
if ($mode == "WEBACCESS") webaccess_server("x");
else http_server("x");
?>
""", encoding="utf-8")
    (rootfs / "htdocs/upnp").mkdir()
    return rootfs

def test_boot_plan_renders_thttpd_config_from_vendor_service_script(
        tmp_path: Path) -> None:
    plan = infer_boot_plan(thttpd_rootfs(tmp_path), ["htdocs/cgibin"])
    target = plan["targets"][0]

    assert target["path"] == "sbin/httpd"
    assert target["launch"]["mode"] == "daemon-with-rendered-config"
    assert target["launch"]["argv"] == [
        "/sbin/httpd", "-f", "/var/run/httpd.conf", "-n"]
    rendered = target["launch"]["runtime_state"][0]
    assert rendered["path"] == "var/run/httpd.conf"
    assert "\tPort 80" in rendered["content"]
    assert "Alias /upnp" in rendered["content"]
    assert "Location /htdocs/upnp" in rendered["content"]
    assert "\t\t\t\t/htdocs/cgibin { cgi }" in rendered["content"]
    # Only the server function the template dispatches to is rendered.
    assert rendered["content"].count("Alias /\n") == 1
    assert "Alias /dws" not in rendered["content"]
    cgibin = next(
        item for item in plan["targets"] if item["path"] == "htdocs/cgibin")
    assert cgibin["served_by"] == "sbin/httpd"
    assert any("CGI spawned per request" in reason
               for reason in cgibin["reasons"])
    assert any("httpcfg.php" in reason for reason in target["launch_evidence"])


def vendor_chain_rootfs(root: Path) -> Path:
    """D-Link PHP service framework: svchlper renders and runs HTTP.php."""
    rootfs = thttpd_rootfs(root)
    (rootfs / "etc/init.d").mkdir(parents=True)
    (rootfs / "etc/scripts").mkdir()
    (rootfs / "etc/config").mkdir()
    (rootfs / "usr/sbin").mkdir(parents=True)
    (rootfs / "usr/sbin/xmldb").write_bytes(elf32())
    # On the real image xmldbc is a symlink to xmldb (argv[0] dispatch).
    if sys.platform.startswith("win"):
        (rootfs / "usr/sbin/xmldbc").write_bytes(elf32())
    else:
        (rootfs / "usr/sbin/xmldbc").symlink_to("./xmldb")
    (rootfs / "etc/config/image_sign").write_text("wrgac01_dlob.hans_dir865\n")
    (rootfs / "etc/defnodes").mkdir()
    (rootfs / "etc/defnodes/defaultvalue.xml").write_text("<wrgac01_dlob.hans_dir865/>\n")
    (rootfs / "etc/services/svchlper").write_text(r"""#!/bin/sh
# svchlper service [service name] [start|stop]
[ "$1" != "service" ] && exit 109
[ ! -f /etc/services/$2.php ] && exit 108
case "$3" in
start)
	[ -f /var/servd/$2_stop.sh ] && sh /var/servd/$2_stop.sh > /dev/console
	xmldbc -P /etc/services/$2.php -V START=/var/servd/$2_start.sh -V STOP=/var/servd/$2_stop.sh
	sh /var/servd/$2_start.sh > /dev/console
	RET=$?
	exit $RET
	;;
esac
exit 109
""", encoding="utf-8")
    (rootfs / "etc/init.d/S20init.sh").write_text(
        "#!/bin/sh\nimage_sign=`cat /etc/config/image_sign`\n"
        "mkdir -p /var/servd\nxmldb -n $image_sign -t > /dev/console &\n",
        encoding="utf-8")
    (rootfs / "etc/scripts/dbload.sh").write_text(
        "#!/bin/sh\nxmldbc -L /etc/defnodes/defaultvalue.xml\n",
        encoding="utf-8")
    return rootfs


def test_boot_plan_prefers_vendor_service_chain(tmp_path: Path) -> None:
    plan = infer_boot_plan(vendor_chain_rootfs(tmp_path))
    target = plan["targets"][0]

    assert target["path"] == "sbin/httpd"
    assert target["launch"]["mode"] == "vendor-service-chain"
    # The supervisor starts the daemon itself; argv is filled from the
    # vendor-rendered start script at session time.
    assert target["launch"]["argv"] == ["/sbin/httpd", "-n"]
    vendor = target["launch"]["vendor_service"]
    assert vendor["name"] == "HTTP"
    assert vendor["database"]["program"] == "/usr/sbin/xmldb"
    assert vendor["database"]["argv"] == ["-n", "$image_sign", "-t"]
    assert vendor["database"]["root_name_file"] == "/etc/config/image_sign"
    assert vendor["default_value"] == "/etc/defnodes/defaultvalue.xml"
    assert vendor["start_script"] == "/var/servd/HTTP_start.sh"
    assert vendor["stop_script"] == "/var/servd/HTTP_stop.sh"
    # The static render is not needed when the vendor chain exists.
    assert "runtime_state" not in target["launch"]
    assert any("svchlper" in item for item in target["launch_evidence"])


def test_boot_plan_without_vendor_helper_keeps_static_render(tmp_path: Path) -> None:
    rootfs = thttpd_rootfs(tmp_path)
    (rootfs / "etc/services/svchlper").write_text("#!/bin/sh\nexit 0\n")

    target = infer_boot_plan(rootfs)["targets"][0]

    assert target["launch"]["mode"] == "daemon-with-rendered-config"


def test_boot_plan_keeps_existing_rootfs_config_for_scripted_daemon(
        tmp_path: Path) -> None:
    rootfs = write_rootfs(tmp_path)
    (rootfs / "etc/httpd.conf").write_text("Port 80\n", encoding="utf-8")
    (rootfs / "etc/init.d/S80httpd").write_text(
        "#!/bin/sh\n/sbin/httpd -f /etc/httpd.conf\n", encoding="utf-8")

    target = infer_boot_plan(rootfs)["targets"][0]

    assert target["launch"]["mode"] == "daemon-with-config"
    assert target["launch"]["argv"] == [
        "/sbin/httpd", "-f", "/etc/httpd.conf"]
    assert "runtime_state" not in target["launch"]


def test_boot_plan_scripted_launch_ignores_missing_config_and_template(
        tmp_path: Path) -> None:
    rootfs = thttpd_rootfs(tmp_path)
    (rootfs / "etc/services/HTTP/httpcfg.php").unlink()

    target = infer_boot_plan(rootfs)["targets"][0]

    # No usable template: fall back to the bounded bare launch.
    assert target["launch"]["mode"] == "direct-daemon"
    assert target["launch"]["argv"] == ["/sbin/httpd"]


@pytest.mark.parametrize("hint", ["/sbin/httpd", "../outside", ""])
def test_boot_plan_rejects_unsafe_target_hint(tmp_path: Path, hint: str) -> None:
    with pytest.raises(ValueError, match="safe rootfs-relative"):
        infer_boot_plan(tmp_path, [hint])


@pytest.mark.skipif(sys.platform.startswith("win"), reason="POSIX symlink")
def test_boot_plan_rejects_target_symlink(tmp_path: Path) -> None:
    rootfs = tmp_path / "rootfs"
    (rootfs / "sbin").mkdir(parents=True)
    outside = tmp_path / "outside.elf"
    outside.write_bytes(elf32())
    (rootfs / "sbin/httpd").symlink_to(outside)

    plan = infer_boot_plan(rootfs)

    assert plan["status"] == "insufficient_evidence"


def test_cli_boot_plan_prints_json(tmp_path: Path, capsys) -> None:
    rootfs = write_rootfs(tmp_path)

    code = main(["boot-plan", "--rootfs", str(rootfs),
                 "--target", "sbin/httpd"])
    output = json.loads(capsys.readouterr().out)

    assert code == 0
    assert output["status"] == "candidates_found"
    assert output["targets"][0]["path"] == "sbin/httpd"
