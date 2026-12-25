"""Unit coverage for surviving helpers in ``firmware/loop.py`` and ``site_probe.py``."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from repair_tool.firmware import loop
from repair_tool.firmware.reporting import render_html
from repair_tool.firmware.site_probe import parse_site_address


def test_source_report_escapes_patch_and_keeps_review_links():
    report = {"status": "done", "rounds": [{"number": "<round>"}], "seconds": "<time>",
              "changed_files": ["<source>"], "warnings": ["<warning>"]}
    result = render_html(report, source=True, patch_text="<script>review</script>")
    assert 'href="patch.diff"' in result
    for word in ("round", "time", "source", "warning", "script"):
        assert f"&lt;{word}&gt;" in result
        assert f"<{word}>" not in result


def test_parse_site_address_accepts_int_and_hex_only():
    assert parse_site_address(0x46F5DC) == 0x46F5DC
    assert parse_site_address("0x46f5dc") == 0x46F5DC
    assert parse_site_address("0X46F5DC") is None
    assert parse_site_address("46f5dc") is None
    assert parse_site_address(0) is None
    assert parse_site_address(-1) is None
    assert parse_site_address(None) is None


def test_cleanup_preserves_external_hard_link_permissions(tmp_path):
    session = tmp_path / "session"
    session.mkdir()
    external = tmp_path / "original"
    external.write_bytes(b"evidence")
    external.chmod(0o400)
    (session / "copy").hardlink_to(external)
    loop._remove_session_tree(session)
    assert not session.exists()
    assert external.stat().st_mode & 0o777 == 0o400


def test_verification_cleanup_preserves_primary_when_warning_write_fails(tmp_path, monkeypatch):
    class Launcher:
        def stop(self):
            raise OSError("stop unavailable")

    monkeypatch.setattr(loop, "SessionSupervisor", lambda *args, **kwargs: Launcher())
    monkeypatch.setattr(loop, "_unix_socket_supported", lambda root: True)
    (tmp_path / "verification").write_text("blocks report directory", encoding="utf-8")
    primary = RuntimeError("primary failure")
    warnings = []
    with pytest.raises(RuntimeError) as caught:
        with loop._verification_session(tmp_path, "task", {"rootfs": ".", "adapter": "fake"},
                                        None, warnings) as (session, _):
            raise primary
    assert caught.value is primary
    assert not session.exists()
    assert warnings[0] == "launcher stop failed: stop unavailable"
    assert warnings[1].startswith("cleanup report write failed:")
    assert primary.__notes__ == ["; ".join(warnings)]


def test_verification_setup_failure_removes_only_owned_paths(tmp_path, monkeypatch):
    monkeypatch.setattr(loop, "_unix_socket_supported", lambda root: False)
    private = tmp_path / "private"

    def make_private(**kwargs):
        private.mkdir()
        return str(private)

    monkeypatch.setattr(loop.tempfile, "mkdtemp", make_private)
    external = tmp_path / "external"
    external.mkdir()
    link = tmp_path / "verification-sessions/task"
    link.parent.mkdir()
    link.symlink_to(external, target_is_directory=True)
    (tmp_path / "verification").write_text("blocks location report", encoding="utf-8")
    with pytest.raises(OSError):
        with loop._verification_session(tmp_path, "task", {}, None, []):
            pytest.fail("Setup should fail before yielding the session")
    assert not private.exists()
    assert link.is_symlink() and link.resolve() == external


def test_report_escapes_round_number_and_elapsed_time():
    report = {"rounds": [{"number": "<round>"}], "seconds": "<time>"}
    page = loop._render_html(report)
    assert page == render_html(report)
    assert "<td>&lt;round&gt;</td>" in page
    assert "<time>" not in page
