"""Unit coverage for the modules extracted out of ``firmware/loop.py``.

The extraction keeps ``FirmwareWorkflow`` façade methods, so these tests
exercise both the module functions and the façade forwarding.
"""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from repair_tool.errors import RepairError
from repair_tool.firmware import loop
from repair_tool.firmware.reporting import render_html
from repair_tool.firmware.capacity import (
    capacity_marker_audit, mapping_for_pointer, wrapper_source_memory_writes)
from repair_tool.firmware.loop import FirmwareWorkflow
from repair_tool.firmware.trigger import query_address


@pytest.mark.parametrize("failure", [OSError("file unavailable"), AssertionError("stage bug")])
def test_diagnostic_error_boundary_preserves_programming_errors(tmp_path, failure):
    flow = object.__new__(FirmwareWorkflow)
    flow.root = tmp_path
    flow.profile = SimpleNamespace(source="auto")
    flow.reproduction = {}
    flow.report = {}
    flow.lock = None
    flow.control = SimpleNamespace(restart_debug=lambda *args, **kwargs: None)
    loop.save_json(tmp_path / "reproduce" / "1" / "fault-summary.json", {"outcome": "fatal_exit"})

    def fail_before_session_use(_stage):
        raise failure

    flow.event = fail_before_session_use
    if isinstance(failure, OSError):
        flow._augment_missing_fault_context(1)
        assert flow.report["warnings"][0]["error"] == str(failure)
    else:
        with pytest.raises(AssertionError) as caught:
            flow._augment_missing_fault_context(1)
        assert caught.value is failure


def test_authorized_normalization_rejects_non_object_edit():
    feedback = {"inplace_normalization": {"authorized": True, "max_bound": 1}}
    with pytest.raises(RepairError, match="edit must be an object"):
        FirmwareWorkflow._validate_inplace_normalization_proposal({"edits": [None]}, feedback)


@pytest.mark.parametrize(("field", "value"), [
    ("argument", False), ("termination", 0.0), ("evidence", [{}]),
])
def test_structured_authorization_rejects_malformed_fields(field, value):
    feedback = {"inplace_normalization": {
        "patch_ir": True, "authorized": True, "max_bound": 1,
        "authorized_argument_index": 0, "evidence": "a",
        "argument_evidence": "b", "capacity_evidence": "c",
    }}
    effect = {"kind": "bounded_normalization", "argument": 0, "termination": 0,
              "max_offset": 1, "fallback": "call_original", "evidence": ["a", "b", "c"]}
    edit = {"effect": {**effect, field: value},
            "contract": {"bounds": "one byte", "preserve": "original", "invalid": "reject"}}
    with pytest.raises(RepairError) as caught:
        FirmwareWorkflow._validate_inplace_normalization_proposal({"edits": [edit]}, feedback)
    assert caught.value.status == "model_output_invalid"


@pytest.mark.parametrize(("limit", "value"), [(5, "0"), (4, "unknown")])
def test_variable_offset_checks_actual_bound_and_byte(limit, value):
    feedback = {"inplace_normalization": {"authorized": True, "max_bound": 4}}
    source = (f"void repair_entry(char *p) {{int i; for (i=0; i < {limit}; i++) {{}} "
              f"p[i] = {value};}}")
    edit = {"source": source, "contract": {"bounds": "4", "preserve": "original", "invalid": "reject"}}
    with pytest.raises(RepairError) as caught:
        FirmwareWorkflow._validate_inplace_normalization_proposal({"edits": [edit]}, feedback)
    assert caught.value.status == "model_output_invalid"


def test_capacity_guard_uses_saved_bound_when_feedback_and_edit_agree():
    from repair_tool.firmware.authorization import validate_capacity_guard_proposal

    saved = {"plan": {"plan_id": "plan", "strategy": "capacity-aware-sink"},
             "authorization": {"argument_index": 1, "max_offset": 4, "fallback": "skip_original",
                               "expected_hex": "00", "source_evidence": "s", "argument_evidence": "a",
                               "dominance_evidence": "d", "capacity_evidence": "c"}}
    effect = {"kind": "capacity_guard", "argument": 1, "max_offset": 5,
              "fallback": "skip_original", "evidence": ["s", "a", "d", "c"]}
    proposal = {"plan_id": "plan", "edits": [{"mode": "wrapper", "site": 1,
                                             "expected_hex": "00", "effect": effect}]}
    feedback = {"controller_authorized_effect": {**effect, "plan_id": "plan", "site": 1}}
    with pytest.raises(RepairError, match="max_offset"):
        validate_capacity_guard_proposal(
            proposal, feedback, plans_by_site={1: saved}, parse_site=query_address,
            validate_binding=lambda proposal, plan: None)


def test_source_report_escapes_patch_and_keeps_review_links():
    report = {"status": "done", "rounds": [{"number": "<round>"}], "seconds": "<time>",
              "changed_files": ["<source>"], "warnings": ["<warning>"]}
    result = render_html(report, source=True, patch_text="<script>review</script>")
    assert 'href="patch.diff"' in result
    for word in ("round", "time", "source", "warning", "script"):
        assert f"&lt;{word}&gt;" in result
        assert f"<{word}>" not in result


def test_query_address_accepts_int_and_hex_only():
    assert query_address(0x46F5DC) == 0x46F5DC
    assert query_address("0x46f5dc") == 0x46F5DC
    assert query_address("0X46F5DC") is None      # uppercase 0X not accepted
    assert query_address("46f5dc") is None
    assert query_address(0) is None
    assert query_address(-1) is None
    assert query_address(None) is None
    assert FirmwareWorkflow._query_address("0x10") == 0x10


def test_mapping_for_pointer_reports_writable_prefix():
    maps = (
        "00400000-00500000 r-xp 00000000 08:01 1\t/bin/prog\n"
        "7f000000-7f100000 rw-p 00000000 00:00 0\t\n"
        "7f200000-7f300000 r--p 00000000 00:00 0\t\n"
    )
    writable = mapping_for_pointer(maps, 0x7F080000)
    assert writable["writable"] is True
    assert writable["prefix"] == 0x7F100000 - 0x7F080000
    readonly = mapping_for_pointer(maps, 0x7F280000)
    assert readonly["writable"] is False
    assert readonly["prefix"] == 0
    assert mapping_for_pointer(maps, 0x1000) is None
    assert FirmwareWorkflow._mapping_for_pointer(maps, 0x7F080000) == writable


def test_wrapper_source_memory_writes_ignores_declarations_and_equality():
    source = (
        "int repair_entry(char *dst, const char *arg) {\n"
        "    const unsigned char *p = (const unsigned char *)arg;\n"
        "    if (dst[0] == 'x') { return 0; }\n"
        "    dst[0] = 'y';\n"
        "    *p = 1;\n"
        "    return p != 0;\n"
        "}\n"
    )
    writes = wrapper_source_memory_writes(source)
    assert any("dst[0]" in item for item in writes)
    assert any("*p" in item for item in writes)
    assert not any("const unsigned char" in item for item in writes)
    assert FirmwareWorkflow._wrapper_source_memory_writes(source) == writes


def test_capacity_marker_audit_never_trusts_path(tmp_path: Path):
    marker = tmp_path / "PSC0046f5dc"
    marker.write_bytes(b"PATCH_SITE_HIT:0046f5dc\n")
    audit = capacity_marker_audit(marker, marker.read_bytes())
    assert audit["marker_exists"] is True
    assert audit["marker_empty"] is False
    assert len(audit["marker_sha256"]) == 64
    missing = capacity_marker_audit(tmp_path / "absent", b"")
    assert missing["marker_exists"] is False
    assert missing["marker_empty"] is True
    assert FirmwareWorkflow._capacity_marker_audit(marker, b"x")["marker_exists"] is True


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
