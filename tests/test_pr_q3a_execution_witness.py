"""PR-Q3A execution evidence, freestanding compilation and optional QEMU runs."""
import json
import re
import shutil
import struct
import subprocess
from pathlib import Path
from unittest.mock import Mock

import pytest
from elftools.elf.elffile import ELFFile

from repair_tool.arch.arm32_encoding import encode_bl
from repair_tool.arch.registry import architecture_backend
from repair_tool.errors import RepairError
from repair_tool.firmware.execution_witness import (
    ExecutionWitnessReport, SiteExecutionWitness, WitnessMarkerSpec,
    adjudicate_execution_witness, build_execution_witness_twin,
    instrument_c_source_for_witness, run_execution_witness_session,
)
from repair_tool.firmware.implant import (
    CLANG, build_candidate, compile_repair_object, validate_repair_object,
)
from repair_tool.firmware.local_preservation import verify_final_elf_preservation
from repair_tool.firmware.runtime_observations import MarkerObservation, ReadinessSpec
from repair_tool.storage import sha
from test_pr1_arch_implant_p0 import BASE, CANONICAL, DIRECT, TARGET, _edit, _elf

HASHES = dict(candidate_sha256="c"*64, baseline_sha256="b"*64)
A, B, C = [WitnessMarkerSpec(site, "wrapper", f"/tmp/.v3_h_12345678_{site:08x}",
                             f"/tmp/.v3_a_12345678_{site:08x}")
           for site in (DIRECT, DIRECT+32, DIRECT+64)]
TARGETS = ("mips32be", "mips32le", "arm32le")
ARGS = ", ".join(f"unsigned long a{i}" for i in range(6))
ALLOW = f"int repair_entry({ARGS}) {{ return a0+a1+a2+a3+a4+a5 != 21; }}"
REJECT = f"int repair_entry({ARGS}) {{ return 1; }}"
LEAF = "int repair_entry(void) { return 83; }"


def observation(*paths, complete=True):
    return MarkerObservation(True, complete, bool(paths),
                             {p: {"present": True, "size": 0} for p in paths})


def judge(cases, specs=(A,), signals=()):
    return adjudicate_execution_witness(**HASHES, twin_sha256="d"*64, specs=specs,
                                        per_case_markers=cases, serial_crash_signals=signals)


@pytest.mark.parametrize("hit,allow,status,tag", [
    (False, False, "unexercised", "FAIL_EVIDENCE"),
    (True, False, "hit_never_allowed", "FAIL_FUNCTIONAL"),
    (False, True, "inconsistent", "FAIL_INFRA"),
    (True, True, "witnessed", None),
])
def test_four_states_and_json(hit, allow, status, tag):
    markers = {p: {"present": value, "size": 0 if value else None}
               for p, value in [(A.hit_marker, hit), (A.allow_marker, allow)]}
    report = judge({"single": MarkerObservation(True, True, hit or allow, markers)})
    site, = report.sites
    assert (site.hit, site.allow, site.status) == (hit, allow, status)
    assert report.fail_tag == tag and report.passed == (tag is None)
    assert bool(report.reasons) == bool(tag)
    for record in (A, site, report):
        assert type(record).from_dict(json.loads(json.dumps(record.to_dict()))) == record
    assert isinstance(report.sites[0], SiteExecutionWitness)


@pytest.mark.parametrize("obs", [MarkerObservation(False, False, False, {}),
                                 observation(A.hit_marker, complete=False)])
def test_infrastructure_outranks_crash_and_partial_coverage(obs):
    report = judge({"ok": observation(A.hit_marker, A.allow_marker), "bad": obs},
                   (A, B), ("SIGSEGV",))
    assert report.fail_tag == "FAIL_INFRA"
    for site in report.sites:
        assert site.status == "unavailable" and not site.marker_complete
        assert site.marker_available == obs.available
    assert not report.unexercised_sites and not report.rejected_sites


def test_empty_evidence_and_crash():
    assert judge({}, ()).fail_tag == "FAIL_EVIDENCE"
    assert judge({}).unexercised_sites == (DIRECT,)
    report = judge({"ok": observation(A.hit_marker, A.allow_marker)}, signals=("SIGBUS",))
    assert report.fail_tag == "FAIL_FUNCTIONAL" and "SIGBUS" in str(report.reasons)
    assert report.sites[0].status == "witnessed"


def test_mixed_sites_and_case_id_order():
    cases = {"z": observation(A.hit_marker, B.hit_marker),
             "a": observation(A.hit_marker, A.allow_marker)}
    report = judge(cases, (A, B, C))
    assert report.sites[0].case_ids_hit == ("a", "z")
    assert report.sites[0].case_ids_allowed == ("a",)
    assert report.fail_tag == "FAIL_FUNCTIONAL"
    assert report.rejected_sites == (B.site_vaddr,)
    assert report.unexercised_sites == (C.site_vaddr,)
    cases["b"] = observation(C.allow_marker)
    assert judge(cases, (A, B, C)).fail_tag == "FAIL_INFRA"


@pytest.mark.parametrize("legacy", [True, False])
def test_session_deploys_once_and_checks_boot_scoped_crashes(tmp_path, legacy):
    twin = tmp_path / "twin"
    twin.write_bytes(b"test")
    log = []
    ready = ReadinessSpec(port=8080)

    class Session:
        def replace_target_and_reboot(self, target, path, *, readiness):
            log.append((target, path, readiness))

        def serial_offset(self):
            log.append("offset")
            return 41

        def check_markers(self, paths):
            log.append(paths)
            return observation(*paths) if 'run' in log else observation()

        def serial_crash_signals(self, *, start_offset):
            log.append(start_offset)
            return [{"signal_name": "SIGILL"}] if legacy else []

    session = Session()
    if legacy:
        session.replace_target_and_reboot = lambda t, p: log.append((t, p, None))

    def run(current):
        assert current is session
        log.append("run")
        return ["valid"]

    report = run_execution_witness_session(
        session, "bin/app", twin, (A,), run, **HASHES, readiness=ready,
        reset_state_fn=lambda current: log.append("reset"))
    assert log == [("bin/app", twin, None if legacy else ready), "offset", "reset",
                   [A.hit_marker, A.allow_marker], "run", [A.hit_marker, A.allow_marker], 41]
    assert report.sites[0].case_ids_allowed == ("valid",)
    assert report.twin_sha256 == sha(twin)
    assert report.fail_tag == ("FAIL_FUNCTIONAL" if legacy else None)


@pytest.mark.parametrize("exercised", [True, False])
def test_witness_requires_fresh_markers_after_readiness_and_reset(tmp_path, exercised):
    twin = tmp_path / "twin"
    twin.write_bytes(b"twin")
    paths = [A.hit_marker, A.allow_marker]
    present = set()
    session = Mock()
    session.replace_target_and_reboot.side_effect = lambda *args, **kwargs: present.add(A.hit_marker)
    session.clear_markers.side_effect = present.difference_update
    session.check_markers.side_effect = lambda requested: observation(*present.intersection(requested))
    session.serial_crash_signals.return_value = []

    def workload(current):
        assert not present
        if exercised:
            present.update(paths)
        return ["valid"]

    report = run_execution_witness_session(
        session, "bin/app", twin, (A,), workload, **HASHES,
        reset_state_fn=lambda current: present.add(A.allow_marker))
    session.clear_markers.assert_called_once_with(paths)
    assert session.check_markers.call_count == 2
    assert report.executed_case_ids == ("valid",)
    assert report.passed is exercised
    assert report.fail_tag == (None if exercised else "FAIL_EVIDENCE")


@pytest.mark.parametrize("failure", ["exception", "false", "persistent"])
def test_witness_cleanup_failure_stops_before_workload(tmp_path, failure):
    twin = tmp_path / "twin"
    twin.write_bytes(b"twin")
    session = Mock()
    session.replace_target_and_reboot.return_value = None
    session.clear_markers.return_value = False if failure == "false" else None
    if failure == "exception":
        session.clear_markers.side_effect = OSError("serial timeout")
    session.check_markers.return_value = observation(A.hit_marker)
    workload = Mock()
    report = run_execution_witness_session(session, "bin/app", twin, (A,), workload, **HASHES)
    session.clear_markers.assert_called_once_with([A.hit_marker, A.allow_marker])
    if failure == "persistent":
        session.check_markers.assert_called_once_with([A.hit_marker, A.allow_marker])
        assert report.fail_tag == "FAIL_EVIDENCE"
    else:
        assert report.fail_tag == "FAIL_INFRA"
    workload.assert_not_called()
    assert not report.executed_case_ids


def instrument(source, mode):
    return instrument_c_source_for_witness(source, mode=mode, hit_marker=A.hit_marker,
                                            allow_marker=A.allow_marker)


@pytest.mark.parametrize("mode,source,forwarded", [
    ("wrapper", "int repair_entry(unsigned long a, int b, int c, int d) {return d;}",
     "a, b, c, d"),
    ("wrapper", ALLOW, "a0, a1, a2, a3, a4, a5"),
    ("wrapper", "inline int repair_entry(int x) // guard\n{return x;}", "x"),
    ("leaf", "static inline __attribute__((warn_unused_result)) unsigned long "
             "repair_entry(int x) // convert\n{return x;}", "x"),
    ("wrapper", "__attribute__((warn_unused_result)) int repair_entry(void) {return 0;}", ""),
    ("leaf", "char *repair_entry(char *dst, const char *src) { *dst = *src; return dst; }",
     "dst, src"),
    ("leaf", LEAF, ""),
    ("leaf", "void repair_entry(int *dst) { *dst = 42; }", "dst"),
    ("leaf", "int repair_entry(int (*f)(int,int), int a[2]) {return f(a[0],a[1]);}", "f, a"),
])
def test_instrument_signature_and_syntax(mode, source, forwarded):
    preamble = "/* 字符 repair_entry(void) {} */\ntypedef int repair_entry_type;\n"
    traced = instrument(preamble + source, mode)
    assert preamble in traced and f"__v3_orig_repair_entry({forwarded});" in traced
    assert "/tmp/" not in traced and "#include" not in traced
    if not shutil.which(CLANG):
        pytest.skip("requires clang")
    subprocess.run([CLANG, "-ffreestanding", "-Werror=ignored-attributes", "-fsyntax-only", "-x", "c", "-"],
                   input=traced, text=True, check=True)


@pytest.mark.parametrize("result", ["void", "void *", "int *", "const char **"])
def test_wrapper_requires_scalar_return(result):
    with pytest.raises(ValueError, match="non-void, non-pointer"):
        instrument(f"{result} repair_entry(void) {{ }}", "wrapper")


@pytest.mark.parametrize("source", ["int repair_entry_extra(void) {return 0;}",
                                     "int repair_entry(int x, ...) {return x;}"])
def test_missing_or_variadic_definition_rejected(source):
    with pytest.raises(ValueError):
        instrument(source, "leaf")


def require_target(arch):
    target = "arm" if arch == "arm32le" else "mips"
    if not shutil.which(CLANG) or not re.search(
            rf"^\s*{target}\s+-", subprocess.check_output([CLANG, "-print-targets"], text=True),
            re.MULTILINE):
        pytest.skip(f"requires clang with {target} backend")


@pytest.mark.parametrize("arch", TARGETS)
@pytest.mark.parametrize("pic", [True, False])
def test_compiled_object_opt_in_only(tmp_path, arch, pic):
    require_target(arch)
    obj = compile_repair_object(instrument(ALLOW, "wrapper"), tmp_path,
                                architecture=arch, position_independent=pic)
    with obj.open("rb") as stream:
        elf = ELFFile(stream)
        assert not any(s.name.startswith(".rodata") for s in elf.iter_sections())
        if pic:
            assert elf.get_section_by_name(".rel.text") is None
    for kwargs in ({}, {"allow_witness_trace": False}):
        with pytest.raises(RepairError, match="syscall|SVC"):
            validate_repair_object(obj, architecture=arch, **kwargs)
    verdict = validate_repair_object(obj, architecture=arch, allow_witness_trace=True)
    assert verdict["size"] > 0
    if pic:
        assert not verdict["jumps"] and not verdict["branches"]


@pytest.mark.parametrize("arch", TARGETS)
def test_raw_trampoline_remains_strict(arch):
    backend = architecture_backend(arch)
    word = 0xEF000000 if arch == "arm32le" else 0x0000000C
    with pytest.raises(RepairError, match="syscall|SVC"):
        backend.validate_trampoline_code(struct.pack(backend.byte_order+"I", word), BASE)


@pytest.mark.parametrize("bad_field", ["baseline_sha256", "candidate_sha256", "target_sha256"])
def test_digest_checks_precede_compilation(tmp_path, bad_field):
    baseline, candidate = tmp_path/"base", tmp_path/"candidate"
    baseline.write_bytes(b"base")
    candidate.write_bytes(b"candidate")
    record = dict(baseline_sha256=sha(baseline), candidate_sha256=sha(candidate))
    record[bad_field] = "0"*64
    with pytest.raises(ValueError, match="SHA-256"):
        build_execution_witness_twin(baseline, candidate, record, {}, tmp_path)
    assert candidate.read_bytes() == b"candidate"


def executable(tmp_path, arch):
    """Link a compiled callee into the sectionless ELF fixture with a tiny Linux _start."""
    arm = arch == "arm32le"
    backend = architecture_backend(arch)
    order = backend.byte_order
    data = _elf(order, arm=arm, length=4096)
    # Pass (1,2,3,4,5,6) in registers and on the stack, then exit with the result.
    if arm:
        setup = [0xE24DD008, 0xE3A00001, 0xE3A01002, 0xE3A02003, 0xE3A03004,
                 0xE3A04005, 0xE58D4000, 0xE3A04006, 0xE58D4004]
        data[0x200:0x204] = encode_bl(DIRECT, TARGET)
        struct.pack_into("<2I", data, 0x204, 0xE3A07001, 0xEF000000)
    else:
        setup = [0x27BDFFE8, 0x24040001, 0x24050002, 0x24060003, 0x24070004,
                 0x24080005, 0xAFA80010, 0x24080006, 0xAFA80014]
        struct.pack_into(order+"3I", data, 0x208, 0x00402025, 0x24020FA1, 0x0000000C)
        struct.pack_into(order+"H", data, 44, 1)  # omit fixture's synthetic PT_DYNAMIC
    start = DIRECT - 4*len(setup)
    struct.pack_into(order+"I", data, 24, start)
    struct.pack_into(order+"9I", data, start-BASE, *setup)
    obj = backend.compile_repair("int repair_entry(int a) { return a + 36; }",
                                 tmp_path / "callee")
    callee = backend.validate_repair_object(obj)
    assert not callee["jumps"] and not callee["branches"] and callee["size"] <= 128
    data[TARGET-BASE:TARGET-BASE+callee["size"]] = bytes.fromhex(callee["code_hex"])
    target = tmp_path / "baseline"
    target.write_bytes(data)
    target.chmod(0o755)
    return target


@pytest.fixture(params=TARGETS)
def arch(request):
    require_target(request.param)
    return request.param


@pytest.fixture(params=[("wrapper", ALLOW, 37), ("wrapper", REJECT, 0), ("leaf", LEAF, 83)],
                ids=["allow", "reject", "leaf"])
def compiled(tmp_path, arch, request):
    mode, source, expected = request.param
    baseline = executable(tmp_path, arch)
    edit = dict(_edit(baseline.read_bytes(), DIRECT, mode=mode), source=source)
    production = build_candidate(baseline, [edit], tmp_path / "production")
    candidate, record = production["candidate"], production["record"]
    twin = build_execution_witness_twin(baseline, candidate, record, {DIRECT: source},
                                        candidate.parent)
    return baseline, candidate, record, twin, expected


def test_build_twin_keeps_production_bytes_and_artifacts(compiled):
    baseline, candidate, record, twin, expected = compiled
    assert sha(baseline) == twin["baseline_sha256"] == record["target_sha256"]
    assert sha(candidate) == twin["candidate_sha256"] == record["candidate_sha256"]
    assert sha(twin["twin_path"]) == twin["twin_sha256"] != sha(candidate)
    assert twin["twin_path"] == candidate.parent / "witness_twin"
    assert twin["twin_path"].stat().st_mode & 0o777 == 0o755
    token = twin["run_token"]
    assert re.fullmatch("[0-9a-f]{8}", token)
    spec, = twin["specs"]
    assert spec.hit_marker == f"/tmp/.v3_h_{token}_{DIRECT:08x}"
    assert spec.allow_marker == f"/tmp/.v3_a_{token}_{DIRECT:08x}"
    assert spec.mode == ("leaf" if expected == 83 else "wrapper")
    artifact, = record["artifacts"]
    assert sha(candidate.parent / artifact["object"]) == artifact["object_sha256"]
    assert sha(candidate.parent / artifact["source"]) == artifact["source_sha256"]


def test_check3_rejects_witness_object_even_with_matching_record(tmp_path, arch):
    baseline = executable(tmp_path, arch)
    edit = dict(_edit(baseline.read_bytes(), DIRECT), source=instrument(LEAF, "leaf"))
    with pytest.raises(RepairError, match="syscall|SVC"):
        build_candidate(baseline, [edit], tmp_path / "production")
    traced = build_candidate(baseline, [edit], tmp_path / "trace", allow_witness_trace=True)
    verdict = verify_final_elf_preservation(
        baseline_binary=baseline, candidate_binary=traced["candidate"],
        patch_record=traced["record"], expected_sites=[DIRECT])
    assert verdict.fail_tag == "FAIL_LOCAL_EQUIV"
    assert re.search("syscall|SVC", str(verdict.violations))


def test_qemu_execution_and_adjudication(arch, compiled):
    backend = architecture_backend(arch)
    qemu = shutil.which(backend.qemu_user) or shutil.which(f"{backend.qemu_user}-static")
    if not qemu:
        pytest.skip(f"requires QEMU user mode for {arch}")
    baseline, candidate, _, twin, expected = compiled
    spec, = twin["specs"]
    hit, allow = Path(spec.hit_marker), Path(spec.allow_marker)
    assert not hit.exists() and not allow.exists()
    try:
        for path, value in ((baseline, 37), (candidate, expected), (twin["twin_path"], expected)):
            assert not hit.exists() and not allow.exists()
            result = subprocess.run([qemu, str(path)], capture_output=True, timeout=10)
            assert result.returncode == value, result.stderr
        assert hit.is_file() and allow.is_file() == (expected != 0)
        observed = observation(*(str(path) for path in (hit, allow) if path.is_file()))
        report = adjudicate_execution_witness(
            candidate_sha256=sha(candidate), baseline_sha256=sha(baseline),
            twin_sha256=twin["twin_sha256"], specs=(spec,), per_case_markers={"run": observed})
        assert report.fail_tag == (None if expected else "FAIL_FUNCTIONAL")
        assert report.rejected_sites == (() if expected else (DIRECT,))
    finally:
        hit.unlink(missing_ok=True)
        allow.unlink(missing_ok=True)


def test_multisite_build_matches_edits_by_address(tmp_path):
    require_target("arm32le")
    baseline = tmp_path / "base"
    data = _elf("<", arm=True, length=4096)
    baseline.write_bytes(data)
    edits = [dict(_edit(data, spec.site_vaddr, mode=mode), source=source)
             for spec, mode, source in [(A, "wrapper", ALLOW), (B, "leaf", LEAF)]]
    built = build_candidate(baseline, edits, tmp_path / "prod")
    record = built["record"]
    record["edits"].reverse()
    record["baseline_sha256"] = record.pop("target_sha256")
    sources = {edit["site"]: edit["source"] for edit in edits}
    twin = build_execution_witness_twin(baseline, built["candidate"], record, sources,
                                        tmp_path / "trace", run_token="12345678")
    first, second = twin["specs"]
    assert first == A and second.hit_marker == B.hit_marker and second.mode == "leaf"
    assert sha(twin["twin_path"]) == twin["twin_sha256"]
    with pytest.raises(ValueError, match="C edit"):
        build_execution_witness_twin(baseline, built["candidate"], record,
                                     {DIRECT: ALLOW}, tmp_path / "trace")
    assert sha(twin["twin_path"]) == twin["twin_sha256"]


@pytest.mark.parametrize("order", [">", "<"])
@pytest.mark.parametrize("pic", [True, False])
def test_embedded_wrapper_preserves_relocation_model(tmp_path, order, pic):
    require_target("mips32be" if order == ">" else "mips32le")
    data = _elf(order, pic=pic, length=4096)
    baseline = tmp_path / "baseline"
    baseline.write_bytes(data)
    edit = dict(_edit(data, CANONICAL, 16, "wrapper"), source=ALLOW)
    built = build_candidate(baseline, [edit], tmp_path / "prod")
    twin = build_execution_witness_twin(baseline, built["candidate"], built["record"],
                                        {CANONICAL: ALLOW}, tmp_path / "trace")
    assert twin["specs"][0].site_vaddr == CANONICAL
    assert twin["twin_sha256"] != sha(built["candidate"])


def test_size_increase_is_bounded_and_opt_in(tmp_path, arch):
    def compile_padding(count):
        source = f'int repair_entry(void) {{ __asm__ volatile(".space {count}"); return 0; }}'
        return compile_repair_object(source, tmp_path, architecture=arch)

    padded = compile_padding(4096)
    with pytest.raises(RepairError, match="4096"):
        validate_repair_object(padded, architecture=arch)
    verdict = validate_repair_object(padded, architecture=arch, allow_witness_trace=True)
    assert 4096 < verdict["size"] <= 8192
    with pytest.raises(RepairError, match="8192"):
        validate_repair_object(compile_padding(8192), architecture=arch, allow_witness_trace=True)


@pytest.mark.parametrize("target", ["aarch64-linux-gnu", "x86_64-linux-gnu"])
def test_host_fallback_emits_self_contained_text(tmp_path, target):
    if not shutil.which(CLANG):
        pytest.skip("requires clang")
    obj = tmp_path / "host.o"
    subprocess.run([CLANG, f"--target={target}", "-ffreestanding", "-fPIC", "-c",
                    "-x", "c", "-", "-o", str(obj)], input=instrument(LEAF, "leaf"),
                   text=True, check=True)
    with obj.open("rb") as stream:
        elf = ELFFile(stream)
        assert elf.get_section_by_name(".text").data()
        assert not any(s.name.startswith((".rodata", ".rela.text")) for s in elf.iter_sections())
