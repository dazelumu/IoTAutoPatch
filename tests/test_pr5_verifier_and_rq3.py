"""PR-B controlled defects in real candidate ELFs and typed runtime evidence."""
from __future__ import annotations

import hashlib
import json
import shutil
import struct
import subprocess
from dataclasses import fields, replace

import pytest

from repair_tool.arch.registry import backend_for_target_bytes
from repair_tool.firmware.endpoint_coverage import evaluate_endpoint_coverage
from repair_tool.firmware.equivalence_cases import generate_equivalence_cases
from repair_tool.firmware.implant import build_candidate
from repair_tool.firmware.local_preservation import verify_final_elf_preservation
from repair_tool.firmware.managed_primitives import emit_managed_primitive
from repair_tool.firmware.protocol import HTTP_ASCII_GET_HEAD_PORT80
from repair_tool.firmware.runtime_observations import (
    HttpObservation, MarkerObservation, NvramEntry, NvramSnapshot, ServiceLivenessObservation,
)
from repair_tool.firmware.source_preservation import source_violations
from repair_tool.firmware.v3_verifier import (
    CLOSED_FAIL_TAGS, BinaryVerdict, CausalRedeployRecord, CheckResult, ExpectedTestInventory,
    NormalTrialRecord, SafetyTrialRecord, adjudicate_binary_verdict,
    evaluate_check1_safety_and_state, evaluate_check2_functional_equivalence,
)
from test_pr1_arch_implant_p0 import CANONICAL, DIRECT, SPLIT, _edit, _elf
from test_pr4_endpoint_coverage import A, B, call_elf, freeze

HTTP = HttpObservation("GET", "/input", 80, 200, 200, "", {}, "response", True, False, 1.0, "HTTP")
ALIVE = ServiceLivenessObservation(True, True, True, (), True)
CLEAN = NvramSnapshot(True, True, "ext4", "persistent_disk", False, {}, {})
MISSING = NvramSnapshot(False, False, "unknown", "unknown", False, {}, {})
DIRTY = {"setting": NvramEntry(4, "sha256", "a" * 64)}
ABSENT = MarkerObservation(True, True, False, {"/check": {"present": False, "size": None}})
PRESENT = MarkerObservation(True, True, True, {"/check": {"present": True, "size": 1}})
SAFETY = SafetyTrialRecord("trigger", A, HTTP, None, ALIVE, CLEAN, CLEAN, True)
NORMAL = NormalTrialRecord("normal", HTTP, HTTP, ALIVE)
INVENTORY = ExpectedTestInventory(("trigger",), ("normal",), "business", True)
CAUSAL = CausalRedeployRecord(True, True, True, True)
SOURCE = """int repair_entry(char *d, const char *s) {
    if (!d || !s) return 1;
    for (unsigned i = 0; i < 64; ++i) if (s[i] == 0) return 0;
    return 1;
}"""


def safety(trial=SAFETY, kind="buffer_overflow"):
    return evaluate_check1_safety_and_state(INVENTORY, [trial], vuln_class=kind)


def functional(trial=NORMAL):
    return evaluate_check2_functional_equivalence(INVENTORY, [trial])


def decide(local, **overrides):
    params = dict(baseline_sha256=local.baseline_sha256, candidate_sha256=local.candidate_sha256,
                  structural_ok=True, check1=safety(), check2=functional(), check3=local)
    return adjudicate_binary_verdict(**{**params, **overrides})


def build(root, sites=(A, B), *, source=SOURCE, mode="wrapper", compile_c=False):
    target = root / "original"
    target.write_bytes(call_elf())
    manifest = freeze(target, A, B)
    edits = [dict(site=s, expected_hex=manifest.evidence_by_site[s].expected_hex,
                  mode=mode, source=source) for s in sites]
    # An ARM-state repair_entry body for tests targeting the controller gate.
    code = None if compile_c else {s: "0000a0e31eff2fe1" for s in sites}
    built = build_candidate(target, edits, root / "out", code_hex_by_site=code)
    return manifest, dict(baseline_binary=target, candidate_binary=built["candidate"],
                          patch_record=built["record"], c_sources_by_site={s: source for s in sites})


def mutate(args, offset, *, sync=True, delta=1):
    """Refresh both digest and byte evidence to isolate independent instruction checks."""
    path = args["candidate_binary"]
    data = bytearray(path.read_bytes())
    data[offset] ^= delta
    path.write_bytes(data)
    if sync:
        record = args["patch_record"]
        record["candidate_sha256"] = hashlib.sha256(data).hexdigest()
        for placement, implant in zip(record["placements"], record["implants"]):
            start = placement["file_off"]
            implant["hex"] = data[start:start + implant["size"]].hex()


def tail_offset(record):
    implant = record["implants"][0]
    return record["placements"][0]["file_off"] + implant["entry_vaddr"] - implant["vaddr"]


@pytest.mark.parametrize(("defect", "expected"), [
    ("zero_padding", None),
    ("clamp", None),
    ("reject_normal", "FAIL_FUNCTIONAL"),
    ("keys", "FAIL_STATE_CORRUPTION"),
    ("override_keys", "FAIL_STATE_CORRUPTION"),
    ("abi", "FAIL_LOCAL_EQUIV"),
    ("sibling", "FAIL_COVERAGE"),
    ("control", None),
])
def test_rq3_discrimination(tmp_path, defect, expected):
    sites = (A,) if defect == "sibling" else (A, B)
    source, mode = SOURCE, "wrapper"
    if defect == "zero_padding":
        source, mode = r"""char *repair_entry(char *d, const char *s) {
            unsigned i=0;
            while(i<63 && s[i]) {d[i]=s[i]; ++i;}
            for (; i<64; i++) d[i]='\0';
            return d;
        }""", "leaf"
    if defect == "clamp":
        source, mode = """int repair_entry(int ret, int cap) {
            return ret >= cap ? cap - 1 : ret;
        }""", "leaf"
    manifest, args = build(tmp_path, sites, source=source, mode=mode, compile_c=ARM_CLANG)
    record = args["patch_record"]
    if defect == "abi":
        mutate(args, tail_offset(record) + 9 * 4)
    local = verify_final_elf_preservation(**args)
    trial = SAFETY
    if defect in ("keys", "override_keys"):
        trial = replace(trial, nvram_after=replace(CLEAN, **{defect: DIRTY}))
    normal = NORMAL
    if defect == "reject_normal":
        normal = replace(normal, patched_http=replace(HTTP, http_status=403))
    coverage = evaluate_endpoint_coverage(manifest, [i["site"] for i in record["implants"]],
                                          patch_record=record)
    result = decide(local, check1=safety(trial), check2=functional(normal), coverage_verdict=coverage)
    assert result.verdict == ("FAIL" if expected else "PASS"), result.reasons
    assert result.fail_tag == expected
    assert result.fail_tags == ((expected,) if expected else ())
    assert bool(result.reasons) == bool(expected)
    assert BinaryVerdict.from_dict(json.loads(json.dumps(result.to_dict()))) == result
    if defect == "abi":
        assert "push/pop" in str(result.reasons)
    if defect in ("zero_padding", "clamp"):
        assert ("zero-padding" if defect == "zero_padding" else "clamp") in str(local.safety_warnings)


ARM_CLANG = bool(shutil.which("clang") and "arm " in subprocess.run(
    ["clang", "-print-targets"], capture_output=True, text=True).stdout)


@pytest.mark.skipif(not ARM_CLANG, reason="requires ARM clang")
@pytest.mark.parametrize("name", ["bof_bounded_copy_leaf", "bof_strcpy_guard"])
def test_real_object_revalidation_and_mixed_placement(tmp_path, name, monkeypatch):
    primitive = emit_managed_primitive(name, {"n_obj": 64})
    manifest, args = build(tmp_path, source=primitive.source, mode=primitive.mode, compile_c=True)
    backend = backend_for_target_bytes(args["baseline_binary"].read_bytes())
    validate = backend.validate_repair_object
    modes = []

    def observe(path, **kwargs):
        modes.append(kwargs["mode"])
        return validate(path, **kwargs)

    monkeypatch.setattr(backend, "validate_repair_object", observe)
    result = verify_final_elf_preservation(**args, manifest=manifest,
                                           primitive_ids_by_site={A: name, B: name})
    assert result.passed, result.violations
    assert modes == [primitive.mode, primitive.mode]
    artifact = args["patch_record"]["artifacts"][1]
    (args["candidate_binary"].parent / artifact["object"]).write_bytes(b"bad object")
    assert not verify_final_elf_preservation(**args).passed


@pytest.mark.skipif(not ARM_CLANG, reason="requires ARM clang")
def test_arm_quote_literal_pool(tmp_path):
    """The ARMv5TE prefix literal looks like SVC only when decoded as code."""
    primitive = emit_managed_primitive("ci_tier2_posix_quote",
                                       {"prefix": "echo ", "buffer_capacity_bytes": 128})
    _, args = build(tmp_path, (A,), source=primitive.source, mode=primitive.mode, compile_c=True)
    record = args["patch_record"]
    start = record["placements"][0]["file_off"]
    body = args["candidate_binary"].read_bytes()[start:tail_offset(record)]
    assert struct.pack("<I", 0x6F686365) in body
    result = verify_final_elf_preservation(**args)
    assert result.passed, result.violations

    # Without the object there is no evidence that this word is data.
    (args["candidate_binary"].parent / record["artifacts"][0]["object"]).unlink()
    result = verify_final_elf_preservation(**args)
    assert result.fail_tag == "FAIL_LOCAL_EQUIV" and "SVC" in str(result.violations)


@pytest.mark.skipif(not ARM_CLANG, reason="requires ARM clang")
@pytest.mark.parametrize("mode", ["leaf", "wrapper"])
@pytest.mark.parametrize("instruction", ["svc", "bkpt"])
def test_arm_forbidden_instruction_after_literal_pool(tmp_path, mode, instruction):
    """Resume checking at the next $a even when object and implant agree."""
    from repair_tool.errors import RepairError

    source = rf'''int repair_entry(void) {{
        __asm__ volatile("b 1f\n.word 0\n1: {instruction} #0");
        return 0;
    }}'''
    target = tmp_path / "original"
    target.write_bytes(call_elf())
    manifest = freeze(target, A, B)
    edit = dict(site=A, expected_hex=manifest.evidence_by_site[A].expected_hex,
                mode=mode, source=source)
    if instruction == "svc":
        with pytest.raises(RepairError, match="forbidden SVC") as exc:
            build_candidate(target, [edit], tmp_path / "out")
        assert exc.value.status == "repair_invalid"
        built = build_candidate(target, [edit], tmp_path / "trace", allow_witness_trace=True)
    else:
        built = build_candidate(target, [edit], tmp_path / "out")

    result = verify_final_elf_preservation(
        baseline_binary=target, candidate_binary=built["candidate"],
        patch_record=built["record"], c_sources_by_site={A: source},
    )
    assert not result.passed
    assert result.fail_tag == "FAIL_LOCAL_EQUIV"
    assert f"forbidden {instruction.upper()}" in str(result.violations)


@pytest.mark.parametrize("with_artifact", [True, False])
def test_arm_raw_body_still_checked(tmp_path, with_artifact):
    """Raw payloads require instruction checks even with refreshed evidence."""
    _, args = build(tmp_path, (A,))
    record = args["patch_record"]
    start = record["placements"][0]["file_off"]
    mutate(args, start + 3, delta=0xE3 ^ 0xEF)
    if with_artifact:
        body = args["candidate_binary"].read_bytes()[start:tail_offset(record)]
        record["artifacts"][0]["code_sha256"] = hashlib.sha256(body).hexdigest()
    else:
        record.pop("artifacts")
    result = verify_final_elf_preservation(**args)
    assert result.fail_tag == "FAIL_LOCAL_EQUIV" and "SVC" in str(result.violations)


def test_local_array_initialization():
    """Only direct stores into the local scratch array are exempt."""
    source = """int repair_entry(char *d, unsigned n) {
        unsigned char scratch[32];
        for (unsigned i = 0; i < 32; ++i) scratch[i] = 0;
        return scratch[0];
    }"""
    assert source_violations(source) == ()


@pytest.mark.parametrize("body", [
    "unsigned i = 1; for (; i < 64; ++i) d[i] = 0;",
    "char *p = d; while (n--) *p++ = 0;",
    "char *p = d; while (n--) (*p++) = 0;",
    "char *p = d; while (n--) p[n] = 0;",
    "{ char d[64]; } while (n--) d[n] = 0;",
    "while (n--) { scratch[n] = 0; d[n] = 0; }",
    "{ char *scratch = d; while (n--) scratch[n] = 0; }",
    "while (n--) *scratch = 0;",
    "__builtin_strncpy(scratch, d, n);",
])
def test_output_padding_with_scratch_array(body):
    """Parameters, pointer aliases, and mixed loops still count as padding."""
    source = f"void repair_entry(char d[64], unsigned n) {{ char scratch[64]; {body} }}"
    assert "zero-padding" in str(source_violations(source))


@pytest.mark.parametrize("source", [
    "strncpy(d, s, n);", "while (i < n) dst[i++] = 0;", r"while(n--) *d++ = '\0';",
    "return count < n ? count : n - 1;", "for (; k < end; ++k) out[k] = (char)0;",
    "if (ret >= n) ret = n - 1;", "return (ret >= cap) ? (cap - 1) : ret;",
    "int amount = snprintf(d, n, fmt); if (amount >= (int)n) { amount = n-1; }",
])
def test_source_patterns_on_custom_code(tmp_path, source):
    _, args = build(tmp_path, (A,), source=source, mode="leaf")
    check = verify_final_elf_preservation(**args)
    assert check.passed and check.safety_warnings and not check.violations


def test_clean_terminator_and_unclamped_result(tmp_path):
    source = """// strncpy(dst, src, n)
        int repair_entry(char *d, char *s, int n) {
            int i=0; while (i<n-1 && s[i]) {d[i]=s[i]; ++i;} d[i]=0;
            int ret = snprintf(d, n, "strncpy(");
            if (ret >= n) return -1;
            return ret;
        }"""
    _, args = build(tmp_path, (A,), source=source, mode="leaf")
    assert verify_final_elf_preservation(**args).passed


@pytest.mark.parametrize("word", [0, 1, 2, 6, 7, 8, 9, 10, 11, 12, 13])
def test_arm_wrapper_corruption_resigned(tmp_path, word):
    _, args = build(tmp_path)
    mutate(args, tail_offset(args["patch_record"]) + word * 4)
    result = verify_final_elf_preservation(**args)
    assert result.fail_tag == "FAIL_LOCAL_EQUIV" and "ARM" in str(result.violations)


@pytest.mark.parametrize("order", [">", "<"])
@pytest.mark.parametrize("word", [0, 1, 13, 16, 24, 25, 26, 28, 30, 31])
def test_mips_wrapper_corruption_resigned(tmp_path, order, word):
    data = _elf(order)
    target = tmp_path / "input"
    target.write_bytes(data)
    code = struct.pack(order+"3I", 0x24020000, 0x03e00008, 0).hex()
    built = build_candidate(target, [_edit(data, DIRECT, 8, "wrapper")], tmp_path / "out",
                            code_hex_by_site={DIRECT: code})
    args = dict(baseline_binary=target, candidate_binary=built["candidate"], patch_record=built["record"])
    assert verify_final_elf_preservation(**args).passed
    offset = tail_offset(built["record"]) + word * 4 + (3 if order == ">" else 0)
    mutate(args, offset, delta=24 if word == 1 else 1)
    result = verify_final_elf_preservation(**args)
    assert result.fail_tag == "FAIL_LOCAL_EQUIV"
    if word == 1:
        assert "home slots" in str(result.violations)


@pytest.mark.parametrize("order", [">", "<"])
@pytest.mark.parametrize("pic", [True, False])
@pytest.mark.parametrize("site", [CANONICAL, SPLIT])
def test_mips_indirect_replay_and_exits(tmp_path, order, pic, site):
    data = _elf(order, pic=pic)
    path = tmp_path / "original"
    path.write_bytes(data)
    built = build_candidate(path, [_edit(data, site, 16, "wrapper")], tmp_path / "out",
                            code_hex_by_site={site: bytes(160).hex()})
    record, final = built["record"], built["candidate"]
    backend = backend_for_target_bytes(data)
    with backend.analyze_elf(path) as view:
        span = backend.register_patch_site(view, site)
        redirect = view.vaddr_to_offset(span["redirect_vaddr"])
    edit, implant = record["edits"][0], record["implants"][0]
    start, base = record["placements"][0]["file_off"], implant["vaddr"]
    replay = bytes.fromhex(span["replayed_gap_hex"] + span["replayed_delay_hex"])
    if pic:
        replay = struct.pack(order+"I", 0x27ff0008) + replay
    entry = base + 12
    pc = entry + len(replay) + 52
    call = (0x04110000 | (((base-pc-4)//4) & 65535)) if pic else 0x0c000000 | (base >> 2)
    got = struct.unpack_from(order+"I", bytes.fromhex(span["bytes_hex"]))[0] & 65535
    words = [
        0x27bdffc8, 0xafbf0018, 0xafbc001c, 0xafa20020, 0xafa30024,
        0xafa40028, 0xafa5002c, 0xafa60030, 0xafa70034, 0x8fa80048, 0x8fa9004c,
        0xafa80010, 0xafa90014, call, 0, 0x8fbf0018, 0x8fbc001c, 0x8fa40028,
        0x8fa5002c, 0x8fa60030, 0x8fa70034, 0x14400007, 0, 0x8fa20020,
        0x8fa30024, 0x8f990000 | got, 0x27bd0038, 0x03200008, 0, 0x24020000,
        0x00001825, 0x27bd0038, 0x03e00008, 0,
    ]
    code = struct.pack(order+"3I", 0x24020000, 0x03e00008, 0) + replay + struct.pack(order+"34I", *words)
    new_redirect = backend.encode_redirect(span, entry)
    image = bytearray(final.read_bytes())
    image[start:start+len(code)] = code
    image[redirect:redirect+len(new_redirect)] = new_redirect
    struct.pack_into(order+"II", image, 52+16, start+len(code), start+len(code))
    final.write_bytes(image)
    record.pop("candidate_sha256")
    record.pop("artifacts")
    edit.update(mode="wrapper", entry_vaddr=entry, redirect_hex=new_redirect.hex())
    implant.update(mode="wrapper", entry_vaddr=entry, size=len(code), hex=code.hex())
    args = dict(baseline_binary=path, candidate_binary=final, patch_record=record)
    result = verify_final_elf_preservation(**args)
    assert result.passed, result.violations
    mutate(args, start + 12 + len(replay) + 31*4)
    assert verify_final_elf_preservation(**args).fail_tag == "FAIL_LOCAL_EQUIV"


@pytest.mark.parametrize("arm", [True, False])
def test_actual_predicate_or_delay_slot(tmp_path, arm):
    data = _elf("<", arm=arm)
    path = tmp_path / "baseline"
    path.write_bytes(data)
    built = build_candidate(path, [_edit(data, DIRECT)], tmp_path / "out",
                            code_hex_by_site={DIRECT: "1eff2fe1" if arm else "0800e00300000000"})
    args = dict(baseline_binary=path, candidate_binary=built["candidate"], patch_record=built["record"])
    assert verify_final_elf_preservation(**args).passed
    mutate(args, 0x203 if arm else 0x204, delta=16 if arm else 1)
    assert not verify_final_elf_preservation(**args).passed


def test_bad_records_images_and_locality(tmp_path):
    _, args = build(tmp_path)
    record = args["patch_record"]
    for bad in [None, {}, {**record, "edits": []}, {**record, "implants": []},
                {**record, "edits": record["edits"] * 2}, {**record, "implants": record["implants"][:1]},
                {**record, "target_sha256": "0"*64}, {**record, "candidate_sha256": "0"*64}]:
        assert verify_final_elf_preservation(**{**args, "patch_record": bad}).fail_tag == "FAIL_LOCAL_EQUIV"
    assert not verify_final_elf_preservation(**args, expected_sites=[A]).passed
    for key in ("baseline_binary", "candidate_binary"):
        for content in (None, b"invalid", _elf()):
            path = tmp_path / f"bad-{key}-{len(content or b'')}"
            if content is not None:
                path.write_bytes(content)
            result = verify_final_elf_preservation(**{**args, key: path})
            assert result.fail_tag == "FAIL_LOCAL_EQUIV"
            assert decide(result).verdict == "FAIL"
    mutate(args, 0x2a0)
    assert "outside patch windows" in str(verify_final_elf_preservation(**args).violations)


@pytest.mark.parametrize("ids", [[], ["unexpected"], ["trigger", "trigger"], ["trigger", "extra"]])
def test_exact_trial_inventory(ids):
    trials = [replace(SAFETY, case_id=i) for i in ids]
    normals = [replace(NORMAL, case_id="normal" if i == "trigger" else i) for i in ids]
    assert evaluate_check1_safety_and_state(INVENTORY, trials, vuln_class="generic").fail_tag == "FAIL_INFRA"
    assert evaluate_check2_functional_equivalence(INVENTORY, normals).fail_tag == "FAIL_INFRA"


def test_strict_inventory_and_record_validation(tmp_path):
    for key in ("normal_case_ids", "safety_case_ids"):
        for ids in ([], ["a", "a"], [" "], "x"):
            with pytest.raises((TypeError, ValueError)):
                replace(INVENTORY, **{key: ids})
    for value in (" ", "derived:GENERATOR_CAPACITY", "inferred_n_obj boundary"):
        with pytest.raises(ValueError):
            replace(INVENTORY, normal_corpus_provenance=value)
    _, args = build(tmp_path)
    local = verify_final_elf_preservation(**args)
    binary = decide(local, causal_redeploy=CAUSAL)
    for obj in (INVENTORY, SAFETY, NORMAL, CAUSAL, safety(), functional(), local, binary):
        raw = obj.to_dict()
        assert type(obj).from_dict(json.loads(json.dumps(raw))) == obj
        for field in fields(obj):
            if type(getattr(obj, field.name)) is bool:
                for bad in ("false", 1, None):
                    with pytest.raises((ValueError, TypeError)):
                        type(obj).from_dict({**raw, field.name: bad})
        with pytest.raises((ValueError, TypeError)):
            type(obj).from_dict({**raw, "extra": True})
    raw = NORMAL.to_dict()
    raw["patched_http"]["transport_ok"] = "false"
    with pytest.raises(TypeError):
        NormalTrialRecord.from_dict(raw)
    raw = binary.to_dict()
    raw["checks"]["check3"]["details"]["per_site"][0]["passed"] = False
    assert binary.checks["check3"].details["per_site"][0]["passed"]
    with pytest.raises(TypeError):
        local.per_site[0]["passed"] = False
    with pytest.raises(TypeError):
        decide(local, structural_ok="false")
    with pytest.raises(ValueError):
        replace(binary, verdict="maybe")
    with pytest.raises(ValueError):
        CheckResult("extra", False, "FAIL_OTHER", ("failure",), {})


def test_marker_channel_and_generic_safety():
    for marker in (None, MarkerObservation(False, False, False, {}), replace(ABSENT, complete=False)):
        assert safety(replace(SAFETY, marker=marker), "command_injection").fail_tag == "FAIL_INFRA"
        if marker is not None:
            assert safety(replace(SAFETY, marker=marker), "custom").fail_tag == "FAIL_INFRA"
    for kind in ("command_injection", "custom"):
        assert safety(replace(SAFETY, marker=ABSENT), kind).passed
        assert safety(replace(SAFETY, marker=PRESENT), kind).fail_tag == "FAIL_SAFETY"
    assert safety(kind="other").passed
    tier2 = replace(SAFETY, marker=ABSENT, expected_tier2_literal_accepted=True,
                    http=replace(HTTP, http_status=500))
    assert safety(tier2, "command_injection").fail_tag == "FAIL_SAFETY"


def test_state_and_liveness():
    for receive in ("eof_empty", "timeout", "reset", "upstream_error"):
        assert safety(replace(SAFETY, http=replace(HTTP, receive=receive))).fail_tag == "FAIL_SAFETY"
    for probe in (replace(ALIVE, serial_crash_signals=("SIGBUS",)),
                  replace(ALIVE, service_alive_after=False),
                  ServiceLivenessObservation(False, False, None, (), False)):
        for kind in ("custom", "buffer_overflow", "command_injection"):
            assert safety(replace(SAFETY, marker=ABSENT, liveness=probe), kind).fail_tag == "FAIL_SAFETY"
        assert functional(replace(NORMAL, liveness=probe)).fail_tag == "FAIL_FUNCTIONAL"
    assert safety(replace(SAFETY, nvram_after=MISSING)).fail_tag == "FAIL_INFRA"
    assert functional(replace(NORMAL, nvram_before=CLEAN, nvram_after=MISSING)).fail_tag == "FAIL_INFRA"
    assert functional(replace(NORMAL, nvram_before=CLEAN)).fail_tag == "FAIL_INFRA"
    assert safety(replace(SAFETY, expect_rejected_cleanly=False,
                          nvram_after=replace(CLEAN, override_keys=DIRTY))).passed


def test_normal_sanity_and_body_boundaries():
    for bad in (replace(HTTP, http_status=500), replace(HTTP, timed_out=True),
                replace(HTTP, transport_ok=False), replace(HTTP, http_status=None)):
        assert functional(replace(NORMAL, baseline_http=bad, patched_http=bad)).fail_tag == "FAIL_INFRA"
        assert functional(replace(NORMAL, patched_http=bad)).fail_tag == "FAIL_FUNCTIONAL"
    assert functional(replace(NORMAL, expected_status_codes=(201,))).fail_tag == "FAIL_FUNCTIONAL"
    for status in (204, 301, 304):
        base = replace(HTTP, http_status=status)
        assert functional(replace(NORMAL, baseline_http=base, patched_http=replace(base, body_bytes=0))).passed
    for length, limit in ((10, 16), (200, 30)):
        base = replace(HTTP, body_bytes=length)
        for delta in (limit, limit+1):
            patched = replace(base, body_bytes=length+delta)
            assert functional(replace(NORMAL, baseline_http=base, patched_http=patched)).passed == (delta == limit)


def test_complete_failure_set_and_identity(tmp_path):
    _, args = build(tmp_path)
    local = verify_final_elf_preservation(**args)
    assert decide(local, candidate_sha256="0"*64).fail_tag == "FAIL_EVIDENCE"
    for field in fields(CAUSAL):
        assert decide(local, causal_redeploy=replace(CAUSAL, **{field.name: False})).verdict == "FAIL"
    result = decide(local, structural_ok=False, causal_redeploy=replace(CAUSAL, redeploy_checks_passed=False),
                    check1=safety(replace(SAFETY, http=replace(HTTP, timed_out=True),
                                          nvram_after=replace(CLEAN, keys=DIRTY))),
                    check2=functional(replace(NORMAL, expected_status_codes=(201,))))
    assert len(CLOSED_FAIL_TAGS) == 8
    assert result.fail_tags == ("FAIL_INFRA", "FAIL_GENERATION", "FAIL_SAFETY",
                                "FAIL_STATE_CORRUPTION", "FAIL_FUNCTIONAL")
    assert result.fail_tag == result.fail_tags[0]
    assert BinaryVerdict.from_dict(result.to_dict()) == result


@pytest.mark.parametrize("values", [None, ("a", "work-item", "x"*100)])
def test_decoupled_corpus(values):
    plan = {"protocol": HTTP_ASCII_GET_HEAD_PORT80, "outcome": "fatal_exit",
            "requests": [{"id": "poc", "method": "GET", "path": "/input?value="+"a"*200,
                          "expect": "fatal_exit"}]}
    first, second = [generate_equivalence_cases(
        plan, capacity=n, decouple_normal_from_capacity=True, independent_normal_values=values)
        for n in (16, 1024)]
    assert first["normal"] == second["normal"] and first["normal"]
    assert first["attack"] != second["attack"]
    assert first["normal_corpus_provenance"] == "independent_business_corpus"
    if values:
        assert [c["trigger_request"]["path"] for c in first["normal"]] == [
            f"/input?value={v}" for v in values]


def test_missing_or_inconsistent_evidence(tmp_path):
    _, args = build(tmp_path)
    record = args["patch_record"]
    args.pop("c_sources_by_site")
    assert verify_final_elf_preservation(**args).passed
    assert not verify_final_elf_preservation(**args, c_sources_by_site={A: SOURCE}).passed
    assert not verify_final_elf_preservation(**args, expected_sites=[A, A]).passed
    for field, value in (("size", 0), ("vaddr", 0), ("entry_vaddr", None), ("mode", "leaf")):
        original = record["implants"][0]
        record["implants"][0] = {**original, field: value}
        assert verify_final_elf_preservation(**args).fail_tag == "FAIL_LOCAL_EQUIV"
        record["implants"][0] = original
    mutate(args, record["placements"][0]["file_off"])
    assert "code digest" in str(verify_final_elf_preservation(**args).violations)


def test_multiple_trials_and_optional_state():
    inventory = replace(INVENTORY, safety_case_ids=("trigger", "boundary"),
                        normal_case_ids=("normal", "short"), require_persistent_nvram_check=False)
    boundary = replace(SAFETY, case_id="boundary", nvram_before=MISSING)
    assert evaluate_check1_safety_and_state(
        inventory, [boundary, SAFETY], vuln_class="buffer_overflow").passed
    assert evaluate_check1_safety_and_state(
        inventory, [SAFETY], vuln_class="buffer_overflow").fail_tag == "FAIL_INFRA"
    short = replace(NORMAL, case_id="short")
    assert evaluate_check2_functional_equivalence(inventory, [short, NORMAL]).passed
    assert evaluate_check2_functional_equivalence(inventory, [short]).fail_tag == "FAIL_INFRA"
    bad = replace(SAFETY, http=replace(HTTP, transport_ok=False))
    assert safety(bad).fail_tag == "FAIL_SAFETY"
    assert evaluate_check1_safety_and_state(
        None, [], vuln_class="buffer_overflow").fail_tag == "FAIL_INFRA"
    assert evaluate_check2_functional_equivalence(INVENTORY, None).fail_tag == "FAIL_INFRA"
