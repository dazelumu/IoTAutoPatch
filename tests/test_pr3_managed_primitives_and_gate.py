"""Controller contracts, native guard semantics and verified template bounds."""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import unittest
from dataclasses import FrozenInstanceError, replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock

import yaml

from repair_tool.config import DEFAULTS, load_config
from repair_tool.errors import RepairError
from repair_tool.firmware import propose, repair_templates
from repair_tool.firmware.deterministic_gate import (
    controller_params, evaluate_endpoint_eligibility, validate_and_admit_spec,
)
from repair_tool.firmware.implant import MAX_CODE_BYTES
from repair_tool.firmware.managed_primitives import (
    MANAGED_PRIMITIVE_IDS, compile_and_verify_primitive,
    compute_posix_single_quote_capacity, emit_managed_primitive,
)
from repair_tool.firmware.managed_proposer import propose_managed_repair
from repair_tool.firmware.v3_contracts import (
    EligibilityDecision, FrozenEndpointManifest, VerifiedSiteEvidence,
)

STRCPY = "bof_strcpy_guard"
STRCAT = "bof_strcat_guard"
MEMCPY = "bof_memcpy_guard"
SPRINTF = "bof_sprintf_str_guard"
SSCANF = "bof_sscanf_delim_guard"
COPY = "bof_bounded_copy_leaf"
ALLOW = "ci_tier1_allowlist"
QUOTE = "ci_tier2_posix_quote"
PARAMS = {
    STRCPY: dict(n_obj=5),
    STRCAT: dict(n_obj=5),
    MEMCPY: dict(n_obj=5),
    SPRINTF: dict(n_obj=5, fixed_literal_bytes=2),
    SSCANF: dict(n_obj=5, max_scan=8),
    COPY: dict(n_obj=5),
    ALLOW: dict(prefix="tool ", suffix=" end", grammar="host_target"),
    QUOTE: dict(prefix="tool ", suffix=" end", buffer_capacity_bytes=64),
}
CLANG = shutil.which("clang")


def emit(name, **overrides):
    return emit_managed_primitive(name, {**PARAMS[name], **overrides})


class PrimitiveParameters(unittest.TestCase):
    def test_catalog_and_integer_limits(self):
        self.assertEqual(set(PARAMS), MANAGED_PRIMITIVE_IDS)
        for name in PARAMS:
            key = "arg_idx" if name in (ALLOW, QUOTE) else "src_arg"
            for value in (-1, 4, True, 1.0, "1", None):
                with self.subTest(name=name, value=value), self.assertRaises(ValueError):
                    emit(name, **{key: value})
            if name in (ALLOW, QUOTE):
                continue
            for n in (1, 65536):
                override = {"fixed_literal_bytes": 0} if name == SPRINTF else {}
                self.assertEqual(emit(name, n_obj=n, **override).params["n_obj"], n)
            for n in (0, -1, 65537, False, 4.0, "5"):
                with self.subTest(name=name, n=n), self.assertRaises(ValueError):
                    emit(name, n_obj=n)

    def test_closed_schemas_and_argument_layout(self):
        invalid = [
            (STRCPY, dict(source="C")), (STRCPY, dict(dst_arg=1)),
            (STRCPY, dict(dst_arg=False)), (STRCAT, dict(src_arg=0)),
            (MEMCPY, dict(len_arg=1)), (MEMCPY, dict(dst_arg=2)),
            (COPY, dict(dst_arg=1)), (SPRINTF, dict(fixed_literal_bytes=True)),
            (SPRINTF, dict(fixed_literal_bytes=5)), (SPRINTF, dict(fixed_literal_bytes=6)),
            (SSCANF, dict(max_scan=0)), (SSCANF, dict(max_scan=65537)),
            (SSCANF, dict(skip_to_eq=0)), (SSCANF, dict(eq_byte=59)),
            (SSCANF, dict(delim_byte=0)), (SSCANF, dict(eq_byte=256)),
            (ALLOW, dict(grammar="unknown")), (ALLOW, dict(grammar="enum", enum_values=[])),
            (ALLOW, dict(allow_empty=1)), (ALLOW, dict(max_operand_len=513)),
            (QUOTE, dict(quoting_context="double_quoted")),
            (QUOTE, dict(quoting_context="single_quoted")),
            (QUOTE, dict(buffer_capacity_bytes=True)), (QUOTE, dict(buffer_capacity_bytes=11)),
            (QUOTE, dict(buffer_capacity_bytes=2**32)),
        ]
        for name, params in invalid:
            with self.subTest(name=name, params=params), self.assertRaises(ValueError):
                emit(name, **params)


@unittest.skipUnless(CLANG, "host clang unavailable")
class NativeSemantics(unittest.TestCase):
    def run_c(self, name, checks, **params):
        # Separate translation units keep the compiler from folding constant inputs.
        primitive = emit(name, **params)
        result = "unsigned char *" if primitive.mode == "leaf" else "int"
        harness = r"""
#include <assert.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
typedef unsigned long word;
""" + result + r""" repair_entry(word, word, word, word);
#define CALL(a,b,c,d) repair_entry((word)(a),(word)(b),(word)(c),(word)(d))
int main(void) {
""" + checks + "\nreturn 0;\n}\n"
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "entry.c").write_text(primitive.source, encoding="ascii")
            (root / "checks.c").write_text(harness, encoding="ascii")
            subprocess.run([CLANG, "-O1", "-std=gnu11", "-Wall", "-Werror",
                            "entry.c", "checks.c", "-o", "checks"], cwd=root, check=True)
            subprocess.run([str(root / "checks")], cwd=root, check=True, timeout=10)

    def test_strcpy(self):
        self.run_c(STRCPY, r"""
            char d[5];
            assert(CALL(d,NULL,0,0) == 1);
            assert(CALL(d,"",0,0) == 0);
            assert(CALL(d,"1234",0,0) == 0);
            assert(CALL(d,"12345",0,0) == 1);
            assert(CALL(d,"123456",0,0) == 1);
        """)
        self.run_c(STRCPY, r"""
            char d[5];
            assert(CALL("1234",0,d,0) == 0);
            assert(CALL("1234",0,NULL,0) == 1);
            assert(CALL(NULL,0,d,0) == 1);
        """, src_arg=0, dst_arg=2)

    def test_strcat(self):
        self.run_c(STRCAT, r"""
            char d[5] = "12", full[5] = "12345";
            assert(CALL(NULL,"",0,0) == 1);
            assert(CALL(d,NULL,0,0) == 1);
            assert(CALL(full,"",0,0) == 1);
            assert(CALL(d,"34",0,0) == 0);
            assert(CALL(d,"345",0,0) == 1);
            assert(!strcmp(d, "12"));
        """)

    def test_memcpy(self):
        self.run_c(MEMCPY, r"""
            char d[5], s[6] = "12345";
            assert(CALL(NULL,s,1,0) == 1);
            assert(CALL(d,NULL,1,0) == 1);
            assert(CALL(d,s,0,0) == 0);
            assert(CALL(d,s,5,0) == 0);
            assert(CALL(d,s,6,0) == 1);
            assert(CALL(d,s,(unsigned long)-1,0) == 1);
        """)

    def test_sprintf(self):
        self.run_c(SPRINTF, r"""
            char d[5];
            assert(CALL(d,"[%s]","12",0) == 0);
            assert(CALL(d,"[%s]","123",0) == 1);
            assert(CALL(d,"[%s]",NULL,0) == 1);
        """)

    def test_sscanf_guard_page_after_max_scan(self):
        self.run_c(SSCANF, r"""
            assert(CALL("a=1234;",0,0,0) == 0);
            assert(CALL("a=12345;",0,0,0) == 1);
            assert(CALL("a=1234",0,0,0) == 0);
            assert(CALL("no key",0,0,0) == 1);
            long page = sysconf(_SC_PAGESIZE);
            assert(page > 8);
            char *base = mmap(NULL, 2*page, PROT_READ|PROT_WRITE,
                              MAP_ANON|MAP_PRIVATE, -1, 0);
            assert(base != MAP_FAILED);
            assert(mprotect(base+page, page, PROT_NONE) == 0);
            char *s = base + page - 8;
            memcpy(s, "abcdefgh", 8);
            assert(CALL(s,0,0,0) == 1);
            s[7] = '=';
            assert(CALL(s,0,0,0) == 1);
            memcpy(s, "abc=1234", 8);
            assert(CALL(s,0,0,0) == 1);
            s[7] = ';';
            assert(CALL(s,0,0,0) == 0);
            assert(munmap(base, 2*page) == 0);
        """)
        self.run_c(SSCANF, r"""
            assert(CALL(0,0,0,"1234,extra") == 0);
            assert(CALL(0,0,0,"12345,") == 1);
        """, src_arg=3, delim_byte=44, skip_to_eq=False)

    def test_bounded_copy_has_no_tail_padding(self):
        self.run_c(COPY, r"""
            unsigned char d[8];
            memset(d, 0x5A, sizeof d);
            assert(CALL(d,"ab",0,0) == d);
            assert(!memcmp(d,"ab\0",3));
            for (int i=3; i<8; ++i) assert(d[i] == 0x5A);
            assert(CALL(d,"123456",0,0) == d);
            assert(!memcmp(d,"1234\0",5));
            for (int i=5; i<8; ++i) assert(d[i] == 0x5A);
        """)

    def test_allowlist(self):
        self.run_c(ALLOW, r"""
            assert(CALL("tool host-1.test end",0,0,0) == 0);
            assert(CALL("tool host; end",0,0,0) == 1);
            assert(CALL("tool -x end",0,0,0) == 1);
            assert(CALL("tool  end",0,0,0) == 1);
            assert(CALL("fool host end",0,0,0) == 1);
            assert(CALL("tool host fin",0,0,0) == 1);
        """)
        self.run_c(ALLOW, 'assert(CALL("tool  end",0,0,0) == 0);', allow_empty=True)
        for grammar, good, bad in (("ipv4", "192.0.2.1", "x.0.2.1"),
                                   ("port", "443", "44a"), ("enum", "off", "of")):
            with self.subTest(grammar=grammar):
                self.run_c(ALLOW, f"""
                    assert(CALL(0,0,"tool {good} end",0) == 0);
                    assert(CALL(0,0,"tool {bad} end",0) == 1);
                """, grammar=grammar, arg_idx=2,
                           enum_values=["on", "off"] if grammar == "enum" else None)

    def test_quote_exact_capacity_and_rejections_preserve_input(self):
        needed = compute_posix_single_quote_capacity(5, 4, 3, 1)
        self.assertEqual(needed, 18)
        self.run_c(QUOTE, r"""
            char simple[18] = "tool abc end", internal[18] = "tool a'b end";
            assert(CALL(simple,0,0,0) == 0);
            assert(!strcmp(simple,"tool 'abc' end"));
            assert(CALL(internal,0,0,0) == 0);
            assert(!strcmp(internal,"tool 'a'\\''b' end"));
            char bad[][18] = {"tool -x end", "fool abc end", "tool abc fin"};
            for (int i=0; i<3; ++i) {
                char before[18];
                memcpy(before,bad[i],18);
                assert(CALL(bad[i],0,0,0) == 1);
                assert(!memcmp(before,bad[i],18));
            }
        """, buffer_capacity_bytes=needed)
        self.run_c(QUOTE, r"""
            char s[18] = "tool a'b end";
            assert(CALL(s,0,0,0) == 1);
            assert(!strcmp(s,"tool a'b end"));
        """, buffer_capacity_bytes=needed - 1)


@unittest.skipUnless(CLANG, "clang unavailable")
class ObjectValidation(unittest.TestCase):
    def check_architecture(self, arch, target, machine, little):
        try:
            from elftools.elf.elffile import ELFFile
        except ModuleNotFoundError as exc:
            if exc.name != "elftools":
                raise
            self.skipTest("pyelftools unavailable")
        targets = subprocess.run([CLANG, "--print-targets"], capture_output=True,
                                 check=True, text=True).stdout
        if target not in {line.split()[0] for line in targets.splitlines() if line.strip()}:
            self.skipTest(f"clang lacks the {target} backend")
        for name in PARAMS:
            with self.subTest(primitive=name), TemporaryDirectory() as directory:
                report = compile_and_verify_primitive(
                    emit(name), architecture=arch, workdir=Path(directory))
                with open(report["object_path"], "rb") as stream:
                    elf = ELFFile(stream)
                    self.assertEqual((elf.elfclass, elf["e_machine"], elf.little_endian),
                                     (32, machine, little))
                    # Ignore ABI metadata such as ARM unwind tables and MIPS flags.
                    payload = [s.name for s in elf.iter_sections()
                               if s["sh_flags"] & 2 and s["sh_size"]
                               and s["sh_type"] in ("SHT_PROGBITS", "SHT_NOBITS")]
                    self.assertEqual(payload, [".text"])
                    code = elf.get_section_by_name(".text").data()
                    self.assertEqual(code.hex(), report["code_hex"])
                    self.assertEqual(len(code), report["size"])
                    self.assertGreater(len(code), 0)
                    self.assertLessEqual(len(code), 1900 if name == QUOTE else MAX_CODE_BYTES)

    def test_mips32be(self):
        self.check_architecture("mips32be", "mips", "EM_MIPS", False)

    def test_mips32le(self):
        self.check_architecture("mips32le", "mipsel", "EM_MIPS", True)

    def test_arm32le(self):
        self.check_architecture("arm32le", "arm", "EM_ARM", True)


SITE = 0x401000
SECOND = SITE + 8


def evidence(callee="strcpy", site=SITE, **changes):
    common = dict(evidence_id=f"ev-{site}", site_vaddr=site, expected_hex="00112233",
                  callee=callee, architecture="arm32le", provenance="controller",
                  rejection_path_safe=True, rejection_return_value=0)
    if callee in ("strcpy", "strcat", "memcpy", "sprintf", "sscanf"):
        common.update(vuln_class="buffer_overflow", verified_n_obj=256,
                      capacity_evidence_kind="subobject_bound", subobject_verified=True,
                      no_adjacent_field_aliasing=True, source_readable_verified=True)
    else:
        common.update(vuln_class="command_injection", fixed_template_verified=True,
                      template_prefix="tool ", template_suffix=" end", single_operand_slot=True,
                      final_representation_verified=True, deployed_utility="tool",
                      command_tier="tier1", operand_role_safe=True, allowed_grammar="host_target")
    return VerifiedSiteEvidence(**{**common, **changes})


def manifest(*records, required=None):
    return FrozenEndpointManifest(
        case_id="case", endpoint="/input", vuln_class=records[0].vuln_class,
        firmware_sha256="a" * 64, binary_sha256="b" * 64, architecture="arm32le",
        required_sites=required or [ev.site_vaddr for ev in records],
        evidence_by_site={ev.site_vaddr: ev for ev in records})


def proposal(snapshot):
    return dict(manifest_sha256=snapshot.manifest_sha256, sites=[
        dict(site_vaddr=site, evidence_id=f"ev-{site}", primitive_id=STRCPY,
             params={"n_obj": 256}) for site in snapshot.required_sites])


class ControllerEvidence(unittest.TestCase):
    def test_strict_scalar_types_and_ranges(self):
        ev = evidence()
        self.assertIs(ev.command_exec_callee_verified, False)
        self.assertEqual(ev.command_arg_idx, 0)
        for field in ("src_arg_idx", "dst_arg_idx", "len_arg_idx",
                      "delim_byte", "eq_byte", "skip_to_eq"):
            self.assertIsNone(getattr(ev, field))
        invalid = {
            "command_exec_callee_verified": [None, 0, 1, "true"],
            "skip_to_eq": [0, 1, "false"],
            "command_arg_idx": [None, False, -1, 4, "0", 1.0],
            **{k: [-1, 4, False, 1.0, "1"] for k in ("src_arg_idx", "dst_arg_idx", "len_arg_idx")},
            **{k: [0, 256, True, 44.0, "44"] for k in ("delim_byte", "eq_byte")},
        }
        for field, values in invalid.items():
            for value in values:
                with self.subTest(field=field, value=value), self.assertRaisesRegex(ValueError, field):
                    VerifiedSiteEvidence.from_dict({**ev.to_dict(), field: value})

    def test_detached_snapshots_and_exact_hash(self):
        members = ["on", "off"]
        ev = evidence("runner", command_exec_callee_verified=True, command_arg_idx=2,
                      allowed_grammar="enum", verified_enum_values=members)
        members.clear()
        self.assertEqual(ev.verified_enum_values, ("on", "off"))
        snapshot = manifest(ev)
        decision = evaluate_endpoint_eligibility(snapshot)
        data = snapshot.to_dict()
        self.assertEqual(FrozenEndpointManifest.from_dict(data), snapshot)
        digest = data.pop("manifest_sha256")
        canonical = json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
        self.assertEqual(hashlib.sha256(canonical).hexdigest(), digest)
        self.assertEqual(decision.manifest_sha256, digest)
        with self.assertRaisesRegex(ValueError, "manifest_sha256"):
            FrozenEndpointManifest.from_dict(data)
        data["manifest_sha256"] = digest
        record = data["evidence_by_site"][str(SITE)]
        record["command_arg_idx"] = 3
        with self.assertRaisesRegex(ValueError, "manifest_sha256"):
            FrozenEndpointManifest.from_dict(data)
        record["verified_enum_values"].clear()
        data["required_sites"].clear()
        self.assertEqual(snapshot.required_sites, (SITE,))
        self.assertEqual(snapshot.evidence_by_site[SITE], ev)
        self.assertEqual(ev.verified_enum_values, ("on", "off"))
        exported = decision.to_dict()
        self.assertEqual(EligibilityDecision.from_dict(exported), decision)
        exported["allowed_primitives_by_site"][str(SITE)].clear()
        self.assertEqual(decision.allowed_primitives_by_site[SITE], (ALLOW,))
        with self.assertRaises(FrozenInstanceError):
            ev.command_arg_idx = 0
        with self.assertRaises(TypeError):
            snapshot.evidence_by_site[SITE] = ev
        with self.assertRaises(TypeError):
            decision.allowed_primitives_by_site[SITE] = (QUOTE,)

    def test_verified_command_wrapper_and_argument_binding(self):
        for callee in ("system", "popen"):
            self.assertTrue(evaluate_endpoint_eligibility(manifest(evidence(callee))).eligible)
        unverified = evidence("runner", command_arg_idx=3)
        self.assertEqual(evaluate_endpoint_eligibility(manifest(unverified)).status, "UNSUPPORTED")
        verified = replace(unverified, command_exec_callee_verified=True)
        tier2 = replace(verified, command_tier="tier2", quoting_context="unquoted",
                        standalone_literal_operand=True, writable_buffer_capacity_bytes=512)
        for ev, name in ((verified, ALLOW), (tier2, QUOTE)):
            snapshot = manifest(ev)
            auth = evaluate_endpoint_eligibility(snapshot)
            self.assertEqual(auth.allowed_primitives_by_site, {SITE: (name,)})
            params = controller_params(ev, name)
            self.assertEqual(params["arg_idx"], 3)
            item = dict(site_vaddr=SITE, evidence_id=ev.evidence_id, primitive_id=name, params=params)
            result = validate_and_admit_spec({"sites": [item]}, manifest=snapshot, eligibility=auth)
            self.assertTrue(result.admitted)
            self.assertEqual(result.primitives_by_site[SITE].params["arg_idx"], 3)
            params["arg_idx"] = 0
            rejected = validate_and_admit_spec({"sites": [item]}, manifest=snapshot, eligibility=auth)
            self.assertEqual(rejected.fail_tag, "FAIL_EVIDENCE")
            self.assertEqual(result.primitives_by_site[SITE].params["arg_idx"], 3)

    def test_verified_buffer_layout_including_zero_and_false(self):
        move = evidence("memcpy", src_arg_idx=0, dst_arg_idx=3, len_arg_idx=1)
        scan = evidence("sscanf", SECOND, src_arg_idx=2, format_single_str_verified=True,
                        eq_byte=58, delim_byte=44, skip_to_eq=False)
        self.assertEqual(controller_params(move, MEMCPY),
                         dict(n_obj=256, src_arg=0, dst_arg=3, len_arg=1))
        self.assertEqual(controller_params(scan, SSCANF),
                         dict(n_obj=256, src_arg=2, eq_byte=58, delim_byte=44,
                              skip_to_eq=False, max_scan=4096))
        self.assertEqual(evaluate_endpoint_eligibility(manifest(move, scan)).allowed_primitives_by_site,
                         {SITE: (MEMCPY,), SECOND: (SSCANF,)})
        copy = evidence(bounded_truncation_contract_verified=True, dst_arg_idx=2, src_arg_idx=0)
        for name in (STRCPY, COPY):
            self.assertEqual(controller_params(copy, name), dict(n_obj=256, dst_arg=2, src_arg=0))
        self.assertEqual(evaluate_endpoint_eligibility(manifest(copy)).allowed_primitives_by_site,
                         {SITE: (STRCPY, COPY)})
        copy = replace(copy, rejection_path_safe=False)
        self.assertEqual(evaluate_endpoint_eligibility(manifest(copy)).allowed_primitives_by_site,
                         {SITE: (COPY,)})

    def test_one_incomplete_site_disables_entire_endpoint(self):
        good = evidence()
        for bad in (None, evidence(site=SECOND, subobject_verified=False),
                    evidence(site=SECOND, rejection_return_value=None),
                    evidence("memcpy", SECOND, src_arg_idx=2),
                    evidence("sprintf", SECOND, format_single_str_verified=True),
                    evidence("sscanf", SECOND, format_single_str_verified=True, eq_byte=59)):
            with self.subTest(bad=bad):
                records = (good, bad) if bad else (good,)
                snapshot = manifest(*records, required=[SITE, SECOND])
                decision = evaluate_endpoint_eligibility(snapshot)
                self.assertEqual(decision.status, "UNSUPPORTED")
                self.assertFalse(decision.allowed_primitives_by_site)
                self.assertTrue(decision.reasons)
                caller = Mock()
                result = propose_managed_repair(snapshot, model_caller=caller)
                caller.assert_not_called()
                self.assertEqual(result.status, "UNSUPPORTED")
                self.assertFalse(result.primitives_by_site)
        for missing in (dict(single_operand_slot=False), dict(allowed_grammar=None),
                        dict(operand_role_safe=False), dict(final_representation_verified=False),
                        dict(command_tier="tier2", standalone_literal_operand=True)):
            ev = evidence("runner", command_exec_callee_verified=True, **missing)
            self.assertEqual(evaluate_endpoint_eligibility(manifest(ev)).status, "UNSUPPORTED")


class ManagedAdmission(unittest.TestCase):
    def setUp(self):
        self.snapshot = manifest(evidence(), evidence(site=SECOND))
        self.auth = evaluate_endpoint_eligibility(self.snapshot)
        self.original = self.auth.to_dict()
        self.assertTrue(self.auth.eligible)

    def reject(self, data, tag="FAIL_EVIDENCE"):
        result = validate_and_admit_spec(data, manifest=self.snapshot, eligibility=self.auth)
        self.assertFalse(result.admitted)
        self.assertEqual(result.fail_tag, tag)
        self.assertFalse(result.primitives_by_site)
        self.assertEqual(self.auth.to_dict(), self.original)
        with self.assertRaises(ValueError):
            result.implant_edits(self.snapshot)

    def test_forbidden_fields_and_authorization_overrides(self):
        for key in ("source", "c_source", "raw_c", "asm", "assembly", "blacklist",
                    "deny_list", "metachar_blacklist", "SoUrCe"):
            with self.subTest(key=key):
                data = proposal(self.snapshot)
                data["sites"][1]["params"][key] = "int f(void) { return 0; }"
                self.reject(data)
        for key in ("eligibility", "allowed_primitives_by_site", "command_exec_callee_verified"):
            self.reject({**proposal(self.snapshot), key: True})
        with self.assertRaises(FrozenInstanceError):
            self.auth.eligible = False

    def test_coverage_and_evidence_must_be_exact(self):
        data = proposal(self.snapshot)
        first, second = data["sites"]
        self.reject({"sites": [first]}, "FAIL_COVERAGE")
        self.reject({"sites": [first, first, second]})
        self.reject({"sites": [first, second, {**second, "site_vaddr": SECOND + 4}]})
        self.reject({**data, "manifest_sha256": "0" * 64})
        for changes in (dict(evidence_id=first["evidence_id"]), dict(primitive_id=COPY),
                        dict(params={"n_obj": 255}), dict(params={"n_obj": 256, "src_arg": 2}),
                        dict(params={"n_obj": True}), dict(source="raw C")):
            with self.subTest(changes=changes):
                self.reject({"sites": [first, {**second, **changes}]})

    def test_admission_is_detached_and_bound_to_one_build(self):
        data = proposal(self.snapshot)
        data["sites"].reverse()
        result = validate_and_admit_spec(data, manifest=self.snapshot, eligibility=self.auth)
        self.assertTrue(result.admitted)
        data["sites"][0]["params"]["n_obj"] = 4
        self.assertEqual(result.primitives_by_site[SECOND].params["n_obj"], 256)
        with self.assertRaises(TypeError):
            result.primitives_by_site[SECOND].params["n_obj"] = 4
        edits = result.implant_edits(self.snapshot)
        self.assertEqual([e["site"] for e in edits], [SITE, SECOND])
        self.assertEqual(edits[0]["source"], emit(STRCPY, n_obj=256).source)
        other = replace(self.snapshot, binary_sha256="c" * 64, manifest_sha256="")
        with self.assertRaises(ValueError):
            result.implant_edits(other)
        stale = validate_and_admit_spec(proposal(other), manifest=other, eligibility=self.auth)
        self.assertEqual(stale.fail_tag, "FAIL_EVIDENCE")

    def test_bounded_retry_rebuilds_choices(self):
        def select(payload):
            if "feedback" not in payload:
                payload["sites"][0]["choices"][0]["params"]["n_obj"] = 999
            else:
                self.assertEqual(payload["feedback"]["fail_tag"], "FAIL_EVIDENCE")
                self.assertEqual(payload["sites"][0]["choices"][0]["params"]["n_obj"], 256)
            return {"sites": [dict(site_vaddr=s["site_vaddr"], evidence_id=s["evidence_id"],
                                   **s["choices"][0]) for s in payload["sites"]]}

        caller = Mock(side_effect=select)
        result = propose_managed_repair(self.snapshot, model_caller=caller, max_attempts=2)
        self.assertTrue(result.admitted)
        self.assertEqual(caller.call_count, 2)
        self.assertEqual(evaluate_endpoint_eligibility(self.snapshot).to_dict(), self.original)
        invalid = Mock(return_value={"sites": []})
        result = propose_managed_repair(self.snapshot, model_caller=invalid, max_attempts=3)
        self.assertEqual(invalid.call_count, 3)
        self.assertEqual(result.fail_tag, "FAIL_COVERAGE")
        for count in (0, True, 4):
            with self.assertRaises(ValueError):
                propose_managed_repair(self.snapshot, model_caller=invalid, max_attempts=count)
        self.assertEqual(invalid.call_count, 3)

    def test_legacy_proposal_rejects_raw_c_even_with_an_effect(self):
        edit = dict(site=SITE, source="int repair_entry(void) { return 0; }",
                    effect={"kind": "capacity_guard"})
        with self.assertRaisesRegex(RepairError, "without raw source") as caught:
            propose.validate_proposal({"edits": [edit]}, Mock(), managed_primitives_only=True)
        self.assertEqual(caught.exception.status, "model_output_invalid")


class ConfigurationAndTemplates(unittest.TestCase):
    def test_managed_only_is_a_strict_yaml_boolean(self):
        key = "firmware_managed_primitives_only"
        self.assertIs(DEFAULTS["repair"][key], False)
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "rootfs/sbin").mkdir(parents=True)
            (root / "rootfs/sbin/httpd").write_bytes(b"target")
            (root / "poc.py").touch()
            path = root / "case.yaml"
            for value in (False, True, 0, 1, "true", "false", None, [], {}):
                with self.subTest(value=value):
                    case = dict(firmware=dict(mode=True, rootfs="rootfs", target="sbin/httpd"),
                                model=dict(base_url="https://model.example.test/v1", name="test"),
                                poc=dict(path="poc.py"), repair={key: value})
                    path.write_text(yaml.safe_dump(case), encoding="utf-8")
                    if type(value) is bool:
                        self.assertIs(load_config(path)["repair"][key], value)
                    else:
                        with self.assertRaisesRegex(RepairError, f"{key} must be boolean"):
                            load_config(path)

    def compile_template(self, strategy, limit, amount, **options):
        capacity = [dict(id="cap", role="capacity")]
        claim = dict(object="dst", capacity_bytes=limit, safe_write_limit=limit,
                     source="stack-frame-boundary", evidence=capacity)
        action = dict(id="action", strategy=strategy, site=SITE, parameters={"argument": 0},
                      evidence=capacity, capacity_claim=claim)
        coverage = dict(status="full", scope="trigger-path", covered_paths=["input"],
                        uncovered_paths=[], evidence=[dict(id="path", role="coverage")])
        plan = dict(schema="repair-plan-v1", status="deployable", target_sha256="a" * 64,
                    strategy=strategy, actions=[action], fault_signature="bounded",
                    rationale="bound input", coverage_claim=coverage)
        report = dict(schema="property-probe-report-v1", site=SITE, capacity="known_safe",
                      taint="request_owned", dominance="dominating",
                      semantic_blast_radius="single_caller")
        if strategy == "bounded-copy-transform":
            options.update(source_index=1, destination_index=0, max_bytes=amount)
        else:
            options.update(argument_index=0, max_offset=amount)
        compiler = repair_templates.PLAN_STRATEGY_TEMPLATES[strategy]
        return compiler(plan, [report], expected_hex="00112233", evidence=["cap"],
                        capacity_evidence="cap", **options)

    def test_legacy_ceiling_and_explicit_verified_capacity(self):
        for strategy in ("input-boundary-normalizer", "capacity-aware-sink", "bounded-copy-transform"):
            key = "max_bytes" if strategy == "bounded-copy-transform" else "max_offset"
            with self.subTest(strategy=strategy):
                legacy = self.compile_template(strategy, 64, 64)
                self.assertEqual(legacy["edit"]["effect"][key], 64)
                with self.assertRaisesRegex(RepairError, rf"{key} must be 1\.\.64"):
                    self.compile_template(strategy, 65, 65)
                for bound in (250, 256, 512, 65536):
                    compiled = self.compile_template(strategy, bound, bound, max_verified_bound=bound)
                    self.assertEqual(compiled["edit"]["effect"][key], bound)
                    self.assertEqual(compiled["proof"]["capacity_claim"]["safe_write_limit"], bound)
                for invalid in (False, True, -1, 0, 256.0, "256", 65537):
                    with self.assertRaisesRegex(RepairError, "max_verified_bound must be"):
                        self.compile_template(strategy, 256, 256, max_verified_bound=invalid)
                with self.assertRaisesRegex(RepairError, "does not authorize max_verified_bound"):
                    self.compile_template(strategy, 255, 255, max_verified_bound=256)
                with self.assertRaisesRegex(RepairError, rf"{key} must be 1\.\.255"):
                    self.compile_template(strategy, 256, 256, max_verified_bound=255)
        with self.assertRaisesRegex(RepairError, "exactly safe_write_limit"):
            self.compile_template("bounded-copy-transform", 256, 255, max_verified_bound=256)
