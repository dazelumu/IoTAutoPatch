"""Regression tests for the shared endpoint denominator and native ELF binding."""
import hashlib
import json
import shutil
import struct
import subprocess
import unittest
from dataclasses import FrozenInstanceError, replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from repair_tool.arch.arm32_encoding import encode_bl
from repair_tool.errors import RepairError
from repair_tool.firmware import endpoint_coverage, implant
from repair_tool.firmware.deterministic_gate import (
    admit_single_site_baseline_spec, evaluate_endpoint_eligibility, validate_and_admit_spec,
)
from repair_tool.firmware.endpoint_coverage import (
    EndpointCoverageVerdict, MatchedPairPlan, bind_binary_site_evidence, build_matched_rq2_plan,
    evaluate_endpoint_coverage, freeze_endpoint_manifest,
)
from repair_tool.firmware.managed_proposer import propose_matched_rq2_pair
from repair_tool.firmware.v3_contracts import FrozenEndpointManifest

BASE = 0x400000
A, B, TARGET = BASE + 0x200, BASE + 0x220, BASE + 0x280
MULTI, SINGLE = "multi_site", "single_site_baseline"


def call_elf(arch="arm32le"):
    """Two named calls via an ARM symbol or a sectionless MIPS global GOT."""
    arm = arch == "arm32le"
    order = ">" if arch == "mips32be" else "<"
    data = bytearray(0x600)
    ident = b"\x7fELF\x01" + (b"\x02" if order == ">" else b"\x01") + b"\x01"
    struct.pack_into(order + "16sHHIIIIIHHHHHH", data, 0, ident, 2, 40 if arm else 8,
                     1, A, 52, 0x400 if arm else 0, 0x05000002 if arm else 0x1000,
                     52, 32, 1 if arm else 2, 40, 4 if arm else 0, 1 if arm else 0)
    struct.pack_into(order + "8I", data, 52, 1, 0, BASE, BASE, 0x300, 0x300, 5, 0x1000)
    data[0x1a0:0x1a8] = b"\0strcpy\0"
    if arm:
        data[0x200:0x204] = encode_bl(A, TARGET)
        data[0x220:0x224] = encode_bl(B, TARGET)
        data[0x280:0x284] = bytes.fromhex("1eff2fe1")
        names = b"\0.strtab\0.symtab\0.text\0"
        data[0x1a8:0x1a8 + len(names)] = names
        struct.pack_into("<IIIBBH", data, 0x170, 1, TARGET, 4, 0x12, 0, 3)
        struct.pack_into("<10I", data, 0x428, 9, 3, 0, 0, 0x1a0, 8 + len(names), 0, 0, 1, 0)
        struct.pack_into("<10I", data, 0x450, 17, 2, 0, 0, 0x160, 32, 1, 1, 4, 16)
        struct.pack_into("<10I", data, 0x478, 25, 1, 6, A, 0x200, 0x84, 0, 0, 4, 0)
    else:
        tags = [(3, BASE + 0x1c0), (6, BASE + 0x160), (5, BASE + 0x1a0), (10, 8),
                (11, 16), (0x7000000a, 2), (0x70000011, 2), (0x70000013, 1), (0, 0)]
        size = len(tags) * 8
        struct.pack_into(order + "8I", data, 84, 2, 0x100, BASE + 0x100, BASE + 0x100,
                         size, size, 4, 4)
        for i, tag in enumerate(tags):
            struct.pack_into(order + "2I", data, 0x100 + i * 8, *tag)
        struct.pack_into(order + "IIIBBH", data, 0x170, 1, 0, 0, 0x12, 0, 0)
        for offset in (0x200, 0x220):
            struct.pack_into(order + "4I", data, offset, 0x8f998018, 0, 0x0320f809, 0x24840001)
    return data


def spec(site):
    return dict(site_vaddr=site, callee="strcpy", verified_n_obj=64,
                capacity_evidence_kind="subobject_bound", subobject_verified=True,
                no_adjacent_field_aliasing=True, source_readable_verified=True,
                rejection_path_safe=True, rejection_return_value=0)


def freeze(path, *sites):
    return freeze_endpoint_manifest(
        case_id="case", endpoint="/input", vuln_class="buffer_overflow",
        firmware_sha256="a" * 64, target_binary=path, site_specs=[spec(s) for s in sites])


def select(payload):
    return {"sites": [dict(site_vaddr=s["site_vaddr"], evidence_id=s["evidence_id"],
                           **s["choices"][0]) for s in payload["sites"]]}


class EndpointCoverage(unittest.TestCase):
    def setUp(self):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.target = self.root / "input"
        self.target.write_bytes(call_elf())
        self.manifest = freeze(self.target, A, B)

    def test_elf_binding_and_digest(self):
        for arch in ("mips32be", "mips32le", "arm32le"):
            with self.subTest(arch=arch):
                data = call_elf(arch)
                self.target.write_bytes(data)
                specs = [dict(spec(s), vuln_class="buffer_overflow") for s in (A, B)]
                digest, architecture, evidence = bind_binary_site_evidence(self.target, specs)
                self.assertEqual(digest, hashlib.sha256(data).hexdigest())
                self.assertEqual(architecture, arch)
                snapshot = freeze(self.target, A, B)
                self.assertEqual(snapshot.binary_sha256, digest)
                self.assertEqual(snapshot.evidence_by_site, evidence)
                self.assertEqual(snapshot.required_sites, (A, B))
                for site in (A, B):
                    ev = evidence[site]
                    size = 4 if arch == "arm32le" else 16
                    self.assertEqual(ev.expected_hex, data[site-BASE:site-BASE+size].hex())
                    self.assertEqual(ev.callee, "strcpy")
                    self.assertEqual(ev.architecture, arch)
                    self.assertIn(digest, ev.provenance)
                    self.assertIn(hex(site), ev.provenance)
                    self.assertIn("direct_bl" if size == 4 else "canonical_16_byte", ev.provenance)
                self.assertTrue(build_matched_rq2_plan(snapshot, primary_site=B).eligibility.eligible)
                data[-1] ^= 1
                self.target.write_bytes(data)
                other = freeze(self.target, A, B)
                self.assertNotEqual(snapshot.manifest_sha256, other.manifest_sha256)
                self.assertNotEqual(evidence[A].provenance, other.evidence_by_site[A].provenance)

    def test_reject_bad_sibling_and_stale_observations(self):
        first = dict(spec(A), vuln_class="buffer_overflow")
        second = dict(spec(B), vuln_class="buffer_overflow")
        for change in (dict(callee="memcpy"), dict(expected_hex="00000000"), dict(site_vaddr=A),
                       dict(site_vaddr=TARGET), dict(architecture="mips32le"), dict(source="C")):
            with self.subTest(change=change), self.assertRaises(ValueError):
                bind_binary_site_evidence(self.target, [first, {**second, **change}])
        with patch("repair_tool.arch.arm32.Arm32ElfAnalysis.indirect_call_at",
                   return_value=dict(redirectable=False, callee="strcpy")):
            with self.assertRaisesRegex(ValueError, "redirectable"):
                freeze(self.target, A)

    def test_p0_11_generation_only(self):
        with patch.object(endpoint_coverage, "evaluate_endpoint_eligibility",
                          wraps=evaluate_endpoint_eligibility) as authorize:
            plan = build_matched_rq2_plan(self.manifest, primary_site=A)
            caller = Mock(side_effect=select)
            pair = propose_matched_rq2_pair(plan, model_caller=caller)
            authorize.assert_called_once_with(self.manifest)
        self.assertIs(plan.manifest, self.manifest)
        self.assertEqual(caller.call_count, 2)
        self.assertEqual(caller.call_args_list[0].args[0]["sites"][:1],
                         caller.call_args_list[1].args[0]["sites"])
        for policy, sites in ((MULTI, [A, B]), (SINGLE, [A])):
            arm = pair[policy]
            decision = arm["decision"]
            self.assertTrue(decision.admitted)
            self.assertEqual(decision.generation_policy, policy)
            self.assertEqual(decision.covers_full_manifest, policy == MULTI)
            self.assertEqual(decision.manifest_sha256, self.manifest.manifest_sha256)
            self.assertEqual([edit["site"] for edit in arm["edits"]], sites)
            self.assertEqual(decision.implant_edits(self.manifest), arm["edits"])
            self.assertEqual(arm["coverage"], evaluate_endpoint_coverage(self.manifest, sites))
            self.assertEqual(arm["coverage"].required_sites, (A, B))
        self.assertTrue(pair[MULTI]["coverage"].passed)
        baseline = pair[SINGLE]["coverage"]
        self.assertFalse(baseline.passed)
        self.assertEqual(baseline.fail_tag, "FAIL_COVERAGE")
        self.assertEqual(baseline.missing_sites, (B,))

    def test_native_candidate_records(self):
        clang = shutil.which("clang")
        if not clang or "arm" not in {s.split()[0] for s in subprocess.check_output(
                [clang, "--print-targets"], text=True).splitlines() if s.strip()}:
            self.skipTest("clang with ARM target unavailable")
        plan = build_matched_rq2_plan(self.manifest, primary_site=B)
        pair = propose_matched_rq2_pair(plan, model_caller=select)
        for policy, arm in pair.items():
            built = implant.build_candidate(self.target, arm["edits"], self.root / policy)
            candidate = built["candidate"].read_bytes()
            original = self.target.read_bytes()
            modified = [s for s in (A, B) if candidate[s-BASE:s-BASE+4] != original[s-BASE:s-BASE+4]]
            self.assertEqual(modified, [A, B] if policy == MULTI else [B])
            verdict = evaluate_endpoint_coverage(plan.manifest, modified, patch_record=built["record"])
            self.assertEqual(verdict, arm["coverage"])

    def test_single_required_site(self):
        plan = build_matched_rq2_plan(freeze(self.target, B), primary_site=B)
        pair = propose_matched_rq2_pair(plan, model_caller=select)
        for policy in (MULTI, SINGLE):
            arm = pair[policy]
            self.assertTrue(arm["decision"].covers_full_manifest)
            self.assertTrue(arm["coverage"].passed)
            self.assertEqual(arm["coverage"].implanted_sites, (B,))
            self.assertIsNone(arm["coverage"].fail_tag)

    def test_explicit_primary_only(self):
        for primary in (TARGET, None, True, float(A)):
            with self.subTest(primary=primary), self.assertRaisesRegex(ValueError, "primary_site"):
                build_matched_rq2_plan(self.manifest, primary_site=primary)
        plan = build_matched_rq2_plan(self.manifest, primary_site=B)
        baseline = propose_matched_rq2_pair(plan, model_caller=select)[SINGLE]
        self.assertEqual(baseline["coverage"].missing_sites, (A,))

    def test_missing_sibling_evidence_disables_both(self):
        snapshot = replace(self.manifest, evidence_by_site={A: self.manifest.evidence_by_site[A]},
                           manifest_sha256="")
        plan = build_matched_rq2_plan(snapshot, primary_site=A)
        self.assertFalse(plan.eligibility.eligible)
        caller = Mock()
        results = propose_matched_rq2_pair(plan, model_caller=caller)
        caller.assert_not_called()
        for policy in (MULTI, SINGLE):
            arm = results[policy]
            self.assertEqual(arm["decision"].status, "UNSUPPORTED")
            self.assertEqual(arm["decision"].reasons, plan.eligibility.reasons)
            self.assertEqual(arm["edits"], [])
            self.assertEqual(arm["coverage"].missing_sites, (A, B))

    def test_baseline_cannot_supply_evidence_or_change_scope(self):
        plan = build_matched_rq2_plan(self.manifest, primary_site=B)
        caller = Mock(side_effect=select)
        propose_matched_rq2_pair(plan, model_caller=caller)
        first, primary = select(caller.call_args_list[0].args[0])["sites"]
        only = {"sites": [primary]}
        self.assertTrue(admit_single_site_baseline_spec(only, plan=plan).admitted)
        full = validate_and_admit_spec(only, manifest=plan.manifest, eligibility=plan.eligibility)
        self.assertEqual(full.fail_tag, "FAIL_COVERAGE")
        for bad in ({"sites": [first]}, {"sites": [first, primary]}, {"sites": [primary, primary]},
                    {**only, "generation_policy": SINGLE}, {**only, "manifest_sha256": "a" * 64},
                    {"sites": [{**primary, "evidence_id": first["evidence_id"]}]},
                    {"sites": [{**primary, "params": {"n_obj": 63}}]},
                    {"sites": [{**primary, "params": {**primary["params"], "SoUrCe": "C"}}]}):
            with self.subTest(proposal=bad):
                rejected = admit_single_site_baseline_spec(bad, plan=plan)
                self.assertFalse(rejected.admitted)
                self.assertFalse(rejected.primitives_by_site)
                with self.assertRaises(ValueError):
                    rejected.implant_edits(plan.manifest)

    def test_identical_retry_limits_and_deadline(self):
        plan = build_matched_rq2_plan(self.manifest, primary_site=B)
        client = Mock(cfg={"repair": dict(firmware_repair_max_output_tokens=512,
                                          firmware_repair_reasoning_effort="low")})
        client.ask.return_value = {"sites": []}
        pair = propose_matched_rq2_pair(plan, client=client, directory=self.root,
                                        max_attempts=3, deadline=123.5)
        self.assertEqual(client.ask.call_count, 6)
        self.assertEqual(json.loads((self.root / "plan.json").read_text()), plan.to_dict())
        for i, call in enumerate(client.ask.call_args_list):
            policy = MULTI if i < 3 else SINGLE
            self.assertEqual(call.kwargs["deadline"], 123.5)
            self.assertEqual(call.args[2], self.root / policy / "model" / str(i % 3 + 1))
            self.assertEqual("feedback" in call.args[1], i % 3 != 0)
            self.assertFalse(pair[policy]["decision"].admitted)
            self.assertEqual(pair[policy]["coverage"].missing_sites, (A, B))
            path = self.root / policy / "proposed_coverage.json"
            self.assertEqual(json.loads(path.read_text()), pair[policy]["coverage"].to_dict())
        caller = Mock()
        with self.assertRaises(RepairError):
            propose_matched_rq2_pair(plan, model_caller=caller, deadline=0)
        caller.assert_not_called()

    def test_exhausted_full_arm_cannot_change_baseline_scope(self):
        plan = build_matched_rq2_plan(self.manifest, primary_site=B)

        def select_primary_only(payload):
            chosen = select(payload)
            chosen["sites"] = chosen["sites"][-1:]
            return chosen

        caller = Mock(side_effect=select_primary_only)
        pair = propose_matched_rq2_pair(plan, model_caller=caller, max_attempts=2)
        self.assertEqual(caller.call_count, 3)
        self.assertFalse(pair[MULTI]["decision"].admitted)
        self.assertEqual(pair[MULTI]["edits"], [])
        self.assertTrue(pair[SINGLE]["decision"].admitted)
        self.assertEqual(pair[SINGLE]["coverage"].missing_sites, (A,))
        self.assertNotIn("feedback", caller.call_args.args[0])
        with self.assertRaises(ValueError):
            replace(pair[SINGLE]["decision"], generation_policy=MULTI).implant_edits(plan.manifest)

    def test_coverage_checks_records_independently(self):
        m = self.manifest
        edits = [dict(site=s, expected_hex=m.evidence_by_site[s].expected_hex) for s in (A, B)]
        record = dict(target_sha256=m.binary_sha256, edits=edits)
        self.assertTrue(evaluate_endpoint_coverage(m, iter([B, A]), patch_record=record).passed)
        self.assertTrue(evaluate_endpoint_coverage(
            m, (A, B), patch_record=dict(binary_sha256=m.binary_sha256, edits=edits)).passed)
        for bad in ({}, {"edits": edits}, {**record, "binary_sha256": "f" * 64},
                    {**record, "target_sha256": "0" * 64}, {**record, "manifest_sha256": "0" * 64},
                    {**record, "edits": edits[:1]}, {**record, "edits": edits + edits[:1]},
                    {**record, "edits": [edits[0], {**edits[1], "expected_hex": "00000000"}]},
                    {**record, "edits": [edits[0], {**edits[1], "site": TARGET}]},
                    {**record, "edits": [None]}, {**record, "edits": None}):
            with self.subTest(record=bad):
                verdict = evaluate_endpoint_coverage(m, [A, B], patch_record=bad)
                self.assertFalse(verdict.passed)
                self.assertEqual(verdict.fail_tag, "FAIL_COVERAGE")
                self.assertTrue(verdict.reasons)
        diff = evaluate_endpoint_coverage(m, [A, TARGET])
        self.assertEqual(diff.missing_sites, (B,))
        self.assertEqual(diff.unauthorized_sites, (TARGET,))
        for sites in ([A, B, TARGET], [A, B, B], [A, float(B)], [True, A, B]):
            self.assertEqual(evaluate_endpoint_coverage(m, sites).fail_tag, "FAIL_COVERAGE")

    def test_strict_detached_plan_and_verdict(self):
        plan = build_matched_rq2_plan(self.manifest, primary_site=B)
        verdict = evaluate_endpoint_coverage(self.manifest, [B])
        for obj in (plan, verdict):
            raw = json.loads(json.dumps(obj.to_dict()))
            self.assertEqual(type(obj).from_dict(raw), obj)
            with self.assertRaises(ValueError):
                type(obj).from_dict({**raw, "extra": 1})
        raw = plan.to_dict()
        raw["eligibility"]["allowed_primitives_by_site"][str(B)] = ["bof_memcpy_guard"]
        with self.assertRaisesRegex(ValueError, "eligibility"):
            MatchedPairPlan.from_dict(raw)
        raw["manifest"]["evidence_by_site"][str(A)]["verified_n_obj"] = 1
        with self.assertRaisesRegex(ValueError, "manifest_sha256"):
            FrozenEndpointManifest.from_dict(raw["manifest"])
        self.assertEqual(self.manifest.evidence_by_site[A].verified_n_obj, 64)
        self.assertEqual(plan.eligibility.allowed_primitives_by_site[B], ("bof_strcpy_guard",))
        with self.assertRaises(FrozenInstanceError):
            plan.primary_site = A
        with self.assertRaises(ValueError):
            replace(plan, arm_policies=(SINGLE,))
        with self.assertRaises(FrozenInstanceError):
            verdict.passed = True
        raw = verdict.to_dict()
        raw["missing_sites"].clear()
        self.assertEqual(verdict.missing_sites, (A,))
        with self.assertRaises(ValueError):
            EndpointCoverageVerdict.from_dict(raw)
        for changes in (dict(passed=0), dict(fail_tag=None), dict(manifest_sha256="bad"),
                        dict(implanted_sites=[float(B)]), dict(reasons=[])):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                replace(verdict, **changes)
