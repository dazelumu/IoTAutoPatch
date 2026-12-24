"""ELF32 rewriting regressions that run without a cross toolchain or emulator."""
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from repair_tool.arch.arm32 import ARM32LE_BACKEND, Arm32ElfAnalysis
from repair_tool.arch.arm32_encoding import decode_branch_target, encode_bl
from repair_tool.arch.arm32_implant import relocate_implant
from repair_tool.arch.mips32 import ElfAnalysis
from repair_tool.arch.mips32_encoding import build_patch_trampoline, encode_call_redirect
from repair_tool.arch.mips32_implant import wrapper_source
from repair_tool.errors import RepairError
from repair_tool.firmware import implant

BASE = 0x400000
DIRECT, CANONICAL, SPLIT, SHORT = (BASE + off for off in (0x200, 0x220, 0x240, 0x260))
TARGET = BASE + 0x280
SOURCE = "int repair_entry(void) { return 0; }"


def _elf(order=">", *, arm=False, pic=False, length=0x500, extra=()):
    """Build a sectionless ELF32 with a small executable mapping and spare bytes."""
    data = bytearray(length)
    ident = b"\x7fELF\x01" + (b"\x02" if order == ">" else b"\x01") + b"\x01"
    headers = [(1, 0, BASE, BASE, 0x300, 0x300, 5, 0x1000)]
    if arm:
        for offset, cond in [(0x200, 1), (0x220, 0), (0x240, 14)]:
            data[offset:offset+4] = encode_bl(BASE + offset, TARGET, cond=cond)
    else:
        tags = [(3, BASE + 0x1C0), (6, BASE + 0x160), (5, BASE + 0x1A0),
                (10, 12), (11, 16), (0x7000000A, 2), (0x70000011, 4),
                (0x70000013, 2), (0, 0)]
        size = len(tags) * 8
        headers.append((2, 0x100, BASE + 0x100, BASE + 0x100, size, size, 4, 4))
        for i, pair in enumerate(tags):
            struct.pack_into(order + "II", data, 0x100 + i * 8, *pair)
        data[0x1A0:0x1AC] = b"\0alpha\0beta\0"
        for i, name in [(2, 1), (3, 7)]:
            struct.pack_into(order + "IIIBBH", data, 0x160 + i * 16,
                             name, 0, 0, 0x12, 0, 0)
        # Primary GOT slots 2 and 3 are unresolved. $gp = GOT + 0x7ff0.
        struct.pack_into(order + "2I", data, 0x200, 0x0C000000 | (TARGET >> 2), 0)
        struct.pack_into(order + "4I", data, 0x220, 0x8F998018, 0, 0x0320F809, 0x24840001)
        struct.pack_into(order + "5I", data, 0x240, 0x8F99801C, 0x24C60002,
                         0x24E70003, 0x0320F809, 0x24A50004)
        struct.pack_into(order + "3I", data, 0x260, 0x8F998018, 0x0320F809, 0x24840005)
        struct.pack_into(order + "2I", data, 0x280, 0x03E00008, 0)
    headers.extend(extra)
    struct.pack_into(order + "16sHHIIIIIHHHHHH", data, 0, ident, 3 if pic else 2,
                     40 if arm else 8, 1, DIRECT, 52, 0, 0x05000002 if arm else 0x1000,
                     52, 32, len(headers), 40, 0, 0)
    for i, header in enumerate(headers):
        struct.pack_into(order + "8I", data, 52 + i * 32, *header)
    return data


def _edit(data, address, size=4, mode="leaf"):
    offset = address - BASE
    return {"site": address, "expected_hex": data[offset:offset+size].hex(),
            "mode": mode, "source": SOURCE}


class TestArchImplant(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.target = self.root / "input"

    def test_sectionless_global_got(self):
        for order in (">", "<"):
            self.target.write_bytes(_elf(order))
            with self.subTest(order=order), ElfAnalysis(self.target, byte_order=order) as view:
                self.assertEqual(view.elf.header["e_shnum"], 0)
                self.assertEqual(view._relocation_got_map(),
                                 {BASE + 0x1C8: "alpha", BASE + 0x1CC: "beta"})
                self.assertEqual(view.indirect_call_at(CANONICAL)["callee"], "alpha")
                self.assertEqual(view.indirect_call_at(SPLIT)["callee"], "beta")

    def test_malformed_dynamic_ranges_and_counts(self):
        # Includes starts in the LOAD whose last byte lies in unmapped file padding.
        for order in (">", "<"):
            for tag, value in [(0, BASE + 0x2F4), (1, BASE + 0x2D0), (2, BASE + 0x2F8),
                               (1, BASE + 0x900), (3, 0), (4, 8), (5, 0xFFFFFFFF),
                               (6, 0xFFFFFFFF), (7, 5)]:
                with self.subTest(order=order, tag=tag, value=value):
                    data = _elf(order)
                    struct.pack_into(order + "I", data, 0x104 + tag * 8, value)
                    self.target.write_bytes(data)
                    with ElfAnalysis(self.target, byte_order=order) as view:
                        self.assertEqual(view._relocation_got_map(), {})
                        self.assertFalse(view.indirect_calls(""))
        for offset, value in [(0x140, 1), (84 + 16, 0x10000), (84 + 16, 71)]:
            data = _elf()
            struct.pack_into(">I", data, offset, value)
            self.target.write_bytes(data)
            with ElfAnalysis(self.target) as view:
                self.assertEqual(view._relocation_got_map(), {})
                self.assertFalse(view.indirect_calls(""))
        data = _elf()
        struct.pack_into(">I", data, 0x180, 12)  # st_name past DT_STRSZ
        data[0x1AB] = 65  # second name lacks a terminator within DT_STRSZ
        self.target.write_bytes(data)
        with ElfAnalysis(self.target) as view:
            self.assertEqual(view._relocation_got_map(), {})

    def _build_wrappers(self, data, sites, order):
        # Stub only the compiler/object boundary. Validate actual controller
        # source, gate emission, callee binding and final candidate bytes.
        self.target.write_bytes(data)
        edits = [_edit(data, site, size, "wrapper") for site, size in sites]

        def compile_source(source, workdir, **kwargs):
            workdir.mkdir(parents=True, exist_ok=True)
            (workdir / "repair.c").write_text(source)
            obj = workdir / "repair.o"
            obj.write_bytes(b"object")
            return obj

        def validate(obj, *, mode, **kwargs):
            if mode == "leaf":
                return {"code_hex": "00000000", "jumps": []}
            code = struct.pack(order + "2I", 0, 0x8F990000)
            return {"code_hex": code.hex(), "trampoline_offset": 4, "jumps": []}

        with patch.object(implant, "compile_repair_object", compile_source), \
                patch.object(implant, "validate_repair_object", validate):
            built = implant.build_candidate(self.target, edits, self.root / "out")
        artifacts = built["record"]["artifacts"]
        sources = {a["site"]: (self.root / "out" / a["source"]).read_text() for a in artifacts}
        return built, sources

    def test_heterogeneous_wrappers_both_orders(self):
        sites = [(DIRECT, 8), (CANONICAL, 16), (SPLIT, 20)]
        for order in (">", "<"):
            for sequence in (sites, sites[::-1]):
                with self.subTest(order=order, first=sequence[0]):
                    built, sources = self._build_wrappers(_elf(order), sequence, order)
                    by_site = {i["site"]: i for i in built["record"]["implants"]}
                    self.assertEqual(by_site[DIRECT]["patch_ir"]["original_target"], TARGET)
                    self.assertEqual(sources[DIRECT], SOURCE)
                    self.assertEqual(by_site[CANONICAL]["original_callee_got_offset"], 0x8018)
                    self.assertEqual(by_site[SPLIT]["original_callee_got_offset"], 0x801C)
                    self.assertNotIn(".word", sources[CANONICAL])
                    self.assertIn(".word 0x24c60002", sources[SPLIT])
                    self.assertIn(".word 0x24e70003", sources[SPLIT])
                    self.assertNotIn(".word 0x24a50004", sources[SPLIT])
                    with ElfAnalysis(built["candidate"], byte_order=order) as view:
                        self.assertEqual(view.read_word(CANONICAL + 12), 0x24840001)
                        self.assertEqual(view.read_word(SPLIT + 16), 0x24A50004)
                        self.assertEqual(view.direct_call_at(DIRECT)["target"],
                                         by_site[DIRECT]["entry_vaddr"])

    def test_pic_replays_only_skipped_delays_and_fixes_link(self):
        sites = [(CANONICAL, 16), (SPLIT, 20), (SHORT, 12)]
        for sequence in (sites, sites[::-1]):
            built, sources = self._build_wrappers(_elf("<", pic=True), sequence, "<")
            for site, word in [(CANONICAL, "24840001"), (SPLIT, "24a50004")]:
                self.assertEqual(sources[site].count(".word 0x" + word), 1)
                self.assertIn("addiu $ra, $ra, 8", sources[site])
            self.assertNotIn(".word", sources[SHORT])
            self.assertNotIn("addiu $ra, $ra,", sources[SHORT])
            self.assertLess(sources[SPLIT].index("0x24e70003"), sources[SPLIT].index("0x24a50004"))
            with ElfAnalysis(built["candidate"], byte_order="<") as view:
                self.assertEqual(view.read_word(SHORT + 8), 0x24840005)
                for edit in built["record"]["edits"]:
                    self.assertEqual(view.read_word(edit["redirect_vaddr"]) >> 16, 0x0411)

    def test_ambiguous_split_windows_rejected(self):
        self.target.write_bytes(_elf())
        with ElfAnalysis(self.target) as view:
            site = view.indirect_call_at(SPLIT)
        for changes in ({"redirect_span": 8}, {"redirect_vaddr": SPLIT},
                        {"jalr_vaddr": None}, {"replayed_gap_hex": ""}):
            with self.assertRaises(ValueError):
                encode_call_redirect({**site, **changes}, TARGET, byte_order=">")
        with self.assertRaises(RepairError):
            wrapper_source(SOURCE, sequence="split_t9_jalr", position_independent=True,
                           redirect_vaddr=SPLIT, return_vaddr=SPLIT + 12)

    def test_duplicate_and_overlapping_windows_fail_before_compile(self):
        data = _elf()
        data[0x22C:0x230] = data[0x200:0x204]
        self.target.write_bytes(data)
        a, b = _edit(data, CANONICAL, 16), _edit(data, CANONICAL + 12, 8)
        with patch.object(implant, "compile_repair_object") as compiler:
            for edits, reason in [([a, a], "Duplicate"), ([a, b], "Overlapping"),
                                  ([b, a], "Overlapping")]:
                with self.assertRaisesRegex(RepairError, reason) as error:
                    implant.build_candidate(self.target, edits, self.root / "out")
                self.assertEqual(error.exception.status, "repair_invalid")
            compiler.assert_not_called()

    def test_implant_code_size_boundary(self):
        for arm in (False, True):
            with self.subTest(arm=arm):
                data = _elf("<", arm=arm)
                self.target.write_bytes(data)
                edits = [_edit(data, DIRECT)]
                code = "00000000" * 1024
                built = implant.build_candidate(self.target, edits, self.root / "exact",
                                                code_hex_by_site={DIRECT: code})
                self.assertEqual(built["record"]["implants"][0]["size"], 4096)
                with self.assertRaisesRegex(RepairError, "Implant code invalid size"):
                    implant.build_candidate(self.target, edits, self.root / "oversize",
                                            code_hex_by_site={DIRECT: code + "00000000"})

    def test_mixed_placement_relocated_table_and_aligned_load(self):
        data = _elf("<", arm=True, length=0x304)
        self.target.write_bytes(data)
        codes = {DIRECT: "1eff2fe1", CANONICAL: "00f020e3" * 3, SPLIT: "1eff2fe1"}
        built = implant.build_candidate(self.target, [_edit(data, s) for s in codes],
                                        self.root / "out", code_hex_by_site=codes)
        record = built["record"]
        self.assertEqual(record["edits"][0]["placement_strategy"], "executable_padding")
        load = record["appended_pt_load"]
        self.assertTrue(load["phdr_table_relocated"])
        self.assertEqual(load["filesz"], 2 * 32 + 16 + 8)
        with Arm32ElfAnalysis(built["candidate"]) as view:
            for item, place in zip(record["implants"], record["placements"]):
                self.assertEqual(view.vaddr_to_offset(item["vaddr"]), place["file_off"])
                self.assertEqual(view.bytes_at(item["vaddr"], item["size"]).hex(),
                                 codes[item["site"]])

    def test_dynamic_tail_accounts_for_alignment_before_committing(self):
        # Two four-byte implants need 20 bytes at 16-byte alignment.
        for limit, strategy in [(0x31C, "appended_pt_load"), (0x324, "dynamic_first_load_tail")]:
            extra = [(1, 0x304, BASE + limit, BASE + limit, 0, 4, 6, 4),
                     (0, 0, 0, 0, 0, 0, 0, 4)]
            data = _elf("<", arm=True, pic=True, length=0x304, extra=extra)
            self.target.write_bytes(data)
            codes = dict.fromkeys((DIRECT, CANONICAL, SPLIT), "1eff2fe1")
            built = implant.build_candidate(self.target, [_edit(data, s) for s in codes],
                                            self.root / "out", code_hex_by_site=codes)
            record = built["record"]
            self.assertEqual([e["placement_strategy"] for e in record["edits"]],
                             ["executable_padding", strategy, strategy])
            if strategy == "appended_pt_load":
                self.assertEqual(record["appended_pt_load"]["filesz"], 16)
            else:
                self.assertEqual(record["placements"][-1]["vaddr"] + 4, BASE + limit)

    def test_o32_gate_stack_and_reject_branch(self):
        for order in (">", "<"):
            gate = build_patch_trampoline({"sequence": "direct_jal", "target": TARGET},
                                          "wrapper_gate", BASE + 0x800, entry_offset=4,
                                          byte_order=order)
            words = [w for w, in struct.iter_unpack(order + "I", bytes.fromhex(gate["code_hex"]))]
            saves = {(w >> 16 & 31, w & 0xFFFF) for w in words if w >> 21 == 0x57D}
            self.assertTrue(all(16 <= offset < 56 for _, offset in saves))
            self.assertTrue({(31, 24), (28, 28), (2, 32), (3, 36)} <= saves)
            branch = next(i for i, w in enumerate(words) if w >> 26 == 5)
            self.assertEqual(words[branch + 1], 0x27BD0038)  # restore sp on either exit
            self.assertEqual(words[branch + 2] >> 26, 2)
            reject = branch + 1 + (words[branch] & 0xFFFF)
            self.assertEqual(words[reject:], [0x1025, 0x1825, 0x03E00008, 0])
        for target in (None, TARGET):
            source = wrapper_source(SOURCE, original_target=target)
            self.assertNotIn("sw $v0, 0($sp)", source)
            reject = source.split('"1:')[-1]
            for reg in ("$v0", "$v1"):
                self.assertIn(f"move {reg}, $zero", reject)

    def test_arm_predicated_redirects_and_relocation(self):
        data = _elf("<", arm=True)
        self.target.write_bytes(data)
        codes = dict.fromkeys((DIRECT, CANONICAL, SPLIT), "1eff2fe1")
        built = implant.build_candidate(self.target, [_edit(data, s) for s in codes],
                                        self.root / "out", code_hex_by_site=codes)
        with Arm32ElfAnalysis(self.target) as original, Arm32ElfAnalysis(built["candidate"]) as view:
            for edit, cond in zip(built["record"]["edits"], (1, 0, 14)):
                site, entry = edit["site"], edit["entry_vaddr"]
                word = view.read_word(site)
                self.assertEqual(word >> 28, cond)
                self.assertEqual(decode_branch_target(word, site), entry)
                redirect = ARM32LE_BACKEND.encode_redirect(original.direct_call_at(site), entry)
                self.assertEqual(redirect, original.redirect_words(site, entry))
                self.assertEqual(redirect, view.bytes_at(site, 4))
        code = bytearray(data[0x200:0x204] * 2)
        relocate_implant(code, BASE, external_targets={0: TARGET},
                         branches=[{"offset": 4, "target": 0}], jumps=[])
        self.assertEqual([w >> 28 for w in struct.unpack("<2I", code)], [1, 1])

    def test_arm_load_cache_is_private(self):
        self.target.write_bytes(_elf("<", arm=True))
        with Arm32ElfAnalysis(self.target) as view, \
                patch.object(view.elf, "iter_segments", wraps=view.elf.iter_segments) as parse:
            loads = view.load_segments()
            self.assertIsInstance(loads[0], dict)
            loads[0]["offset"] = 123
            loads.clear()
            view.executable_segments()[0]["vaddr"] = 0
            for _ in range(8):
                self.assertEqual(view.vaddr_to_offset(DIRECT), 0x200)
                self.assertEqual(view.read_word(DIRECT) >> 28, 1)
            self.assertEqual(view.load_segments()[0]["offset"], 0)
            parse.assert_called_once_with()
