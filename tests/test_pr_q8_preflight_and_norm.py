"""PR-Q8 tests: static QA preflight, MIPS-I wrappers/flags, in-rootfs symlinks & diagnostics."""
from __future__ import annotations

import base64
import hashlib
import struct
from contextlib import contextmanager
from pathlib import Path

import pytest

from repair_tool.arch.mips32 import MIPS32BE_BACKEND, MIPS32LE_BACKEND, Mips32BigEndianBackend
from repair_tool.arch.mips32_implant import wrapper_source
from repair_tool.arch.names import ARM32LE, MIPS32BE, MIPS32LE
from repair_tool.arch.platforms import ARCHITECTURE_PLATFORMS, adapt_mips_compiler_flags, elf_e_flags
from repair_tool.arch.wrapper_abi import check_mips_wrapper
from repair_tool.firmware.ep_suite import (
    CaseSpec,
    FrozenSuiteRecord,
    SuiteInventory,
    discover_suite_source,
    validate_suite_code,
)
from repair_tool.firmware.handler_obligations import parse_handler_obligations
from repair_tool.firmware.propose import proposal_prompt
from repair_tool.firmware.runtimes.firmae_live import FirmAELiveSession
from repair_tool.firmware.runtime_observations import (
    NvramSnapshot,
    ProtocolObservation,
    ServiceLivenessObservation,
)
from repair_tool.firmware.webroots import resolve_in_rootfs


def _minimal_valid_suite(body: str) -> str:
    return (
        "from repair_tool.firmware.ep_suite import case, TargetClient\n\n"
        'INAPPLICABLE_ROLES = {\n'
        '    "valid_boundary": "enum",\n'
        '    "valid_sibling": "single endpoint",\n'
        '    "invalid_variant": "single pattern",\n'
        '}\n\n'
        '@case("valid_typical")\n'
        "def ok_case(client: TargetClient) -> None:\n"
        f"{body}\n\n"
        '@case("invalid_repro")\n'
        "def bad_case(client: TargetClient) -> None:\n"
        '    client.http("GET", "/bad")\n'
    )


class TestValidateSuiteCode:
    """Only check syntax and the case invocation contract at submission."""

    def test_accepts_helpers_comprehensions_walrus_local_annotations_and_classes(self) -> None:
        """Accept valid Python 3.11+ suites including walrus, PEP 526 annotations, properties, lambdas and globals."""
        src = (
            "from repair_tool.firmware.ep_suite import case, TargetClient\n\n"
            "URL = (base := '/api') + '/v1'\n"
            "DEFERRED = lambda: PREFIX\n"
            "PREFIX = '/api'\n\n"
            "class Helper:\n"
            "    default_path = '/ok'\n"
            "    @property\n"
            "    def tag(self) -> str:\n"
            "        return 'ok'\n"
            "    @tag.setter\n"
            "    def tag(self, value: str) -> None:\n"
            "        del value\n"
            "    def label(self, path=default_path):\n"
            "        return (__class__.__name__, path)\n\n"
            "def _gen_items():\n"
            "    yield 'a'\n\n"
            "def _helper(cli: TargetClient, items: list[str]) -> list[int | None]:\n"
            "    global RUNTIME_FLAG\n"
            "    RUNTIME_FLAG = True\n"
            "    return [cli.http('GET', f'{PREFIX}/{x}').status_code for x in items if x and RUNTIME_FLAG]\n\n"
            "@case('valid_typical')\n"
            "def typical(client: TargetClient) -> None:\n"
            "    resp: ClientResponse = client.http('GET', DEFERRED())\n"
            "    if (second := client.http('GET', Helper().label()[1])):\n"
            "        client.expect_body_contains(second.text or resp.text)\n"
            "    _helper(client, list(_gen_items()))\n"
            "    client.expect_status_in([200])\n"
            "    client.expect_status_in(b'\\xc8')\n"
        )
        ok, issues = validate_suite_code(src)
        assert ok and issues == ()

    @pytest.mark.parametrize("decorators", [
        "@case('valid_typical')\n@sync", "@sync\n@case('valid_typical')",
        "@ep_suite.case('valid_typical')\n@sync", "@case('valid_typical')",
    ])
    def test_async_case_rejected_by_preflight_and_discovery(self, decorators: str) -> None:
        src = (
            "import asyncio, functools, ep_suite\n"
            "def sync(fn): return functools.wraps(fn)(lambda client: asyncio.run(fn(client)))\n"
            f"{decorators}\nasync def coro(client): client.http('GET', '/')"
        )
        ok, issues = validate_suite_code(src)
        assert not ok and any("cannot be async" in msg for msg in issues)
        with pytest.raises(ValueError, match="top-level synchronous"):
            discover_suite_source(src)

    @pytest.mark.parametrize("body", [
        "yield 1", "yield from ()", "def nested(x=(yield 1)): pass",
        "xs = [x for x in (yield 1)]", "nonlocal missing", "break", "if",
    ])
    def test_invalid_code_or_generator(self, body):
        assert not validate_suite_code(_minimal_valid_suite("    " + body))[0]

    @pytest.mark.parametrize("definition", [
        "async def f(client): pass", "def f(): pass", "def f(client, x): pass",
        "def f(*, client): pass", "def f(*args): pass", "def f(client, **kw): pass",
        "def f(client, x=0): pass", "class F: pass",
    ])
    def test_case_shape(self, definition):
        assert not validate_suite_code('@suite.case("valid_typical")\n' + definition)[0]

    def test_nested_case_and_wildcard(self):
        nested = 'def outer():\n    @case("valid_typical")\n    def inner(client): pass'
        assert not validate_suite_code(nested)[0]
        with pytest.raises(ValueError, match="top-level"):
            discover_suite_source(nested)
        assert not validate_suite_code("from somewhere import *\n" + _minimal_valid_suite("    pass"))[0]

    def test_no_execution_or_receiver_inference(self):
        src = "raise RuntimeError()\n" + _minimal_valid_suite(
            "    def items(): yield from ()\n    alias = client\n"
            "    alias.unknown(MISSING)\n    client.expect_status_in(200)")
        assert validate_suite_code(src) == (True, ())
        assert not validate_suite_code(src + "#" + "字" * 45000)[0]

    def test_mcp_submit_ep_suite_blocks_before_saving(self, tmp_path: Path) -> None:
        """Ensure submit_ep_suite rejects invalid code before staging ep_suite.py."""
        from repair_tool.firmware.iotpatch_mcp import RepairTools

        target = tmp_path / "target.sh"
        target.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
        web = tmp_path / "web"
        web.mkdir()
        state = tmp_path / "state"
        state.mkdir()
        tools = RepairTools(state, target, web, mode="qa")

        bad_src = _minimal_valid_suite("    yield from ()")
        res = tools.submit_ep_suite(bad_src, "bad suite")
        assert res["submitted"] is False and res["valid"] is False
        assert any("cannot be a generator" in msg for msg in res["issues"])
        assert not (state / "ep_suite.py").exists()

        good_src = _minimal_valid_suite(
            '    client.http("GET", "/ok")\n'
            "    client.expect_status_in([200])\n"
            '    client.expect_body_contains("ok")\n'
        )
        res_ok = tools.submit_ep_suite(good_src, "good suite")
        assert res_ok["submitted"] is True and res_ok["valid"] is True
        assert (state / "ep_suite.py").is_file()


class TestFailureCodeAndWorkerDiagnostics:
    """Verify calibration diagnostics distinguish 404 fallback and strict worker envelope error types."""

    def test_404_error_fallback_vs_auth_wall_and_strict_worker_error_type(self, tmp_path: Path) -> None:
        """Check 404 maps to error_fallback, KeyError('ValueError') reports KeyError, and RuntimeError('ValueError') reports none."""
        from repair_tool.firmware.ep_runner import calibrate_baseline

        class _Guest:
            host = "127.0.0.1"

            def __init__(self, status: int, body: str) -> None:
                self._status = status
                self._body = body

            def deliver_protocol(
                self, *, scheme: str, port: int, method: str | None, path: str,
                headers: object, body: object, timeout_seconds: float,
            ) -> ProtocolObservation:
                del scheme, headers, body, timeout_seconds
                raw = self._body.encode("utf-8")
                return ProtocolObservation(
                    "http", method or "GET", path, port, self._status,
                    base64.b64encode(raw).decode("ascii"), len(raw), self._body,
                    {}, "complete", True, False, 1.0,
                )

            def snapshot_nvram(self) -> NvramSnapshot:
                return NvramSnapshot(True, True, "mock", "persistent_disk", False, {}, {})

            def check_service_alive(self, *, serial_offset: int) -> ServiceLivenessObservation:
                del serial_offset
                return ServiceLivenessObservation(True, True, True, (), True)

        def _calibrate(source: str, guest: _Guest, tag: str):
            suite_dir = tmp_path / tag
            suite_dir.mkdir()
            suite_path = suite_dir / "ep_suite.py"
            suite_path.write_text(source, encoding="utf-8")
            inv = SuiteInventory(
                (CaseSpec("normal", "valid_typical"), CaseSpec("invalid", "invalid_repro")),
                {}, ("normal", "invalid"), (),
            )
            frozen = FrozenSuiteRecord(
                str(suite_path), hashlib.sha256(suite_path.read_bytes()).hexdigest(), inv, "test",
            )
            return calibrate_baseline(
                frozen, guest, baseline_sha256="a" * 64,
                vuln_class="buffer_overflow", require_persistent_nvram_check=False,
                dest_dir=suite_dir / "out",
            )

        base_suite = (
            '@case("valid_typical")\n'
            "def normal(client):\n"
            '    client.http("GET", "/missing")\n'
            '@case("invalid_repro")\n'
            "def invalid(client):\n"
            '    client.http("GET", "/bad")\n'
        )
        rec_404 = _calibrate(base_suite, _Guest(404, "<h1>404 Not Found</h1>"), "c404")
        assert "normal: error_fallback" in rec_404.issues
        assert "normal: auth-wall" not in rec_404.issues

        rec_401 = _calibrate(base_suite, _Guest(401, "Unauthorized"), "c401")
        assert "normal: auth-wall" in rec_401.issues

        key_err_suite = (
            '@case("valid_typical")\n'
            "def normal(client):\n"
            '    client.http("GET", "/ok")\n'
            "    raise KeyError('ValueError')\n"
            '@case("invalid_repro")\n'
            "def invalid(client):\n"
            '    client.http("GET", "/bad")\n'
        )
        rec_key = _calibrate(key_err_suite, _Guest(200, "ok"), "ckey")
        assert any("worker_error_type=KeyError" in issue for issue in rec_key.issues)
        assert not any("worker_error_type=ValueError" in issue for issue in rec_key.issues)

        rt_err_suite = (
            '@case("valid_typical")\n'
            "def normal(client):\n"
            '    client.http("GET", "/ok")\n'
            "    raise RuntimeError('failed\\nValueError: detail')\n"
            '@case("invalid_repro")\n'
            "def invalid(client):\n"
            '    client.http("GET", "/bad")\n'
        )
        rec_rt = _calibrate(rt_err_suite, _Guest(200, "ok"), "crt")
        assert "normal: worker_failed" in rec_rt.issues
        assert not any("worker_error_type=" in issue for issue in rec_rt.issues)

        multiline_val_suite = (
            '@case("valid_typical")\n'
            "def normal(client):\n"
            '    client.http("GET", "/ok")\n'
            "    raise ValueError('bad\\nfield')\n"
            '@case("invalid_repro")\n'
            "def invalid(client):\n"
            '    client.http("GET", "/bad")\n'
        )
        rec_mval = _calibrate(multiline_val_suite, _Guest(200, "ok"), "cmval")
        assert any("worker_error_type=ValueError" in issue for issue in rec_mval.issues)

        unicode_err_suite = (
            "class 错误(Exception):\n    pass\n"
            '@case("valid_typical")\n'
            "def normal(client):\n"
            '    client.http("GET", "/ok")\n'
            "    raise 错误('bad\\nKeyError: detail')\n"
            '@case("invalid_repro")\n'
            "def invalid(client):\n"
            '    client.http("GET", "/bad")\n'
        )
        rec_uni = _calibrate(unicode_err_suite, _Guest(200, "ok"), "cuni")
        assert "normal: worker_failed" in rec_uni.issues
        assert not any("worker_error_type=" in issue for issue in rec_uni.issues)


class TestHandlerObligationsAndMipsIsaFlags:
    """Verify obligation diagnostics, MIPS-I/II flag adaptation and ISA-aware wrapper ABI verification."""

    def test_calling_contexts_unexpected_key_reports_unexpected_and_allowed(self) -> None:
        """Report unexpected and allowed keys clearly for calling_contexts schema errors."""
        with pytest.raises(ValueError) as exc:
            parse_handler_obligations({
                "calling_contexts": {
                    "uuid_branch": {"valid_cases": ["v1"], "invalid_cases": ["i1"]},
                },
            })
        msg = str(exc.value)
        assert "unexpected keys ['invalid_cases']" in msg
        assert "allowed: ['valid_cases']" in msg

    def test_mips_repair_flags_elf_e_flags_and_proposal_prompt(self) -> None:
        """Adapt MIPS -march for MIPS-I/II, parse raw ELF e_flags, preserve custom flags and update prompts."""
        be = ARCHITECTURE_PLATFORMS[MIPS32BE]
        le = ARCHITECTURE_PLATFORMS[MIPS32LE]
        arm = ARCHITECTURE_PLATFORMS[ARM32LE]
        assert be.repair_flags_for_elf_flags(0x00001007) == ("-march=mips1", "-mabi=32", "-EB", "-G0")
        assert le.repair_flags_for_elf_flags(0x10001007) == ("-march=mips2", "-mabi=32", "-EL", "-G0")
        assert be.repair_flags_for_elf_flags(0x50001007) == ("-march=mips32", "-mabi=32", "-EB", "-G0")
        assert be.repair_flags_for_elf_flags(None) == ("-march=mips32", "-mabi=32", "-EB", "-G0")
        assert arm.repair_flags_for_elf_flags(0x05000000) == arm.repair_compiler_flags
        assert adapt_mips_compiler_flags(("-march=mips32", "-EB", "-msoft-float"), 0x00001007) == (
            "-march=mips1", "-EB", "-msoft-float",
        )

        hdr = bytearray(52)
        hdr[0:6] = b"\x7fELF\x01\x02"
        hdr[36:40] = (0x00001007).to_bytes(4, "big")
        assert elf_e_flags(bytes(hdr)) == 0x00001007

        custom = Mips32BigEndianBackend()
        object.__setattr__(custom, "compiler_flags", ("-march=mips2", "-mabi=32", "-EB", "-G0", "-msoft-float"))
        assert custom.compiler_flags_for_elf(None) == ("-march=mips2", "-mabi=32", "-EB", "-G0", "-msoft-float")
        assert custom.compiler_flags_for_elf(0x00001007) == ("-march=mips1", "-mabi=32", "-EB", "-G0", "-msoft-float")

        prompt = proposal_prompt(
            {"target_sha256": "a" * 64, "model_code_sites": [], "target_e_flags": 0x00001007},
            {"signal": "SIGSEGV"},
            rounds_left=1,
            architecture=MIPS32BE,
        )
        assert "-march=mips1" in prompt

    @pytest.mark.parametrize("flags", [0x20001007, 0x30001007, 0x40001007])
    @pytest.mark.parametrize(("arch", "backend", "endian"), [
        (MIPS32BE, MIPS32BE_BACKEND, "-EB"),
        (MIPS32LE, MIPS32LE_BACKEND, "-EL"),
    ])
    def test_pre_mips32_o32_flags_and_prompt(self, flags, arch, backend, endian) -> None:
        expected = ("-march=mips2", "-mabi=32", endian, "-G0")
        assert ARCHITECTURE_PLATFORMS[arch].repair_flags_for_elf_flags(flags) == expected
        assert backend.compiler_flags_for_elf(flags) == expected
        prompt = proposal_prompt(
            {"target_sha256": "a" * 64, "model_code_sites": [], "target_e_flags": flags},
            {"signal": "SIGSEGV"}, rounds_left=1, architecture=arch,
        )
        assert "-march=mips2" in prompt and "-march=mips32" not in prompt
        assert endian in prompt

    def test_mips1_abi_check_requires_interleaved_forwarding_and_rejects_legacy_hazard(self) -> None:
        """Accept interleaved $t0/$t1 forwarding on MIPS-I while rejecting unsafe legacy sequential forwarding."""
        for src in (
            wrapper_source("int repair_entry(void) { return 0; }"),
            wrapper_source("int repair_entry(void) { return 0; }", original_target=0x401000),
        ):
            assert '"lw $t0, 72($sp)\\n\\t"\n        "lw $t1, 76($sp)\\n\\t"' in src
            assert '"sw $t0, 16($sp)\\n\\t"\n        "sw $t1, 20($sp)\\n\\t"' in src

        site = {
            "vaddr": 0x402000, "sequence": "direct_jal", "target": 0x401000,
            "bytes_hex": "0c10040000000000", "redirect_span": 4,
        }
        built = MIPS32BE_BACKEND.build_patch_trampoline(
            site, "wrapper_gate", 0x410000, entry_offset=0x80,
        )
        tramp = bytes.fromhex(built["code_hex"])
        words = list(struct.unpack(f">{len(tramp) // 4}I", tramp))
        assert tuple(words[9:13]) == (0x8fa80048, 0x8fa9004c, 0xafa80010, 0xafa90014)
        check_mips_wrapper(tramp, 0x410080, 0x410000, site, ">", e_flags=0x00001007)

        # Mutate forwarding back to legacy sequential (lw t0, sw t0, lw t0, sw t0).
        legacy_words = list(words)
        legacy_words[9:13] = [0x8fa80048, 0xafa80010, 0x8fa8004c, 0xafa80014]
        legacy_tramp = struct.pack(f">{len(legacy_words)}I", *legacy_words)
        # Valid on MIPS32, rejected on MIPS-I.
        check_mips_wrapper(legacy_tramp, 0x410080, 0x410000, site, ">", e_flags=0x50001007)
        with pytest.raises(ValueError, match="stack arguments five and six"):
            check_mips_wrapper(legacy_tramp, 0x410080, 0x410000, site, ">", e_flags=0x00001007)


class TestInRootfsSymlinkWebrootExtraction:
    """Verify chroot-bounded symlink resolution, ENOTDIR semantics and independent root budgets."""

    def test_resolve_in_rootfs_enforces_enotdir_and_blocks_escapes_and_loops(self, tmp_path: Path) -> None:
        """Reject trailing slashes or dot-components after regular files, root escapes and symlink loops."""
        rootfs = tmp_path / "rootfs"
        outside = tmp_path / "host_secret.html"
        outside.write_text("SECRET_HOST", encoding="utf-8")

        (rootfs / "var/www").mkdir(parents=True)
        (rootfs / "var/www/index.html").write_text("ok", encoding="utf-8")
        (rootfs / "usr/ui").mkdir(parents=True)
        (rootfs / "usr/ui/page.html").write_text("page", encoding="utf-8")
        (rootfs / "var/www/web").symlink_to("/usr/ui")
        (rootfs / "var/www/escape.html").symlink_to("../../../host_secret.html")
        (rootfs / "var/www/loop_a").symlink_to("loop_b")
        (rootfs / "var/www/loop_b").symlink_to("loop_a")

        assert resolve_in_rootfs(rootfs, "var/www/index.html/") is None
        assert resolve_in_rootfs(rootfs, "var/www/index.html/.") is None
        assert resolve_in_rootfs(rootfs, "var/www/index.html/..") is None
        assert resolve_in_rootfs(rootfs, "var/www/escape.html") is None
        assert resolve_in_rootfs(rootfs, "var/www/loop_a") is None
        assert resolve_in_rootfs(rootfs, "var/www/web/page.html") == (
            rootfs.resolve() / "usr/ui/page.html"
        )

    def test_extract_handles_overlapping_root_aliases_backslash_names_and_extensionless_targets(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Ensure overlapping symlinked roots keep independent budgets and bad alias names never abort extraction."""
        rootfs = tmp_path / "rootfs"
        out = tmp_path / "out"
        (rootfs / "bin").mkdir(parents=True)
        (rootfs / "bin/target").write_bytes(b"ELF_PLACEHOLDER")
        (rootfs / "assets").mkdir(parents=True)
        (rootfs / "assets/index").write_text("<html>alias</html>", encoding="utf-8")
        (rootfs / "assets/weird").write_text("<html>weird</html>", encoding="utf-8")

        (rootfs / "htdocs/pages").mkdir(parents=True)
        (rootfs / "htdocs/pages/index.html").write_text("htdocs_ok", encoding="utf-8")

        # 510 subdirs under /www plus an alias pointing to /htdocs (overlapping root!).
        (rootfs / "www").mkdir(parents=True)
        for idx in range(510):
            (rootfs / "www" / f"d_{idx:03d}").mkdir()
        (rootfs / "www/z_htdocs_alias").symlink_to("/htdocs")
        (rootfs / "www/index.html").symlink_to("/assets/index")
        (rootfs / "www/bad\\name.html").symlink_to("/assets/weird")

        class _Images:
            needs_sudo = False

            @contextmanager
            def mount_work_image(self, *, read_only: bool = True):
                assert read_only
                yield rootfs

        session = object.__new__(FirmAELiveSession)
        monkeypatch.setattr(session, "stop", lambda: None)
        monkeypatch.setattr(session, "_images", lambda: _Images())

        res = session.extract_target_and_webroot("bin/target", out, max_web_files=50, max_file_bytes=65536)
        assert "www/index.html" in res["web_files"]
        assert "htdocs/pages/index.html" in res["web_files"]
        assert not any("\\" in f for f in res["web_files"])
        assert (out / "htdocs/pages/index.html").read_text(encoding="utf-8") == "htdocs_ok"

    def test_extract_deduplicates_identical_webroot_aliases_against_global_budget(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Repeated identical root symlinks must not exhaust the 4096-dir global traversal budget."""
        from repair_tool.firmware.webroots import WEBROOT_DIRS

        rootfs = tmp_path / "rootfs"
        out = tmp_path / "out"
        (rootfs / "bin").mkdir(parents=True)
        (rootfs / "bin/target").write_bytes(b"ELF_PLACEHOLDER")
        (rootfs / "shared").mkdir()
        for idx in range(511):
            (rootfs / "shared" / f"s_{idx:03d}").mkdir()
        for web in WEBROOT_DIRS[:8]:
            link = rootfs / web
            link.parent.mkdir(parents=True, exist_ok=True)
            link.symlink_to("/shared")
        tail_root = rootfs / WEBROOT_DIRS[8]
        tail_root.mkdir(parents=True, exist_ok=True)
        (tail_root / "real.html").write_text("reached", encoding="utf-8")

        class _Images:
            needs_sudo = False

            @contextmanager
            def mount_work_image(self, *, read_only: bool = True):
                assert read_only
                yield rootfs

        session = object.__new__(FirmAELiveSession)
        monkeypatch.setattr(session, "stop", lambda: None)
        monkeypatch.setattr(session, "_images", lambda: _Images())

        res = session.extract_target_and_webroot("bin/target", out, max_web_files=50, max_file_bytes=65536)
        assert f"{WEBROOT_DIRS[8]}/real.html" in res["web_files"]
