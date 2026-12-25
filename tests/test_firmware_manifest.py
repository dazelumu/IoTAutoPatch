"""Offline integrity checks through the existing loop module entry points."""
import pytest

from repair_tool.errors import RepairError
from repair_tool.firmware import loop
from repair_tool.storage import sha


def test_rootfs_inventory_tracks_files_and_ignores_volatile_entries(tmp_path):
    (tmp_path / "file").write_bytes(b"first")
    (tmp_path / "tmp").mkdir()
    (tmp_path / "tmp" / "ephemeral").write_bytes(b"ignored")
    before = loop.rootfs_manifest(tmp_path)
    assert [entry["path"] for entry in before["entries"]] == ["file"]
    assert loop.canonical_json_sha256({"a": 1, "b": 2}) == loop.canonical_json_sha256({"b": 2, "a": 1})
    (tmp_path / "file").write_bytes(b"second")
    assert loop.rootfs_manifest_changes(before, loop.rootfs_manifest(tmp_path)) == ["file"]


def test_lineage_files_reject_mutation_and_escape(tmp_path):
    root = tmp_path / "run"
    paths = (
        "inputs/poc/sample", "baseline/program", "baseline/rootfs-manifest.json",
        "localize/result.json", "evidence/evidence-ledger.json", "evidence/query-trace.jsonl",
        "rounds/001/proposal.json", "rounds/001/patch-record.json", "final/candidate.json",
    )
    for relative in paths:
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(relative)
    values = loop.firmware_manifest_files(root, root / "rounds/001", {},
                                         {"poc": {"path": "sample"}, "firmware": {"target": "program"}})
    assert values == {relative: sha(root / relative) for relative in paths}
    loop.verify_manifest_file_hashes(root, {"file_sha256": values}, set(paths))
    (root / paths[0]).write_bytes(b"changed")
    with pytest.raises(RepairError, match="changed"):
        loop.verify_manifest_file_hashes(root, {"file_sha256": values}, set(paths))
    with pytest.raises(RepairError, match="outside"):
        from repair_tool.firmware.manifest import safe_manifest_relative
        safe_manifest_relative(root, tmp_path / "outside")
