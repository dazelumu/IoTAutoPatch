import json
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from repair_tool import storage


def test_concurrent_json_writers_publish_complete_documents(tmp_path, monkeypatch):
    path = tmp_path / "report.json"
    ready = Barrier(2)
    replace = storage.os.replace

    def publish(source, destination):
        ready.wait(timeout=10)
        replace(source, destination)

    monkeypatch.setattr(storage.os, "replace", publish)
    documents = [{"result": "完成"}, {"result": [1, 2]}]
    with ThreadPoolExecutor(max_workers=2) as pool:
        jobs = [pool.submit(storage.save_json, path, item) for item in documents]
        for job in jobs:
            job.result()
    assert json.loads(path.read_text(encoding="utf-8")) in documents
    assert list(tmp_path.iterdir()) == [path]


def test_json_serialization_failure_keeps_existing_report(tmp_path):
    path = tmp_path / "report.json"
    storage.save_json(path, {"revision": 1})
    with pytest.raises(TypeError):
        storage.save_json(path, {"revision": object()})
    assert json.loads(path.read_text(encoding="utf-8")) == {"revision": 1}
    assert list(tmp_path.iterdir()) == [path]
