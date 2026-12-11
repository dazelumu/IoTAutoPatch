"""Firmware report rendering and provenance shared with doctor."""
from __future__ import annotations

import html
import json
from pathlib import Path

from .. import __version__


def software_lineage() -> dict:
    """Identify the loaded package, version and working directory for a report."""
    package_root = Path(__file__).resolve().parents[2]
    working_root = Path.cwd().resolve()
    return {
        "version": __version__,
        "module_path": str(package_root / "repair_tool" / "__init__.py"),
        "install_path": str(package_root),
        "working_path": str(working_root),
        "source_mode": ("installed" if package_root == working_root
                        else "outside_current_install_directory"),
    }


def render_html(report: dict, *, source: bool = False, patch_text: str | None = None) -> str:
    """Render escaped evidence for a firmware or source review.

    Source reports can include the text and download link for a saved patch.
    Firmware reports include the binary patch record and its acceptance scope.
    """
    body = html.escape(json.dumps(report, ensure_ascii=False, indent=2))
    status = html.escape(str(report.get("status")))
    rows = "".join(
        f'<tr><td>{html.escape(str(r.get("number", i + 1)))}</td>'
        f'<td>{html.escape(str(r.get("status")))}</td></tr>'
        for i, r in enumerate(report.get("rounds", [])))
    patch = report.get("patch_record")
    patch_html = ""
    if patch:
        patch_html = ("<h2>补丁记录</h2><pre>"
                      + html.escape(json.dumps(patch, indent=2)) + "</pre>")
    changed = ""
    warnings = ""
    if source:
        title = "Repair report"
        heading = "漏洞修复审查报告"
        notice = "<p>通过既定测试不等于完整正确性证明。集成前请审查补丁。</p>"

        def items(key: str) -> str:
            return "".join(f"<li>{html.escape(str(value))}</li>" for value in report.get(key, []))

        changed = f'<h2>修改文件</h2><ul>{items("changed_files")}</ul>'
        warnings = f'<h2>验证限制</h2><ul>{items("warnings")}</ul>'
        if patch_text is not None:
            patch_html = ('<h2>候选补丁</h2><p><a href="patch.diff">下载 diff</a></p><pre>'
                          + html.escape(patch_text) + '</pre>')
    else:
        title = "Firmware repair report"
        heading = "固件修复审查报告"
        notice = (
            '<div class="warn"><b>验收范围声明：</b>'
            '“validated_candidate / verified”表示候选二进制通过了以下验收：'
            '操作员配置的固定功能检查、复现计划重放（不崩溃且身份稳定）、'
            '以及生成测试集（含独立 holdout 测试）在基线预言机确认后于候选上全部通过。'
            '这不等同于完整功能正确性证明：未覆盖的接口、语义细节和真实硬件行为'
            '不在验收范围内。集成前请人工审查候选二进制与补丁记录。</div>')
    return (
        '<!doctype html><meta charset="utf-8">'
        f'<title>{title}</title>'
        '<style>body{max-width:1100px;margin:30px auto;padding:20px;'
        'font:16px system-ui}pre{white-space:pre-wrap;overflow-wrap:anywhere;'
        'background:#f3f5f7;padding:16px}td,th{padding:8px 16px;'
        'border:1px solid #ddd}table{border-collapse:collapse}'
        '.warn{background:#fff7e6;border:1px solid #e6b800;padding:12px 16px}'
        '</style>'
        f'<h1>{heading}</h1>{notice}'
        f'<h2>状态：{status}</h2>'
        f'<p>运行耗时：{html.escape(str(report.get("seconds")))} 秒；'
        f'模型调用：{len(report.get("model_calls", []))} 次。</p>'
        f'{changed}<h2>修复轮次</h2>'
        f'<table><tr><th>轮次</th><th>结果</th></tr>{rows}</table>'
        f'{warnings}{patch_html}'
        '<details><summary>完整证据与运行记录</summary>'
        f'<pre>{body}</pre></details>')
