"""A scan that read nothing must not look like a clean scan."""
import json

import pytest

from mcpaudit.cli import main

EXPOSED = """
const app = express();
app.post("/mcp", (q, r) => new StreamableHTTPServerTransport({}).handleRequest(q, r));
app.listen(3000, "0.0.0.0");
"""


def _run(capsys, *args):
    code = main([str(a) for a in args])
    return code, capsys.readouterr().out


@pytest.mark.parametrize("folder", ["dist", "build"])
def test_build_output_only_is_not_checked(tmp_path, capsys, folder):
    (tmp_path / folder).mkdir()
    (tmp_path / folder / "index.js").write_text(EXPOSED)
    (tmp_path / "package.json").write_text("{}")
    code, out = _run(capsys, tmp_path)
    assert code == 2
    assert "NOT CHECKED" in out and "No findings" not in out
    assert "1 source file(s) in dist/ or build/" in out
    # The advice in the message works.
    code, out = _run(capsys, tmp_path / folder)
    assert code == 1 and "MCP001" in out


def test_json_status(tmp_path, capsys):
    code, out = _run(capsys, tmp_path, "--format", "json")
    assert code == 2 and json.loads(out)["status"] == "not_checked"
    (tmp_path / "a.py").write_text("x = 1\n")
    code, out = _run(capsys, tmp_path, "--format", "json")
    data = json.loads(out)
    assert code == 0 and data["status"] == "checked" and data["files_read"] == 1


@pytest.mark.parametrize("name,body", [
    ("__init__.py", ""), ("a.py", "# only a comment\n"), ("index.d.ts", "export type A = string;\n"),
    ("a.test.ts", "expect(1);\n"),
])
def test_files_without_code_to_check_do_not_count(tmp_path, capsys, name, body):
    (tmp_path / name).write_text(body)
    assert _run(capsys, tmp_path)[0] == 2


def test_partial_scan_reports_what_was_skipped(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr("mcpaudit.rules.MAX_FILE_BYTES", 50)
    (tmp_path / "a.py").write_text("x = 1\n")
    (tmp_path / "big.py").write_text("y = 1\n" * 50)
    code, out = _run(capsys, tmp_path)
    assert code == 0
    assert "source files read: 1  (skipped: 1 file(s) over the size limit)" in out


def test_clean_source_still_passes(tmp_path, capsys):
    (tmp_path / "a.py").write_text("x = 1\n")
    code, out = _run(capsys, tmp_path)
    assert code == 0 and "No findings" in out and "skipped" not in out


def test_missing_path_is_an_error(tmp_path):
    assert main([str(tmp_path / "nope")]) == 2
