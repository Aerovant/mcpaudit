import pytest
import json
import os

from mcpaudit.analyzer import analyze, analyze_repo, Finding
from mcpaudit.scanner import scan_file, _strip_comments, Hit
from mcpaudit.cli import main

HERE = os.path.dirname(__file__)
VULN = os.path.join(HERE, "fixtures", "vuln_server")
SAFE = os.path.join(HERE, "fixtures", "safe_server")


def _ids(findings):
    return sorted(f.rule_id for f in findings)


def test_vendored_dependency_paths_are_skipped():
    from mcpaudit.rules import VENDOR_PATH
    for p in ("python-sdk/examples/servers/simple-auth/server.py",
              "time/uvicorn/server.py", "time/pydantic_settings/sources.py",
              "src/examples/demo.py", "vendor/starlette/applications.py"):
        assert VENDOR_PATH.search(p), p
    for p in ("app/main.py", "src/myserver/transport.py", "server.py"):
        assert not VENDOR_PATH.search(p), p


def test_multi_segment_test_filenames_are_skipped():
    from mcpaudit.rules import SKIP_FILE
    for name in ("http-security.spec.unit.ts", "server.test.integration.ts",
                 "foo_test.go", "conftest.py"):
        assert SKIP_FILE.search(name), name
    for name in ("server.ts", "manifest.py", "testament.py"):
        assert not SKIP_FILE.search(name), name


def test_comments_are_stripped_so_annotations_dont_score():
    # A defensive comment mentioning the bad bind must not produce a bind_all hit.
    src = 'x = 1  # beware host="0.0.0.0" here\nactual = 2\n'
    out = _strip_comments(src, "py")
    assert '0.0.0.0' not in out[0][1]
    assert out[0][0] == 1 and out[1][0] == 2  # line numbers preserved


def test_bind_all_needs_a_bind_context_not_a_bare_literal():
    hits = scan_file.__wrapped__ if hasattr(scan_file, "__wrapped__") else scan_file
    # a literal inside an allow-list set, with no bind keyword, is not flagged
    from mcpaudit.rules import SIGNALS
    bind_patterns = SIGNALS["bind_all"]
    detection_set_line = 'ALL_INTERFACES = new Set(["0.0.0.0", "::"])'
    assert not any(rx.search(detection_set_line) for rx, _ in bind_patterns)
    bind_line = 'app.listen(3000, "0.0.0.0")'
    assert any(rx.search(bind_line) for rx, _ in bind_patterns)


def test_vulnerable_fixture_triggers_core_findings():
    hits, findings = analyze_repo(VULN)
    ids = _ids(findings)
    assert "MCP001" in ids  # exposed + unauthenticated
    assert "MCP002" in ids  # exec sink
    assert "MCP003" in ids  # auth opt-in off
    assert "MCP004" in ids  # no origin check
    assert "MCP006" in ids  # exposed AND cloud-credential-backed
    # MCP001 is critical and sorted first
    assert findings[0].rule_id == "MCP001" and findings[0].severity == "critical"


def test_safe_fixture_is_clean_of_the_exposure_finding():
    hits, findings = analyze_repo(SAFE)
    ids = _ids(findings)
    # auth is wired and host defaults to localhost -> no MCP001/MCP004
    assert "MCP001" not in ids
    assert "MCP004" not in ids
    assert "MCP002" not in ids


def test_auth_off_alone_is_medium_not_high():
    hits = [Hit("auth_off", "config.py", 10, "oauth_enabled: bool = False")]
    findings = analyze(hits)
    assert _ids(findings) == ["MCP003"]
    assert findings[0].severity == "medium"  # no exposed transport alongside it


def test_cli_exit_codes_and_json(capsys, tmp_path):
    assert main([VULN]) == 1
    out = capsys.readouterr().out
    assert "MCP001" in out

    assert main([VULN, "--format", "json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["critical"] >= 1

    assert main([SAFE, "--fail-on", "high"]) == 0

    missing = tmp_path / "nope"
    # a missing path is an error: a typo must not pass a CI gate
    assert main([str(missing)]) == 2


def _exec_hit(line, lang):
    from mcpaudit.rules import SIGNALS
    return any(rx.search(line) for rx, lg in SIGNALS["exec_sink"] if lg in (None, lang))


def test_exec_sink_catches_destructured_and_promisified_child_process_exec():
    # The CVE-2025-53107 shape (git-mcp-server): execAsync = promisify(exec).
    for line in ("const { exec } = require('child_process');",
                 "const { exec, spawn } = require(\"node:child_process\");",
                 "import { execSync } from 'child_process';",
                 "import { exec as run } from 'node:child_process';",
                 "const execAsync = promisify(exec);",
                 "const execAsync = util.promisify(child_process.exec);"):
        assert _exec_hit(line, "js"), line


def test_exec_sink_ignores_safe_child_process_and_regexp_exec():
    for line in ("const { execFile, spawn } = require('child_process');",
                 "import { spawn } from 'node:child_process';",
                 "const run = promisify(execFile);",
                 "const m = pattern.exec(input);",
                 "spawn('git', ['log', ref]);"):
        assert not _exec_hit(line, "js"), line


def test_exec_sink_python_shell_variants():
    for line in ("subprocess.run(' '.join(args), shell=True)",
                 "proc = await asyncio.create_subprocess_shell(cmd)"):
        assert _exec_hit(line, "py"), line
    for line in ("proc = await asyncio.create_subprocess_exec('git', 'log', ref)",
                 "subprocess.run(['git', 'log', ref])",
                 "subprocess.run(cmd, shell=False)"):
        assert not _exec_hit(line, "py"), line


def _scan_src(tmp_path, name, src):
    (tmp_path / name).write_text(src)
    return _ids(analyze_repo(str(tmp_path))[1])


def test_mcp004_fires_on_localhost_http_without_origin_check(tmp_path):
    # DNS rebinding targets localhost-bound servers (CVE-2025-66414): a
    # loopback bind alone is not a mitigation.
    ids = _scan_src(tmp_path, "server.ts",
                    'import express from "express";\n'
                    'import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";\n'
                    'const app = express();\n'
                    'app.listen(3000, "127.0.0.1");\n')
    assert "MCP004" in ids
    assert "MCP001" not in ids  # not exposed on all interfaces


def test_mcp004_silent_with_sdk_host_validation(tmp_path):
    ids = _scan_src(tmp_path, "server.ts",
                    'import { hostHeaderValidation } from "@modelcontextprotocol/sdk/server/middleware.js";\n'
                    'const app = express();\n'
                    'app.use(hostHeaderValidation(["localhost"]));\n'
                    'app.listen(3000, "127.0.0.1");\n')
    assert "MCP004" not in ids


def test_mcp004_create_mcp_express_app_only_mitigates_localhost(tmp_path):
    local = tmp_path / "local"
    local.mkdir()
    assert "MCP004" not in _scan_src(local, "server.ts",
                                     'const app = createMcpExpressApp();\n'
                                     'app.listen(3000, "127.0.0.1");\n')
    exposed = tmp_path / "exposed"
    exposed.mkdir()
    # The SDK default protection applies only to localhost binds.
    assert "MCP004" in _scan_src(exposed, "server.ts",
                                 'const app = createMcpExpressApp();\n'
                                 'app.listen(3000, "0.0.0.0");\n')


def test_stdio_server_using_aiohttp_client_is_not_http_transport(tmp_path):
    ids = _scan_src(tmp_path, "server.py",
                    "import aiohttp\n"
                    "from mcp.server.fastmcp import FastMCP\n"
                    "mcp = FastMCP('weather')\n"
                    "async def fetch(url):\n"
                    "    async with aiohttp.ClientSession() as s:\n"
                    "        return await s.get(url)\n"
                    "mcp.run()\n")
    assert "MCP004" not in ids


def test_aiohttp_web_server_is_http_transport(tmp_path):
    ids = _scan_src(tmp_path, "server.py",
                    "from aiohttp import web\n"
                    "app = web.Application()\n"
                    "web.run_app(app, host='127.0.0.1', port=8080)\n")
    assert "MCP004" in ids


# --- MCP004 recognises the Origin guards used by the official reference servers ---

@pytest.mark.parametrize("name,src", [
    ("transport.py",
     "import uvicorn\nfrom starlette.datastructures import Headers\n"
     "app = LocalhostOriginMiddleware(server.streamable_http_app(host=host))\n"
     "uvicorn.run(app, host='127.0.0.1')\n"),
    ("sse.ts",
     "import { localhostOriginValidation } from '@modelcontextprotocol/node';\n"
     "const app = express();\napp.use(localhostOriginValidation());\napp.listen(3001, '127.0.0.1');\n"),
    ("server.py",
     "import uvicorn\napp = Starlette()\napp.add_middleware(LocalhostOriginMiddleware)\n"
     "uvicorn.run(app, host='127.0.0.1')\n"),
])
def test_mcp004_silent_with_reference_server_origin_guards(tmp_path, name, src):
    (tmp_path / name).write_text(src)
    _, findings = analyze_repo(str(tmp_path))
    assert "MCP004" not in _ids(findings)


@pytest.mark.parametrize("src", [
    # A flag that turns validation off is not a mitigation.
    "const app = express();\nconst opts = { disableOriginValidation: true };\napp.listen(3001, '127.0.0.1');\n",
    # Defining a guard without calling it is not a mitigation.
    "const app = express();\nfunction validateOrigin(o) { return true; }\napp.listen(3001, '127.0.0.1');\n",
    # CORS is not DNS-rebinding protection.
    "const app = express();\napp.use(cors({ origin: 'http://localhost:3000' }));\napp.listen(3001, '127.0.0.1');\n",
])
def test_mcp004_still_fires_without_a_real_origin_guard(tmp_path, src):
    (tmp_path / "server.ts").write_text(src)
    _, findings = analyze_repo(str(tmp_path))
    assert "MCP004" in _ids(findings)

# --- MCP007: MCP SDK version with a published DNS-rebinding advisory ------------

_TS_HTTP = ("import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';\n"
            "app.listen(3000, '127.0.0.1');\n")
_PY_HTTP = 'from mcp.server.fastmcp import FastMCP\nmcp = FastMCP("x")\nimport uvicorn\nuvicorn.run(app, host="127.0.0.1")\n'


def _repo(tmp_path, files):
    for name, body in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body)
    _, findings = analyze_repo(str(tmp_path))
    return {f.rule_id: f for f in findings}


def test_mcp007_npm_lockfile_old_sdk_is_medium(tmp_path):
    lock = json.dumps({"lockfileVersion": 3, "packages": {
        "node_modules/@modelcontextprotocol/sdk": {"version": "1.20.2"}}})
    f = _repo(tmp_path, {"server.ts": _TS_HTTP, "package-lock.json": lock,
                         "package.json": json.dumps({"dependencies": {"@modelcontextprotocol/sdk": "^1.20.0"}})})
    assert f["MCP007"].severity == "medium"
    assert "1.20.2" in f["MCP007"].evidence[0] and "CVE-2025-66414" in f["MCP007"].evidence[0]


def test_mcp007_npm_range_floor_only_is_low(tmp_path):
    f = _repo(tmp_path, {"server.ts": _TS_HTTP,
                         "package.json": json.dumps({"dependencies": {"@modelcontextprotocol/sdk": "^1.17.0"}})})
    assert f["MCP007"].severity == "low"


def test_mcp007_python_uv_lock_and_requirements(tmp_path):
    lock = '[[package]]\nname = "mcp"\nversion = "1.9.4"\nsource = { registry = "https://pypi.org/simple" }\n'
    f = _repo(tmp_path, {"server.py": _PY_HTTP, "uv.lock": lock})
    assert f["MCP007"].severity == "medium" and "CVE-2025-66416" in f["MCP007"].evidence[0]
    f = _repo(tmp_path / "b", {"server.py": _PY_HTTP, "requirements.txt": "mcp[cli]==1.22.0\nhttpx\n"})
    assert f["MCP007"].severity == "medium"


def test_mcp007_pyproject_pep621_and_poetry(tmp_path):
    f = _repo(tmp_path, {"server.py": _PY_HTTP,
                         "pyproject.toml": '[project]\ndependencies = ["mcp[cli]>=1.2.0", "httpx"]\n'})
    assert f["MCP007"].severity == "low"
    f = _repo(tmp_path / "b", {"server.py": _PY_HTTP,
                               "pyproject.toml": '[tool.poetry.dependencies]\nmcp = { version = "1.10.0", extras = ["cli"] }\n'})
    assert f["MCP007"].severity == "medium"


@pytest.mark.parametrize("files", [
    # Patched versions.
    {"server.ts": _TS_HTTP, "package.json": json.dumps({"dependencies": {"@modelcontextprotocol/sdk": "^1.24.0"}})},
    {"server.py": _PY_HTTP, "requirements.txt": "mcp>=1.23.0\n"},
    # Unpinned: resolves to latest, nothing to say.
    {"server.py": _PY_HTTP, "requirements.txt": "mcp\n"},
    # Look-alike package names.
    {"server.py": _PY_HTTP, "requirements.txt": "fastmcp==2.0.0\nmcp-server-git==0.1.0\nlangchain-mcp==0.1\n"},
    # stdio server: advisory does not apply.
    {"server.py": "from mcp.server.stdio import stdio_server\n", "requirements.txt": "mcp==1.9.0\n"},
    # Old SDK but protection enabled explicitly.
    {"server.ts": _TS_HTTP + "new StreamableHTTPServerTransport({ enableDnsRebindingProtection: true, allowedHosts: ['127.0.0.1'] });\n",
     "package.json": json.dumps({"dependencies": {"@modelcontextprotocol/sdk": "1.20.0"}})},
    # Vendored example manifests are skipped.
    {"server.ts": _TS_HTTP, "examples/demo/package.json": json.dumps({"dependencies": {"@modelcontextprotocol/sdk": "1.0.0"}})},
])
def test_mcp007_silent(tmp_path, files):
    assert "MCP007" not in _repo(tmp_path, files)


def test_version_compare_prerelease():
    from mcpaudit.manifests import _affected
    assert _affected("1.24.0-beta.1", "1.24.0")
    assert not _affected("1.24.0", "1.24.0")
    assert not _affected("2.0.0", "1.24.0")
    assert _affected("0.9", "1.23.0")


_EXPOSED_TS = (
    'import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";\n'
    'import express from "express";\n'
    '{auth}\n'
    'const app = express();\n'
    'app.post("/mcp", {route});\n'
    'app.listen(3000, "0.0.0.0");\n'
)


def _sig_hit(signal, line, lang="js"):
    from mcpaudit.rules import SIGNALS
    return any(rx.search(line) for rx, lg in SIGNALS[signal] if lg in (None, lang))


@pytest.mark.parametrize("auth_line", [
    "const config = { port: 3000, requireAuth: false };",
    'const requireAuth = process.env.REQUIRE_AUTH === "true";',
    "const requireAuth = opts.requireAuth ?? false;",
    "interface Opts { requireAuth?: boolean }",
])
def test_mcp001_not_hidden_by_a_requireauth_flag_that_is_off(tmp_path, auth_line):
    # A config flag named requireAuth used to count as "auth wired" whatever its
    # value, so an all-interfaces server with auth off lost its critical finding.
    src = _EXPOSED_TS.replace("{auth}", auth_line).replace("{route}", "handler")
    assert "MCP001" in _scan_src(tmp_path, "server.ts", src)


@pytest.mark.parametrize("auth_line,route", [
    ('import { requireAuth } from "./auth.js";', "requireAuth, handler"),
    ("const config = { requireAuth: true };", "handler"),
    ("", "authMiddleware, handler"),
])
def test_mcp001_still_silent_when_requireauth_is_wired(tmp_path, auth_line, route):
    src = _EXPOSED_TS.replace("{auth}", auth_line).replace("{route}", route)
    assert "MCP001" not in _scan_src(tmp_path, "server.ts", src)


def test_env_opt_in_auth_is_auth_off_but_opt_out_is_not():
    assert _sig_hit("auth_off", 'const requireAuth = process.env.REQUIRE_AUTH === "true";')
    assert _sig_hit("auth_off", "enableAuth: process.env.ENABLE_AUTH == 'true',")
    # Default on: unset env leaves auth enabled.
    assert not _sig_hit("auth_off", 'const requireAuth = process.env.REQUIRE_AUTH !== "false";')
