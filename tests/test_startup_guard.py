"""A server that refuses to start unauthenticated in public is not exposed.

Both sides of CVE-2026-49257 are permanent cases: mcp-pinot 3.0.1 (critical) and
the 3.1.0 fix, where OAuth is still off by default.
"""
import pytest

from mcpaudit.analyzer import analyze_repo

HEAD = """
import os, sys, uvicorn
class cfg:
    host = os.getenv("MCP_HOST", "0.0.0.0")
    oauth_enabled = os.getenv("OAUTH_ENABLED", "false").lower() == "true"
_auth = None
if cfg.oauth_enabled:
    token_verifier = JWTVerifier(jwks_uri=uri)
    _auth = OAuthProxy(token_verifier=token_verifier)
mcp = FastMCP("x", auth=_auth)
"""
GUARD = """
def enforce(http_enabled):
    \"\"\"Refuse unauthenticated HTTP on network-reachable addresses.\"\"\"
    if http_enabled and not cfg.oauth_enabled and not _is_loopback_host(cfg.host):
        raise SystemExit("Refusing to start")
"""
MAIN = """
def main():
    enforce(True)
    if cfg.tls:
        uvicorn.run(mcp.http_app(), host=cfg.host)
    else:
        mcp.run(transport="http", host=cfg.host)
"""


def _scan(tmp_path, src, extra=None):
    (tmp_path / "server.py").write_text(src)
    for name, body in (extra or {}).items():
        (tmp_path / name).write_text(body)
    return {f.rule_id: f.severity for f in analyze_repo(str(tmp_path))[1]}


def test_fixed_shape_is_not_critical_even_on_a_public_default(tmp_path):
    found = _scan(tmp_path, HEAD + GUARD + MAIN)
    assert "MCP001" not in found
    assert found["MCP003"] == "medium"  # auth is still off by default


def test_vulnerable_shape_is_critical(tmp_path):
    found = _scan(tmp_path, HEAD + MAIN.replace("    enforce(True)\n", ""))
    assert found["MCP001"] == "critical" and found["MCP003"] == "high"


def _inline(test, body="sys.exit(1)"):
    return HEAD + "if %s:\n    %s\nmcp.run(transport=\"sse\")\n" % (test, body)


@pytest.mark.parametrize("test", [
    "not cfg.oauth_enabled and not is_loopback(cfg.host)",
    "_auth is None and cfg.host not in (\"127.0.0.1\", \"localhost\", \"::1\")",
    "not auth_token and cfg.host in (\"0.0.0.0\", \"::\")",
])
def test_plain_guards_are_recognised(tmp_path, test):
    assert "MCP001" not in _scan(tmp_path, _inline(test))


OK = "not cfg.oauth_enabled and not is_loopback(cfg.host)"


@pytest.mark.parametrize("src", [
    _inline(OK, "print(\"warning: open server\")"),                # only warns
    _inline(OK + " and cfg.strict"),                              # can be switched off
    _inline("cfg.oauth_enabled and not is_loopback(cfg.host)"),  # wrong way round
    _inline("not cfg.oauth_enabled or not is_loopback(cfg.host)", "pass"),
    _inline("not is_loopback(cfg.host)"),                         # not about auth
    _inline("not cfg.oauth_enabled and cfg.host != public_ip"),   # not a loopback test
    HEAD + GUARD + MAIN.replace("    enforce(True)\n", ""),       # never called
    HEAD + GUARD + MAIN.replace("enforce(True)", "enforce(False)"),
    HEAD + GUARD + MAIN.replace("enforce(True)", "if cfg.debug: enforce(True)"),
    HEAD + GUARD + MAIN.replace("    enforce(True)\n", "") + "    enforce(True)\n",  # too late
    HEAD + GUARD.replace("    if http", "    if cfg.skip: return\n    if http") + MAIN,
    HEAD + GUARD + MAIN + "def other():\n    mcp.run(transport=\"sse\")\n",  # second way in
    HEAD + GUARD + "enforce(True)\ndef enforce(x): pass\n" + MAIN,  # redefined
    HEAD + GUARD + MAIN.replace("    enforce(True)",
        "    try:\n        enforce(True)\n    except SystemExit:\n        pass"),
])
def test_unclear_guards_are_still_critical(tmp_path, src):
    assert _scan(tmp_path, src).get("MCP001") == "critical"


def test_unguarded_start_in_another_file_is_critical(tmp_path):
    extra = {"alt.py": "from server import mcp\nmcp.run(\"sse\")\n"}
    assert _scan(tmp_path, HEAD + GUARD + MAIN, extra).get("MCP001") == "critical"


def test_public_bind_in_another_language_is_critical(tmp_path):
    extra = {"web.js": "app.listen(3000, \"0.0.0.0\");\n"}
    assert _scan(tmp_path, HEAD + GUARD + MAIN, extra).get("MCP001") == "critical"
