"""FastMCP's own network transports count as HTTP exposure (MCP001/003/006/007).

Before this, `FastMCP(host="0.0.0.0")` + `mcp.run(transport="sse")` - the exact
shape HUNTING.md searches for - produced no findings at all, because only
uvicorn/Starlette/FastAPI were recognised as Python HTTP transports.
"""
import pytest

from mcpaudit.analyzer import analyze_repo


def _scan(tmp_path, src, extra=None):
    (tmp_path / "server.py").write_text(src)
    for name, body in (extra or {}).items():
        (tmp_path / name).write_text(body)
    return analyze_repo(str(tmp_path))[1]


def _ids(findings):
    return sorted(f.rule_id for f in findings)


@pytest.mark.parametrize("src", [
    # Official SDK: host on the constructor, transport on run().
    'from mcp.server.fastmcp import FastMCP\nmcp = FastMCP("db", host="0.0.0.0", port=8000)\nmcp.run(transport="sse")\n',
    'from mcp.server.fastmcp import FastMCP\nmcp = FastMCP("db")\nmcp.settings.host = "0.0.0.0"\nmcp.run(transport="streamable-http")\n',
    # Standalone fastmcp 2.x: host and transport on run().
    'from fastmcp import FastMCP\nmcp = FastMCP("x")\nmcp.run(transport="streamable-http", host="0.0.0.0", port=8000)\n',
    'from fastmcp import FastMCP\nmcp = FastMCP("x")\nmcp.run(transport="http", host="0.0.0.0")\n',
    # Transport chosen by env var with a network default.
    'import os\nfrom fastmcp import FastMCP\nmcp = FastMCP("x")\n'
    'mcp.run(transport=os.getenv("MCP_TRANSPORT", "sse"), host="0.0.0.0")\n',
    'import asyncio\nfrom mcp.server.fastmcp import FastMCP\nmcp = FastMCP("x", host="0.0.0.0")\nasyncio.run(mcp.run_sse_async())\n',
])
def test_exposed_fastmcp_native_transport_is_mcp001(tmp_path, src):
    ids = _ids(_scan(tmp_path, src))
    assert "MCP001" in ids
    assert "MCP004" in ids  # all-interfaces bind: the SDK's localhost guard does not apply


def test_exposed_fastmcp_with_cloud_credential_is_mcp006(tmp_path):
    ids = _ids(_scan(tmp_path,
                     'import os\nfrom mcp.server.fastmcp import FastMCP\n'
                     'DSN = os.environ["DATABASE_URL"]\n'
                     'mcp = FastMCP("db", host="0.0.0.0")\nmcp.run(transport="sse")\n'))
    assert {"MCP001", "MCP006"} <= set(ids)


def test_auth_off_on_exposed_fastmcp_is_high(tmp_path):
    findings = _scan(tmp_path,
                     'import os\nfrom fastmcp import FastMCP\n'
                     'AUTH_ENABLED = False\n'
                     'mcp = FastMCP("x")\nmcp.run(transport="http", host="0.0.0.0")\n')
    mcp003 = [f for f in findings if f.rule_id == "MCP003"]
    assert mcp003 and mcp003[0].severity == "high"


def test_evidence_lines_are_not_duplicated(tmp_path):
    findings = _scan(tmp_path, 'from fastmcp import FastMCP\nmcp = FastMCP("x")\n'
                               'mcp.run(transport="http", host="0.0.0.0")\n')
    ev = next(f for f in findings if f.rule_id == "MCP001").evidence
    assert len(ev) == len(set(ev)) == 1


# --- false-positive guards ---

def test_localhost_fastmcp_is_not_exposed_and_not_mcp004(tmp_path):
    # Default host is 127.0.0.1, and mcp >= 1.23.0 enables DNS-rebinding
    # protection itself for loopback hosts (MCP007 covers older SDKs).
    ids = _ids(_scan(tmp_path, 'from mcp.server.fastmcp import FastMCP\nmcp = FastMCP("x")\n'
                               'mcp.run(transport="streamable-http")\n'))
    assert "MCP001" not in ids and "MCP004" not in ids


def test_localhost_fastmcp_on_vulnerable_sdk_is_mcp007(tmp_path):
    ids = _ids(_scan(tmp_path, 'from mcp.server.fastmcp import FastMCP\nmcp = FastMCP("x")\n'
                               'mcp.run(transport="sse")\n',
                     extra={"requirements.txt": "mcp==1.9.0\n"}))
    assert "MCP007" in ids


@pytest.mark.parametrize("auth_line", [
    'auth = BearerAuthProvider(jwks_uri="https://idp.example/jwks", issuer="x", audience="y")\n',
    'mcp = FastMCP("x", auth=JWTVerifier(jwks_uri="https://idp.example/jwks"))\n',
    'mcp = FastMCP("x", host="0.0.0.0", token_verifier=MyVerifier(), auth=AuthSettings(issuer_url="https://idp.example"))\n',
])
def test_exposed_fastmcp_with_auth_wired_is_not_mcp001(tmp_path, auth_line):
    ids = _ids(_scan(tmp_path, 'from fastmcp import FastMCP\n' + auth_line +
                               'mcp.run(transport="http", host="0.0.0.0")\n'))
    assert "MCP001" not in ids


def test_auth_none_is_not_auth_wired(tmp_path):
    ids = _ids(_scan(tmp_path, 'from fastmcp import FastMCP\nmcp = FastMCP("x", auth=None)\n'
                               'def build(token_verifier: object | None = None): ...\n'
                               'mcp.run(transport="http", host="0.0.0.0")\n'))
    assert "MCP001" in ids


def test_stdio_fastmcp_with_transport_branch_is_not_network(tmp_path):
    # A comparison is not a transport choice; stdio run() is not network.
    ids = _ids(_scan(tmp_path, 'from fastmcp import FastMCP\nmcp = FastMCP("x")\n'
                               'HOST = "0.0.0.0"\n'
                               'if transport == "sse":\n    pass\nmcp.run()\n'))
    assert not ({"MCP001", "MCP004", "MCP007"} & set(ids))
