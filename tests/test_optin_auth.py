"""Auth that ships switched off is not auth; auth on a mounted path is."""
import pytest

from mcpaudit.analyzer import analyze_repo

PINOT = """
import os
oauth_enabled = os.getenv("OAUTH_ENABLED", "false").lower() == "true"
_auth = None
if oauth_enabled:
    token_verifier = JWTVerifier(jwks_uri=uri)
    _auth = OAuthProxy(token_verifier=token_verifier)
mcp = FastMCP("x", auth=_auth)
mcp.run(transport="http", host="0.0.0.0")
"""

TS = """
const app = express();
%s
app.post("/mcp", (req, res) => new StreamableHTTPServerTransport({}).handleRequest(req, res));
app.listen(3000, "0.0.0.0");
"""


def _ids(tmp_path, name, src):
    (tmp_path / name).write_text(src)
    return [f.rule_id for f in analyze_repo(str(tmp_path))[1]]


def test_cve_2026_49257_shape_is_critical(tmp_path):
    ids = _ids(tmp_path, "server.py", PINOT)
    assert "MCP001" in ids and "MCP003" in ids


def test_conditional_middleware_with_env_opt_in_is_critical(tmp_path):
    src = TS % ('const requireAuth = process.env.REQUIRE_AUTH === "true";\n'
                'if (requireAuth) app.use("/mcp", bearerCheck);')
    assert "MCP001" in _ids(tmp_path, "server.ts", src)


@pytest.mark.parametrize("line", [
    'app.use("/mcp", authenticateToken);',
    "app.use('/mcp', authMiddleware);",
    "app.use(authenticateToken);",
])
def test_auth_middleware_is_not_flagged(tmp_path, line):
    assert "MCP001" not in _ids(tmp_path, "server.ts", TS % line)


@pytest.mark.parametrize("cond", [
    "host === '0.0.0.0'", 'host == "0.0.0.0"', 'host !== "0.0.0.0"', '"0.0.0.0" === host',
])
def test_comparing_a_host_is_not_a_bind(tmp_path, cond):
    src = "const app = express();\nif (%s) { warn(host); }\napp.listen(port, host);\n" % cond
    assert "MCP001" not in _ids(tmp_path, "server.ts", src)
