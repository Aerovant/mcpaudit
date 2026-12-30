"""Signal patterns and finding metadata for the MCP server audit.

The scanner extracts low-level *signals* from source lines; the analyzer
correlates them per repository into *findings*. Keeping the two separate is
what lets a single defensive string (e.g. an all-interfaces address inside an
allow-list) avoid being mistaken for a vulnerable bind.
"""

from __future__ import annotations

import re

SEVERITIES = ["low", "medium", "high", "critical"]

# --- language detection ---
LANG_BY_EXT = {
    ".py": "py",
    ".ts": "js", ".tsx": "js", ".mts": "js", ".cts": "js",
    ".js": "js", ".jsx": "js", ".mjs": "js", ".cjs": "js",
    ".go": "go",
}
SKIP_DIRS = {".git", "node_modules", "dist", "build", "vendor", ".venv",
             "venv", "__pycache__", ".mypy_cache", "coverage", ".next",
             "test", "tests", "__tests__", "testdata", "e2e", "spec"}
# Skipped like the rest, but counted: a published npm package often has all its
# code here, and skipping all of it must not read as a clean result.
BUILD_DIRS = {"dist", "build"}
TYPE_DECL = re.compile(r"\.d\.[cm]?ts$", re.IGNORECASE)  # types only, no code to check
SKIP_FILE = re.compile(r"\.(?:test|spec)\.|[._]test\.|^conftest\.py$", re.IGNORECASE)

# Third-party code copied straight into the repo tree (not under node_modules/.venv).
# Hits inside these are the dependency's own code, not the project's, so they're
# skipped — otherwise every repo that vendors the MCP SDK, uvicorn or pydantic
# would be flagged for the library's example/transport code.
VENDOR_PATH = re.compile(
    r"(?:^|/)(?:"
    r"uvicorn|pydantic|pydantic_core|pydantic_settings|starlette|anyio|httpx|httpcore|"
    r"sniffio|certifi|h11|h2|idna|click|fastapi|boto3|botocore|openai|anthropic|"
    r"site-packages|dist-packages|python-sdk"
    r")/|(?:^|/)examples?/",
    re.IGNORECASE,
)
MAX_FILE_BYTES = 1_000_000

# --- signals ---
# Each signal: name -> list of (compiled regex, langs or None for any).
# A comparison (`host === "0.0.0.0"`) tests the address, it does not bind to it.
_ALL_IFACE = r"""(?<![=!]=)(?<![=!]=\s)["'](?:0\.0\.0\.0|::0?|0)["'](?!\s*[=!]=)"""
_BIND_KW = r"\b(?:host|listen|bind|serve|uvicorn|run|sse|http)\b"


def _rx(pattern, flags=re.IGNORECASE):
    return re.compile(pattern, flags)


SIGNALS = {
    # Binding to all interfaces, in a context that looks like an actual bind
    # (an all-interfaces literal AND a binding keyword on the same line).
    "bind_all": [
        (re.compile(_ALL_IFACE + r".*" + _BIND_KW, re.IGNORECASE), None),
        (re.compile(_BIND_KW + r".*" + _ALL_IFACE, re.IGNORECASE), None),
    ],
    # The server speaks an HTTP/SSE transport (vs stdio-only, which isn't network-exposed).
    "http_transport": [
        (_rx(r"SSEServerTransport|StreamableHTTPServerTransport|streamableHttp"), None),
        (_rx(r"express\(\)|app\.listen\(|createServer\("), "js"),
        # aiohttp only as a *server* (aiohttp.web / web.Application): the client-only
        # `import aiohttp` is common in stdio servers and is not a listening transport.
        (_rx(r"uvicorn\.run\(|FastAPI\(|Starlette\(|starlette|aiohttp\.web|from\s+aiohttp\s+import\s+web\b|Flask\(|HTTPServer\("), "py"),
        (_rx(r"http\.ListenAndServe\(|gin\.|mux\.|chi\."), "go"),
    ],
    # FastMCP's own network transports (official SDK `mcp.server.fastmcp` and
    # standalone `fastmcp`): mcp.run(transport="sse" | "streamable-http" | "http"),
    # the run_*_async() variants, and the *_app() ASGI factories. Kept apart from
    # http_transport because the official SDK (>= 1.23.0) turns DNS-rebinding
    # protection on by itself when FastMCP's host is loopback, so these count as
    # network exposure for MCP001/003/006/007 and the all-interfaces MCP004 case,
    # not for the localhost-only MCP004 case. Assignment only: `transport == "sse"`
    # is a branch, not a choice.
    "py_native_http": [
        (_rx(r"""\btransport\s*=\s*["'](?:sse|streamable[-_]http|http)["']"""), "py"),
        (_rx(r"""\btransport\w*\s*=\s*os\.(?:getenv|environ\.get)\([^)]*,\s*["'](?:sse|streamable[-_]http|http)["']"""), "py"),
        (_rx(r"\.(?:sse_app|streamable_http_app|http_app)\(|\brun_(?:sse|streamable_http|http)_async\("), "py"),
    ],
    # Auth is opt-in and defaults off.
    "auth_off": [
        (_rx(r"oauth[_ ]?enabled\s*[:=]\s*False"), "py"),
        (_rx(r"require[_ ]?auth\w*\s*[:=]\s*False"), None),
        (_rx(r"auth[_ ]?enabled\s*[:=]\s*(?:False|false)\b"), None),
        (_rx(r"""AUTH[_ ]?ENABLED["']?\s*,\s*["']false"""), None),
        (_rx(r"""(?:oauth|auth)[_ ]?enabled.*os\.getenv\([^)]*["']false"""), "py"),
        (_rx(r"enable[_ ]?auth\s*[:=]\s*false"), "js"),
        # Opt-in from the environment: unset means off (`requireAuth = process.env.X === "true"`).
        (_rx(r"""(?:require|enable)[_ ]?auth\w*\s*[:=]\s*process\.env\.\w+\s*===?\s*["']true["']"""), "js"),
    ],
    # Auth actually wired into request handling (mitigating).
    "auth_wired": [
        # requireAuth as middleware or a call, or set to true. Not the config flag
        # being declared or defaulted (`requireAuth: false`, `requireAuth = env === "true"`,
        # `requireAuth?: boolean`, `opts.requireAuth ?? false`): that hid MCP001.
        (_rx(r"authMiddleware|requireAuth\b(?!\s*(?:[:?|]|=(?!=)))|requireAuth\s*[:=]\s*true\b"
             r"|verifyToken\(|checkAuth\("), "js"),
        (_rx(r"validate_auth_header\s*\(|verify_token\s*\(|check_auth\s*\(|Depends\(\s*\w*auth"), "py"),
        # With or without a mount path: app.use(auth) / app.use("/mcp", authenticateToken).
        (_rx(r"""app\.use\(\s*(?:["'][^"']*["']\s*,\s*)?\w*[Aa]uth"""), "js"),
        (_rx(r"@require_auth|require_auth\s*=\s*True|require_auth\s*:\s*True"), None),
        # FastMCP auth: FastMCP(auth=BearerAuthProvider(...) / JWTVerifier(...)) in
        # standalone fastmcp; token_verifier= / auth_server_provider= in the
        # official SDK. `auth=None` and `token_verifier: X | None = None` do not count.
        (_rx(r"\bauth\s*=\s*\w*(?:Provider|Verifier|AuthSettings)\(|\b(?:token_verifier|auth_server_provider)\s*=\s*(?!None\b)\w"), "py"),
    ],
    # Origin validation / DNS-rebinding protection (mitigating).
    "origin_check": [
        (_rx(r"is_valid_origin|validate_origin|check_origin|is_potential_dns_rebinding"), None),
        (_rx(r"allowed[_ ]?hosts|allowedHosts|buildDefaultAllowedHosts"), None),
        (_rx(r"DNSRebindingProtection|enableDnsRebindingProtection"), None),
        # TS SDK >= 1.24.0 middleware for custom Express apps (GHSA-w48q-cv73-mx4w).
        (_rx(r"hostHeaderValidation\("), "js"),
        # Hand-written or SDK Origin guards as named in the official reference
        # servers (modelcontextprotocol/servers): origin_allowed(),
        # LocalhostOriginMiddleware, localhostOriginValidation /
        # localhostHostValidation from @modelcontextprotocol/node. Deliberately
        # not CORS settings (allow_origins / cors({origin})): CORS does not stop
        # a rebinding page, since the request is same-origin to the browser.
        # Call sites only, and exact names: "disableOriginValidation" must not count.
        (_rx(r"(?<!def )\borigin_allowed\(|\w*OriginMiddleware\s*\(|add_middleware\(\s*\w*OriginMiddleware"
             r"|\blocalhost(?:Origin|Host)Validation\b|(?<!function )\bvalidateOrigin\("), None),
    ],
    # TS SDK >= 1.24.0 createMcpExpressApp() enables DNS-rebinding protection by
    # default, but only when bound to localhost — so it mitigates MCP004 only
    # when no all-interfaces bind is present.
    "sdk_localhost_guard": [
        (_rx(r"createMcpExpressApp\("), "js"),
    ],
    # Command/code execution sinks.
    "exec_sink": [
        # Shell-invoking sinks only. A bare spawn()/execFile() with an argument
        # array and no shell is the safe pattern and is deliberately not flagged.
        # eval( only as a free call: not page.$eval()/frame.eval() (Puppeteer/
        # Playwright), and child_process.exec only — not the safe .execFile().
        (_rx(r"execSync\(|child_process\.exec(?:Sync)?\(|\bcp\.exec\(|(?<![\w.$])eval\(|shell\s*:\s*true"), "js"),
        # The common idiom: exec/execSync destructured from child_process, often
        # wrapped as execAsync = promisify(exec) (e.g. CVE-2025-53107). The bare
        # exec(...) call is ambiguous with RegExp.prototype.exec, so flag the
        # import / promisify line instead. execFile is excluded by \b.
        (_rx(r"""\{[^}]*\bexec(?:Sync)?\b[^}]*\}\s*=\s*require\(\s*["'](?:node:)?child_process"""), "js"),
        (_rx(r"""import\s*\{[^}]*\bexec(?:Sync)?\b[^}]*\}\s*from\s*["'](?:node:)?child_process"""), "js"),
        (_rx(r"promisify\(\s*(?:\w+\.)?exec\s*\)"), "js"),
        # `.*` (not `[^)]*`) so nested calls like " ".join(args) don't hide shell=True.
        # eval/exec only as the builtins: not method calls such as SQLModel's
        # session.exec(select(...)) or torch's model.eval(), and not `def exec(`.
        (_rx(r"os\.system\(|subprocess\.\w+\(.*shell\s*=\s*True|os\.popen\("
             r"|(?<![\w.])(?<!def )(?:eval|exec)\(|builtins\.(?:eval|exec)\("), "py"),
        (_rx(r"create_subprocess_shell\("), "py"),
        # Only when the program is a shell (sh/bash/zsh/dash/ksh, cmd.exe), or a
        # variable named *shell* run with -c. The old `[^)]*(?:sh|...)` matched any
        # argument containing "sh" (git push, git show), and missed CommandContext.
        (_rx(r"""exec\.Command(?:Context)?\(\s*(?:\w+\s*,\s*)?"""
             r"""(?:["`](?:/usr)?(?:/bin/)?(?:ba|z|da|k)?sh["`]|["`]cmd(?:\.exe)?["`]"""
             r"""|\w*shell\w*\s*,\s*["`][-/]c["`])"""), "go"),
    ],
    # The server is backed by a cloud / service / data credential. When this
    # combines with an exposed, unauthenticated transport, the impact is access
    # to whatever that credential can reach — the differentiated finding.
    "cred_backed": [
        (_rx(r"AWS_ACCESS_KEY|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|aws_access_key_id"), None),
        (_rx(r"GITLAB[_A-Z]*TOKEN|PERSONAL_ACCESS_TOKEN|GITHUB_TOKEN|\bGH_TOKEN\b"), None),
        (_rx(r"DATABASE_URL|POSTGRES|MYSQL|MONGODB?_URI|connection[_ ]?string|\bDSN\b"), None),
        (_rx(r"K8S_TOKEN|KUBECONFIG|kube_?config|service[_-]?account[_-]?token"), None),
        (_rx(r"AZURE_[A-Z_]*(?:KEY|SECRET|TOKEN)|GOOGLE_APPLICATION_CREDENTIALS|GCP_[A-Z_]*KEY"), None),
    ],
    # Possible cleartext credential storage/logging.
    "cleartext_cred": [
        (_rx(r"(?:token|secret|password|api[_-]?key)\b.{0,30}"
             r"(?:open\(|writeFile|fs\.write|\.write\(|logger\.|console\.log|\bprint\()"), None),
    ],
}

# Signals that indicate a network transport handler file (for scoping exec sinks).
TOOL_PATH_HINT = re.compile(r"(?:^|/)(?:tools?|handlers?|server|mcp)(?:/|\.|_)", re.IGNORECASE)

# rule_id -> (default severity, title, remediation)
RULES = {
    "MCP001": (
        "critical",
        "HTTP/SSE transport binds all interfaces with no authentication wired or on by default",
        "Bind to localhost by default, and require authentication on every MCP route "
        "before any non-loopback bind is allowed. An exposed, unauthenticated MCP server "
        "is a remote tool-execution endpoint for anyone who can reach the port.",
    ),
    "MCP002": (
        "high",
        "Command/code execution sink in a tool handler",
        "Never build a shell command from tool input. Use argument arrays without a shell, "
        "validate against an allow-list, and drop eval/exec on model-supplied data.",
    ),
    "MCP003": (
        "high",
        "Authentication is opt-in and defaults off",
        "Default authentication on. Require it whenever the transport is not loopback-only.",
    ),
    "MCP004": (
        "medium",
        "HTTP transport with no Origin / DNS-rebinding validation",
        "Validate the Origin header and the Host against an allow-list so a browser-based "
        "DNS-rebinding attack cannot reach the server. This applies to localhost-only "
        "servers too: DNS rebinding is how a web page reaches 127.0.0.1 "
        "(CVE-2025-66414, CVE-2025-49596). On the TS SDK, use >= 1.24.0 with "
        "createMcpExpressApp() or hostHeaderValidation().",
    ),
    "MCP005": (
        "low",
        "Possible cleartext credential handling",
        "Do not write tokens, keys or passwords to disk or logs in cleartext.",
    ),
    "MCP007": (
        "medium",
        "MCP SDK version with a published DNS-rebinding advisory",
        "Upgrade the SDK: @modelcontextprotocol/sdk >= 1.24.0 (CVE-2025-66414) or Python "
        "mcp >= 1.23.0 (CVE-2025-66416), and raise the floor of the version range so a "
        "lockfile refresh cannot go back. Older SDKs leave DNS-rebinding protection off by "
        "default, so a web page can reach an unauthenticated localhost HTTP/SSE server. "
        "If you cannot upgrade, enable the protection explicitly (enableDnsRebindingProtection "
        "with allowedHosts, or TransportSecuritySettings in Python).",
    ),
    "MCP006": (
        "critical",
        "Exposed unauthenticated transport is backed by a cloud/service credential",
        "This is the high-impact case: an unauthenticated caller reaches tools that act "
        "with the server's cloud/data credential, so the exposure is access to whatever "
        "that credential can reach (the account, the database, the repo). Fix the auth "
        "exposure first; scope the credential to least privilege second.",
    ),
}
