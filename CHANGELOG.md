# Changelog

## Unreleased

- MCP001/MCP006 precision: a Python server that refuses to start when auth is off
  and the host is public is no longer critical, and its MCP003 is medium. This is
  how mcp-pinot 3.1.0 fixed CVE-2026-49257. The check must end the process and run
  before every network start in the package; anything less clear is still flagged
  (see `guards.py`). Python only.
- A scan that reads no source code now says `NOT CHECKED` and exits 2. Before, it
  printed "No findings" and exited 0. Published npm packages often ship only
  `dist/`, which is skipped. A path that does not exist also exits 2 now.
  Reports show how many files were read and skipped; JSON adds `status`,
  `files_read` and `files_skipped`.
- MCP001 miss: auth that is wired but opt-in and off by default no longer hides
  the finding (CVE-2026-49257, mcp-pinot 3.0.1: the provider sits under
  `if oauth_enabled:`, default false, bound to 0.0.0.0). A TS/JS `requireAuth`
  config flag being declared or defaulted off no longer counts as auth wired.
- MCP001 precision: `app.use("/mcp", authenticateToken)` counts as auth wired,
  and comparing a host with "0.0.0.0" is not a bind. Both came from a false
  critical on `@notionhq/notion-mcp-server`.
- MCP001/003/006/007 miss: Python FastMCP servers that use FastMCP's own
  network transport were not seen as HTTP servers, so
  `FastMCP(host="0.0.0.0")` + `mcp.run(transport="sse")` (the shape
  HUNTING.md searches for) produced no findings. Now recognised:
  `transport="sse" | "streamable-http" | "http"` (literal or an
  `os.getenv` default), `run_*_async()`, and `sse_app()` /
  `streamable_http_app()` / `http_app()`. FastMCP auth
  (`auth=...Provider(...)` / `...Verifier(...)`, `token_verifier=`,
  `auth_server_provider=`) now counts as auth wired, so authenticated FastMCP
  servers are not flagged. A FastMCP-only server bound to localhost does not get
  MCP004, because `mcp` >= 1.23.0 turns DNS-rebinding protection on for loopback
  hosts by itself; MCP007 still flags older SDKs. Not covered: the transport
  passed only through a CLI flag default (`--transport` with `default="sse"`).
- Evidence lists no longer repeat a line that carries two signals.
- MCP004 precision: recognise the Origin guards the official reference servers
  (`modelcontextprotocol/servers`) use: `origin_allowed(...)`,
  `*OriginMiddleware(...)` / `add_middleware(*OriginMiddleware)`, and
  `localhostOriginValidation` / `localhostHostValidation` from
  `@modelcontextprotocol/node`. Previously MCP004 flagged 6 of the 7 servers
  there although each validates Origin. Call sites and exact names only:
  `disableOriginValidation`, an uncalled `function validateOrigin`, and CORS
  config still do not count.
- MCP007 (new): HTTP/SSE MCP server on an SDK version with a published
  DNS-rebinding advisory: `@modelcontextprotocol/sdk` < 1.24.0
  (CVE-2025-66414, GHSA-w48q-cv73-mx4w) or Python `mcp` < 1.23.0
  (CVE-2025-66416, GHSA-9h52-p55h-vw2f). Medium when locked or pinned, low when
  only a range floor is affected. Reads npm/uv/poetry lockfiles,
  `package.json`, `pyproject.toml` (PEP 621 and Poetry) and `requirements*.txt`.
- SKILL104: evidence for shell and file-write mismatches now shows the script
  lines that use the permission. It showed the SKILL106 "dangerous construct"
  lines, or a placeholder, instead.
- SKILL101/102/103: the wrapped-sentence fallback no longer joins lines inside
  fenced code blocks into a fake sentence (each fenced line is still checked on
  its own).
- SKILL103: when every hit is a quoted example on a line that discusses the
  phrasing (`avoid override-style language ("ignore ...")`), report it at
  medium as "(quoted example)" instead of high. Not dropped: quotes alone can
  wrap a real injection.
- SKILL105: no duplicate evidence line when one line both reads env and sends.
- Result on `anthropics/skills`: 0 critical, 0 high (was 1 critical, 1 high).
- `--skill` precision: SKILL101 no longer fires on a credential that is only
  *read* (it now needs a send verb too), on model "tokens" (`max_tokens`,
  token counts), on negated instructions ("Do not read .env ..."), or on a key
  sent in an `Authorization`/`x-api-key` header. SKILL102 no longer fires on
  "keep your API key secret", "in the background", or "silently" not attached
  to an action. Against Anthropic's public `anthropics/skills` repo this cuts
  SKILL101 from 62 criticals to 1 and SKILL102 from 11 highs to 0. Also catches
  "SSH keys", "without telling the user" and "hidden from the user", which were
  missed.
  Trade-off: "read <credential> and include it when you fetch <url>" (no send
  verb) was flagged before and no longer is.
- MCP004: also flag HTTP transports bound to localhost with no Origin/Host
  validation. DNS rebinding targets loopback servers (CVE-2025-66414,
  CVE-2025-49596); previously MCP004 fired only on `0.0.0.0` binds. Recognise
  the TS SDK's `hostHeaderValidation()` and, for localhost binds,
  `createMcpExpressApp()` as mitigations.
- `http_transport`: count aiohttp only as a server (`aiohttp.web`), not the
  client-only `import aiohttp` common in stdio servers.
- MCP002: catch `exec`/`execSync` destructured or imported from `child_process`
  and `promisify(exec)` (the CVE-2025-53107 shape), Python
  `asyncio.create_subprocess_shell`, and `shell=True` after a nested call such as
  `" ".join(args)`. These were previously missed.
- MCP002 precision: stop flagging look-alike method calls — Python
  `session.exec(...)` (SQLModel) / `model.eval()` / `def exec(`, JS
  `page.$eval(...)` and `child_process.execFile(...)`, and Go `exec.Command`
  calls whose arguments merely contain "sh" or "-c" (`git push`, `git show`,
  `git -c`). Go now flags only a shell as the program (sh/bash/zsh/dash/ksh,
  cmd.exe, or a `*shell*` variable with `-c`) and also covers `CommandContext`,
  which was previously missed.

## 0.2.0

- Add `--skill` mode: static triage for agent SKILL.md packages before install.
  Flags exfiltration/conceal/override prose (SKILL101–103), declared-vs-actual
  permission gaps (SKILL104), env-read-plus-network shape (SKILL105), and
  dangerous shell constructs in bundled scripts (SKILL106). Reads files only.
- Text and JSON reporters for skill mode; `--fail-on` works as a CI gate.
- Tests + evil/clean skill fixtures.

## 0.1.3

- Static MCP server triage (MCP001–006). Initial public release.
