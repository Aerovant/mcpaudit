# Changelog

## Unreleased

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

## 0.2.0

- Add `--skill` mode: static triage for agent SKILL.md packages before install.
  Flags exfiltration/conceal/override prose (SKILL101–103), declared-vs-actual
  permission gaps (SKILL104), env-read-plus-network shape (SKILL105), and
  dangerous shell constructs in bundled scripts (SKILL106). Reads files only.
- Text and JSON reporters for skill mode; `--fail-on` works as a CI gate.
- Tests + evil/clean skill fixtures.

## 0.1.3

- Static MCP server triage (MCP001–006). Initial public release.
