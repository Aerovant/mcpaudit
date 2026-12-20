# Changelog

## Unreleased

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
