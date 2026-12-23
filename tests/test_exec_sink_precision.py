"""MCP002 precision: shell/eval sinks still fire; look-alike method calls don't."""

from mcpaudit.rules import SIGNALS


def _exec_hit(line, lang):
    return any(rx.search(line) for rx, lg in SIGNALS["exec_sink"] if lg in (None, lang))


def test_go_shell_exec_is_flagged():
    for line in ('cmd := exec.Command("sh", "-c", userCmd)',
                 'exec.Command("/bin/bash", "-c", script)',
                 'exec.CommandContext(ctx, "bash", "-c", s)',
                 'exec.Command(`zsh`, "-c", s)',
                 'exec.Command("cmd.exe", "/C", s)',
                 'exec.Command(shellPath, "-c", s)'):
        assert _exec_hit(line, "go"), line


def test_go_non_shell_commands_are_not_flagged():
    # Previously matched because an argument merely contained "sh" or "-c".
    for line in ('cmd := exec.Command("git", "push", remote)',
                 'exec.Command("git", "show", ref)',
                 'exec.CommandContext(ctx, "git", "-c", "user.name=bot", "commit")',
                 'exec.Command("kubectl", "rollout", "restart", "deploy/" + name)'):
        assert not _exec_hit(line, "go"), line


def test_python_builtin_eval_exec_are_flagged():
    for line in ("result = eval(expr)",
                 "exec(code, {})",
                 "return builtins.eval(arguments['expr'])"):
        assert _exec_hit(line, "py"), line


def test_python_method_eval_exec_are_not_flagged():
    for line in ("rows = session.exec(select(User)).all()",
                 "result = await db.exec(stmt)",
                 "model.eval()",
                 "def exec(self, query):",
                 "async def eval(self, sample):"):
        assert not _exec_hit(line, "py"), line


def test_js_eval_and_child_process_exec_are_flagged():
    for line in ("const out = eval(args.code);",
                 "child_process.exec(cmd, cb);",
                 "child_process.execSync(cmd);"):
        assert _exec_hit(line, "js"), line


def test_js_lookalikes_are_not_flagged():
    for line in ("const title = await page.$eval('h1', el => el.textContent);",
                 "await frame.eval(script);",
                 "child_process.execFile('git', ['log'], cb);"):
        assert not _exec_hit(line, "js"), line
