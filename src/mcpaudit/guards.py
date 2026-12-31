"""Find Python servers that refuse to start when they would be open to the network.

mcp-pinot fixed CVE-2026-49257 this way: OAuth is still off by default, but the
server exits if HTTP is on, auth is off and the host is not loopback. Such a
server is not exposed, whatever its default host is.

Suppressing a critical finding on a wrong guess is worse than a false alarm, so
this only accepts the plain shape and says no to everything else:

- one ``if`` that joins, with ``and``, an auth-is-off test and a host-is-public
  test. The only extra condition allowed is an ``http``-named flag. Any other
  condition (``and strict_mode``) could switch the check off.
- its body ends the process: ``raise`` or ``sys.exit(...)``. A warning is not a guard.
- it runs before *every* call in the package that starts a network server: as an
  earlier statement in the same block or an enclosing one, directly or through a
  function in the same file whose first real statement it is.
"""

from __future__ import annotations

import ast
import re

_AUTH = re.compile(r"auth|token|api_?key", re.IGNORECASE)
_LOOPBACK = re.compile(r"loopback|localhost|is_local(?:_|$)", re.IGNORECASE)
_HOST = re.compile(r"host|bind|addr", re.IGNORECASE)
_SERVER = re.compile(r"mcp|server|app", re.IGNORECASE)
_PUBLIC = {"0.0.0.0", "::"}
_LOCAL = {"127.0.0.1", "localhost", "::1"}
_FUNCS = (ast.FunctionDef, ast.AsyncFunctionDef)


def _name(node) -> str:
    if isinstance(node, ast.Attribute):
        return node.attr
    return node.id if isinstance(node, ast.Name) else ""


def _strings(node) -> set:
    if isinstance(node, ast.Constant):
        return {node.value}
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return {e.value if isinstance(e, ast.Constant) else None for e in node.elts}
    return {None}


def _auth_is_off(node) -> bool:
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return bool(_AUTH.search(_name(node.operand)))
    return (isinstance(node, ast.Compare) and len(node.ops) == 1
            and isinstance(node.ops[0], ast.Is) and _strings(node.comparators[0]) == {None}
            and isinstance(node.comparators[0], ast.Constant)
            and bool(_AUTH.search(_name(node.left))))


def _host_is_public(node) -> bool:
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        call = node.operand
        return isinstance(call, ast.Call) and bool(_LOOPBACK.search(_name(call.func)))
    if not (isinstance(node, ast.Compare) and len(node.ops) == 1 and _HOST.search(_name(node.left))):
        return False
    values, op = _strings(node.comparators[0]), node.ops[0]
    if isinstance(op, (ast.NotIn, ast.NotEq)):
        return values <= _LOCAL
    if isinstance(op, ast.In):
        return _PUBLIC <= values
    return False


def _exits(stmt) -> bool:
    if isinstance(stmt, ast.Raise):
        return True
    return (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call)
            and _name(stmt.value.func) in {"exit", "_exit"})


def _is_guard(stmt) -> bool:
    if not (isinstance(stmt, ast.If) and isinstance(stmt.test, ast.BoolOp)
            and isinstance(stmt.test.op, ast.And) and _exits(stmt.body[-1])):
        return False
    # Nothing in the body may leave it before the exit.
    if any(not isinstance(s, (ast.Expr, ast.Assign)) for s in stmt.body[:-1]):
        return False
    parts = stmt.test.values
    rest = [p for p in parts if not _auth_is_off(p) and not _host_is_public(p)]
    return (any(map(_auth_is_off, parts)) and any(map(_host_is_public, parts))
            and all("http" in _name(p).lower() for p in rest))


def _guard_functions(tree) -> set:
    names, seen = set(), set()
    for fn in tree.body:
        if not isinstance(fn, _FUNCS):
            continue
        body = [s for s in fn.body
                if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant))]
        if fn.name in seen or isinstance(fn, ast.AsyncFunctionDef) or fn.decorator_list:
            names.discard(fn.name)
        elif body and _is_guard(body[0]):
            names.add(fn.name)
        seen.add(fn.name)
    return names


def _calls_guard(stmt, guard_functions) -> bool:
    if not (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call)
            and isinstance(stmt.value.func, ast.Name) and stmt.value.func.id in guard_functions):
        return False
    args = stmt.value.args + [k.value for k in stmt.value.keywords]
    return not any(isinstance(a, ast.Constant) and not a.value for a in args)


def _starts_network_server(call) -> bool:
    name = _name(call.func)
    owner = _name(call.func.value) if isinstance(call.func, ast.Attribute) else ""
    kw = {k.arg: k.value for k in call.keywords}
    if name in {"run", "run_async"}:
        if owner in {"asyncio", "anyio", "subprocess"}:
            return False
        if "transport" in kw:
            return _strings(kw["transport"]) != {"stdio"}
        if owner == "uvicorn" or {"host", "port", None} & set(kw):
            return True
        # mcp.run("sse"), server.run(transport); but not parser.run(query)
        return bool(call.args) and _strings(call.args[0]) != {"stdio"} and bool(
            _SERVER.search(owner) or "transport" in _name(call.args[0]).lower()
            or _strings(call.args[0]) & {"sse", "http", "streamable-http"})
    return (name in {"serve", "serve_forever", "HTTPServer", "ThreadingHTTPServer", "run_app",
                     "TCPSite", "create_server", "start_server"}
            or bool(re.fullmatch(r"run_\w*(?:http|sse)\w*", name)))


def startup_guard(source: str) -> tuple:
    """``(guarded, unguarded)``: line numbers of calls that start a network server."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        return [], [1]  # cannot tell, so never treat the package as guarded
    functions = _guard_functions(tree)
    guarded, unguarded = [], []

    def visit(node, safe):
        if isinstance(node, _FUNCS + (ast.Lambda, ast.ClassDef)):
            safe = False  # runs later, not after the statements around it
        if isinstance(node, ast.Call) and _starts_network_server(node):
            (guarded if safe else unguarded).append(node.lineno)
        for _, value in ast.iter_fields(node):
            if isinstance(value, list) and value and isinstance(value[0], ast.stmt):
                block_safe = safe
                for stmt in value:
                    visit(stmt, block_safe)
                    block_safe = block_safe or _is_guard(stmt) or _calls_guard(stmt, functions)
            else:
                for child in value if isinstance(value, list) else [value]:
                    if isinstance(child, ast.AST):
                        visit(child, safe)

    visit(tree, False)
    return guarded, unguarded
