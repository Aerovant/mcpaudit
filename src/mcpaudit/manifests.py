"""Dependency-manifest checks: MCP SDK versions with a published security advisory.

Reads lockfiles and manifests only; resolves nothing over the network. A lockfile
gives the version actually installed, so it is preferred. A manifest gives a
version *range*; when the lowest version that range allows is affected, that is
reported separately and at lower severity, because a fresh install may well
resolve to a patched release.
"""

from __future__ import annotations

import json
import os
import re

# One entry per advisory. Ranges from the GitHub advisories, cross-checked on osv.dev.
ADVISORIES = [
    {
        "ecosystem": "npm",
        "package": "@modelcontextprotocol/sdk",
        "fixed": "1.24.0",
        "ids": "CVE-2025-66414 / GHSA-w48q-cv73-mx4w",
        "what": "DNS-rebinding protection not enabled by default for HTTP/SSE servers",
    },
    {
        "ecosystem": "pypi",
        "package": "mcp",
        "fixed": "1.23.0",
        "ids": "CVE-2025-66416 / GHSA-9h52-p55h-vw2f",
        "what": "DNS-rebinding protection not enabled by default for HTTP/SSE servers",
    },
]
_BY_ECO = {a["ecosystem"]: a for a in ADVISORIES}

MANIFEST_NAMES = {
    "package.json", "package-lock.json",
    "pyproject.toml", "uv.lock", "poetry.lock",
}
_REQUIREMENTS = re.compile(r"^requirements[\w.-]*\.(?:txt|in)$", re.IGNORECASE)


def is_manifest(name: str) -> bool:
    return name in MANIFEST_NAMES or bool(_REQUIREMENTS.match(name))


def _parse(version: str):
    """'1.23.0' -> ((1, 23, 0), is_prerelease). None if not a plain version."""
    m = re.match(r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?([-+.]?[0-9A-Za-z.-]*)$", version.strip())
    if not m:
        return None
    nums = tuple(int(x or 0) for x in m.group(1, 2, 3))
    suffix = m.group(4) or ""
    pre = bool(suffix) and not suffix.startswith("+")
    return nums, pre


def _affected(version: str, fixed: str) -> bool:
    v, f = _parse(version), _parse(fixed)
    if not v or not f:
        return False
    # 1.24.0-beta.1 precedes 1.24.0, so it is still affected.
    return v[0] < f[0] or (v[0] == f[0] and v[1])


# --- range floors ---------------------------------------------------------------
# Only the shapes that state a floor: exact pins, ^ ~ >= = (npm) and == ~= >= ^ ~
# (Python/Poetry). Anything else ("*", "latest", git/file/workspace refs, "<2")
# is skipped rather than guessed.
_NPM_SPEC = re.compile(r"^\s*(\^|~|>=|=)?\s*v?(\d[\w.+-]*)\s*$")
_PY_SPEC = re.compile(r"^\s*(===|==|~=|>=|\^|~)?\s*(\d[\w.+-]*)\s*$")


def _floor(spec: str, rx):
    """(floor_version, exact) for a single-clause spec, else None."""
    for clause in re.split(r"\s*(?:,|\|\|)\s*|\s+(?=[<>=^~])", spec.strip()):
        m = rx.match(clause)
        if m:
            op = m.group(1) or ""
            return m.group(2), op in ("", "=", "==", "===")
    return None


def _line_of(text: str, needle: str) -> int:
    i = text.find(needle)
    return text.count("\n", 0, i) + 1 if i >= 0 else 1


def _hit(Hit, signal, rel, line, eco, version, how):
    adv = _BY_ECO[eco]
    return Hit(signal, rel, line,
               "%s %s (%s; fixed in %s: %s) [%s]"
               % (adv["package"], version, adv["what"], adv["fixed"], adv["ids"], how))


# --- npm ------------------------------------------------------------------------

def _npm_lock(text, rel, Hit):
    try:
        data = json.loads(text)
    except ValueError:
        return []
    pkg = _BY_ECO["npm"]["package"]
    version = None
    entry = (data.get("packages") or {}).get("node_modules/" + pkg)  # lockfile v2/v3
    if isinstance(entry, dict):
        version = entry.get("version")
    if not version:
        entry = (data.get("dependencies") or {}).get(pkg)  # lockfile v1
        if isinstance(entry, dict):
            version = entry.get("version")
    if version and _affected(version, _BY_ECO["npm"]["fixed"]):
        return [_hit(Hit, "vuln_sdk_pinned", rel, _line_of(text, '"node_modules/%s"' % pkg)
                     if '"node_modules/%s"' % pkg in text else _line_of(text, '"%s"' % pkg),
                     "npm", version, "locked")]
    return []


def _npm_manifest(text, rel, Hit):
    try:
        data = json.loads(text)
    except ValueError:
        return []
    pkg = _BY_ECO["npm"]["package"]
    for section in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        spec = (data.get(section) or {}).get(pkg)
        if not isinstance(spec, str):
            continue
        fl = _floor(spec, _NPM_SPEC)
        if fl and _affected(fl[0], _BY_ECO["npm"]["fixed"]):
            signal = "vuln_sdk_pinned" if fl[1] else "vuln_sdk_range"
            return [_hit(Hit, signal, rel, _line_of(text, '"%s"' % pkg), "npm", spec,
                         "pinned in package.json" if fl[1] else "range floor in package.json")]
    return []


# --- Python ---------------------------------------------------------------------
# The distribution is exactly "mcp": not fastmcp, mcp-server-x, or langchain-mcp.
_PY_REQ = re.compile(r"""(?<![\w.-])mcp(?:\[[^\]]*\])?(?![\w.-])\s*([^;#"'\n]*)""", re.IGNORECASE)
_LOCK_PKG = re.compile(r'\[\[package\]\]\s*\nname\s*=\s*"mcp"\s*\nversion\s*=\s*"([^"]+)"')
_POETRY_DEP = re.compile(r"""^\s*mcp\s*=\s*(?:"([^"]+)"|\{[^}]*version\s*=\s*"([^"]+)")""",
                         re.MULTILINE | re.IGNORECASE)


def _py_lock(text, rel, Hit):
    m = _LOCK_PKG.search(text)
    if m and _affected(m.group(1), _BY_ECO["pypi"]["fixed"]):
        return [_hit(Hit, "vuln_sdk_pinned", rel, _line_of(text, m.group(0)), "pypi",
                     m.group(1), "locked")]
    return []


def _py_spec_hits(text, rel, Hit, candidates):
    for spec, needle in candidates:
        fl = _floor(spec, _PY_SPEC)
        if fl and _affected(fl[0], _BY_ECO["pypi"]["fixed"]):
            signal = "vuln_sdk_pinned" if fl[1] else "vuln_sdk_range"
            return [_hit(Hit, signal, rel, _line_of(text, needle), "pypi", spec.strip(),
                         "pinned" if fl[1] else "range floor")]
    return []


def _requirements(text, rel, Hit):
    cands = []
    for line in text.splitlines():
        code = line.split("#", 1)[0].strip()
        m = _PY_REQ.match(code)
        if m and m.group(1).strip():
            cands.append((m.group(1), line))
    return _py_spec_hits(text, rel, Hit, cands)


def _pyproject(text, rel, Hit):
    cands = []
    # PEP 621 / PEP 735 strings: "mcp[cli]>=1.2.0"
    for m in re.finditer(r"""["']\s*(mcp(?:\[[^\]]*\])?\s*[^"';]*)""", text, re.IGNORECASE):
        r = _PY_REQ.match(m.group(1))
        if r and r.group(1).strip():
            cands.append((r.group(1), m.group(0)))
    # Poetry: mcp = "^1.2" / mcp = { version = "^1.2", extras = [...] }
    for m in _POETRY_DEP.finditer(text):
        cands.append((m.group(1) or m.group(2), m.group(0)))
    return _py_spec_hits(text, rel, Hit, cands)


_HANDLERS = {
    "package-lock.json": _npm_lock,
    "package.json": _npm_manifest,
    "uv.lock": _py_lock,
    "poetry.lock": _py_lock,
    "pyproject.toml": _pyproject,
}


def scan_manifest(path: str, rel: str, Hit, max_bytes: int) -> list:
    name = os.path.basename(path)
    handler = _HANDLERS.get(name) or (_requirements if _REQUIREMENTS.match(name) else None)
    if handler is None:
        return []
    try:
        # Lockfiles can be large; still cap them.
        if os.path.getsize(path) > max_bytes * 20:
            return []
        with open(path, encoding="utf-8", errors="replace") as fh:
            return handler(fh.read(), rel, Hit)
    except OSError:
        return []
