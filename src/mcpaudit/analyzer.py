"""Correlate per-file signals into repository-level findings."""

from __future__ import annotations

from dataclasses import asdict, dataclass

from . import rules as R
from .scanner import scan_repo


@dataclass
class Finding:
    rule_id: str
    severity: str
    title: str
    evidence: list  # list of "path:line  text"
    remediation: str

    def to_dict(self) -> dict:
        return asdict(self)


def _loc(hit) -> str:
    return "%s:%d  %s" % (hit.path, hit.line, hit.text)


def _by_signal(hits) -> dict:
    out = {}
    for h in hits:
        out.setdefault(h.signal, []).append(h)
    return out


def _make(rule_id, hits, severity=None) -> Finding:
    default_sev, title, remediation = R.RULES[rule_id]
    return Finding(
        rule_id=rule_id,
        severity=severity or default_sev,
        title=title,
        # One line can carry two signals (bind and transport in the same call).
        evidence=list(dict.fromkeys(_loc(h) for h in hits))[:8],
        remediation=remediation,
    )


def analyze(hits) -> list:
    sig = _by_signal(hits)
    findings = []

    has_http = "http_transport" in sig
    # FastMCP's own transports are network exposure too (see rules.py).
    has_net = has_http or "py_native_http" in sig
    net_hits = sig.get("http_transport", []) + sig.get("py_native_http", [])
    bind_all = sig.get("bind_all", [])
    auth_wired = "auth_wired" in sig
    auth_off = sig.get("auth_off", [])
    origin_ok = "origin_check" in sig

    # MCP001 — the money finding: network transport, all-interfaces bind, no auth wired.
    # Auth that is wired but opt-in and off by default is still an open server as
    # shipped (CVE-2026-49257, mcp-pinot: `if oauth_enabled:` around the provider).
    # Not exposed: a Python server that exits when auth is off and the host is public.
    refuses_to_start = ("startup_guarded" in sig and "startup_unguarded" not in sig
                        and all(h.path.endswith(".py") for h in bind_all))
    exposed = has_net and bind_all and (not auth_wired or auth_off) and not refuses_to_start
    if exposed:
        findings.append(_make("MCP001", bind_all + net_hits[:2]))

    # MCP006 — exposed AND backed by a cloud/service credential: the high-impact case.
    if exposed and "cred_backed" in sig:
        findings.append(_make("MCP006", sig["cred_backed"]))

    # MCP003 — auth opt-in and off by default.
    if auth_off:
        # High when it combines with an exposed HTTP transport, else medium.
        sev = "high" if (has_net and bind_all and not refuses_to_start) else "medium"
        findings.append(_make("MCP003", auth_off, severity=sev))

    # MCP004 — HTTP transport without origin / DNS-rebinding validation.
    # Not gated on bind_all: DNS rebinding targets *localhost* servers — a web
    # page rebinds its own hostname to 127.0.0.1 and talks to the local port
    # (CVE-2025-66414 in the TS SDK, CVE-2025-49596 in MCP Inspector). The MCP
    # transport spec requires servers to validate Origin on every connection.
    if has_net and not origin_ok:
        if bind_all:
            findings.append(_make("MCP004", bind_all))
        elif has_http and "sdk_localhost_guard" not in sig:
            findings.append(_make("MCP004", sig["http_transport"]))

    # MCP007 — MCP SDK version with a published DNS-rebinding advisory. Only for
    # servers with an HTTP/SSE transport (the advisories do not affect stdio) and
    # no explicit Origin/Host validation (which the old SDKs need to be safe).
    # A locked or pinned version is medium; a range whose floor is affected is
    # low, since a fresh install may resolve to a patched release.
    if has_net and not origin_ok:
        if "vuln_sdk_pinned" in sig:
            findings.append(_make("MCP007", sig["vuln_sdk_pinned"]))
        elif "vuln_sdk_range" in sig:
            findings.append(_make("MCP007", sig["vuln_sdk_range"], severity="low"))

    # MCP002 — exec sinks, prioritising those in tool/handler files.
    exec_hits = sig.get("exec_sink", [])
    if exec_hits:
        tool_hits = [h for h in exec_hits if R.TOOL_PATH_HINT.search(h.path)] or exec_hits
        findings.append(_make("MCP002", tool_hits))

    # MCP005 — possible cleartext credential handling.
    if "cleartext_cred" in sig:
        findings.append(_make("MCP005", sig["cleartext_cred"]))

    findings.sort(key=lambda f: -R.SEVERITIES.index(f.severity))
    return findings


def analyze_repo(root: str, coverage=None) -> tuple:
    hits = scan_repo(root, coverage)
    return hits, analyze(hits)
