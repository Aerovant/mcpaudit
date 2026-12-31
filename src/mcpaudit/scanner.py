"""Walk a repository and extract signals from source lines. No code is executed."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass

from . import guards as G
from . import manifests as M
from . import rules as R

_LINE_COMMENT = {
    "py": re.compile(r"(^|\s)#.*$"),
    "js": re.compile(r"//.*$"),
    "go": re.compile(r"//.*$"),
}
_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)


@dataclass
class Hit:
    signal: str
    path: str
    line: int
    text: str


@dataclass
class Coverage:
    """What a scan actually read, so "no findings" can be told from "not checked"."""
    files_read: int = 0          # source files with code in them
    skipped_build: int = 0       # source files under dist/ or build/
    skipped_large: int = 0       # over MAX_FILE_BYTES
    unreadable: int = 0

    @property
    def checked(self) -> bool:
        return self.files_read > 0


def _lang(path: str):
    return R.LANG_BY_EXT.get(os.path.splitext(path)[1].lower())


def _strip_comments(source: str, lang: str) -> list:
    """Return a list of (line_number, code_without_comments).

    Comments are blanked, not removed, so line numbers stay accurate. This stops
    defensive annotations (which often mention "0.0.0.0", "injection", etc.) from
    being scored as signals.
    """
    source = _BLOCK_COMMENT.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), source)
    out = []
    pattern = _LINE_COMMENT.get(lang)
    for i, line in enumerate(source.splitlines(), 1):
        code = pattern.sub(lambda m: m.group(1) if m.lastindex else "", line) if pattern else line
        out.append((i, code))
    return out


def _is_source(name: str) -> bool:
    return (os.path.splitext(name)[1].lower() in R.LANG_BY_EXT
            and not R.SKIP_FILE.search(name) and not R.TYPE_DECL.search(name))


def _count_build_sources(root: str) -> int:
    n = 0
    for _, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in R.SKIP_DIRS - R.BUILD_DIRS]
        n += sum(1 for name in filenames if _is_source(name))
    return n


def scan_file(path: str, rel: str, coverage: Coverage | None = None) -> list:
    coverage = coverage if coverage is not None else Coverage()
    if R.VENDOR_PATH.search(rel.replace("\\", "/")):
        return []  # vendored third-party code, not the project's own
    lang = _lang(path)
    try:
        if os.path.getsize(path) > R.MAX_FILE_BYTES:
            coverage.skipped_large += 1
            return []
        with open(path, encoding="utf-8", errors="replace") as fh:
            source = fh.read()
    except OSError:
        coverage.unreadable += 1
        return []

    hits = []
    has_code = False
    for line_no, code in _strip_comments(source, lang or ""):
        if not code.strip():
            continue
        has_code = True
        for signal, patterns in R.SIGNALS.items():
            for regex, langs in patterns:
                if langs is not None and lang != langs:
                    continue
                if regex.search(code):
                    hits.append(Hit(signal, rel, line_no, code.strip()[:200]))
                    break  # one hit per signal per line is enough
    if lang == "py" and has_code:
        for signal, lines in zip(("startup_guarded", "startup_unguarded"), G.startup_guard(source)):
            hits.extend(Hit(signal, rel, n, "") for n in lines)
    if has_code and lang and not R.TYPE_DECL.search(path):
        coverage.files_read += 1
    return hits


def scan_repo(root: str, coverage: Coverage | None = None) -> list:
    """Return all signal hits under root, skipping vendored and build directories.

    Pass a Coverage to learn how much source was read and what was skipped.
    """
    coverage = coverage if coverage is not None else Coverage()
    hits = []
    root = os.path.abspath(root)
    if os.path.isfile(root):
        return scan_file(root, os.path.basename(root), coverage)
    for dirpath, dirnames, filenames in os.walk(root):
        for d in dirnames:
            if d in R.BUILD_DIRS:
                coverage.skipped_build += _count_build_sources(os.path.join(dirpath, d))
        dirnames[:] = [d for d in dirnames if d not in R.SKIP_DIRS]
        for name in filenames:
            if M.is_manifest(name):
                full = os.path.join(dirpath, name)
                rel = os.path.relpath(full, root)
                if not R.VENDOR_PATH.search(rel.replace("\\", "/")):
                    hits.extend(M.scan_manifest(full, rel, Hit, R.MAX_FILE_BYTES))
                continue
            if os.path.splitext(name)[1].lower() not in R.LANG_BY_EXT:
                continue
            if R.SKIP_FILE.search(name):
                continue
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root)
            hits.extend(scan_file(full, rel, coverage))
    return hits
