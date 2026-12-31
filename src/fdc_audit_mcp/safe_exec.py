"""Cross-platform safe filesystem walking, SHA-256 hashing, ANSI sanitization, and shell=False execution."""

from __future__ import annotations

import ast
import hashlib
import os
import platform
import re
import shutil
import subprocess
import sys
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any

from . import __version__
from .models import ToolCheckNote, ToolState, normalize_str_tuple, taxonomy_counts

ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*\x07")

SAFE_GIT_PREFIX: tuple[str, ...] = (
    "git",
    "-c",
    "core.quotepath=false",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "log.showSignature=false",
)

SKIP_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".next",
        ".nuxt",
        "dist",
        "build",
        "target",
        "vendor",
        "third_party",
        ".toolchain",
        ".audit-runs",
        ".fdc-audit",
        "coverage",
        ".idea",
        ".vscode",
    }
)

BINARY_EXTS = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".ico",
        ".bmp",
        ".pdf",
        ".zip",
        ".tar",
        ".gz",
        ".xz",
        ".bz2",
        ".7z",
        ".rar",
        ".woff",
        ".woff2",
        ".ttf",
        ".eot",
        ".otf",
        ".mp3",
        ".mp4",
        ".mov",
        ".avi",
        ".wav",
        ".so",
        ".dll",
        ".dylib",
        ".exe",
        ".bin",
        ".o",
        ".a",
        ".pyc",
        ".class",
        ".jar",
        ".wasm",
        ".sqlite",
        ".db",
    }
)

CODE_AND_CONFIG_EXTS = frozenset(
    {
        ".py",
        ".js",
        ".jsx",
        ".ts",
        ".tsx",
        ".mjs",
        ".cjs",
        ".go",
        ".rs",
        ".java",
        ".kt",
        ".cs",
        ".php",
        ".rb",
        ".dart",
        ".c",
        ".h",
        ".cpp",
        ".hpp",
        ".sh",
        ".bash",
        ".ps1",
        ".sql",
        ".html",
        ".htm",
        ".css",
        ".scss",
        ".sass",
        ".qss",
        ".vue",
        ".svelte",
        ".json",
        ".yaml",
        ".yml",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".env",
        ".xml",
        ".prisma",
        ".graphql",
        ".gql",
        ".service",
        ".timer",
    }
)

SPECIAL_FILENAMES = frozenset(
    {
        "Dockerfile",
        "Makefile",
        "Caddyfile",
        "nginx.conf",
        "Procfile",
        "CONSTRAINTS.md",
        ".env.example",
        ".env.sample",
        ".env.template",
        "requirements.txt",
        "pyproject.toml",
        "package.json",
        "go.mod",
        "Cargo.toml",
        "pubspec.yaml",
        "composer.json",
    }
)

_TEST_DIR_MARKERS = ("/tests/", "/test/", "/pruebas/", "/__tests__/", "/spec/")
_TEST_FILE_SUFFIXES = (
    "_test.py",
    "_prueba.py",
    "_test.go",
    ".test.js",
    ".test.jsx",
    ".test.ts",
    ".test.tsx",
    ".test.mjs",
    ".test.cjs",
    ".spec.js",
    ".spec.jsx",
    ".spec.ts",
    ".spec.tsx",
    "_test.php",
)

_LEADING_DOTSLASH_RE = re.compile(r"^(?:\./)+")

LLM_TRUNCATION_MARKER_RE = re.compile(
    r"^\s*(?:#|//|/\*+)\s*\.\.\.\s*"
    r"(?:existing|rest\s+of|resto\s+del|remaining|omitted|c[oó]digo\s+existente|implementaci[oó]n)",
    re.IGNORECASE,
)

ROUTER_PREFIX_RE = re.compile(
    r"\b(\w+)\s*=\s*(?:APIRouter|Blueprint)\s*\([^)]*(?:prefix|url_prefix)\s*=\s*[\"'](/[^\"']*)[\"']"
)


def extract_router_prefixes(text: str) -> dict[str, str]:
    """Extract FastAPI APIRouter / Flask Blueprint variable -> URL prefix mappings from source text."""
    return {m.group(1): m.group(2).rstrip("/") for m in ROUTER_PREFIX_RE.finditer(text)}


def ast_dotted_name(node: ast.AST) -> str:
    """Resolve an AST Name/Attribute chain into a dotted identifier string."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = ast_dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def iter_ast_function_scope(fn_node: ast.AST) -> Iterator[ast.AST]:
    """Yield AST nodes in fn_node's own execution scope without descending into nested defs, classes, or lambdas."""
    yield fn_node
    stack = list(ast.iter_child_nodes(fn_node))
    while stack:
        cur = stack.pop()
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        yield cur
        stack.extend(ast.iter_child_nodes(cur))


def python_module_candidates(rel_posix: str) -> set[str]:
    """Compute dotted Python module paths for a relative file path (supporting root, src/ layouts, and __init__.py)."""
    p = Path(rel_posix)
    if p.suffix.lower() != ".py":
        return set()
    parts = list(p.with_suffix("").parts)
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    if not parts:
        return set()
    cands = {".".join(parts)}
    if parts[0] == "src" and len(parts) > 1:
        cands.add(".".join(parts[1:]))
    return cands


def resolve_relative_py_module(importer_rel: str, module: str | None, level: int) -> set[str]:
    """Resolve a Python relative import (level >= 1) to candidate dotted module names."""
    p = Path(importer_rel)
    pkg_parts = list(p.parent.parts)
    up = max(0, level - 1)
    if up > len(pkg_parts):
        return set()
    base = pkg_parts[: len(pkg_parts) - up]
    mod_parts = module.split(".") if module else []
    full = base + mod_parts
    if not full:
        return set()
    cands = {".".join(full)}
    if full[0] == "src" and len(full) > 1:
        cands.add(".".join(full[1:]))
    return cands


def git_head_sha(repo_root: Path) -> str:
    """Return the current Git HEAD commit SHA or 'no-git' when unavailable."""
    res, _ = run_cmd_safe([*SAFE_GIT_PREFIX, "rev-parse", "--verify", "HEAD"], cwd=repo_root, timeout=10)
    return res["stdout"].strip() if res["ok"] else "no-git"


def clean_rel_posix(rel_path: str) -> str:
    """Normalize a relative path to POSIX slashes while preserving hidden dot-files/dirs like .github or .env."""
    norm = rel_path.replace("\\", "/").strip()
    norm = _LEADING_DOTSLASH_RE.sub("", norm)
    return norm.lstrip("/")


def strip_ansi_and_truncate(text: str, max_chars: int = 4000) -> str:
    """Remove ANSI escape sequences and bound output length to protect LLM context windows."""
    cleaned = ANSI_ESCAPE_RE.sub("", text or "")
    if max_chars > 0 and len(cleaned) > max_chars:
        omitted = len(cleaned) - max_chars
        return f"{cleaned[:max_chars]}\n...[truncated {omitted} chars]"
    return cleaned


def is_test_file(rel_posix: str, filename: str | None = None) -> bool:
    """Detect test files across English/Spanish and multi-language conventions."""
    norm = "/" + rel_posix.replace("\\", "/").lstrip("/")
    low_norm = norm.lower()
    fn = filename or Path(rel_posix).name
    low_fn = fn.lower()
    if any(marker in low_norm for marker in _TEST_DIR_MARKERS):
        return True
    if low_fn.startswith(("test_", "prueba_")):
        return True
    if fn.endswith("Test.php") and len(fn) > len("Test.php"):
        return True
    if low_fn.endswith(_TEST_FILE_SUFFIXES):
        return True
    return False


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def is_binary_file(path: Path) -> bool:
    if path.suffix.lower() in BINARY_EXTS:
        return True
    try:
        with path.open("rb") as f:
            chunk = f.read(2048)
        return b"\x00" in chunk
    except OSError:
        return True


def is_minified_name(name: str) -> bool:
    low = name.lower()
    return low.endswith(".min.js") or low.endswith(".min.css") or low.endswith(".bundle.js")


def resolve_confined_path(repo_root: Path, rel_path: str) -> Path:
    """Resolve a path strictly inside repo_root; reject null bytes, path traversal or escaping symlinks."""
    if "\x00" in rel_path:
        raise ValueError("Invalid null byte in path.")
    root = repo_root.resolve()
    normalized_rel = rel_path.replace("\\", "/")
    candidate = (root / normalized_rel).resolve()
    if candidate != root and root not in candidate.parents:
        raise ValueError(f"Path escapes repository root: {rel_path}")
    return candidate


def is_confined_regular_file(repo_root: Path, candidate: Path) -> bool:
    """Return True only when candidate is a non-symlink regular file confined inside repo_root."""
    try:
        if "\x00" in str(candidate) or candidate.is_symlink():
            return False
        root = repo_root.resolve()
        resolved = candidate.resolve()
        return resolved.is_file() and resolved.is_relative_to(root)
    except (OSError, ValueError):
        return False


def parse_gomod_requires(text: str) -> list[tuple[str, str]]:
    """Parse go.mod extracting (module, version) pairs exclusively from require directives (blocks or single-line)."""
    requires: list[tuple[str, str]] = []
    in_block = ""
    mod_rx = re.compile(r"^([a-zA-Z0-9._/-]+\.[a-zA-Z0-9._/-]+)\s+(v[0-9][^\s/]*)")
    block_open_rx = re.compile(r"^(require|exclude|replace|retract)\s*\((.*)$")
    single_req_rx = re.compile(r"^require\s+([a-zA-Z0-9._/-]+\.[a-zA-Z0-9._/-]+)\s+(v[0-9][^\s/]*)")

    for raw_line in text.splitlines():
        clean = raw_line.split("//", 1)[0].strip()
        if not clean:
            continue
        if in_block:
            if clean.startswith(")"):
                in_block = ""
                continue
            if in_block == "require" and "=>" not in clean:
                m = mod_rx.match(clean)
                if m:
                    requires.append((m.group(1), m.group(2)))
            continue
        m_blk = block_open_rx.match(clean)
        if m_blk:
            kind = m_blk.group(1)
            rest = m_blk.group(2).strip()
            if ")" in rest:
                inner = rest.split(")", 1)[0].strip()
                if kind == "require" and inner and "=>" not in inner:
                    m = mod_rx.match(inner)
                    if m:
                        requires.append((m.group(1), m.group(2)))
            else:
                in_block = kind
            continue
        m_req = single_req_rx.match(clean)
        if m_req:
            requires.append((m_req.group(1), m_req.group(2)))
    return requires


def resolve_audit_dir(repo_root: Path, audit_dir: str = ".fdc-audit") -> Path:
    """Resolve audit_dir: absolute paths honor OS root aliases (e.g. macOS /tmp -> /private/tmp) while rejecting leaf symlinks; relative paths stay confined inside repo_root."""
    raw = (audit_dir or ".fdc-audit").strip() or ".fdc-audit"
    if "\x00" in raw:
        raise ValueError("Invalid null byte in audit_dir.")
    p = Path(raw)
    if p.is_absolute():
        if p.is_symlink():
            raise ValueError(f"audit_dir cannot be a symlink: {audit_dir}")
        return p.resolve() if p.exists() else (p.parent.resolve() / p.name)
    root = repo_root.resolve()
    cur = root
    for part in Path(raw.replace("\\", "/")).parts:
        if part in ("", "."):
            continue
        cur = cur / part
        if cur.is_symlink():
            raise ValueError(f"audit_dir cannot be a symlink: {audit_dir}")
    return resolve_confined_path(root, raw)


def _read_gitignored_top_dirs(root: Path) -> set[str]:
    """Read simple top-level directory entries (with or without trailing '/') from repo .gitignore."""
    gi = root / ".gitignore"
    if not is_confined_regular_file(root, gi):
        return set()
    ignored: set[str] = set()
    try:
        for line in gi.read_text(encoding="utf-8", errors="replace").splitlines():
            s = line.strip()
            if not s or s.startswith(("#", "!")):
                continue
            had_trailing_slash = s.endswith("/")
            name = s.rstrip("/").lstrip("/")
            if not name or "/" in name or any(ch in name for ch in "*?[]"):
                continue
            if had_trailing_slash or (root / name).is_dir():
                ignored.add(name)
    except OSError:
        return set()
    return ignored


def iter_repo_files(
    repo_root: Path,
    scope: Sequence[str] | str | None = None,
    exclude: Sequence[str] | str | None = None,
    include_tests: bool = True,
    max_file_bytes: int = 1_500_000,
) -> tuple[list[Path], list[dict[str, str]]]:
    """Deterministically walk repo_root returning (files, symlinks_skipped)."""
    root = repo_root.resolve()
    scope_tuple = normalize_str_tuple(scope)
    excl_tuple = normalize_str_tuple(exclude)
    scope_norm = [
        cleaned
        for s in scope_tuple
        if (cleaned := clean_rel_posix(s).rstrip("/")) and cleaned != "."
    ]
    excl_norm = [
        cleaned
        for e in excl_tuple
        if (cleaned := clean_rel_posix(e).rstrip("/"))
    ]
    gitignored_dirs = _read_gitignored_top_dirs(root)

    files: list[Path] = []
    symlinks: list[dict[str, str]] = []

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dp = Path(dirpath)
        at_root = dp == root
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in SKIP_DIRS
            and not (at_root and d in gitignored_dirs)
            and not (dp / d).is_symlink()
        )
        for fn in sorted(filenames):
            p = dp / fn
            rel = p.relative_to(root).as_posix()
            if p.is_symlink():
                try:
                    target = os.readlink(p)
                except OSError:
                    target = "<unreadable>"
                symlinks.append({"path": rel, "target": target})
                continue
            if scope_norm and not any(rel == s or rel.startswith(s + "/") for s in scope_norm):
                continue
            if excl_norm and any(rel == e or rel.startswith(e + "/") for e in excl_norm):
                continue
            if not include_tests and is_test_file(rel, fn):
                continue
            if is_minified_name(fn):
                continue
            try:
                st = p.stat()
            except OSError:
                continue
            if st.st_size > max_file_bytes:
                continue
            ext = p.suffix.lower()
            is_interesting = (
                ext in CODE_AND_CONFIG_EXTS
                or fn in SPECIAL_FILENAMES
                or fn.startswith("Dockerfile")
                or fn.startswith("docker-compose")
                or fn.startswith(".env")
            )
            if not is_interesting:
                continue
            if is_binary_file(p):
                continue
            files.append(p)

    return files, symlinks


def offline_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """Build a safe subprocess environment with offline ecosystem flags (no silent downloads)."""
    env = dict(os.environ)
    env.update(
        {
            "GOTOOLCHAIN": "local",
            "GOPROXY": "off",
            "npm_config_offline": "true",
            "CARGO_NET_OFFLINE": "true",
            "PIP_NO_INDEX": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONUTF8": "1",
            "NO_COLOR": "1",
            "GIT_TERMINAL_PROMPT": "0",
        }
    )
    if extra:
        env.update(extra)
    return env


def check_optional_tool_availability(tool_name: str) -> ToolCheckNote:
    """Check PATH presence via shutil.which without spawning a subprocess."""
    exe = shutil.which(tool_name)
    if exe:
        return ToolCheckNote(
            tool=tool_name,
            state=ToolState.AVAILABLE_NOT_INVOKED.value,
            note=f"Optional external tool '{tool_name}' is available on PATH ({exe}) but was not invoked; native Python analyzer used.",
            fallback_used="native_python_analyzer",
        )
    return ToolCheckNote(
        tool=tool_name,
        state=ToolState.TOOL_UNAVAILABLE.value,
        note=f"Optional external tool '{tool_name}' is not installed on PATH; native Python analyzer used.",
        fallback_used="native_python_analyzer",
    )


def run_cmd_safe(
    argv: list[str],
    cwd: Path,
    timeout: int = 60,
    extra_env: dict[str, str] | None = None,
    max_output_chars: int | None = None,
) -> tuple[dict[str, Any], ToolCheckNote]:
    """Execute a subprocess safely without shell=True, forcing UTF-8 and degrading gracefully if absent."""
    tool_name = argv[0]
    exe = shutil.which(tool_name)
    if exe is None and not Path(tool_name).is_file():
        note = ToolCheckNote(
            tool=tool_name,
            state=ToolState.TOOL_UNAVAILABLE.value,
            note=f"Optional external tool '{tool_name}' is not installed on PATH; native analyzer used instead.",
            fallback_used="native_python_analyzer",
        )
        return {"ok": False, "returncode": None, "stdout": "", "stderr": ""}, note

    try:
        proc = subprocess.run(
            [exe or tool_name, *argv[1:]],
            cwd=str(cwd),
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=offline_env(extra_env),
        )
        raw_stdout = proc.stdout or ""
        raw_stderr = strip_ansi_and_truncate(proc.stderr or "", max_chars=2000)
        if max_output_chars is not None:
            raw_stdout = strip_ansi_and_truncate(raw_stdout, max_chars=max_output_chars)
        note = ToolCheckNote(
            tool=tool_name,
            state=ToolState.EXECUTED.value,
            note=f"Executed '{tool_name}' (exit={proc.returncode}).",
        )
        return {
            "ok": proc.returncode == 0,
            "returncode": proc.returncode,
            "stdout": raw_stdout,
            "stderr": raw_stderr,
        }, note
    except subprocess.TimeoutExpired:
        note = ToolCheckNote(
            tool=tool_name,
            state=ToolState.ERROR.value,
            note=f"Tool '{tool_name}' timed out after {timeout}s.",
            fallback_used="native_python_analyzer",
        )
        return {"ok": False, "returncode": -1, "stdout": "", "stderr": "timeout"}, note
    except OSError as exc:
        note = ToolCheckNote(
            tool=tool_name,
            state=ToolState.ERROR.value,
            note=f"Failed to execute '{tool_name}': {exc}",
            fallback_used="native_python_analyzer",
        )
        return {"ok": False, "returncode": -1, "stdout": "", "stderr": str(exc)}, note


_OPTIONAL_SCANNERS: tuple[tuple[str, list[str], str], ...] = (
    ("git", ["git", "--version"], "Git diff, history secrets & Floor Guard"),
    ("node", ["node", "--version"], "Optional JS syntax verification"),
    ("ruff", ["ruff", "--version"], "Python linting (optional complement)"),
    ("semgrep", ["semgrep", "--version"], "Multi-language SAST (optional)"),
    ("gitleaks", ["gitleaks", "version"], "Secret scanning (optional)"),
    ("bandit", ["bandit", "--version"], "Python SAST (optional)"),
    ("osv-scanner", ["osv-scanner", "--version"], "Dependency CVE scanning (optional)"),
    ("trivy", ["trivy", "--version"], "Container & SCA scanning (optional)"),
    ("syft", ["syft", "version"], "External SBOM enrichment (optional)"),
)


def collect_environment_doctor(cwd: Path | None = None) -> dict[str, Any]:
    """Inspect OS, Python runtime, offline taxonomies, and optional external scanners."""
    work_dir = (cwd or Path.cwd()).resolve()
    scanners: list[dict[str, Any]] = []
    available_count = 0

    for name, cmd, purpose in _OPTIONAL_SCANNERS:
        exe = shutil.which(name)
        if not exe:
            scanners.append(
                {
                    "tool": name,
                    "available": False,
                    "mode": "native_python_analyzer",
                    "version": "",
                    "purpose": purpose,
                }
            )
            continue
        res, _note = run_cmd_safe(cmd, cwd=work_dir, timeout=10, max_output_chars=160)
        first_line = (res["stdout"] or res["stderr"]).strip().splitlines()
        ver_str = strip_ansi_and_truncate(first_line[0], max_chars=120) if first_line else "installed"
        available_count += 1
        scanners.append(
            {
                "tool": name,
                "available": True,
                "mode": "external_cli",
                "version": ver_str,
                "purpose": purpose,
            }
        )

    tax = taxonomy_counts()
    return {
        "fdc_audit_version": __version__,
        "platform": {
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "python_version": platform.python_version(),
            "utf8_mode": bool(getattr(sys.flags, "utf8_mode", 0)),
        },
        "offline_taxonomies": {
            **tax,
            "healthy": tax["cwe_entries"] > 0 and tax["wstg_entries"] > 0 and tax["attack_entries"] > 0,
        },
        "scanners_available": available_count,
        "scanners_total": len(scanners),
        "scanners": scanners,
    }
