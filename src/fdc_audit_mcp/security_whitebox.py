"""Pillar 5: White-Box Cybersecurity (11 Domains with Python AST Analysis, Sibling Auth Matrix, Scope Substitution, Primitives, SAST/Secrets/SCA)."""

from __future__ import annotations

import ast
import json
import math
import re
import tomllib
from collections import defaultdict
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import httpx

from .models import (
    PrimitiveRecord,
    compute_adjusted_cvss,
    logger,
    lookup_cwe,
    normalize_asset_criticality,
    normalize_exposure,
)
from .safe_exec import (
    SAFE_GIT_PREFIX,
    SKIP_DIRS,
    check_optional_tool_availability,
    extract_router_prefixes,
    is_confined_regular_file,
    iter_repo_files,
    parse_gomod_requires,
    run_cmd_safe,
)

_WEB_EXTS = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".html", ".htm", ".vue", ".svelte"})
_CI_SHELL_EXTS = frozenset({".yml", ".yaml", ".sh", ".bash", ""})

# 11 White-Box Attack-Class Domains (Python uses AST for Domains 1-JWT, 9-chmod, 10 & 11; file-type scoped to prevent noise)
_DOMAIN_RULES: list[dict[str, Any]] = [
    {
        "domain": "1_web_auth_oauth_jwt",
        "cwe": "CWE-522",
        "cvss_base": 7.5,
        "allowed_exts": _WEB_EXTS,
        "pattern": re.compile(r"localStorage\.setItem\s*\([^)]*(token|jwt|session|auth|key)|\?token=", re.I),
        "message": "Sensitive token in localStorage or URL query string (?token=).",
    },
    {
        "domain": "2_client_dom_xss",
        "cwe": "CWE-79",
        "cvss_base": 6.8,
        "allowed_exts": _WEB_EXTS,
        "pattern": re.compile(r"\.innerHTML\s*=|dangerouslySetInnerHTML|document\.write\s*\(|v-html\s*="),
        "message": "Potential DOM XSS sink (innerHTML/dangerouslySetInnerHTML/document.write).",
    },
    {
        "domain": "3_data_isolation_cache",
        "cwe": "CWE-639",
        "cvss_base": 5.3,
        "allowed_exts": frozenset({".py", ".js", ".ts", ".go", ".php", ".rb", ".java"}),
        "pattern": re.compile(r"\b(?:redis|memcache)\.get\s*\(", re.I),
        "message": "Shared cache lookup — verify tenant/user scoping key to prevent cross-tenant cache leak.",
    },
    {
        "domain": "4_rpc_graphql_ws",
        "cwe": "CWE-285",
        "cvss_base": 7.2,
        "allowed_exts": frozenset({".py", ".js", ".ts", ".go", ".php", ".rb", ".java"}),
        "pattern": re.compile(r"introspection\s*[:=]\s*True|graphql_ide\s*=\s*True|allow_origins\s*=\s*\[\s*[\"']\*[\"']\s*\]"),
        "message": "Permissive CORS wildcard (*) or GraphQL introspection enabled.",
    },
    {
        "domain": "5_cloud_containers",
        "cwe": "CWE-250",
        "cvss_base": 7.0,
        "allowed_exts": _CI_SHELL_EXTS | frozenset({".tf", ".hcl", ".json"}),
        "pattern": re.compile(r"privileged:\s*true|/var/run/docker\.sock|169\.254\.169\.254"),
        "message": "Privileged container, Docker socket exposure, or cloud metadata endpoint reference.",
    },
    {
        "domain": "6_supply_chain_cicd",
        "cwe": "CWE-829",
        "cvss_base": 7.5,
        "allowed_exts": _CI_SHELL_EXTS,
        "pattern": re.compile(r"(curl|wget)[^\n|]*\|\s*(ba)?sh|uses:\s*[\w.-]+/[\w.-]+@(main|master|latest)\b"),
        "message": "Unpinned CI action or piped remote shell download (curl | sh).",
    },
    {
        "domain": "7_resource_dos_redos",
        "cwe": "CWE-1333",
        "cvss_base": 5.8,
        "allowed_exts": frozenset({".py", ".js", ".ts", ".go", ".php", ".rb", ".java"}),
        "pattern": re.compile(r"re\.compile\([^)]*\((?:\?:)?(?:\.\*|\.\+|\\w\+|\\d\+|\\s\+|\[[^\]]+\]\+)\)[+*]"),
        "message": "Potential catastrophic backtracking (ReDoS) nested quantifier in regex.",
    },
    {
        "domain": "8_ai_llm_security",
        "cwe": "CWE-94",
        "cvss_base": 8.6,
        "allowed_exts": frozenset({".py", ".js", ".ts", ".go", ".php", ".rb"}),
        "pattern": re.compile(r"(?<!\.)\b(eval|exec|subprocess\.run)\s*\([^)]*(llm|completion|response|prompt|model_output)", re.I),
        "message": "Untrusted LLM/model output flowing toward code or command execution sink.",
    },
    {
        "domain": "9_local_ipc_desktop",
        "cwe": "CWE-276",
        "cvss_base": 6.5,
        "allowed_exts": _WEB_EXTS | _CI_SHELL_EXTS | frozenset({".json"}),
        "pattern": re.compile(r"nodeIntegration\s*:\s*true|contextIsolation\s*:\s*false|chmod\s+777"),
        "message": "Insecure desktop IPC / Electron Node integration or world-writable permissions (chmod 777).",
    },
    {
        "domain": "10_memory_binary_deser",
        "cwe": "CWE-502",
        "cvss_base": 8.8,
        "skip_python_regex": True,
        "allowed_exts": _WEB_EXTS | frozenset({".php", ".rb"}),
        "pattern": re.compile(r"(?<!\.)\b(eval|exec)\s*\("),
        "message": "Unsafe dynamic eval/exec execution.",
    },
    {
        "domain": "11_sql_injection_and_js_exposure",
        "cwe": "CWE-89",
        "cvss_base": 8.8,
        "skip_python_regex": True,
        "allowed_exts": _WEB_EXTS,
        "pattern": re.compile(r"(?:/js/admin[a-zA-Z0-9_-]*\.js)", re.I),
        "message": "Public admin JS bundle exposure.",
    },
]

_SQL_KEYWORD_RE = re.compile(r"\b(SELECT|INSERT|UPDATE|DELETE)\b", re.I)

_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b")),
    ("private_key_pem", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("generic_api_secret", re.compile(r"(?i)\b(?:api_key|secret_key|password|passwd|jwt_secret|auth_token)\s*[:=]\s*[\"']([A-Za-z0-9_\-+/=]{16,})[\"']")),
]

_AUTH_MARKERS = re.compile(r"\b(Depends\(|require_admin|require_auth|get_current_user|login_required|permission_required|verify_jwt|authorize|@auth)\b", re.I)
_ROUTE_DEF_RE = re.compile(r"@(\w+)\.(get|post|put|patch|delete)\s*\(\s*[\"'](/[^\"']*)[\"']")


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {c: s.count(c) / len(s) for c in set(s)}
    return -sum(p * math.log2(p) for p in freq.values())


def _is_constant_str_collection(node: ast.AST) -> bool:
    """Return True if AST node is a tuple/list/set/frozenset of string literals (or tuples of string literals)."""
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in {"frozenset", "set", "tuple"}:
        if len(node.args) == 1:
            return _is_constant_str_collection(node.args[0])
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)) and node.elts:
        for elt in node.elts:
            if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                continue
            if isinstance(elt, ast.Tuple) and elt.elts and all(
                isinstance(sub, ast.Constant) and isinstance(sub.value, str) for sub in elt.elts
            ):
                continue
            return False
        return True
    return False


def _is_question_mark_placeholder_expr(node: ast.AST) -> bool:
    """Detect safe SQL placeholder generators like ', '.join('?' for _ in items)."""
    if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "join"):
        return False
    if not node.args:
        return False
    arg0 = node.args[0]
    if isinstance(arg0, ast.GeneratorExp) and isinstance(arg0.elt, ast.Constant) and arg0.elt.value == "?":
        return True
    if isinstance(arg0, ast.ListComp) and isinstance(arg0.elt, ast.Constant) and arg0.elt.value == "?":
        return True
    return False


def _is_pure_const_str_expr(node: ast.AST) -> bool:
    """Return True only when an AST expression can evaluate solely to hardcoded string literals."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return True
    if isinstance(node, ast.IfExp):
        return _is_pure_const_str_expr(node.body) and _is_pure_const_str_expr(node.orelse)
    return False


def _scan_python_ast_security(
    tree: ast.Module,
    rel: str,
    lines: list[str],
    exposure: str,
    asset_criticality: str,
) -> list[dict[str, Any]]:
    """AST-based security checks for Python Domains 10 (deser/eval/exec/shell=True) & 11 (tainted f-string SQL)."""
    hits: list[dict[str, Any]] = []

    # Track constant allowlist collections, '?' placeholder joins, and variables bound solely to constant string literals
    const_collections: set[str] = set()
    safe_sql_vars: set[str] = set()
    const_str_candidates: set[str] = set()
    nonconst_names: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.arg):
            nonconst_names.add(node.arg)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            nonconst_names.add(node.name)
        elif isinstance(node, ast.Assign):
            if _is_constant_str_collection(node.value):
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        const_collections.add(tgt.id)
            elif _is_question_mark_placeholder_expr(node.value):
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        safe_sql_vars.add(tgt.id)
            elif _is_pure_const_str_expr(node.value):
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        const_str_candidates.add(tgt.id)
            else:
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        nonconst_names.add(tgt.id)
        elif isinstance(node, ast.AnnAssign) and node.value is not None and isinstance(node.target, ast.Name):
            if _is_constant_str_collection(node.value):
                const_collections.add(node.target.id)
            elif _is_question_mark_placeholder_expr(node.value):
                safe_sql_vars.add(node.target.id)
            elif _is_pure_const_str_expr(node.value):
                const_str_candidates.add(node.target.id)
            else:
                nonconst_names.add(node.target.id)
        elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
            if not (isinstance(node.op, ast.Add) and _is_pure_const_str_expr(node.value)):
                nonconst_names.add(node.target.id)

    for node in ast.walk(tree):
        if isinstance(node, (ast.For, ast.AsyncFor)):
            if isinstance(node.iter, ast.Name) and node.iter.id in const_collections:
                if isinstance(node.target, ast.Name):
                    safe_sql_vars.add(node.target.id)
                elif isinstance(node.target, ast.Tuple):
                    for elt in node.target.elts:
                        if isinstance(elt, ast.Name):
                            safe_sql_vars.add(elt.id)
            else:
                if isinstance(node.target, ast.Name):
                    nonconst_names.add(node.target.id)

    safe_sql_vars |= const_str_candidates - nonconst_names

    def add_hit(domain: str, cwe_id: str, cvss_base: float, lineno: int, message: str) -> None:
        cwe = lookup_cwe(cwe_id)
        cvss = compute_adjusted_cvss(cvss_base, exposure=exposure, asset_criticality=asset_criticality)
        hits.append(
            {
                "domain": domain,
                "file": rel,
                "line": lineno,
                "excerpt": lines[lineno - 1].strip()[:140] if 1 <= lineno <= len(lines) else "",
                "message": message,
                "cwe_id": cwe_id,
                "cwe_name": cwe["name"] if cwe else "",
                **cvss,
            }
        )

    # Track ImportFrom aliases (e.g. `from subprocess import run`, `from pickle import loads`)
    imported_from: dict[str, tuple[str, str]] = {}
    tar_vars: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            top_mod = node.module.split(".")[0]
            for alias in node.names:
                if alias.name != "*":
                    imported_from[alias.asname or alias.name] = (top_mod, alias.name)
        elif isinstance(node, ast.With):
            for item in node.items:
                if (
                    isinstance(item.context_expr, ast.Call)
                    and isinstance(item.context_expr.func, ast.Attribute)
                    and isinstance(item.context_expr.func.value, ast.Name)
                    and item.context_expr.func.value.id == "tarfile"
                    and item.context_expr.func.attr == "open"
                    and isinstance(item.optional_vars, ast.Name)
                ):
                    tar_vars.add(item.optional_vars.id)

    for node in ast.walk(tree):
        # Domain 10: Builtin eval/exec (NEVER Qt obj.exec()), pickle/marshal, unsafe yaml.load, subprocess(..., shell=True), TLS verify=False, mktemp, tar extractall
        if isinstance(node, ast.Call):
            resolved_mod_attr: tuple[str, str] | None = None
            if isinstance(node.func, ast.Name):
                if node.func.id in {"eval", "exec"}:
                    add_hit(
                        "10_memory_binary_deser",
                        "CWE-502",
                        8.8,
                        node.lineno,
                        f"Builtin {node.func.id}() dynamic code execution.",
                    )
                    continue
                resolved_mod_attr = imported_from.get(node.func.id)
            elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                resolved_mod_attr = (node.func.value.id, node.func.attr)

            # Check verify=False on HTTP clients (requests/httpx)
            if isinstance(node.func, ast.Attribute) and node.func.attr in {
                "get",
                "post",
                "put",
                "patch",
                "delete",
                "head",
                "request",
                "Client",
                "AsyncClient",
            }:
                if any(
                    kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False
                    for kw in node.keywords
                ):
                    add_hit(
                        "1_web_auth_oauth_jwt",
                        "CWE-295",
                        7.4,
                        node.lineno,
                        "TLS certificate verification disabled (verify=False).",
                    )

            # Check tarfile extractall without filter=
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "extractall"
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in tar_vars
            ):
                if not any(kw.arg == "filter" for kw in node.keywords):
                    add_hit(
                        "10_memory_binary_deser",
                        "CWE-22",
                        7.5,
                        node.lineno,
                        "tarfile.extractall() called without explicit filter='data' (TarSlip path traversal risk).",
                    )

            if resolved_mod_attr is not None:
                mod, attr = resolved_mod_attr
                if mod in {"pickle", "marshal"} and attr in {"load", "loads"}:
                    add_hit(
                        "10_memory_binary_deser",
                        "CWE-502",
                        8.8,
                        node.lineno,
                        f"Unsafe deserialization via {mod}.{attr}().",
                    )
                elif mod == "yaml" and attr == "load":
                    has_safe_loader = any(
                        kw.arg == "Loader"
                        and (
                            (isinstance(kw.value, ast.Name) and "Safe" in kw.value.id)
                            or (isinstance(kw.value, ast.Attribute) and "Safe" in kw.value.attr)
                        )
                        for kw in node.keywords
                    )
                    if not has_safe_loader:
                        add_hit(
                            "10_memory_binary_deser",
                            "CWE-502",
                            8.8,
                            node.lineno,
                            "Unsafe yaml.load() without SafeLoader.",
                        )
                elif mod == "subprocess":
                    if any(
                        kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                        for kw in node.keywords
                    ):
                        add_hit(
                            "10_memory_binary_deser",
                            "CWE-78",
                            8.8,
                            node.lineno,
                            f"Command injection risk: subprocess.{attr}(..., shell=True).",
                        )
                elif mod == "ssl" and attr == "_create_unverified_context":
                    add_hit(
                        "1_web_auth_oauth_jwt",
                        "CWE-295",
                        7.4,
                        node.lineno,
                        "Unverified SSL/TLS context created via ssl._create_unverified_context().",
                    )
                elif mod == "tempfile" and attr == "mktemp":
                    add_hit(
                        "9_local_ipc_desktop",
                        "CWE-377",
                        6.5,
                        node.lineno,
                        "Insecure temporary file creation via tempfile.mktemp() (TOCTOU race condition).",
                    )
                elif mod == "jwt" and attr == "decode":
                    for kw in node.keywords:
                        if kw.arg == "options" and isinstance(kw.value, ast.Dict):
                            for k, v in zip(kw.value.keys, kw.value.values, strict=False):
                                if (
                                    isinstance(k, ast.Constant)
                                    and k.value == "verify_signature"
                                    and isinstance(v, ast.Constant)
                                    and v.value is False
                                ):
                                    add_hit(
                                        "1_web_auth_oauth_jwt",
                                        "CWE-347",
                                        8.1,
                                        node.lineno,
                                        "JWT decoded with verify_signature=False.",
                                    )
                elif mod == "os" and attr == "chmod" and len(node.args) >= 2:
                    if isinstance(node.args[1], ast.Constant) and node.args[1].value == 0o777:
                        add_hit(
                            "9_local_ipc_desktop",
                            "CWE-276",
                            6.5,
                            node.lineno,
                            "World-writable file permissions set via os.chmod(..., 0o777).",
                        )

        # Domain 11: Tainted f-string SQL queries (skipping constant-tuple allowlists & '?' placeholder joins)
        elif isinstance(node, ast.JoinedStr):
            const_text = " ".join(
                str(v.value) for v in node.values if isinstance(v, ast.Constant) and isinstance(v.value, str)
            )
            if not _SQL_KEYWORD_RE.search(const_text):
                continue
            if not re.search(r"\b(FROM|INTO|SET|WHERE|TABLE)\b", const_text, re.I):
                continue
            formatted_exprs = [v.value for v in node.values if isinstance(v, ast.FormattedValue)]
            if not formatted_exprs:
                continue
            all_allowlisted = all(
                (isinstance(expr, ast.Name) and expr.id in safe_sql_vars)
                or _is_question_mark_placeholder_expr(expr)
                for expr in formatted_exprs
            )
            if not all_allowlisted:
                add_hit(
                    "11_sql_injection_and_js_exposure",
                    "CWE-89",
                    8.8,
                    node.lineno,
                    "Formatted f-string SQL query with non-allowlisted interpolation (SQLi risk).",
                )

    return hits


def _collect_osv_packages(root: Path) -> list[tuple[str, str, str]]:
    """Collect deduplicated (ecosystem, name, version) tuples from PyPI, npm, and Go lock/manifest files."""
    collected: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str, str]] = set()

    def add_pkg(ecosystem: str, name: str, version: str) -> None:
        clean_name = name.strip()
        clean_ver = version.strip()
        if not clean_name or not clean_ver or "*" in clean_ver:
            return
        dedup_name = clean_name.lower() if ecosystem == "PyPI" else clean_name
        key = (ecosystem, dedup_name, clean_ver)
        if key in seen:
            return
        seen.add(key)
        collected.append((ecosystem, clean_name, clean_ver))

    # 1. requirements*.txt (PyPI) with line continuations, comments, markers & extras
    for req in sorted(root.glob("requirements*.txt")):
        if not is_confined_regular_file(root, req):
            continue
        logical_lines: list[str] = []
        buf = ""
        for raw_ln in req.read_text(encoding="utf-8", errors="replace").splitlines():
            if raw_ln.rstrip().endswith("\\"):
                buf += raw_ln.rstrip()[:-1] + " "
            else:
                logical_lines.append(buf + raw_ln)
                buf = ""
        if buf:
            logical_lines.append(buf)
        for ln in logical_lines:
            clean = ln.split("#", 1)[0].split(";", 1)[0].strip()
            if not clean or clean.startswith("-"):
                continue
            m = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*==\s*([A-Za-z0-9_.*+-]+)", clean)
            if m:
                add_pkg("PyPI", m.group(1), m.group(2))

    # 2. uv.lock (PyPI), skipping local/editable/virtual/directory/path/git packages
    uv_lock = root / "uv.lock"
    if is_confined_regular_file(root, uv_lock):
        try:
            data = tomllib.loads(uv_lock.read_text(encoding="utf-8"))
            for pkg in data.get("package", []):
                src_info = pkg.get("source")
                if isinstance(src_info, dict) and any(
                    k in src_info for k in ("editable", "virtual", "directory", "path", "git")
                ):
                    continue
                add_pkg("PyPI", str(pkg.get("name", "")), str(pkg.get("version", "")))
        except Exception as exc:
            logger.debug("Failed to parse uv.lock for OSV: %s", exc)

    # 3. package-lock.json (npm), skipping root "" and link: true workspace entries
    for lock_path in sorted(root.rglob("package-lock.json")):
        if any(part in SKIP_DIRS for part in lock_path.parts) or not is_confined_regular_file(root, lock_path):
            continue
        try:
            lock = json.loads(lock_path.read_text(encoding="utf-8"))
            for k, meta in (lock.get("packages") or {}).items():
                if not k or not isinstance(meta, dict):
                    continue
                if meta.get("link") is True:
                    continue
                name = k.split("node_modules/")[-1].strip()
                ver = str(meta.get("version", "")).strip()
                if name and ver:
                    add_pkg("npm", name, ver)
        except Exception as exc:
            logger.debug("Failed to parse %s for OSV: %s", lock_path, exc)

    # 4. go.mod (Go), block-aware require parser stripping leading 'v' from versions
    go_mod = root / "go.mod"
    if is_confined_regular_file(root, go_mod):
        for mod_name, mod_ver in parse_gomod_requires(go_mod.read_text(encoding="utf-8", errors="replace")):
            add_pkg("Go", mod_name, mod_ver.lstrip("v"))

    return collected


def analyze_security_whitebox(
    repo_root: Path,
    scope: Sequence[str] | str | None = None,
    exposure: str = "internal",
    asset_criticality: str = "high",
    scan_git_history: bool = True,
    allow_osv_network: bool = False,
) -> dict[str, Any]:
    """Unified white-box security scan: 11 domains (AST-backed for Python), sibling auth matrix, scope substitution, SAST+Secrets+SCA."""
    exposure = str(normalize_exposure(exposure))
    asset_criticality = str(normalize_asset_criticality(asset_criticality))
    root = repo_root.resolve()
    files, _ = iter_repo_files(root, scope=scope, include_tests=False)

    domain_hits: list[dict[str, Any]] = []
    secret_hits: list[dict[str, Any]] = []
    scope_substitution_hits: list[dict[str, Any]] = []
    routes_by_prefix: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for fpath in files:
        rel = fpath.relative_to(root).as_posix()
        ext = fpath.suffix.lower()
        try:
            text = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        lines = text.splitlines()

        if ext == ".py":
            try:
                tree = ast.parse(text, filename=rel)
                domain_hits.extend(_scan_python_ast_security(tree, rel, lines, exposure, asset_criticality))
            except SyntaxError as exc:
                logger.debug("Skipping AST security scan on %s due to SyntaxError: %s", rel, exc)

        router_prefixes = extract_router_prefixes(text) if ext == ".py" else {}
        for idx, line in enumerate(lines, 1):
            for rule in _DOMAIN_RULES:
                if ext == ".py" and rule.get("skip_python_regex"):
                    continue
                allowed_exts = rule.get("allowed_exts")
                if allowed_exts is not None and ext not in allowed_exts and not fpath.name.startswith("Dockerfile") and fpath.name != "Makefile":
                    continue
                if rule["pattern"].search(line):
                    cwe = lookup_cwe(rule["cwe"])
                    cvss = compute_adjusted_cvss(rule["cvss_base"], exposure=exposure, asset_criticality=asset_criticality)
                    domain_hits.append(
                        {
                            "domain": rule["domain"],
                            "file": rel,
                            "line": idx,
                            "excerpt": line.strip()[:140],
                            "message": rule["message"],
                            "cwe_id": rule["cwe"],
                            "cwe_name": cwe["name"] if cwe else "",
                            **cvss,
                        }
                    )

            for sname, srx in _SECRET_PATTERNS:
                sm = srx.search(line)
                if sm:
                    val = sm.group(1) if sm.lastindex else sm.group(0)
                    if any(ph in val.lower() for ph in ("example", "change-me", "placeholder", "your_", "dummy", "xxxx")):
                        continue
                    if sname == "generic_api_secret" and _shannon_entropy(val) < 3.2:
                        continue
                    secret_hits.append(
                        {
                            "source": "working_tree",
                            "kind": sname,
                            "file": rel,
                            "line": idx,
                            "redacted_preview": val[:4] + "..." + val[-2:] if len(val) > 8 else "[REDACTED]",
                        }
                    )

            rm = _ROUTE_DEF_RE.search(line)
            if rm:
                obj_name, method, raw_rpath = rm.group(1), rm.group(2).upper(), rm.group(3)
                rprefix = router_prefixes.get(obj_name, "")
                rpath = f"{rprefix}{raw_rpath}" if rprefix and not raw_rpath.startswith(rprefix) else raw_rpath
                parts = [p for p in rpath.split("/") if p]
                prefix = "/" + "/".join(parts[:2]) if len(parts) >= 2 else "/" + (parts[0] if parts else "")
                handler_window = "\n".join(lines[max(0, idx - 2) : min(len(lines), idx + 25)])
                has_auth = bool(_AUTH_MARKERS.search(handler_window))
                routes_by_prefix[prefix].append(
                    {"method": method, "path": rpath, "file": rel, "line": idx, "has_auth": has_auth}
                )
                if re.search(r"\b(tenant_id|user_id|org_id)\b", handler_window):
                    if re.search(r"(SELECT|DELETE|UPDATE)\s+.*FROM\s+\w+", handler_window, re.I) and not re.search(
                        r"WHERE[^\n]*(tenant_id|user_id|org_id)", handler_window, re.I
                    ):
                        scope_substitution_hits.append(
                            {
                                "file": rel,
                                "line": idx,
                                "route": f"{method} {rpath}",
                                "reason": "Handler references tenant_id/user_id/org_id, but SQL query lacks matching WHERE scope filter.",
                            }
                        )

    auth_outliers: list[dict[str, Any]] = []
    for prefix, rlist in routes_by_prefix.items():
        if len(rlist) < 2:
            continue
        authed = [r for r in rlist if r["has_auth"]]
        unauthed = [r for r in rlist if not r["has_auth"]]
        if authed and unauthed and len(authed) >= len(rlist) / 2:
            for r in unauthed:
                auth_outliers.append(
                    {
                        "prefix": prefix,
                        "route": f"{r['method']} {r['path']}",
                        "file": r["file"],
                        "line": r["line"],
                        "sibling_ratio": f"{len(authed)}/{len(rlist)} sibling routes enforce auth",
                    }
                )

    git_history_secrets: list[dict[str, Any]] = []
    tool_notes: list[dict[str, Any]] = []
    if scan_git_history and (root / ".git").exists():
        res, gnote = run_cmd_safe(
            [*SAFE_GIT_PREFIX, "log", "-n", "50", "-p", "--no-color", "--no-ext-diff", "--no-textconv"],
            cwd=root,
            timeout=25,
        )
        tool_notes.append(gnote.to_dict())
        if res["ok"]:
            cur_commit = ""
            for gline in res["stdout"].splitlines():
                if gline.startswith("commit "):
                    cur_commit = gline.split()[1][:12]
                elif gline.startswith("+") and not gline.startswith("+++"):
                    for sname, srx in _SECRET_PATTERNS:
                        sm = srx.search(gline)
                        if sm:
                            val = sm.group(1) if sm.lastindex else sm.group(0)
                            if any(ph in val.lower() for ph in ("example", "change-me", "placeholder", "dummy")):
                                continue
                            if sname == "generic_api_secret" and _shannon_entropy(val) < 3.4:
                                continue
                            git_history_secrets.append(
                                {
                                    "source": "git_history",
                                    "commit": cur_commit,
                                    "kind": sname,
                                    "redacted_preview": val[:4] + "..." + val[-2:] if len(val) > 8 else "[REDACTED]",
                                }
                            )
                            if len(git_history_secrets) >= 30:
                                break
                if len(git_history_secrets) >= 30:
                    break

    for ext_tool in ("semgrep", "bandit", "gitleaks", "trivy"):
        tool_notes.append(check_optional_tool_availability(ext_tool).to_dict())

    osv_results: list[dict[str, Any]] = []
    if allow_osv_network:
        batch = _collect_osv_packages(root)[:100]
        if batch:
            queries = [
                {"package": {"name": pname, "ecosystem": eco}, "version": pver}
                for eco, pname, pver in batch
            ]
            try:
                with httpx.Client(follow_redirects=False, trust_env=False, timeout=15.0) as client:
                    osv_resp = client.post("https://api.osv.dev/v1/querybatch", json={"queries": queries})
                if osv_resp.status_code == 200:
                    for (eco, pname, pver), item in zip(batch, osv_resp.json().get("results", []), strict=False):
                        vulns = item.get("vulns") or []
                        if vulns:
                            osv_results.append(
                                {
                                    "ecosystem": eco,
                                    "package": pname,
                                    "version": pver,
                                    "vuln_ids": [v.get("id") for v in vulns[:10]],
                                }
                            )
                else:
                    tool_notes.append(
                        {
                            "tool": "osv.dev",
                            "state": "error",
                            "note": f"OSV querybatch returned HTTP {osv_resp.status_code}.",
                            "fallback_used": "offline_sbom",
                        }
                    )
            except Exception as exc:
                tool_notes.append({"tool": "osv.dev", "state": "error", "note": str(exc), "fallback_used": "offline_sbom"})

    return {
        "domain_hits_count": len(domain_hits),
        "domain_hits": domain_hits[:80],
        "sibling_auth_outliers": auth_outliers[:40],
        "scope_substitution_hits": scope_substitution_hits[:40],
        "secrets_working_tree": secret_hits[:40],
        "secrets_git_history": git_history_secrets[:30],
        "sca_osv_vulnerabilities": osv_results,
        "tool_notes": tool_notes,
    }


def _primitives_path(audit_dir: Path, *, create: bool = False) -> Path:
    if create:
        audit_dir.mkdir(parents=True, exist_ok=True)
    return audit_dir / "primitives.json"


def manage_primitives_and_chains(
    audit_dir: Path,
    action: str = "analyze",
    primitive: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Record partial security primitives, list them, or compute cross-module attack chains."""
    norm_action = (action or "analyze").strip().lower()
    ppath = _primitives_path(audit_dir, create=False)
    items: list[dict[str, Any]] = []
    if ppath.is_file():
        try:
            items = json.loads(ppath.read_text(encoding="utf-8")).get("primitives", [])
        except Exception as exc:
            logger.debug("Failed to load primitives from %s: %s", ppath, exc)
            items = []

    if norm_action not in {"record", "analyze", "list"}:
        return {
            "ok": False,
            "error": f"Invalid action '{action}'. Use 'record', 'analyze', or 'list'.",
            "primitives_count": len(items),
            "primitives": items,
            "chains_count": 0,
            "chains": [],
        }

    if norm_action == "record":
        prim = primitive or {}
        pid = str(prim.get("id") or "").strip()
        title = str(prim.get("title") or "").strip()
        grants = str(prim.get("grants") or "").strip()
        requires = str(prim.get("requires") or "").strip()
        missing = [
            name
            for name, val in (("id", pid), ("title", title), ("grants", grants), ("requires", requires))
            if not val
        ]
        if missing:
            return {
                "ok": False,
                "error": f"Missing required primitive fields: {', '.join(missing)}.",
                "primitives_count": len(items),
                "primitives": items,
                "chains_count": 0,
                "chains": [],
            }
        rec = PrimitiveRecord(
            id=pid,
            title=title,
            file=str(prim.get("file") or ""),
            line=int(prim.get("line") or 1),
            grants=grants,
            requires=requires,
            domain=str(prim.get("domain") or "general"),
            notes=str(prim.get("notes") or ""),
        )
        items = [x for x in items if x.get("id") != rec.id]
        items.append(rec.to_dict())
        _primitives_path(audit_dir, create=True).write_text(
            json.dumps({"primitives": items}, indent=2, ensure_ascii=False), encoding="utf-8"
        )

    if norm_action == "list":
        return {
            "ok": True,
            "error": "",
            "primitives_count": len(items),
            "primitives": items,
            "chains_count": 0,
            "chains": [],
        }

    chains: list[dict[str, Any]] = []
    for a in items:
        g_tokens = {w.lower() for w in re.findall(r"[a-zA-Z0-9_]{3,}", str(a.get("grants") or ""))}
        for b in items:
            if a.get("id") == b.get("id"):
                continue
            r_tokens = {w.lower() for w in re.findall(r"[a-zA-Z0-9_]{3,}", str(b.get("requires") or ""))}
            overlap = sorted(g_tokens & r_tokens)
            if overlap:
                chains.append(
                    {
                        "chain": f"{a.get('id', '')} -> {b.get('id', '')}",
                        "step_1": {"id": a.get("id", ""), "file": a.get("file", ""), "grants": a.get("grants", "")},
                        "step_2": {
                            "id": b.get("id", ""),
                            "file": b.get("file", ""),
                            "requires": b.get("requires", ""),
                            "final_grants": b.get("grants", ""),
                        },
                        "bridge_tokens": overlap,
                        "cross_module": a.get("file") != b.get("file"),
                    }
                )

    return {
        "ok": True,
        "error": "",
        "primitives_count": len(items),
        "primitives": items,
        "chains_count": len(chains),
        "chains": chains,
    }
