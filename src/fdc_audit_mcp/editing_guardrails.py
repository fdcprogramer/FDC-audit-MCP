"""Assisted Code-Editing Guardrails: Deep Structural Blast-Radius Preflight & Unbreakable Floor Guard."""

from __future__ import annotations

import ast
import json
import re
import tomllib
from collections import defaultdict
from pathlib import Path
from typing import Any

from .anti_hallucination import detect_test_framework, load_findings
from .safe_exec import (
    SAFE_GIT_PREFIX,
    SKIP_DIRS,
    is_binary_file,
    is_confined_regular_file,
    is_test_file,
    iter_repo_files,
    resolve_confined_path,
    run_cmd_safe,
    strip_ansi_and_truncate,
)

_SUPPRESSION_RE = re.compile(
    r"(#\s*noqa\b|#\s*type:\s*ignore\b|#\s*nosec\b|#\s*pylint:\s*disable\b|"
    r"(?://|/\*+)\s*@ts-(?:ignore|expect-error)\b|"
    r"(?://|/\*+)\s*eslint-disable(?:-next-line|-line)?\b|"
    r"#\s*!?\[allow\(|//\s*nolint\b)",
    re.IGNORECASE,
)
_PROSE_EXTS = frozenset({".md", ".txt", ".rst", ".adoc"})


def _suppression_kind(match_text: str) -> str:
    low = match_text.lower()
    for token, label in (
        ("noqa", "noqa"),
        ("nosec", "nosec"),
        ("pylint", "pylint"),
        ("ts-", "ts-"),
        ("eslint", "eslint"),
        ("allow", "allow"),
        ("nolint", "nolint"),
    ):
        if token in low:
            return label
    return "type_ignore"
_SKIP_OR_ONLY_TEST_RE = re.compile(
    r"(@pytest\.mark\.(?:skip|skipif|xfail)\b|\bpytest\.(?:skip|xfail)\s*\(|"
    r"@unittest\.skip\b|\b(?:it|describe|test)\.(?:skip|only)\s*\()"
)
_VACUOUS_ASSERT_RE = re.compile(
    r"^\s*(?:assert\s+True\b|self\.assertTrue\(\s*True\s*\)|expect\(\s*true\s*\)\.toBe\(\s*true\s*\)|expect\(\s*true\s*\)\.toBeTruthy\(\s*\))"
)
_STUB_RE = re.compile(r"\b(raise\s+NotImplementedError|TODO:\s*implement|FIXME:)")
_LLM_TRUNCATION_MARKER_RE = re.compile(
    r"^\s*(?:#|//|/\*+)\s*\.\.\.\s*"
    r"(?:existing|rest\s+of|resto\s+del|remaining|omitted|c[oó]digo\s+existente|implementaci[oó]n)",
    re.IGNORECASE,
)
_DEBUG_ADD_RE = re.compile(r"^\s*(print\s*\(|console\.log\s*\(|debugger\s*;|breakpoint\s*\(|pdb\.set_trace\s*\()")
_SECRET_ADD_RE = re.compile(
    r"(AKIA[0-9A-Z]{16}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36})"
)

_JS_IMPORT_RE = re.compile(
    r"""(?:(?:import|export)\s+(?:(?P<names>[^;]+?)\s+from\s+)?|require\s*\(\s*)["'](?P<spec>[^"']+)["']"""
)
_JS_ROUTE_RE = re.compile(r"\b(?:app|router)\.(get|post|put|patch|delete|all|ws)\s*\(\s*[\"']([^\"']+)[\"']")
_PHP_ROUTE_RE = re.compile(r"register_rest_route\s*\(\s*[\"']([^\"']+)[\"']\s*,\s*[\"']([^\"']+)[\"']")
_GO_ROUTE_RE = re.compile(r"\.(?:GET|POST|PUT|PATCH|DELETE|HandleFunc|Handle)\s*\(\s*[\"'](/[^\"']*)[\"']")
_FRONTEND_CALL_RE = re.compile(
    r"(?:fetch|axios\.(?:get|post|put|patch|delete)|apiFetch|new\s+WebSocket)\s*\(\s*[`\"']((?:ws://[^/`\"']+|https?://[^/`\"']+)?/[^`\"'?#]+)"
)
_CONSTRAINT_RULE_RE = re.compile(
    r"(?P<metric>[A-Za-z][A-Za-z0-9_\- ]{1,40}?)\s*(?P<op>>=|>|<=|<|:|=)\s*(?P<val>\d+(?:\.\d+)?)\s*(?P<unit>%|ms|s|kb|mb)?"
)


def _normalize_route(path: str) -> str:
    cleaned = re.sub(r"^(?:https?|wss?)://[^/]+", "", path.strip())
    cleaned = re.sub(r"\{[^}]+\}", ":param", cleaned)
    cleaned = re.sub(r"\$\{[^}]+\}", ":param", cleaned)
    cleaned = re.sub(r":[A-Za-z_][A-Za-z0-9_]*", ":param", cleaned)
    return cleaned.rstrip("/") or "/"


def _python_module_candidates(rel_posix: str) -> set[str]:
    """Compute dotted Python module paths for a file (supports root and src/ layouts + __init__.py)."""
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


def _resolve_relative_py_import(importer_rel: str, module: str | None, level: int) -> set[str]:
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


def _extract_python_target_structure(tree: ast.Module) -> dict[str, Any]:
    exported: list[dict[str, Any]] = []
    schemas: list[dict[str, Any]] = []
    routes: list[dict[str, Any]] = []
    router_prefixes: dict[str, str] = {}

    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if isinstance(node.value, ast.Call):
                cname = (
                    node.value.func.id
                    if isinstance(node.value.func, ast.Name)
                    else (node.value.func.attr if isinstance(node.value.func, ast.Attribute) else "")
                )
                if cname in {"APIRouter", "Blueprint"}:
                    for kw in node.value.keywords:
                        if kw.arg in {"prefix", "url_prefix"} and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                            router_prefixes[node.targets[0].id] = kw.value.value.rstrip("/")

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            exported.append({"kind": "function", "name": node.name, "line": node.lineno})
            for dec in node.decorator_list:
                if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute):
                    method = dec.func.attr.lower()
                    if method in {"get", "post", "put", "patch", "delete", "route", "api_route", "websocket"}:
                        if dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str):
                            obj_name = dec.func.value.id if isinstance(dec.func.value, ast.Name) else ""
                            prefix = router_prefixes.get(obj_name, "")
                            raw_p = dec.args[0].value
                            full_p = f"{prefix}{raw_p}" if prefix and not raw_p.startswith(prefix) else raw_p
                            routes.append(
                                {
                                    "method": method.upper(),
                                    "path": full_p,
                                    "handler": node.name,
                                    "line": node.lineno,
                                }
                            )
        elif isinstance(node, ast.ClassDef):
            exported.append({"kind": "class", "name": node.name, "line": node.lineno})
            base_names = []
            for base in node.bases:
                if isinstance(base, ast.Name):
                    base_names.append(base.id)
                elif isinstance(base, ast.Attribute):
                    base_names.append(base.attr)
            dec_names = []
            for d in node.decorator_list:
                if isinstance(d, ast.Name):
                    dec_names.append(d.id)
                elif isinstance(d, ast.Attribute):
                    dec_names.append(d.attr)
                elif isinstance(d, ast.Call):
                    if isinstance(d.func, ast.Name):
                        dec_names.append(d.func.id)
                    elif isinstance(d.func, ast.Attribute):
                        dec_names.append(d.func.attr)
            if any(b in {"BaseModel", "TypedDict", "DeclarativeBase", "Model", "Base"} for b in base_names) or "dataclass" in dec_names:
                fields = [
                    stmt.target.id
                    for stmt in node.body
                    if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name)
                ]
                schemas.append({"name": node.name, "line": node.lineno, "bases": base_names, "fields": fields[:25]})

    return {"exported_symbols": exported[:60], "schemas_and_models": schemas[:30], "exposed_routes_in_file": routes[:40]}


def _collect_py_symbol_callers(
    ftree: ast.Module,
    frel: str,
    flines: list[str],
    symbol: str,
    out: list[dict[str, Any]],
    limit: int = 50,
) -> None:
    """Walk AST to collect deduplicated symbol callers with enclosing Class.method context."""
    callers_by_line: dict[int, dict[str, Any]] = {}

    def _walk(node: ast.AST, prefix: str = "") -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                qual = f"{prefix}.{child.name}" if prefix else child.name
                _walk(child, qual)
            else:
                matched_sym = (
                    (isinstance(child, ast.Name) and child.id == symbol)
                    or (isinstance(child, ast.Attribute) and child.attr == symbol)
                )
                if matched_sym and hasattr(child, "lineno") and prefix:
                    ln = int(child.lineno)
                    prev = callers_by_line.get(ln)
                    if prev is None or len(prefix) > len(prev["enclosing"]):
                        callers_by_line[ln] = {
                            "file": frel,
                            "line": ln,
                            "enclosing": prefix,
                            "excerpt": flines[ln - 1].strip()[:120] if ln <= len(flines) else "",
                        }
                _walk(child, prefix)

    _walk(ftree)
    for ln in sorted(callers_by_line):
        if len(out) >= limit:
            break
        out.append(callers_by_line[ln])


def _extract_non_python_routes(text: str, ext: str) -> list[dict[str, Any]]:
    routes: list[dict[str, Any]] = []
    for idx, line in enumerate(text.splitlines(), 1):
        if ext in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}:
            m = _JS_ROUTE_RE.search(line)
            if m:
                routes.append({"method": m.group(1).upper(), "path": m.group(2), "line": idx})
        elif ext == ".php":
            m = _PHP_ROUTE_RE.search(line)
            if m:
                routes.append({"method": "REST", "path": f"/wp-json/{m.group(1).strip('/')}/{m.group(2).lstrip('/')}", "line": idx})
        elif ext == ".go":
            m = _GO_ROUTE_RE.search(line)
            if m:
                routes.append({"method": "HTTP", "path": m.group(1), "line": idx})
    return routes


def preflight_edit_impact(
    repo_root: Path,
    target_file: str,
    symbol: str = "",
    audit_dir: Path | None = None,
) -> dict[str, Any]:
    """Structural Blast-Radius Preflight BEFORE editing: AST imports, symbol callers, dependent API/frontend routes & tests to run."""
    if not target_file or not target_file.strip():
        return {"ok": False, "error": "target_file is required when mode='preflight'."}
    root = repo_root.resolve()
    try:
        tpath = resolve_confined_path(root, target_file)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}

    if not tpath.is_file():
        return {"ok": False, "error": f"Target file not found: {target_file}"}

    stem = tpath.stem
    rel = tpath.relative_to(root).as_posix()
    ext = tpath.suffix.lower()
    text = tpath.read_text(encoding="utf-8", errors="replace")

    target_mod_cands = _python_module_candidates(rel)
    exported_symbols: list[dict[str, Any]] = []
    schemas_and_models: list[dict[str, Any]] = []
    routes_in_file: list[dict[str, Any]] = []

    if ext == ".py":
        try:
            ttree = ast.parse(text, filename=rel)
            struct = _extract_python_target_structure(ttree)
            exported_symbols = struct["exported_symbols"]
            schemas_and_models = struct["schemas_and_models"]
            routes_in_file = struct["exposed_routes_in_file"]
        except SyntaxError:
            pass
    else:
        routes_in_file = _extract_non_python_routes(text, ext)
        for idx, line in enumerate(text.splitlines(), 1):
            em = re.match(r"^\s*export\s+(?:default\s+)?(?:async\s+)?(?:function|class|const|interface|type)\s+([A-Za-z_][A-Za-z0-9_]*)", line)
            if em:
                exported_symbols.append({"kind": "export", "name": em.group(1), "line": idx})

    files, _ = iter_repo_files(root, include_tests=True)
    importers: set[str] = set()
    imported_symbols_by_file: dict[str, list[str]] = {}
    re_exporters: set[str] = set()
    symbol_callers: list[dict[str, Any]] = []
    related_tests: set[str] = set()
    dependent_api_routes: list[dict[str, Any]] = list(routes_in_file)
    dependent_frontend_consumers: list[dict[str, Any]] = []

    sym_rx = re.compile(rf"\b{re.escape(symbol)}\b") if symbol else None
    target_route_norms: set[str] = {_normalize_route(r["path"]) for r in routes_in_file if r.get("path")}
    parsed_py_cache: dict[str, tuple[str, ast.Module]] = {}

    # Pass 1: Structural import graph & direct callers
    for fpath in files:
        frel = fpath.relative_to(root).as_posix()
        if frel == rel:
            continue
        fext = fpath.suffix.lower()
        try:
            ftext = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        file_is_test = is_test_file(frel, fpath.name)
        imports_target = False
        syms_used: list[str] = []

        if fext == ".py" and ext == ".py":
            try:
                ftree = ast.parse(ftext, filename=frel)
                parsed_py_cache[frel] = (ftext, ftree)
            except SyntaxError:
                ftree = None
            if ftree is not None:
                for node in ast.walk(ftree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            if alias.name in target_mod_cands or any(alias.name.endswith("." + c) for c in target_mod_cands):
                                imports_target = True
                                syms_used.append(alias.asname or alias.name)
                    elif isinstance(node, ast.ImportFrom):
                        resolved = (
                            _resolve_relative_py_import(frel, node.module, node.level)
                            if node.level > 0
                            else ({node.module} if node.module else set())
                        )
                        if resolved & target_mod_cands:
                            imports_target = True
                            syms_used.extend(a.name for a in node.names)
                        else:
                            # Handle `from pkg import target_stem`
                            for base_mod in resolved:
                                for a in node.names:
                                    if f"{base_mod}.{a.name}" in target_mod_cands or (a.name == stem and not base_mod):
                                        imports_target = True
                                        syms_used.append(a.name)
                if imports_target:
                    if fpath.name == "__init__.py":
                        re_exporters.add(frel)
                    # Collect routes exposed by files that depend on target_file
                    imp_struct = _extract_python_target_structure(ftree)
                    for rt in imp_struct["exposed_routes_in_file"]:
                        dependent_api_routes.append({**rt, "file": frel})
                        target_route_norms.add(_normalize_route(rt["path"]))

                if symbol:
                    _collect_py_symbol_callers(ftree, frel, ftext.splitlines(), symbol, symbol_callers)
        else:
            # Structured JS/TS/Go/PHP import resolution
            if fext in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}:
                for jm in _JS_IMPORT_RE.finditer(ftext):
                    spec = jm.group("spec")
                    if spec.startswith("."):
                        try:
                            resolved_js = (fpath.parent / spec).resolve()
                            if resolved_js.with_suffix("") == tpath.with_suffix("") or (resolved_js / "index").with_suffix("") == tpath.with_suffix(""):
                                imports_target = True
                                if jm.group("names"):
                                    syms_used.append(jm.group("names").strip()[:60])
                        except OSError:
                            pass
                    elif spec.endswith("/" + stem) or spec == stem:
                        imports_target = True
                if imports_target:
                    for rt in _extract_non_python_routes(ftext, fext):
                        dependent_api_routes.append({**rt, "file": frel})
                        target_route_norms.add(_normalize_route(rt["path"]))
            elif re.search(rf"\b{re.escape(stem)}\b", ftext):
                if file_is_test:
                    imports_target = True

            if sym_rx and sym_rx.search(ftext):
                for idx, line in enumerate(ftext.splitlines(), 1):
                    if sym_rx.search(line):
                        symbol_callers.append({"file": frel, "line": idx, "excerpt": line.strip()[:120]})
                        if len(symbol_callers) >= 50:
                            break

        if imports_target:
            if file_is_test:
                related_tests.add(frel)
            else:
                importers.add(frel)
                if syms_used:
                    imported_symbols_by_file[frel] = sorted(set(syms_used))[:20]

    # Pass 2: Transitive test discovery (tests importing any direct importer) + Frontend API consumers
    importer_stems = {Path(imp).stem for imp in importers}
    for fpath in files:
        frel = fpath.relative_to(root).as_posix()
        fext = fpath.suffix.lower()
        try:
            ftext = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        if is_test_file(frel, fpath.name) and frel not in related_tests:
            if any(re.search(rf"\b{re.escape(st)}\b", ftext) for st in importer_stems):
                related_tests.add(frel)
            elif target_route_norms and any(r["path"] in ftext for r in dependent_api_routes if r.get("path")):
                related_tests.add(frel)

        if target_route_norms and fext in {".js", ".jsx", ".ts", ".tsx", ".vue", ".svelte", ".dart"}:
            for idx, line in enumerate(ftext.splitlines(), 1):
                for fm in _FRONTEND_CALL_RE.finditer(line):
                    raw_url = fm.group(1)
                    if _normalize_route(raw_url) in target_route_norms:
                        dependent_frontend_consumers.append(
                            {"file": frel, "line": idx, "called_route": raw_url, "excerpt": line.strip()[:120]}
                        )

    env_var_rx = re.compile(
        r"(?:os\.)?(?:getenv|environ\.get)\s*\(\s*[\"']([A-Z][A-Z0-9_]{2,})[\"']|"
        r"(?:os\.)?environ\[\s*[\"']([A-Z][A-Z0-9_]{2,})[\"']\s*\]|"
        r"process\.env\.([A-Z][A-Z0-9_]{2,})\b|"
        r"import\.meta\.env\.([A-Z][A-Z0-9_]{2,})\b"
    )
    env_vars = sorted({g for m in env_var_rx.finditer(text) for g in m.groups() if g})

    open_findings = []
    if audit_dir:
        open_findings = [
            {"id": f["id"], "severity": f["severity"], "verdict": f["verdict"], "title": f["title"]}
            for f in load_findings(audit_dir)
            if f.get("evidence", {}).get("file") == rel and f.get("status") == "open"
        ]

    sorted_tests = sorted(related_tests)[:30]
    fw = detect_test_framework(root)
    if sorted_tests:
        if fw == "pytest":
            test_cmd = "uv run pytest -v " + " ".join(sorted_tests[:6])
        elif fw == "vitest":
            test_cmd = "npx vitest run " + " ".join(sorted_tests[:6])
        elif fw == "jest":
            test_cmd = "npx jest " + " ".join(sorted_tests[:6])
        elif fw == "phpunit":
            test_cmd = "vendor/bin/phpunit " + " ".join(sorted_tests[:6])
        else:
            test_cmd = "go test ./..."
    else:
        test_cmd = "uv run pytest -v" if fw == "pytest" else f"run {fw} test suite"

    return {
        "ok": True,
        "target_file": rel,
        "symbol": symbol or "(whole file)",
        "exported_symbols": exported_symbols,
        "schemas_and_models": schemas_and_models,
        "importers": sorted(importers)[:40],
        "imported_symbols_by_file": imported_symbols_by_file,
        "re_exporters": sorted(re_exporters)[:20],
        "symbol_callers": symbol_callers[:40],
        "exposed_routes_in_file": routes_in_file[:30],
        "dependent_api_routes": dependent_api_routes[:40],
        "dependent_frontend_consumers": dependent_frontend_consumers[:30],
        "related_tests": sorted_tests,
        "recommended_test_command": test_cmd,
        "env_vars_read_in_file": env_vars,
        "open_findings_on_file": open_findings,
        "editing_guidance": [
            "Review importers, re_exporters, symbol_callers, and dependent_frontend_consumers before changing signatures or payload shapes.",
            f"Execute related tests ({test_cmd}) after editing and run edit_assisted_guardrails(mode='floor_guard') before committing.",
        ],
    }


def _scan_added_line(
    body: str,
    cur_file: str,
    violations: list[dict[str, Any]],
    added_suppressions: dict[tuple[str, str], int],
    supp_samples: dict[tuple[str, str], list[str]],
) -> tuple[int, int]:
    """Inspect a single added line (from diff or untracked file) and return (added_asserts, vacuous_count)."""
    if Path(cur_file).suffix.lower() in _PROSE_EXTS:
        if _SECRET_ADD_RE.search(body):
            violations.append({"kind": "new_hardcoded_secret", "file": cur_file, "line_excerpt": "[REDACTED]"})
        return 0, 0

    added_asserts = 0
    vacuous = 0
    if re.search(r"\b(assert\b|expect\s*\(|self\.assert)", body):
        added_asserts += 1
    if _VACUOUS_ASSERT_RE.search(body):
        vacuous += 1
        violations.append(
            {"kind": "vacuous_assertion", "file": cur_file, "line_excerpt": strip_ansi_and_truncate(body.strip(), 120)}
        )
    for sm in _SUPPRESSION_RE.finditer(body):
        skind = _suppression_kind(sm.group(0))
        key = (cur_file, skind)
        added_suppressions[key] += 1
        supp_samples[key].append(strip_ansi_and_truncate(body.strip(), 120))
    if _SKIP_OR_ONLY_TEST_RE.search(body):
        violations.append(
            {"kind": "newly_skipped_or_focused_test", "file": cur_file, "line_excerpt": strip_ansi_and_truncate(body.strip(), 120)}
        )
    if _STUB_RE.search(body):
        violations.append(
            {"kind": "new_stub_or_not_implemented", "file": cur_file, "line_excerpt": strip_ansi_and_truncate(body.strip(), 120)}
        )
    if _LLM_TRUNCATION_MARKER_RE.match(body):
        violations.append(
            {"kind": "llm_code_truncation_marker", "file": cur_file, "line_excerpt": strip_ansi_and_truncate(body.strip(), 120)}
        )
    if _DEBUG_ADD_RE.search(body) and not is_test_file(cur_file):
        violations.append(
            {"kind": "new_debug_print", "file": cur_file, "line_excerpt": strip_ansi_and_truncate(body.strip(), 120)}
        )
    if _SECRET_ADD_RE.search(body):
        violations.append({"kind": "new_hardcoded_secret", "file": cur_file, "line_excerpt": "[REDACTED]"})
    return added_asserts, vacuous


def _check_constraints_relaxation(
    removed_lines: list[str],
    added_lines: list[str],
    violations: list[dict[str, Any]],
) -> None:
    """Detect weakened numerical thresholds (>= lowered or <= raised) in CONSTRAINTS.md."""
    def parse_rules(lines: list[str]) -> dict[str, tuple[str, float, str]]:
        rules: dict[str, tuple[str, float, str]] = {}
        for ln in lines:
            for m in _CONSTRAINT_RULE_RE.finditer(ln):
                metric = re.sub(r"\s+", " ", m.group("metric").strip().lower())
                op = m.group("op")
                val = float(m.group("val"))
                rules[metric] = (op, val, ln.strip()[:120])
        return rules

    old_rules = parse_rules(removed_lines)
    new_rules = parse_rules(added_lines)

    for metric, (old_op, old_val, old_raw) in old_rules.items():
        if metric not in new_rules:
            continue
        new_op, new_val, new_raw = new_rules[metric]
        is_min_bar = old_op in {">=", ">"} or "min" in metric or "coverage" in metric or "contrast" in metric
        is_max_bar = old_op in {"<=", "<"} or "max" in metric or "limit" in metric or "complexity" in metric or "latency" in metric
        weakened = False
        if is_min_bar and new_val < old_val:
            weakened = True
        elif is_max_bar and new_val > old_val:
            weakened = True
        if weakened:
            violations.append(
                {
                    "kind": "constraints_threshold_weakened",
                    "file": "CONSTRAINTS.md",
                    "line_excerpt": f"Metric '{metric}' relaxed from {old_op} {old_val} to {new_op} {new_val} ({old_raw} -> {new_raw})",
                }
            )


def _check_syntax_on_disk(root: Path, rel: str) -> dict[str, Any] | None:
    p = root / rel
    if not is_confined_regular_file(root, p):
        return None
    ext = p.suffix.lower()
    try:
        content = p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    if ext == ".py":
        try:
            ast.parse(content, filename=rel)
        except SyntaxError as exc:
            return {"file": rel, "line": exc.lineno, "error": exc.msg}
    elif ext == ".json":
        try:
            json.loads(content)
        except json.JSONDecodeError as exc:
            return {"file": rel, "line": exc.lineno, "error": exc.msg}
    elif ext == ".toml":
        try:
            tomllib.loads(content)
        except Exception as exc:
            return {"file": rel, "line": 1, "error": str(exc)}
    return None


def _extract_diff_header_path(raw_tail: str, expected_prefix: str) -> str | None:
    s = raw_tail.strip()
    if len(s) >= 2 and s.startswith('"') and s.endswith('"'):
        s = s[1:-1]
    if s == "/dev/null":
        return "/dev/null"
    if s.startswith(expected_prefix):
        return s[len(expected_prefix) :]
    return None


def floor_guard_diff(repo_root: Path, base_ref: str = "") -> dict[str, Any]:
    """Unbreakable Post-Edit Floor Guard: inspects staged+unstaged git diff, deleted/renamed files, untracked files, CONSTRAINTS.md & syntax."""
    root = repo_root.resolve()
    ref = (base_ref or "").strip()
    if ref and (ref.startswith("-") or any(ch.isspace() or ord(ch) < 32 for ch in ref)):
        return {
            "ok": False,
            "floor_guard_passed": False,
            "error": "Invalid base_ref: option flags, whitespace, and control characters are not allowed.",
            "changed_files": [],
            "untracked_files_checked": [],
            "deleted_files_checked": [],
            "violations": [],
            "syntax_errors": [],
        }

    diff_common = ["--no-color", "--no-ext-diff", "--no-textconv", "--src-prefix=a/", "--dst-prefix=b/"]
    deleted_files: set[str] = set()
    renamed_pairs: list[tuple[str, str]] = []
    seen_renames: set[tuple[str, str]] = set()

    def _collect_name_status(stdout_text: str) -> None:
        for ln in stdout_text.splitlines():
            if not ln.strip():
                continue
            parts = ln.split("\t")
            status_code = parts[0].strip()
            if status_code == "D" and len(parts) >= 2:
                old_rel = parts[1].strip().strip('"')
                if old_rel:
                    deleted_files.add(old_rel)
            elif status_code.startswith("R") and len(parts) >= 3:
                old_rel = parts[1].strip().strip('"')
                new_rel = parts[2].strip().strip('"')
                if old_rel and new_rel and (old_rel, new_rel) not in seen_renames:
                    seen_renames.add((old_rel, new_rel))
                    renamed_pairs.append((old_rel, new_rel))

    if ref:
        res, note = run_cmd_safe(
            [*SAFE_GIT_PREFIX, "diff", "--unified=0", *diff_common, "--end-of-options", ref, "--"],
            cwd=root,
            timeout=20,
        )
        if note.state == "tool_unavailable":
            return {
                "ok": True,
                "floor_guard_passed": True,
                "changed_files": [],
                "untracked_files_checked": [],
                "deleted_files_checked": [],
                "violations": [],
                "syntax_errors": [],
                "tool_note": note.to_dict(),
            }
        if not res["ok"]:
            return {
                "ok": False,
                "floor_guard_passed": False,
                "error": "git diff failed",
                "stderr": res["stderr"],
                "changed_files": [],
                "untracked_files_checked": [],
                "deleted_files_checked": [],
                "violations": [],
                "syntax_errors": [],
                "tool_note": note.to_dict(),
            }
        diff_text = res["stdout"]
        ns_res, _ = run_cmd_safe(
            [*SAFE_GIT_PREFIX, "diff", "--name-status", *diff_common, "--end-of-options", ref, "--"],
            cwd=root,
            timeout=15,
        )
        if ns_res["ok"]:
            _collect_name_status(ns_res["stdout"])
        staged_ns, _ = run_cmd_safe(
            [*SAFE_GIT_PREFIX, "diff", "--cached", "--name-status", *diff_common],
            cwd=root,
            timeout=15,
        )
        if staged_ns["ok"]:
            _collect_name_status(staged_ns["stdout"])
    else:
        head_res, note = run_cmd_safe([*SAFE_GIT_PREFIX, "rev-parse", "--verify", "HEAD"], cwd=root, timeout=10)
        if note.state == "tool_unavailable":
            return {
                "ok": True,
                "floor_guard_passed": True,
                "changed_files": [],
                "untracked_files_checked": [],
                "deleted_files_checked": [],
                "violations": [],
                "syntax_errors": [],
                "tool_note": note.to_dict(),
            }
        if head_res["ok"]:
            res, dnote = run_cmd_safe(
                [*SAFE_GIT_PREFIX, "diff", "--unified=0", *diff_common, "HEAD", "--"],
                cwd=root,
                timeout=20,
            )
            if not res["ok"]:
                return {
                    "ok": False,
                    "floor_guard_passed": False,
                    "error": "git diff failed",
                    "stderr": res["stderr"],
                    "changed_files": [],
                    "untracked_files_checked": [],
                    "deleted_files_checked": [],
                    "violations": [],
                    "syntax_errors": [],
                    "tool_note": dnote.to_dict(),
                }
            diff_text = res["stdout"]
            ns_res, _ = run_cmd_safe(
                [*SAFE_GIT_PREFIX, "diff", "--name-status", *diff_common, "HEAD", "--"],
                cwd=root,
                timeout=15,
            )
            if ns_res["ok"]:
                _collect_name_status(ns_res["stdout"])
        else:
            res_u, unote = run_cmd_safe(
                [*SAFE_GIT_PREFIX, "diff", "--unified=0", *diff_common],
                cwd=root,
                timeout=20,
            )
            if not res_u["ok"]:
                return {
                    "ok": False,
                    "floor_guard_passed": False,
                    "error": "git diff failed",
                    "stderr": res_u["stderr"],
                    "changed_files": [],
                    "untracked_files_checked": [],
                    "deleted_files_checked": [],
                    "violations": [],
                    "syntax_errors": [],
                    "tool_note": unote.to_dict(),
                }
            res_c, _ = run_cmd_safe(
                [*SAFE_GIT_PREFIX, "diff", "--cached", "--unified=0", *diff_common],
                cwd=root,
                timeout=20,
            )
            diff_text = (res_u["stdout"] or "") + "\n" + (res_c["stdout"] or "")
            for ns_cmd in (
                [*SAFE_GIT_PREFIX, "diff", "--name-status", *diff_common],
                [*SAFE_GIT_PREFIX, "diff", "--cached", "--name-status", *diff_common],
            ):
                ns_res, _ = run_cmd_safe(ns_cmd, cwd=root, timeout=15)
                if ns_res["ok"]:
                    _collect_name_status(ns_res["stdout"])

    violations: list[dict[str, Any]] = []
    changed_files: set[str] = set()
    removed_asserts = 0
    added_asserts = 0
    cur_file = ""
    pending_old_file = ""
    constraints_removed: list[str] = []
    constraints_added: list[str] = []
    removed_suppressions: dict[tuple[str, str], int] = defaultdict(int)
    added_suppressions: dict[tuple[str, str], int] = defaultdict(int)
    supp_samples: dict[tuple[str, str], list[str]] = defaultdict(list)

    for line in diff_text.splitlines():
        if line.startswith("--- "):
            parsed_old = _extract_diff_header_path(line[4:], "a/")
            if parsed_old and parsed_old != "/dev/null":
                pending_old_file = parsed_old
            continue
        if line.startswith("+++ "):
            parsed_new = _extract_diff_header_path(line[4:], "b/")
            if parsed_new == "/dev/null":
                cur_file = pending_old_file
            elif parsed_new:
                cur_file = parsed_new
                changed_files.add(cur_file)
            continue
        if line.startswith("-") and not line.startswith("---"):
            body = line[1:]
            if Path(cur_file).name == "CONSTRAINTS.md":
                constraints_removed.append(body)
            if Path(cur_file).suffix.lower() not in _PROSE_EXTS:
                if re.search(r"\b(assert\b|expect\s*\(|self\.assert)", body):
                    removed_asserts += 1
                for sm in _SUPPRESSION_RE.finditer(body):
                    removed_suppressions[(cur_file, _suppression_kind(sm.group(0)))] += 1
        elif line.startswith("+") and not line.startswith("+++"):
            body = line[1:]
            if Path(cur_file).name == "CONSTRAINTS.md":
                constraints_added.append(body)
            a_cnt, _ = _scan_added_line(body, cur_file, violations, added_suppressions, supp_samples)
            added_asserts += a_cnt

    if constraints_removed and constraints_added:
        _check_constraints_relaxation(constraints_removed, constraints_added, violations)

    for drel in sorted(deleted_files):
        if is_test_file(drel):
            violations.append({"kind": "deleted_test_file", "file": drel, "line_excerpt": f"Test file deleted: {drel}"})
        if Path(drel).name == "CONSTRAINTS.md":
            violations.append({"kind": "deleted_constraints_file", "file": drel, "line_excerpt": "CONSTRAINTS.md was deleted."})

    for old_rel, new_rel in renamed_pairs:
        changed_files.add(new_rel)
        if is_test_file(old_rel) and not is_test_file(new_rel):
            violations.append(
                {
                    "kind": "deleted_test_file",
                    "file": old_rel,
                    "line_excerpt": f"Test file renamed to non-test path: {old_rel} -> {new_rel}",
                }
            )
        if Path(old_rel).name == "CONSTRAINTS.md" and Path(new_rel).name != "CONSTRAINTS.md":
            violations.append(
                {
                    "kind": "deleted_constraints_file",
                    "file": old_rel,
                    "line_excerpt": f"CONSTRAINTS.md renamed to {new_rel}",
                }
            )

    # 2. Untracked new files check (`git status --porcelain --untracked-files=all`)
    untracked_files: list[str] = []
    st_res, _ = run_cmd_safe([*SAFE_GIT_PREFIX, "status", "--porcelain", "--untracked-files=all"], cwd=root, timeout=15)
    if st_res["ok"]:
        for line in st_res["stdout"].splitlines():
            if line.startswith("?? "):
                urel = line[3:].strip().strip('"')
                upath = root / urel
                if not is_confined_regular_file(root, upath):
                    continue
                if any(part in SKIP_DIRS for part in Path(urel).parts) or is_binary_file(upath):
                    continue
                untracked_files.append(urel)
                changed_files.add(urel)
                try:
                    for uline in upath.read_text(encoding="utf-8", errors="replace").splitlines():
                        a_cnt, _ = _scan_added_line(uline, urel, violations, added_suppressions, supp_samples)
                        added_asserts += a_cnt
                except OSError:
                    pass

    # Net lint/type suppression check per (file, suppression_kind)
    for key, added_cnt in sorted(added_suppressions.items()):
        rem_cnt = removed_suppressions.get(key, 0)
        if added_cnt > rem_cnt:
            f_rel, skind = key
            excess = added_cnt - rem_cnt
            samples = supp_samples.get(key, [])
            for sample in samples[-excess:]:
                violations.append(
                    {
                        "kind": "new_lint_or_type_suppression",
                        "file": f_rel,
                        "suppression_type": skind,
                        "line_excerpt": sample,
                    }
                )

    if removed_asserts > added_asserts and (removed_asserts - added_asserts) >= 2:
        violations.append(
            {
                "kind": "net_assertion_loss",
                "file": "(diff-wide)",
                "line_excerpt": f"Removed {removed_asserts} assertions while adding only {added_asserts}.",
            }
        )

    # 3. Syntax-verify every modified AND untracked Python/JSON/TOML file on disk
    syntax_errors: list[dict[str, Any]] = []
    for rel in sorted(changed_files):
        err = _check_syntax_on_disk(root, rel)
        if err:
            syntax_errors.append(err)

    passed = not violations and not syntax_errors
    return {
        "ok": True,
        "floor_guard_passed": passed,
        "changed_files": sorted(changed_files),
        "untracked_files_checked": sorted(untracked_files),
        "deleted_files_checked": sorted(deleted_files),
        "violations": violations[:60],
        "syntax_errors": syntax_errors,
    }
