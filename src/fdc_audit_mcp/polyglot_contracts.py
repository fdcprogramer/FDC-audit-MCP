"""Pillar 4: Polyglot Contracts, API Resilience, Concurrency Locks & Server Authority."""

from __future__ import annotations

import ast
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from .safe_exec import iter_repo_files

_BACKEND_ROUTE_RE = re.compile(
    r"@(?P<py_obj>\w+)\.(?P<py_m>get|post|put|patch|delete)\s*\(\s*[\"'](?P<py_p>/[^\"']*)[\"']|"
    r"\b(?P<js_obj>app|router)\.(?P<js_m>get|post|put|patch|delete)\s*\(\s*[\"'](?P<js_p>/[^\"']*)[\"']"
)
_ROUTER_PREFIX_RE = re.compile(
    r"\b(\w+)\s*=\s*(?:APIRouter|Blueprint)\s*\([^)]*(?:prefix|url_prefix)\s*=\s*[\"'](/[^\"']*)[\"']"
)
_JS_STANDARD_CAMEL_BUILTINS = frozenset(
    {
        "localStorage",
        "sessionStorage",
        "setTimeout",
        "setInterval",
        "clearTimeout",
        "clearInterval",
        "addEventListener",
        "removeEventListener",
        "querySelector",
        "querySelectorAll",
        "getElementById",
        "preventDefault",
        "stopPropagation",
        "useState",
        "useEffect",
        "useMemo",
        "useCallback",
        "useRef",
        "useContext",
        "className",
        "onClick",
        "onChange",
        "onSubmit",
        "onKeyDown",
        "onKeyUp",
    }
)
_FRONTEND_CALL_RE = re.compile(
    r"(?:fetch|axios\.(?:get|post|put|patch|delete)|apiFetch)\s*\(\s*[`\"'](/[^`\"'?#]+)"
)
_SNAKE_KEY_RE = re.compile(r"\b([a-z][a-z0-9]*(?:_[a-z0-9]+)+)\b")
_CAMEL_KEY_RE = re.compile(r"\b([a-z][a-z0-9]*[A-Z][a-zA-Z0-9]*)\b")
_MONEY_FLOAT_RE = re.compile(
    r"\b(price|amount|total|balance|saldo|monto|cost|fee|subtotal|tax)\s*:\s*float\b",
    re.I,
)
_NAIVE_DATETIME_RE = re.compile(r"\b(datetime\.now\(\s*\)|datetime\.utcnow\(\s*\))")
_STACK_LEAK_RE = re.compile(r"(traceback\.format_exc\(|\"detail\"\s*:\s*str\(e\)|res\.status\(500\)\.json\(\s*\{\s*error\s*:\s*err\.stack)")
_UNBOUNDED_LIST_RE = re.compile(r"\.query\([^)]*\)\.all\(\)|SELECT\s+\*\s+FROM\s+\w+\s*(?:;|$)", re.I)
_INVENTORY_MUTATION_RE = re.compile(
    r"\b(?:stock|inventory|balance|saldo|quota|credits|existencia_actual)\s*(?:\+=|-=)|"
    r"\b(?:stock|inventory|balance|saldo|quota|credits)\s*=\s*(?:stock|inventory|balance|saldo|quota|credits)\s*[-+]|"
    r"\bSET\s+(?:stock|inventory|balance|saldo|quota|credits|existencia_actual)\s*=",
    re.I,
)
_TX_LOCK_RE = re.compile(r"(with_for_update|FOR\s+UPDATE|SELECT\s+.*FOR\s+UPDATE|atomic|Lock\(|RLock\(|mutex|transaction)", re.I)
_WS_CLIENT_TRUST_RE = re.compile(r"(websocket|ws\.on|onmessage|socket\.on)[\s\S]{0,250}(price|role|is_admin|score|hp|position|balance|user_id)", re.I)


def _snake_to_camel(s: str) -> str:
    parts = s.split("_")
    return parts[0] + "".join(p.capitalize() for p in parts[1:])


def _normalize_path(p: str) -> str:
    # Normalize /api/users/{id}, /api/users/:id, /api/users/${id} -> /api/users/:param
    p = re.sub(r"\{[^}]+\}", ":param", p)
    p = re.sub(r"\$\{[^}]+\}", ":param", p)
    p = re.sub(r":[A-Za-z_][A-Za-z0-9_]*", ":param", p)
    return p.rstrip("/") or "/"


def analyze_polyglot_and_concurrency(
    repo_root: Path,
    scope: Sequence[str] | str | None = None,
) -> dict[str, Any]:
    """Audit cross-language API contracts, payload/error resilience, pagination, locks & real-time authority."""
    root = repo_root.resolve()
    files, _ = iter_repo_files(root, scope=scope, include_tests=False)

    backend_routes: dict[str, list[dict[str, Any]]] = {}
    frontend_calls: list[dict[str, Any]] = []
    backend_snake_fields: dict[str, str] = {}
    frontend_camel_fields: dict[str, str] = {}

    money_float_risks: list[dict[str, Any]] = []
    naive_datetime_risks: list[dict[str, Any]] = []
    stack_trace_leaks: list[dict[str, Any]] = []
    unbounded_queries: list[dict[str, Any]] = []
    missing_tx_locks: list[dict[str, Any]] = []
    realtime_authority_risks: list[dict[str, Any]] = []
    unrated_auth_routes: list[dict[str, Any]] = []

    for fpath in files:
        rel = fpath.relative_to(root).as_posix()
        ext = fpath.suffix.lower()
        try:
            text = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        lines = text.splitlines()

        low_rel = rel.lower()
        if ext in {".js", ".ts", ".mjs", ".cjs"}:
            has_backend_routes = bool(_BACKEND_ROUTE_RE.search(text))
            has_frontend_calls = bool(_FRONTEND_CALL_RE.search(text)) or "window." in text or "localStorage" in text
            is_backend = has_backend_routes or (
                any(seg in low_rel for seg in ("server", "backend", "routes/", "controllers/", "api/"))
                and not has_frontend_calls
            )
            is_frontend = not is_backend or has_frontend_calls
        else:
            is_backend = ext in {".py", ".go", ".php", ".rb", ".java"}
            is_frontend = ext in {".jsx", ".tsx", ".vue", ".svelte", ".dart"}

        if is_backend and ext == ".py":
            try:
                tree = ast.parse(text, filename=rel)
                for node in ast.walk(tree):
                    if isinstance(node, ast.ClassDef):
                        for stmt in node.body:
                            if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and "_" in stmt.target.id:
                                backend_snake_fields.setdefault(stmt.target.id, f"{rel}:{stmt.lineno}")
            except SyntaxError:
                pass

        router_prefixes: dict[str, str] = {}
        if is_backend:
            for rpm in _ROUTER_PREFIX_RE.finditer(text):
                router_prefixes[rpm.group(1)] = rpm.group(2).rstrip("/")

        for idx, line in enumerate(lines, 1):
            if is_backend:
                bm = _BACKEND_ROUTE_RE.search(line)
                if bm:
                    method = (bm.group("py_m") or bm.group("js_m") or "GET").upper()
                    raw_path = bm.group("py_p") or bm.group("js_p") or "/"
                    obj_name = bm.group("py_obj") or bm.group("js_obj") or ""
                    prefix = router_prefixes.get(obj_name, "")
                    full_path = f"{prefix}{raw_path}" if prefix and not raw_path.startswith(prefix) else raw_path
                    norm = _normalize_path(full_path)
                    backend_routes.setdefault(norm, []).append({"method": method, "raw_path": full_path, "file": rel, "line": idx})
                    # Auth endpoint rate-limit check
                    if any(tok in full_path.lower() for tok in ("/login", "/auth", "/forgot-password", "/recover", "/verify-2fa")):
                        window = "\n".join(lines[max(0, idx - 4) : min(len(lines), idx + 8)])
                        if not re.search(r"(limit|throttle|rate_limit|SlowApi|limiter)", window, re.I):
                            unrated_auth_routes.append({"file": rel, "line": idx, "route": f"{method} {full_path}"})

                # JSON response dict snake_case keys
                if ext == ".py":
                    for dm in re.finditer(r"[\"']([a-z][a-z0-9]*(?:_[a-z0-9]+)+)[\"']\s*:", line):
                        backend_snake_fields.setdefault(dm.group(1), f"{rel}:{idx}")

                if _MONEY_FLOAT_RE.search(line):
                    money_float_risks.append({"file": rel, "line": idx, "excerpt": line.strip()[:120]})
                if _NAIVE_DATETIME_RE.search(line):
                    naive_datetime_risks.append({"file": rel, "line": idx, "excerpt": line.strip()[:120]})
                if _STACK_LEAK_RE.search(line):
                    stack_trace_leaks.append({"file": rel, "line": idx, "excerpt": line.strip()[:120]})
                if _UNBOUNDED_LIST_RE.search(line) and "limit" not in line.lower():
                    unbounded_queries.append({"file": rel, "line": idx, "excerpt": line.strip()[:120]})
                if _INVENTORY_MUTATION_RE.search(line):
                    window = "\n".join(lines[max(0, idx - 12) : min(len(lines), idx + 6)])
                    if not _TX_LOCK_RE.search(window):
                        missing_tx_locks.append({"file": rel, "line": idx, "excerpt": line.strip()[:120]})

            if is_frontend:
                for fm in _FRONTEND_CALL_RE.finditer(line):
                    raw_path = fm.group(1)
                    frontend_calls.append({"raw_path": raw_path, "norm": _normalize_path(raw_path), "file": rel, "line": idx})
                for cm in _CAMEL_KEY_RE.finditer(line):
                    if cm.group(1) not in _JS_STANDARD_CAMEL_BUILTINS:
                        frontend_camel_fields.setdefault(cm.group(1), f"{rel}:{idx}")

        # Real-time / WebSocket client-trusted state check
        for m in _WS_CLIENT_TRUST_RE.finditer(text):
            lineno = text[: m.start()].count("\n") + 1
            realtime_authority_risks.append(
                {
                    "file": rel,
                    "line": lineno,
                    "excerpt": lines[lineno - 1].strip()[:120] if lineno <= len(lines) else "",
                }
            )

    # Cross-check frontend API calls against backend routes
    orphan_frontend_calls = []
    if backend_routes:
        for call in frontend_calls:
            if call["norm"] not in backend_routes and call["norm"].startswith("/api"):
                orphan_frontend_calls.append(call)

    # Cross-check snake_case backend vs camelCase frontend mismatches
    naming_mismatches = []
    for snake, b_loc in backend_snake_fields.items():
        camel = _snake_to_camel(snake)
        if camel in frontend_camel_fields:
            naming_mismatches.append(
                {
                    "backend_field": snake,
                    "backend_location": b_loc,
                    "frontend_field": camel,
                    "frontend_location": frontend_camel_fields[camel],
                }
            )

    return {
        "backend_route_count": sum(len(v) for v in backend_routes.values()),
        "frontend_api_call_count": len(frontend_calls),
        "orphan_frontend_api_calls": orphan_frontend_calls[:40],
        "snake_vs_camel_mismatches": naming_mismatches[:40],
        "money_float_precision_risks": money_float_risks[:40],
        "naive_datetime_risks": naive_datetime_risks[:40],
        "stack_trace_or_error_leaks": stack_trace_leaks[:40],
        "unbounded_pagination_queries": unbounded_queries[:40],
        "unrated_auth_endpoints": unrated_auth_routes[:40],
        "missing_transactional_locks": missing_tx_locks[:40],
        "realtime_server_authority_risks": realtime_authority_risks[:30],
    }
