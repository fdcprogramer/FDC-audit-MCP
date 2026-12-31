"""Pillar 3: Clean Code, AST Duplication, Balanced Docs, Complexity/Perf & Binary/Byte Safety."""

from __future__ import annotations

import ast
import hashlib
import io
import re
import tokenize
from collections import defaultdict
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from .safe_exec import ast_dotted_name, iter_ast_function_scope, iter_repo_files


def _cyclomatic_complexity(node: ast.AST) -> int:
    score = 1
    for child in ast.walk(node):
        if isinstance(
            child,
            (
                ast.If,
                ast.For,
                ast.AsyncFor,
                ast.While,
                ast.ExceptHandler,
                ast.With,
                ast.AsyncWith,
                ast.IfExp,
                ast.Match,
            ),
        ):
            score += 1
        elif isinstance(child, ast.BoolOp):
            score += max(0, len(child.values) - 1)
        elif isinstance(child, ast.comprehension):
            score += 1 + len(child.ifs)
    return score


def _normalized_ast_signature(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    """Compute a structural AST hash preserving called targets and operators while normalizing variable names and literals."""
    tokens: list[str] = []
    call_func_ids: set[int] = set()
    for node in ast.walk(fn):
        if isinstance(node, ast.Call):
            call_func_ids.add(id(node.func))
    for node in ast.walk(fn):
        if isinstance(node, ast.Constant):
            tokens.append(f"Const:{type(node.value).__name__}")
        elif isinstance(node, ast.Name):
            if id(node) in call_func_ids:
                tokens.append(f"CallFn:{node.id}")
            else:
                tokens.append("Name")
        elif isinstance(node, ast.arg):
            tokens.append("Arg")
        elif isinstance(node, ast.Attribute):
            prefix = "CallAttr" if id(node) in call_func_ids else "Attr"
            tokens.append(f"{prefix}:{node.attr}")
        else:
            tokens.append(type(node).__name__)
    return hashlib.sha256("|".join(tokens).encode()).hexdigest()[:16]


def _is_trivial_wrapper(fn: ast.FunctionDef | ast.AsyncFunctionDef, *, is_method: bool = False) -> bool:
    """Return True only for standalone undecorated pass-through functions forwarding their parameters verbatim."""
    if is_method or fn.decorator_list:
        return False
    all_params = [a.arg for a in fn.args.posonlyargs] + [a.arg for a in fn.args.args] + [a.arg for a in fn.args.kwonlyargs]
    if all_params and all_params[0] in {"self", "cls"}:
        return False
    body = [
        s
        for s in fn.body
        if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant) and isinstance(s.value.value, str))
    ]
    if len(body) != 1:
        return False
    stmt = body[0]
    if not (isinstance(stmt, ast.Return) and isinstance(stmt.value, ast.Call)):
        return False
    call = stmt.value
    if not (
        isinstance(call.func, ast.Name)
        or (isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name))
    ):
        return False
    param_set = set(all_params)
    if fn.args.vararg:
        param_set.add(fn.args.vararg.arg)
    if fn.args.kwarg:
        param_set.add(fn.args.kwarg.arg)
    # Every forwarded positional/keyword argument must be a direct pass-through of the wrapper's own parameters
    for arg in call.args:
        if isinstance(arg, ast.Starred):
            if not (isinstance(arg.value, ast.Name) and arg.value.id in param_set):
                return False
        elif not (isinstance(arg, ast.Name) and arg.id in param_set):
            return False
    for kw in call.keywords:
        if not (isinstance(kw.value, ast.Name) and kw.value.id in param_set):
            return False
    return True


_SYNC_BLOCKING_CALLS = frozenset(
    {
        "time.sleep",
        "requests.get",
        "requests.post",
        "requests.put",
        "requests.delete",
        "requests.patch",
        "requests.request",
        "subprocess.run",
        "subprocess.call",
        "subprocess.check_output",
        "urllib.request.urlopen",
    }
)

_HTTP_CLIENT_MODULES = frozenset({"requests", "httpx"})
_HTTP_METHODS = frozenset({"get", "post", "put", "delete", "patch", "request", "head"})
_UNCONDITIONAL_DB_METHODS = frozenset(
    {
        "execute",
        "executemany",
        "fetchone",
        "fetchall",
        "fetchmany",
        "find_one",
        "insert_one",
        "update_one",
        "delete_one",
        "aggregate",
        "filter_by",
        "select_related",
    }
)
_RECEIVER_GATED_IO_METHODS = frozenset({"query", "filter", "select", "get", "post", "fetch"})
_IO_RECEIVER_NAMES = frozenset(
    {
        "db",
        "conn",
        "cursor",
        "cur",
        "session",
        "engine",
        "objects",
        "client",
        "http",
        "collection",
        "repo",
        "table",
        "supabase",
        "prisma",
    }
)

_DEBUG_PRINT_RE = re.compile(
    r"^\s*(print\s*\(|console\.(log|debug)\s*\(|var_dump\s*\(|debugger\s*;|breakpoint\s*\(|pdb\.set_trace\s*\()"
)
_OBVIOUS_COMMENT_RE = re.compile(r"#\s*(increment|set|return|import|define|loop|check if|create)\s+\w+", re.I)

_SCHEMA_CLASS_BASES = frozenset(
    {"Enum", "IntEnum", "StrEnum", "TypedDict", "Protocol", "Exception", "BaseException"}
)


def _loop_has_n_plus_one_call(loop_node: ast.AST) -> bool:
    """Detect real DB/ORM/HTTP calls inside an O(N) Python loop via AST without false positives on dict.get() or O(1) constant tuples."""
    if (
        isinstance(loop_node, (ast.For, ast.AsyncFor))
        and isinstance(loop_node.iter, (ast.Tuple, ast.List, ast.Set))
        and len(loop_node.iter.elts) <= 3
        and all(isinstance(elt, ast.Constant) for elt in loop_node.iter.elts)
    ):
        return False
    for sub in ast.walk(loop_node):
        if not isinstance(sub, ast.Call):
            continue
        if not isinstance(sub.func, ast.Attribute):
            continue
        attr = sub.func.attr
        recv = ast_dotted_name(sub.func.value)
        recv_parts = [p.lower() for p in recv.split(".") if p]
        recv_last = recv_parts[-1] if recv_parts else ""
        if recv_last in _HTTP_CLIENT_MODULES and attr in _HTTP_METHODS:
            return True
        if attr in _UNCONDITIONAL_DB_METHODS:
            return True
        if attr in _RECEIVER_GATED_IO_METHODS and any(part in _IO_RECEIVER_NAMES for part in recv_parts):
            return True
    return False


def _extract_py_comments_and_code_lines(text: str) -> tuple[dict[int, str], dict[int, str]]:
    """Return (comment_by_line, code_only_by_line) for Python source using tokenize."""
    comments: dict[int, str] = {}
    chars_by_line: list[list[str]] = [list(ln) for ln in text.splitlines()]
    try:
        for tok in tokenize.generate_tokens(io.StringIO(text).readline):
            if tok.type == tokenize.COMMENT:
                s_line, s_col = tok.start
                comments[s_line] = tok.string
                if 1 <= s_line <= len(chars_by_line):
                    row = chars_by_line[s_line - 1]
                    for c in range(max(0, s_col), len(row)):
                        row[c] = " "
            elif tok.type == tokenize.STRING:
                s_line, s_col = tok.start
                e_line, e_col = tok.end
                for ln_no in range(s_line, e_line + 1):
                    if 1 <= ln_no <= len(chars_by_line):
                        row = chars_by_line[ln_no - 1]
                        sc = s_col if ln_no == s_line else 0
                        ec = e_col if ln_no == e_line else len(row)
                        for c in range(max(0, sc), min(len(row), ec)):
                            row[c] = " "
    except (tokenize.TokenError, IndentationError):
        return {}, {idx: ln for idx, ln in enumerate(text.splitlines(), 1)}
    return comments, {idx: "".join(row) for idx, row in enumerate(chars_by_line, 1)}


def _has_mcp_decorator_description(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for dec in fn.decorator_list:
        if not isinstance(dec, ast.Call):
            continue
        dname = ast_dotted_name(dec.func)
        if dname.endswith((".tool", ".resource", ".prompt")):
            if any(
                kw.arg == "description" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str) and kw.value.value.strip()
                for kw in dec.keywords
            ):
                return True
    return False


def _is_pure_schema_or_dataclass(cls_node: ast.ClassDef) -> bool:
    bases = {ast_dotted_name(b).split(".")[-1] for b in cls_node.bases}
    if bases & _SCHEMA_CLASS_BASES:
        return True
    is_dc = any(
        ast_dotted_name(d.func if isinstance(d, ast.Call) else d).split(".")[-1] == "dataclass"
        for d in cls_node.decorator_list
    )
    if is_dc:
        methods = [m for m in cls_node.body if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef))]
        if all(_cyclomatic_complexity(m) < 6 for m in methods):
            return True
    return False


def analyze_clean_code_and_perf(
    repo_root: Path,
    scope: Sequence[str] | str | None = None,
    complexity_threshold: int = 10,
) -> dict[str, Any]:
    """Run Pillar 3 static analysis: dead code, AST duplicates, docs balance, complexity, N+1, async blocking, leaks & binary bounds."""
    root = repo_root.resolve()
    files, _ = iter_repo_files(root, scope=scope, include_tests=False)

    unreachable: list[dict[str, Any]] = []
    unused_imports: list[dict[str, Any]] = []
    debug_statements: list[dict[str, Any]] = []
    commented_blocks: list[dict[str, Any]] = []
    redundant_comments: list[dict[str, Any]] = []
    missing_docstrings: list[dict[str, Any]] = []
    high_complexity: list[dict[str, Any]] = []
    n_plus_one: list[dict[str, Any]] = []
    sync_in_async: list[dict[str, Any]] = []
    resource_leaks: list[dict[str, Any]] = []
    binary_byte_risks: list[dict[str, Any]] = []
    wrappers: list[dict[str, Any]] = []
    ast_buckets: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for fpath in files:
        rel = fpath.relative_to(root).as_posix()
        ext = fpath.suffix.lower()
        try:
            text = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        lines = text.splitlines()

        py_comments: dict[int, str] | None = None
        py_code_lines: dict[int, str] | None = None
        if ext == ".py":
            py_comments, py_code_lines = _extract_py_comments_and_code_lines(text)

        # Generic line checks (tokenize-aware for Python to avoid matching string literals)
        comment_streak = 0
        streak_start = 0
        for idx, line in enumerate(lines, 1):
            code_line = py_code_lines.get(idx, "") if py_code_lines is not None else line
            if _DEBUG_PRINT_RE.search(code_line):
                debug_statements.append({"file": rel, "line": idx, "excerpt": line.strip()[:120]})

            if py_comments is not None:
                comment_txt = py_comments.get(idx, "")
                if comment_txt and _OBVIOUS_COMMENT_RE.search(comment_txt):
                    redundant_comments.append({"file": rel, "line": idx, "excerpt": comment_txt.strip()[:120]})
                stripped = comment_txt.strip() if (comment_txt and not code_line.strip()) else ""
            else:
                if _OBVIOUS_COMMENT_RE.search(line):
                    redundant_comments.append({"file": rel, "line": idx, "excerpt": line.strip()[:120]})
                stripped = line.strip()

            is_code_comment = (
                (
                    stripped.startswith("#")
                    and (
                        any(
                            tok in stripped
                            for tok in ("def ", "class ", "return ", "import ", "from ", "if ", "elif ", "for ", "while ")
                        )
                        or bool(re.match(r"^#\s*[A-Za-z_][A-Za-z0-9_.]*\s*=", stripped))
                    )
                )
                or (
                    stripped.startswith("//")
                    and (
                        any(
                            tok in stripped
                            for tok in ("function ", "const ", "let ", "var ", "return ", "import ", "if (", "for (")
                        )
                        or bool(re.match(r"^//\s*[A-Za-z_$][A-Za-z0-9_$.]*\s*=", stripped))
                    )
                )
            )
            if is_code_comment:
                if comment_streak == 0:
                    streak_start = idx
                comment_streak += 1
            else:
                if comment_streak >= 5:
                    commented_blocks.append({"file": rel, "start_line": streak_start, "end_line": idx - 1, "lines": comment_streak})
                comment_streak = 0
        if comment_streak >= 5:
            commented_blocks.append({"file": rel, "start_line": streak_start, "end_line": len(lines), "lines": comment_streak})

        if ext != ".py":
            continue

        try:
            tree = ast.parse(text, filename=rel)
        except SyntaxError:
            continue

        # 1. Unused imports (honoring __all__ string exports & __init__.py package re-exports)
        imported: dict[str, int] = {}
        used_names: set[str] = set()
        exported_all: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    local = alias.asname or alias.name.split(".")[0]
                    imported[local] = node.lineno
            elif isinstance(node, ast.ImportFrom):
                if node.module == "__future__":
                    continue
                for alias in node.names:
                    if alias.name == "*":
                        continue
                    local = alias.asname or alias.name
                    imported[local] = node.lineno
            elif isinstance(node, ast.Name):
                used_names.add(node.id)
            elif isinstance(node, ast.Assign):
                if any(isinstance(t, ast.Name) and t.id == "__all__" for t in node.targets):
                    if isinstance(node.value, (ast.List, ast.Tuple, ast.Set)):
                        for elt in node.value.elts:
                            if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                                exported_all.add(elt.value)
            elif isinstance(node, ast.AnnAssign):
                if isinstance(node.target, ast.Name) and node.target.id == "__all__":
                    if isinstance(node.value, (ast.List, ast.Tuple, ast.Set)):
                        for elt in node.value.elts:
                            if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                                exported_all.add(elt.value)
            elif isinstance(node, ast.AugAssign):
                if isinstance(node.target, ast.Name) and node.target.id == "__all__":
                    if isinstance(node.value, (ast.List, ast.Tuple, ast.Set)):
                        for elt in node.value.elts:
                            if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                                exported_all.add(elt.value)
        if fpath.name != "__init__.py":
            for name, lineno in imported.items():
                if name not in used_names and name not in exported_all and not name.startswith("_"):
                    unused_imports.append({"file": rel, "line": lineno, "symbol": name})

        # 2. Unclosed open() calls outside `with`
        with_calls: set[int] = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    for sub in ast.walk(item.context_expr):
                        if isinstance(sub, ast.Call):
                            with_calls.add(id(sub))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and ast_dotted_name(node.func) == "open" and id(node) not in with_calls:
                resource_leaks.append(
                    {
                        "file": rel,
                        "line": node.lineno,
                        "kind": "open_without_context_manager",
                        "excerpt": lines[node.lineno - 1].strip()[:120] if node.lineno <= len(lines) else "",
                    }
                )

        # 3. Binary / byte-buffer safety checks
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                cname = ast_dotted_name(node.func)
                if cname in {"struct.unpack", "struct.unpack_from"}:
                    window = "\n".join(lines[max(0, node.lineno - 6) : min(len(lines), node.lineno + 1)])
                    if "len(" not in window and "size" not in window.lower():
                        binary_byte_risks.append(
                            {
                                "file": rel,
                                "line": node.lineno,
                                "kind": "struct_unpack_without_nearby_bounds_check",
                                "excerpt": lines[node.lineno - 1].strip()[:120],
                            }
                        )
                elif cname.endswith(".read") and not node.args and not node.keywords:
                    if "rb" in text or "UploadFile" in text or "socket" in text:
                        binary_byte_risks.append(
                            {
                                "file": rel,
                                "line": node.lineno,
                                "kind": "unbounded_binary_read",
                                "excerpt": lines[node.lineno - 1].strip()[:120],
                            }
                        )

        # Track top-level functions and class methods separately from inner closures
        top_level_and_method_ids: set[int] = set()
        method_ids: set[int] = set()
        for stmt in tree.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                top_level_and_method_ids.add(id(stmt))
            elif isinstance(stmt, ast.ClassDef):
                if not stmt.name.startswith("_") and not _is_pure_schema_or_dataclass(stmt) and not ast.get_docstring(stmt):
                    missing_docstrings.append({"file": rel, "line": stmt.lineno, "kind": "class", "symbol": stmt.name})
                for item in stmt.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        top_level_and_method_ids.add(id(item))
                        method_ids.add(id(item))

        # 4. Per-function analysis
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue

            is_top_or_method = id(node) in top_level_and_method_ids
            is_method = id(node) in method_ids

            # Unreachable statements across top-level & nested statement blocks (isolated to own function scope)
            for sub in iter_ast_function_scope(node):
                for attr in ("body", "orelse", "finalbody"):
                    stmts = getattr(sub, attr, None)
                    if not isinstance(stmts, list):
                        continue
                    terminated = False
                    for stmt in stmts:
                        if terminated and hasattr(stmt, "lineno"):
                            unreachable.append({"file": rel, "line": stmt.lineno, "function": node.name})
                            break
                        if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
                            terminated = True

            # Complexity & docstring balance (module functions & class methods only, skipping inner closures)
            cc = _cyclomatic_complexity(node)
            if cc >= complexity_threshold:
                high_complexity.append({"file": rel, "line": node.lineno, "function": node.name, "complexity": cc})
            if (
                is_top_or_method
                and not node.name.startswith("_")
                and cc >= 6
                and not ast.get_docstring(node)
                and not _has_mcp_decorator_description(node)
            ):
                missing_docstrings.append(
                    {"file": rel, "line": node.lineno, "kind": "complex_function", "symbol": node.name, "complexity": cc}
                )

            # Structural duplicate hashing (non-trivial functions >= 4 statements)
            if len(node.body) >= 4:
                sig = _normalized_ast_signature(node)
                ast_buckets[sig].append({"file": rel, "line": node.lineno, "function": node.name, "statements": len(node.body)})
            elif _is_trivial_wrapper(node, is_method=is_method) and not node.name.startswith("_"):
                wrappers.append({"file": rel, "line": node.lineno, "function": node.name})

            # Sync blocking calls inside async def (excluding nested sync helpers)
            if isinstance(node, ast.AsyncFunctionDef):
                for sub in iter_ast_function_scope(node):
                    if isinstance(sub, ast.Call):
                        cname = ast_dotted_name(sub.func)
                        if cname in _SYNC_BLOCKING_CALLS:
                            sync_in_async.append(
                                {
                                    "file": rel,
                                    "line": sub.lineno,
                                    "function": node.name,
                                    "blocking_call": cname,
                                }
                            )

            # AST-accurate N+1 DB/HTTP calls inside loops (isolated to own function scope)
            for sub in iter_ast_function_scope(node):
                if isinstance(sub, (ast.For, ast.AsyncFor, ast.While)):
                    if _loop_has_n_plus_one_call(sub):
                        start_l = sub.lineno
                        n_plus_one.append(
                            {
                                "file": rel,
                                "line": start_l,
                                "function": node.name,
                                "excerpt": lines[start_l - 1].strip()[:120] if start_l <= len(lines) else "",
                            }
                        )
                        break

    duplicate_clusters = [
        {"ast_hash": h, "occurrences": items}
        for h, items in ast_buckets.items()
        if len(items) >= 2
    ]

    return {
        "files_analyzed": len(files),
        "metrics": {
            "unreachable_code": len(unreachable),
            "unused_imports": len(unused_imports),
            "debug_statements": len(debug_statements),
            "commented_code_blocks": len(commented_blocks),
            "duplicate_function_clusters": len(duplicate_clusters),
            "trivial_wrappers": len(wrappers),
            "missing_docstrings_public_or_complex": len(missing_docstrings),
            "redundant_comments": len(redundant_comments),
            "high_complexity_functions": len(high_complexity),
            "n_plus_one_candidates": len(n_plus_one),
            "sync_blocking_in_async": len(sync_in_async),
            "resource_leaks": len(resource_leaks),
            "binary_byte_safety_risks": len(binary_byte_risks),
        },
        "unreachable_code": unreachable[:50],
        "unused_imports": unused_imports[:80],
        "debug_statements": debug_statements[:80],
        "commented_code_blocks": commented_blocks[:40],
        "duplicate_function_clusters": duplicate_clusters[:30],
        "trivial_wrappers": wrappers[:40],
        "missing_docstrings": missing_docstrings[:50],
        "redundant_comments": redundant_comments[:40],
        "high_complexity_functions": sorted(high_complexity, key=lambda x: -x["complexity"])[:40],
        "n_plus_one_candidates": n_plus_one[:40],
        "sync_blocking_in_async": sync_in_async[:40],
        "resource_leaks": resource_leaks[:40],
        "binary_byte_safety_risks": binary_byte_risks[:40],
    }
