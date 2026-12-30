"""Pillar 3: Clean Code, AST Duplication, Balanced Docs, Complexity/Perf & Binary/Byte Safety."""

from __future__ import annotations

import ast
import hashlib
import re
from collections import defaultdict
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any

from .safe_exec import iter_repo_files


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
    """Compute a structural AST hash ignoring identifier/literal names to catch duplicate logic."""
    tokens: list[str] = []
    for node in ast.walk(fn):
        if isinstance(node, ast.Constant):
            tokens.append(f"Const:{type(node.value).__name__}")
        elif isinstance(node, ast.Name):
            tokens.append("Name")
        elif isinstance(node, ast.arg):
            tokens.append("Arg")
        elif isinstance(node, ast.Attribute):
            tokens.append(f"Attr:{node.attr}")
        else:
            tokens.append(type(node).__name__)
    return hashlib.sha256("|".join(tokens).encode()).hexdigest()[:16]


def _is_trivial_wrapper(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    if fn.decorator_list:
        return False
    body = [s for s in fn.body if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant) and isinstance(s.value.value, str))]
    if len(body) != 1:
        return False
    stmt = body[0]
    if isinstance(stmt, ast.Return) and isinstance(stmt.value, ast.Call):
        if isinstance(stmt.value.func, ast.Name):
            return True
        if isinstance(stmt.value.func, ast.Attribute) and isinstance(stmt.value.func.value, ast.Name):
            return True
    return False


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

_DB_OR_IO_LOOP_CALLS = re.compile(r"\.(execute|query|filter|get|fetch|fetchone|fetchall|select|find_one|aggregate)\b|\brequests\.(get|post)\b|\bhttpx\.(get|post)\b")
_DEBUG_PRINT_RE = re.compile(r"^\s*(print\s*\(|console\.(log|debug)\s*\(|var_dump\s*\(|debugger\s*;|breakpoint\s*\(|pdb\.set_trace\s*\()")
_OBVIOUS_COMMENT_RE = re.compile(r"#\s*(increment|set|return|import|define|loop|check if|create)\s+\w+", re.I)


def _dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _iter_function_scope(fn_node: ast.AST) -> Iterator[ast.AST]:
    """Yield AST nodes in fn_node's own execution scope without descending into nested defs or classes."""
    yield fn_node
    stack = list(ast.iter_child_nodes(fn_node))
    while stack:
        cur = stack.pop()
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        yield cur
        stack.extend(ast.iter_child_nodes(cur))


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

        # Generic line checks (debug prints, commented-out code blocks, obvious comments)
        comment_streak = 0
        streak_start = 0
        for idx, line in enumerate(lines, 1):
            if _DEBUG_PRINT_RE.search(line):
                debug_statements.append({"file": rel, "line": idx, "excerpt": line.strip()[:120]})
            if _OBVIOUS_COMMENT_RE.search(line):
                redundant_comments.append({"file": rel, "line": idx, "excerpt": line.strip()[:120]})

            stripped = line.strip()
            is_code_comment = (
                (
                    stripped.startswith("#")
                    and (
                        any(tok in stripped for tok in ("def ", "class ", "return ", "import ", "from ", "if ", "elif ", "for ", "while "))
                        or bool(re.match(r"^#\s*[A-Za-z_][A-Za-z0-9_.]*\s*=", stripped))
                    )
                )
                or (
                    stripped.startswith("//")
                    and (
                        any(tok in stripped for tok in ("function ", "const ", "let ", "var ", "return ", "import ", "if (", "for ("))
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

        # 2. Unclosed open() calls outside `with` (including conditional expressions inside `with`)
        with_calls: set[int] = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    for sub in ast.walk(item.context_expr):
                        if isinstance(sub, ast.Call):
                            with_calls.add(id(sub))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and _dotted_name(node.func) == "open" and id(node) not in with_calls:
                resource_leaks.append(
                    {
                        "file": rel,
                        "line": node.lineno,
                        "kind": "open_without_context_manager",
                        "excerpt": lines[node.lineno - 1].strip()[:120] if node.lineno <= len(lines) else "",
                    }
                )

        # 3. Binary / byte-buffer safety checks (binary protocols, file parsers, firmware, buffers)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                cname = _dotted_name(node.func)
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
                    # Only flag binary-mode or untrusted stream reads when file mentions .bin/rb/upload/socket
                    if "rb" in text or "UploadFile" in text or "socket" in text:
                        binary_byte_risks.append(
                            {
                                "file": rel,
                                "line": node.lineno,
                                "kind": "unbounded_binary_read",
                                "excerpt": lines[node.lineno - 1].strip()[:120],
                            }
                        )

        # 4. Per-function / per-class analysis
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef) and not node.name.startswith("_"):
                if not ast.get_docstring(node):
                    missing_docstrings.append({"file": rel, "line": node.lineno, "kind": "class", "symbol": node.name})
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue

            # Unreachable statements across top-level & nested statement blocks (isolated to own function scope)
            for sub in _iter_function_scope(node):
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

            # Complexity & docstring balance
            cc = _cyclomatic_complexity(node)
            if cc >= complexity_threshold:
                high_complexity.append({"file": rel, "line": node.lineno, "function": node.name, "complexity": cc})
            if not node.name.startswith("_") and cc >= 6 and not ast.get_docstring(node):
                missing_docstrings.append(
                    {"file": rel, "line": node.lineno, "kind": "complex_function", "symbol": node.name, "complexity": cc}
                )

            # Structural duplicate hashing (only non-trivial functions >= 4 statements)
            if len(node.body) >= 4:
                sig = _normalized_ast_signature(node)
                ast_buckets[sig].append({"file": rel, "line": node.lineno, "function": node.name, "statements": len(node.body)})
            elif _is_trivial_wrapper(node) and not node.name.startswith("_"):
                wrappers.append({"file": rel, "line": node.lineno, "function": node.name})

            # Sync blocking calls inside async def (excluding nested sync helper functions)
            if isinstance(node, ast.AsyncFunctionDef):
                for sub in _iter_function_scope(node):
                    if isinstance(sub, ast.Call):
                        cname = _dotted_name(sub.func)
                        if cname in _SYNC_BLOCKING_CALLS:
                            sync_in_async.append(
                                {
                                    "file": rel,
                                    "line": sub.lineno,
                                    "function": node.name,
                                    "blocking_call": cname,
                                }
                            )

            # N+1 DB/HTTP calls inside loops (isolated to own function scope)
            for sub in _iter_function_scope(node):
                if isinstance(sub, (ast.For, ast.AsyncFor, ast.While)):
                    start_l = sub.lineno
                    end_l = getattr(sub, "end_lineno", start_l)
                    loop_src = "\n".join(lines[start_l - 1 : end_l])
                    if _DB_OR_IO_LOOP_CALLS.search(loop_src):
                        n_plus_one.append(
                            {
                                "file": rel,
                                "line": start_l,
                                "function": node.name,
                                "excerpt": lines[start_l - 1].strip()[:120],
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
