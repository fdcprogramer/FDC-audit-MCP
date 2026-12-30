"""Functional & Behavioral Integrity Engine: UI/Button Wiring, Anti-Truncation, Commands/Shortcuts, Entrypoints & Test Runner."""

from __future__ import annotations

import ast
import json
import os
import re
import sys
import tomllib
from collections import defaultdict
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any

from .anti_hallucination import detect_test_framework
from .models import Severity, logger
from .safe_exec import (
    SAFE_GIT_PREFIX,
    is_confined_regular_file,
    is_test_file,
    iter_repo_files,
    resolve_confined_path,
    run_cmd_safe,
)

_LLM_TRUNCATION_MARKER_RE = re.compile(
    r"^\s*(?:#|//|/\*+)\s*\.\.\.\s*"
    r"(?:existing|rest\s+of|resto\s+del|remaining|omitted|c[oó]digo\s+existente|implementaci[oó]n)",
    re.IGNORECASE,
)

_QT_CONTROL_TYPES = frozenset({"QPushButton", "QToolButton", "QAction", "QShortcut"})
_QT_SIGNAL_ATTRS = frozenset(
    {"clicked", "pressed", "released", "toggled", "triggered", "activated", "activatedAmbiguously"}
)
_QT_STANDARD_SLOT_METHODS = frozenset(
    {
        "accept",
        "adjustSize",
        "clear",
        "clearFocus",
        "clearSelection",
        "close",
        "copy",
        "cut",
        "deleteLater",
        "done",
        "exec",
        "hide",
        "lower",
        "paste",
        "quit",
        "raise_",
        "redo",
        "reject",
        "repaint",
        "selectAll",
        "setChecked",
        "setDisabled",
        "setEnabled",
        "setFocus",
        "setHidden",
        "setVisible",
        "show",
        "showFullScreen",
        "showMaximized",
        "showMinimized",
        "showNormal",
        "start",
        "stop",
        "toggle",
        "undo",
        "update",
    }
)
_QT_SIGNAL_MAX_ARGS: dict[str, int] = {
    "timeout": 0,
    "pressed": 0,
    "released": 0,
    "returnPressed": 0,
    "editingFinished": 0,
    "accepted": 0,
    "rejected": 0,
    "clicked": 1,
    "triggered": 1,
    "toggled": 1,
}

_ABSTRACT_OR_LIFECYCLE_METHODS = frozenset(
    {
        "__init__",
        "__del__",
        "__enter__",
        "__exit__",
        "__aenter__",
        "__aexit__",
        "__repr__",
        "__str__",
        "close",
        "dispose",
        "teardown",
        "cleanup",
        "paintEvent",
        "resizeEvent",
        "enterEvent",
        "leaveEvent",
        "mousePressEvent",
        "mouseReleaseEvent",
        "mouseMoveEvent",
        "mouseDoubleClickEvent",
        "keyPressEvent",
        "keyReleaseEvent",
        "closeEvent",
        "showEvent",
        "hideEvent",
        "focusInEvent",
        "focusOutEvent",
        "wheelEvent",
        "eventFilter",
        "changeEvent",
        "moveEvent",
    }
)

_ABSTRACT_CLASS_BASES = frozenset({"ABC", "Protocol", "Exception", "BaseException", "Enum", "IntEnum", "StrEnum"})
_SKIP_HOLLOW_CLASS_PREFIXES = ("Base", "Abstract", "Dummy", "Mock", "Fake", "Stub", "Null", "NoOp")
_SKIP_HOLLOW_CLASS_SUFFIXES = ("Base", "Interface", "Mixin", "Protocol", "Stub", "Dummy", "Mock", "Error", "Exception")

_COMMAND_CONST_RE = re.compile(r"^(?:COMANDO|CMD|COMMAND)_[A-Z0-9_]+$")

_WEB_UI_EXTS = frozenset({".jsx", ".tsx", ".vue", ".svelte", ".html", ".htm"})
_WEB_BUTTON_TAG_RE = re.compile(r"<button\b([^>]*)>", re.IGNORECASE | re.DOTALL)
_WEB_EMPTY_CLICK_RE = re.compile(
    r"""(?:onClick\s*=\s*\{\s*(?:\([^)]*\)\s*=>\s*\{\s*\}|function\s*\([^)]*\)\s*\{\s*\}|\([^)]*\)\s*=>\s*(?:null|undefined)\s*)\s*\}|"""
    r"""(?:@click|v-on:click|on:click|onclick)\s*=\s*["']\s*(?:return\s+false\s*;?)?\s*["'])""",
    re.IGNORECASE,
)
_WEB_NAMED_ONCLICK_RE = re.compile(r"""onClick\s*=\s*\{\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\}""")
_WEB_EMPTY_FUNC_RE = re.compile(
    r"""(?:function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\([^)]*\)\s*\{\s*\}|"""
    r"""(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>\s*\{\s*\})"""
)


def _iter_function_scope(fn_node: ast.AST) -> Iterator[ast.AST]:
    """Yield AST nodes in fn_node's own execution scope without descending into nested defs or classes."""
    yield fn_node
    stack = list(ast.iter_child_nodes(fn_node))
    while stack:
        cur = stack.pop()
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        yield cur
        stack.extend(ast.iter_child_nodes(cur))


def _dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _strip_docstring_stmts(body: list[ast.stmt]) -> list[ast.stmt]:
    if (
        body
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
        and isinstance(body[0].value.value, str)
    ):
        return body[1:]
    return body


def _is_hollow_body(body: list[ast.stmt]) -> bool:
    stmts = _strip_docstring_stmts(body)
    if not stmts:
        return True
    if len(stmts) == 1:
        st = stmts[0]
        if isinstance(st, ast.Pass):
            return True
        if isinstance(st, ast.Expr) and isinstance(st.value, ast.Constant) and st.value.value is Ellipsis:
            return True
    return False


def _has_decorator(node: ast.FunctionDef | ast.AsyncFunctionDef, names: set[str]) -> bool:
    for dec in node.decorator_list:
        dname = _dotted_name(dec.func if isinstance(dec, ast.Call) else dec)
        short = dname.split(".")[-1] if dname else ""
        if short in names or dname in names:
            return True
    return False


def _python_module_candidates(rel_posix: str) -> set[str]:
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


def _resolve_relative_module(rel_posix: str, module: str | None, level: int) -> set[str]:
    p = Path(rel_posix)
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


def _count_required_positional_args(fn: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda, is_method: bool) -> int | None:
    """Return number of required positional args (excluding self), or None if *args accepts arbitrary args."""
    args = fn.args
    if args.vararg is not None:
        return None
    pos = list(args.posonlyargs) + list(args.args)
    if is_method and pos:
        pos = pos[1:]
    defaults_count = len(args.defaults)
    return max(0, len(pos) - defaults_count)


def _function_returns_callable(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    if fn.returns is not None:
        ret_ann = ast.unparse(fn.returns)
        if not any(tok in ret_ann for tok in ("Callable", "Any", "object")):
            return False
    inner_fn_names = {
        n.name
        for n in fn.body
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    for node in _iter_function_scope(fn):
        if isinstance(node, ast.Return) and node.value is not None:
            if isinstance(node.value, ast.Lambda):
                return True
            if isinstance(node.value, ast.Name) and node.value.id in inner_fn_names:
                return True
            if isinstance(node.value, ast.Call) and _dotted_name(node.value.func).split(".")[-1] == "partial":
                return True
    return False


def _collect_module_exports(tree: ast.Module) -> tuple[set[str], bool]:
    """Extract top-level exported symbols and whether module uses star-import or dynamic __getattr__."""
    exports: set[str] = set()
    dynamic = False
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            exports.add(node.name)
            if node.name == "__getattr__":
                dynamic = True
        elif isinstance(node, ast.ClassDef):
            exports.add(node.name)
        elif isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name):
                    exports.add(tgt.id)
                    if tgt.id == "__all__" and isinstance(node.value, (ast.List, ast.Tuple, ast.Set)):
                        for elt in node.value.elts:
                            if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                                exports.add(elt.value)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            exports.add(node.target.id)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                exports.add(alias.asname or alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if alias.name == "*":
                    dynamic = True
                else:
                    exports.add(alias.asname or alias.name)
        elif isinstance(node, (ast.If, ast.Try)):
            for sub in ast.walk(node):
                if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    exports.add(sub.name)
                elif isinstance(sub, ast.Import):
                    for alias in sub.names:
                        exports.add(alias.asname or alias.name.split(".")[0])
                elif isinstance(sub, ast.ImportFrom):
                    for alias in sub.names:
                        if alias.name == "*":
                            dynamic = True
                        else:
                            exports.add(alias.asname or alias.name)
                elif isinstance(sub, ast.Assign):
                    for tgt in sub.targets:
                        if isinstance(tgt, ast.Name):
                            exports.add(tgt.id)
    return exports, dynamic


def _extract_qt_control_target(node: ast.Assign | ast.AnnAssign) -> tuple[str, str, ast.Call] | None:
    """Return (scope_key, control_type, call_node) for QPushButton/QToolButton/QAction/QShortcut assignments."""
    val = node.value
    if not isinstance(val, ast.Call):
        return None
    cname = _dotted_name(val.func).split(".")[-1]
    if cname not in _QT_CONTROL_TYPES:
        return None
    target = node.targets[0] if isinstance(node, ast.Assign) and len(node.targets) == 1 else (
        node.target if isinstance(node, ast.AnnAssign) else None
    )
    if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) and target.value.id == "self":
        return (f"self.{target.attr}", cname, val)
    if isinstance(target, ast.Name):
        return (target.id, cname, val)
    return None


def _is_qt_control_wired_in_constructor(control_type: str, call: ast.Call) -> bool:
    for kw in call.keywords:
        if kw.arg in {"clicked", "triggered", "activated", "toggled", "command"}:
            return True
    if control_type == "QShortcut" and len(call.args) >= 3:
        return True
    return False


def _analyze_python_file_ui_and_truncation(
    rel: str,
    lines: list[str],
    tree: ast.Module,
    *,
    all_class_methods: dict[str, set[str]],
    all_class_bases: dict[str, list[str]],
    externally_connected_attrs: set[str],
    unwired_ui_controls: list[dict[str, Any]],
    broken_event_handlers: list[dict[str, Any]],
    truncated_or_hollow_functions: list[dict[str, Any]],
    broken_commands_and_shortcuts: list[dict[str, Any]],
) -> None:
    # Build class-local method map + self attributes assigned in class
    local_funcs: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {
        n.name: n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    }

    # Check KGlobalAccel setShortcut inactive flag ("uint32 4" or literal 4 without SetPresent=2)
    file_text = "\n".join(lines)
    if "KGlobalAccel" in file_text or "setShortcut" in file_text:
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                call_src = ast.unparse(node)
                if "setShortcut" in call_src and ("KGlobalAccel" in call_src or "kglobal" in call_src.lower()):
                    if any(
                        isinstance(elt, ast.Constant) and elt.value in {"uint32 4", 4}
                        for elt in ast.walk(node)
                    ):
                        broken_commands_and_shortcuts.append(
                            {
                                "file": rel,
                                "line": node.lineno,
                                "kind": "inactive_kde_global_shortcut_flag",
                                "severity": Severity.P1_ALTO.value,
                                "message": "KGlobalAccel.setShortcut uses flag 4 (NoAutoloading) without SetPresent (2); use uint32 6 so KDE/Wayland activates global key grabbing.",
                                "excerpt": lines[node.lineno - 1].strip()[:140] if node.lineno <= len(lines) else "",
                            }
                        )

    # Check argparse add_parser unhandled subcommands
    parser_subcommands: list[tuple[str, int]] = []
    has_set_defaults_func = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr == "add_parser" and node.args:
                if isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                    parser_subcommands.append((node.args[0].value, node.lineno))
            elif node.func.attr == "set_defaults":
                if any(kw.arg in {"func", "handler", "callback", "action"} for kw in node.keywords):
                    has_set_defaults_func = True
    if parser_subcommands and not has_set_defaults_func:
        string_literal_counts: dict[str, int] = defaultdict(int)
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                string_literal_counts[node.value] += 1
        for sub_name, sub_line in parser_subcommands:
            if string_literal_counts.get(sub_name, 0) <= 1:
                broken_commands_and_shortcuts.append(
                    {
                        "file": rel,
                        "line": sub_line,
                        "kind": "unhandled_cli_subcommand",
                        "severity": Severity.P1_ALTO.value,
                        "command": sub_name,
                        "message": f"CLI subcommand '{sub_name}' is registered via add_parser() but never dispatched in this module.",
                        "excerpt": lines[sub_line - 1].strip()[:140] if sub_line <= len(lines) else "",
                    }
                )

    def _resolve_inherited_methods(cls_name: str, visited: set[str] | None = None, is_root: bool = True) -> set[str]:
        seen = visited or set()
        if cls_name in seen:
            return set()
        seen.add(cls_name)
        methods = set() if is_root else set(all_class_methods.get(cls_name, set()))
        for base in all_class_bases.get(cls_name, []):
            methods |= _resolve_inherited_methods(base, seen, is_root=False)
        return methods

    def _check_function_quality(
        fn: ast.FunctionDef | ast.AsyncFunctionDef,
        enclosing_class: ast.ClassDef | None,
    ) -> None:
        is_abstract = _has_decorator(fn, {"abstractmethod", "overload"})
        is_cli_cmd = _has_decorator(fn, {"command"})
        cls_name = enclosing_class.name if enclosing_class else ""
        cls_bases = (
            {_dotted_name(b).split(".")[-1] for b in enclosing_class.bases}
            if enclosing_class
            else set()
        )
        skip_hollow_class = bool(cls_bases & _ABSTRACT_CLASS_BASES) or (
            cls_name.startswith(_SKIP_HOLLOW_CLASS_PREFIXES)
            or cls_name.endswith(_SKIP_HOLLOW_CLASS_SUFFIXES)
        )

        # 1. Hollow function / CLI command body
        if not is_abstract and _is_hollow_body(fn.body):
            if is_cli_cmd:
                broken_commands_and_shortcuts.append(
                    {
                        "file": rel,
                        "line": fn.lineno,
                        "kind": "hollow_cli_command",
                        "severity": Severity.P1_ALTO.value,
                        "function": fn.name,
                        "message": f"CLI command '{fn.name}' has an empty/placeholder body (pass / ...).",
                        "excerpt": lines[fn.lineno - 1].strip()[:140] if fn.lineno <= len(lines) else "",
                    }
                )
            elif not skip_hollow_class and fn.name not in _ABSTRACT_OR_LIFECYCLE_METHODS:
                truncated_or_hollow_functions.append(
                    {
                        "file": rel,
                        "line": fn.lineno,
                        "kind": "hollow_function_body",
                        "severity": Severity.P1_ALTO.value,
                        "function": f"{cls_name}.{fn.name}" if cls_name else fn.name,
                        "message": f"Function '{fn.name}' has an empty/placeholder body (pass / ...); verify it was not truncated.",
                        "excerpt": lines[fn.lineno - 1].strip()[:140] if fn.lineno <= len(lines) else "",
                    }
                )
            return

        # 2. Return contract check on non-None typed functions
        if not is_abstract and fn.returns is not None:
            ret_ann = ast.unparse(fn.returns)
            allows_none_or_special = any(
                tok in ret_ann for tok in ("None", "Any", "object", "NoReturn", "Never", "Generator", "Iterator", "AsyncIterator", "AsyncGenerator")
            )
            if not allows_none_or_special:
                scope_nodes = list(_iter_function_scope(fn))
                is_generator = any(isinstance(n, (ast.Yield, ast.YieldFrom)) for n in scope_nodes)
                has_raise = any(isinstance(n, ast.Raise) for n in scope_nodes)
                returns_in_scope = [n for n in scope_nodes if isinstance(n, ast.Return)]
                has_value_return = any(
                    r.value is not None and not (isinstance(r.value, ast.Constant) and r.value.value is None)
                    for r in returns_in_scope
                )
                if not is_generator:
                    if not has_value_return and not has_raise:
                        truncated_or_hollow_functions.append(
                            {
                                "file": rel,
                                "line": fn.lineno,
                                "kind": "missing_return_for_typed_function",
                                "severity": Severity.P1_ALTO.value,
                                "function": f"{cls_name}.{fn.name}" if cls_name else fn.name,
                                "return_annotation": ret_ann,
                                "message": f"Function '{fn.name}' declares return type '{ret_ann}' but never returns a non-None value.",
                                "excerpt": lines[fn.lineno - 1].strip()[:140] if fn.lineno <= len(lines) else "",
                            }
                        )
                    else:
                        for r in returns_in_scope:
                            if r.value is None or (isinstance(r.value, ast.Constant) and r.value.value is None):
                                truncated_or_hollow_functions.append(
                                    {
                                        "file": rel,
                                        "line": r.lineno,
                                        "kind": "none_returned_for_non_optional_return_type",
                                        "severity": Severity.P1_ALTO.value,
                                        "function": f"{cls_name}.{fn.name}" if cls_name else fn.name,
                                        "return_annotation": ret_ann,
                                        "message": f"Function '{fn.name}' returns None despite non-optional return annotation '{ret_ann}'.",
                                        "excerpt": lines[r.lineno - 1].strip()[:140] if r.lineno <= len(lines) else "",
                                    }
                                )
                                break

        # 3. Dangling no-op expression at end of function (likely truncated `return`)
        stmts = _strip_docstring_stmts(fn.body)
        if stmts and isinstance(stmts[-1], ast.Expr):
            expr_val = stmts[-1].value
            if isinstance(expr_val, (ast.Name, ast.Attribute, ast.Compare, ast.BinOp)):
                truncated_or_hollow_functions.append(
                    {
                        "file": rel,
                        "line": stmts[-1].lineno,
                        "kind": "dangling_expression_at_end_of_function",
                        "severity": Severity.P2_MEDIO.value,
                        "function": f"{cls_name}.{fn.name}" if cls_name else fn.name,
                        "message": f"Trailing expression in '{fn.name}' has no side effect (missing 'return' or assignment?).",
                        "excerpt": lines[stmts[-1].lineno - 1].strip()[:140] if stmts[-1].lineno <= len(lines) else "",
                    }
                )

        # 4. Broad silent `except:` / `except Exception:` -> `pass`
        for sub in _iter_function_scope(fn):
            if isinstance(sub, ast.ExceptHandler):
                is_broad = sub.type is None or (
                    isinstance(sub.type, ast.Name) and sub.type.id in {"Exception", "BaseException"}
                )
                if is_broad and _is_hollow_body(sub.body):
                    truncated_or_hollow_functions.append(
                        {
                            "file": rel,
                            "line": sub.lineno,
                            "kind": "silent_broad_exception_swallow",
                            "severity": Severity.P2_MEDIO.value,
                            "function": f"{cls_name}.{fn.name}" if cls_name else fn.name,
                            "message": f"Broad exception silently swallowed with pass in '{fn.name}'; UI or command failures may go unnoticed.",
                            "excerpt": lines[sub.lineno - 1].strip()[:140] if sub.lineno <= len(lines) else "",
                        }
                    )

    def _inspect_qt_connect_call(
        call: ast.Call,
        enclosing_class: ast.ClassDef | None,
        cls_method_nodes: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
        cls_assigned_attrs: set[str],
    ) -> None:
        if not (isinstance(call.func, ast.Attribute) and call.func.attr == "connect" and call.args):
            return
        sig_attr = call.func.value.attr if isinstance(call.func.value, ast.Attribute) else ""
        slot_arg = call.args[0]

        # 1. Accidental immediate invocation: btn.clicked.connect(self.save())
        if isinstance(slot_arg, ast.Call):
            called_name = _dotted_name(slot_arg.func)
            short_called = called_name.split(".")[-1]
            if short_called not in {"partial", "Slot", "pyqtSlot", "wraps"}:
                target_fn: ast.FunctionDef | ast.AsyncFunctionDef | None = None
                if called_name.startswith("self.") and short_called in cls_method_nodes:
                    target_fn = cls_method_nodes[short_called]
                elif short_called in local_funcs:
                    target_fn = local_funcs[short_called]
                if target_fn is not None and not _function_returns_callable(target_fn):
                    broken_event_handlers.append(
                        {
                            "file": rel,
                            "line": call.lineno,
                            "kind": "accidental_call_in_signal_connect",
                            "severity": Severity.P1_ALTO.value,
                            "target": called_name,
                            "message": f"Signal connected to immediate call '{called_name}()' instead of callable reference '{called_name}'.",
                            "excerpt": lines[call.lineno - 1].strip()[:140] if call.lineno <= len(lines) else "",
                        }
                    )
            return

        # 2. No-op lambda: lambda: None
        if isinstance(slot_arg, ast.Lambda):
            if isinstance(slot_arg.body, ast.Constant) and slot_arg.body.value is None:
                broken_event_handlers.append(
                    {
                        "file": rel,
                        "line": call.lineno,
                        "kind": "noop_signal_handler",
                        "severity": Severity.P1_ALTO.value,
                        "target": "lambda: None",
                        "message": "UI/signal event connected to no-op 'lambda: None'.",
                        "excerpt": lines[call.lineno - 1].strip()[:140] if call.lineno <= len(lines) else "",
                    }
                )
            elif sig_attr in _QT_SIGNAL_MAX_ARGS:
                req_args = _count_required_positional_args(slot_arg, is_method=False)
                max_args = _QT_SIGNAL_MAX_ARGS[sig_attr]
                if req_args is not None and req_args > max_args:
                    broken_event_handlers.append(
                        {
                            "file": rel,
                            "line": call.lineno,
                            "kind": "signal_slot_arity_mismatch",
                            "severity": Severity.P1_ALTO.value,
                            "signal": sig_attr,
                            "message": f"Signal '{sig_attr}' provides at most {max_args} arg(s), but connected lambda requires {req_args}.",
                            "excerpt": lines[call.lineno - 1].strip()[:140] if call.lineno <= len(lines) else "",
                        }
                    )
            return

        # 3. Connected to self.<method>
        if isinstance(slot_arg, ast.Attribute) and isinstance(slot_arg.value, ast.Name) and slot_arg.value.id == "self":
            method_name = slot_arg.attr
            if enclosing_class is None or method_name in _QT_STANDARD_SLOT_METHODS:
                return
            inherited = _resolve_inherited_methods(enclosing_class.name)
            if method_name not in cls_method_nodes and method_name not in inherited and method_name not in cls_assigned_attrs:
                # Only flag when class does not inherit from unknown external custom mixin with dynamic slots
                broken_event_handlers.append(
                    {
                        "file": rel,
                        "line": call.lineno,
                        "kind": "missing_connected_slot_method",
                        "severity": Severity.P1_ALTO.value,
                        "target": f"self.{method_name}",
                        "message": f"Signal connected to 'self.{method_name}', which is not defined on class '{enclosing_class.name}'.",
                        "excerpt": lines[call.lineno - 1].strip()[:140] if call.lineno <= len(lines) else "",
                    }
                )
                return
            target_method = cls_method_nodes.get(method_name)
            if target_method is not None:
                if _is_hollow_body(target_method.body):
                    broken_event_handlers.append(
                        {
                            "file": rel,
                            "line": call.lineno,
                            "kind": "noop_signal_handler",
                            "severity": Severity.P1_ALTO.value,
                            "target": f"self.{method_name}",
                            "message": f"Signal connected to 'self.{method_name}', whose body is empty (pass / ...).",
                            "excerpt": lines[call.lineno - 1].strip()[:140] if call.lineno <= len(lines) else "",
                        }
                    )
                elif sig_attr in _QT_SIGNAL_MAX_ARGS:
                    req_args = _count_required_positional_args(target_method, is_method=True)
                    max_args = _QT_SIGNAL_MAX_ARGS[sig_attr]
                    if req_args is not None and req_args > max_args:
                        broken_event_handlers.append(
                            {
                                "file": rel,
                                "line": call.lineno,
                                "kind": "signal_slot_arity_mismatch",
                                "severity": Severity.P1_ALTO.value,
                                "signal": sig_attr,
                                "target": f"self.{method_name}",
                                "message": f"Signal '{sig_attr}' provides at most {max_args} arg(s), but 'self.{method_name}' requires {req_args}.",
                                "excerpt": lines[call.lineno - 1].strip()[:140] if call.lineno <= len(lines) else "",
                            }
                        )

    def _scan_scope_controls(
        scope_node: ast.AST,
        enclosing_class: ast.ClassDef | None,
    ) -> None:
        controls: dict[str, tuple[str, int]] = {}
        wired: set[str] = set()
        returned_names: set[str] = set()
        menu_triggered_connected = False
        shortcut_seqs: dict[str, list[int]] = defaultdict(list)

        cls_method_nodes: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
        cls_assigned_attrs: set[str] = set()
        if enclosing_class is not None:
            for item in enclosing_class.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    cls_method_nodes[item.name] = item
                elif isinstance(item, ast.Assign):
                    for t in item.targets:
                        if isinstance(t, ast.Name):
                            cls_assigned_attrs.add(t.id)
            for sub in ast.walk(enclosing_class):
                if isinstance(sub, ast.Assign):
                    for t in sub.targets:
                        if isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) and t.value.id == "self":
                            cls_assigned_attrs.add(t.attr)
                elif isinstance(sub, ast.AnnAssign) and isinstance(sub.target, ast.Attribute):
                    if isinstance(sub.target.value, ast.Name) and sub.target.value.id == "self":
                        cls_assigned_attrs.add(sub.target.attr)

        for sub in ast.walk(scope_node):
            if isinstance(sub, (ast.Assign, ast.AnnAssign)):
                qt_info = _extract_qt_control_target(sub)
                if qt_info is not None:
                    key, ctype, call_node = qt_info
                    controls[key] = (ctype, sub.lineno)
                    if _is_qt_control_wired_in_constructor(ctype, call_node):
                        wired.add(key)
                    if ctype == "QShortcut" and call_node.args:
                        seq_val = _extract_shortcut_literal(call_node.args[0])
                        if seq_val:
                            shortcut_seqs[seq_val].append(sub.lineno)
                elif isinstance(sub.value, ast.Call):
                    tk_name = _dotted_name(sub.value.func)
                    if tk_name in {"Button", "tk.Button", "ttk.Button", "tkinter.Button"}:
                        tgt = sub.targets[0] if isinstance(sub, ast.Assign) and len(sub.targets) == 1 else (
                            sub.target if isinstance(sub, ast.AnnAssign) else None
                        )
                        tk_key = (
                            f"self.{tgt.attr}"
                            if isinstance(tgt, ast.Attribute) and isinstance(tgt.value, ast.Name) and tgt.value.id == "self"
                            else (tgt.id if isinstance(tgt, ast.Name) else "")
                        )
                        if tk_key:
                            controls[tk_key] = ("TkButton", sub.lineno)
                            if any(kw.arg == "command" for kw in sub.value.keywords):
                                wired.add(tk_key)

            elif isinstance(sub, ast.Return) and sub.value is not None:
                rname = _dotted_name(sub.value)
                if rname:
                    returned_names.add(rname)
                for inner in ast.walk(sub.value):
                    if isinstance(inner, ast.Name):
                        returned_names.add(inner.id)

            elif isinstance(sub, ast.Call):
                _inspect_qt_connect_call(sub, enclosing_class, cls_method_nodes, cls_assigned_attrs)
                if isinstance(sub.func, ast.Attribute):
                    attr = sub.func.attr
                    owner_full = _dotted_name(sub.func.value)
                    if attr == "connect" and isinstance(sub.func.value, ast.Attribute):
                        sig_name = sub.func.value.attr
                        ctrl_expr = _dotted_name(sub.func.value.value)
                        if ctrl_expr:
                            wired.add(ctrl_expr)
                        if sig_name == "triggered":
                            menu_triggered_connected = True
                    elif attr in {"setMenu", "setDefaultAction", "config", "configure", "bind"}:
                        if attr in {"config", "configure"} and not any(kw.arg == "command" for kw in sub.keywords):
                            pass
                        elif owner_full:
                            wired.add(owner_full)
                    elif attr == "addButton" and sub.args:
                        arg_name = _dotted_name(sub.args[0])
                        if arg_name:
                            wired.add(arg_name)
                    elif attr == "setShortcut" and sub.args:
                        seq_val = _extract_shortcut_literal(sub.args[0])
                        if seq_val:
                            shortcut_seqs[seq_val].append(sub.lineno)
                    elif attr in {"append", "extend"} and sub.args:
                        for arg_node in sub.args:
                            for inner in ast.walk(arg_node):
                                nm = _dotted_name(inner)
                                if nm in controls:
                                    wired.add(nm)

            elif isinstance(sub, (ast.List, ast.Tuple, ast.Dict)):
                for inner in ast.walk(sub):
                    nm = _dotted_name(inner)
                    if nm in controls:
                        wired.add(nm)

        for key, (ctype, lineno) in controls.items():
            if key in wired or key in returned_names:
                continue
            if ctype == "QAction" and menu_triggered_connected:
                continue
            if key.startswith("self.") and key[5:] in externally_connected_attrs:
                continue
            kind = "unwired_tkinter_button" if ctype == "TkButton" else "unwired_qt_control"
            unwired_ui_controls.append(
                {
                    "file": rel,
                    "line": lineno,
                    "kind": kind,
                    "control_type": ctype,
                    "control": key,
                    "severity": Severity.P1_ALTO.value,
                    "message": f"Interactive UI control '{key}' ({ctype}) has no connected click/trigger/command handler.",
                    "excerpt": lines[lineno - 1].strip()[:140] if lineno <= len(lines) else "",
                }
            )

        for seq_str, seq_lines in shortcut_seqs.items():
            if len(seq_lines) >= 2:
                broken_commands_and_shortcuts.append(
                    {
                        "file": rel,
                        "line": seq_lines[1],
                        "kind": "duplicate_keyboard_shortcut",
                        "severity": Severity.P2_MEDIO.value,
                        "shortcut": seq_str,
                        "lines": seq_lines,
                        "message": f"Duplicate keyboard shortcut '{seq_str}' bound multiple times in the same class/scope (lines {seq_lines}).",
                        "excerpt": lines[seq_lines[1] - 1].strip()[:140] if seq_lines[1] <= len(lines) else "",
                    }
                )

    # Walk top-level functions and classes
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _check_function_quality(node, None)
            _scan_scope_controls(node, None)
        elif isinstance(node, ast.ClassDef):
            _scan_scope_controls(node, node)
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    _check_function_quality(item, node)


def _extract_shortcut_literal(node: ast.AST) -> str:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value.strip()
    if isinstance(node, ast.Call) and _dotted_name(node.func).endswith("QKeySequence") and node.args:
        if isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
            return node.args[0].value.strip()
    return ""


def _analyze_web_buttons(
    rel: str,
    text: str,
    lines: list[str],
    unwired_ui_controls: list[dict[str, Any]],
    broken_event_handlers: list[dict[str, Any]],
) -> None:
    # 1. Empty inline click handlers
    for m in _WEB_EMPTY_CLICK_RE.finditer(text):
        lineno = text[: m.start()].count("\n") + 1
        broken_event_handlers.append(
            {
                "file": rel,
                "line": lineno,
                "kind": "noop_web_click_handler",
                "severity": Severity.P1_ALTO.value,
                "message": "Web button/element click handler is empty (no-op).",
                "excerpt": lines[lineno - 1].strip()[:140] if lineno <= len(lines) else "",
            }
        )

    # 2. Named click handlers pointing to empty functions in the same file
    empty_funcs: set[str] = set()
    for fm in _WEB_EMPTY_FUNC_RE.finditer(text):
        fname = fm.group(1) or fm.group(2)
        if fname:
            empty_funcs.add(fname)
    if empty_funcs:
        for nm in _WEB_NAMED_ONCLICK_RE.finditer(text):
            if nm.group(1) in empty_funcs:
                lineno = text[: nm.start()].count("\n") + 1
                broken_event_handlers.append(
                    {
                        "file": rel,
                        "line": lineno,
                        "kind": "noop_web_named_handler",
                        "severity": Severity.P1_ALTO.value,
                        "target": nm.group(1),
                        "message": f"onClick handler '{nm.group(1)}' has an empty function body.",
                        "excerpt": lines[lineno - 1].strip()[:140] if lineno <= len(lines) else "",
                    }
                )

    # 3. Unwired <button> tags (using exact <form>...</form> spans)
    form_spans = [(fm.start(), fm.end()) for fm in re.finditer(r"<form\b[\s\S]*?</form>", text, re.I)]
    for bm in _WEB_BUTTON_TAG_RE.finditer(text):
        attrs = bm.group(1) or ""
        if re.search(
            r"\b(?:onClick|onclick|@click|v-on:click|on:click|hx-get|hx-post|hx-put|hx-delete|hx-patch|"
            r"disabled|command|commandfor|formAction|data-bs-toggle|data-toggle|data-dismiss)\b",
            attrs,
            re.I,
        ):
            continue
        type_m = re.search(r"""\btype\s*=\s*["']([^"']+)["']""", attrs, re.I)
        btn_type = type_m.group(1).strip().lower() if type_m else ""
        if btn_type in {"submit", "reset"}:
            continue
        inside_form = any(fs <= bm.start() <= fe for fs, fe in form_spans)
        if inside_form and btn_type != "button":
            continue
        id_m = re.search(r"""\bid\s*=\s*["']([^"']+)["']""", attrs, re.I)
        if id_m:
            btn_id = re.escape(id_m.group(1))
            if re.search(rf"""(?:getElementById\s*\(\s*["']{btn_id}["']|querySelector\s*\(\s*["']#{btn_id}["'])""", text):
                continue
        lineno = text[: bm.start()].count("\n") + 1
        unwired_ui_controls.append(
            {
                "file": rel,
                "line": lineno,
                "kind": "unwired_web_button",
                "control_type": "HTMLButton",
                "severity": Severity.P1_ALTO.value,
                "message": "Interactive <button> has no click handler, form submit role, or JS event binding.",
                "excerpt": lines[lineno - 1].strip()[:140] if lineno <= len(lines) else "",
            }
        )


def _extract_head_structural_summary(tree: ast.Module) -> dict[str, Any]:
    funcs: dict[str, tuple[int, bool]] = {}
    connected_controls: set[str] = set()
    existing_controls: set[str] = set()
    cli_parsers: set[str] = set()
    string_counts: dict[str, int] = defaultdict(int)

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            stmts = _strip_docstring_stmts(node.body)
            ast_size = sum(1 for _ in _iter_function_scope(node))
            funcs[node.name] = (len(stmts), _is_hollow_body(node.body) or ast_size <= 3)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            qt = _extract_qt_control_target(node)
            if qt is not None:
                existing_controls.add(qt[0])
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr == "connect" and isinstance(node.func.value, ast.Attribute):
                ctrl = _dotted_name(node.func.value.value)
                if ctrl:
                    connected_controls.add(ctrl)
            elif node.func.attr == "add_parser" and node.args:
                if isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                    cli_parsers.add(node.args[0].value)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            string_counts[node.value] += 1

    dispatched_cli = {cmd for cmd in cli_parsers if string_counts.get(cmd, 0) > 1}
    return {
        "funcs": funcs,
        "connected_controls": connected_controls,
        "existing_controls": existing_controls,
        "cli_parsers": cli_parsers,
        "dispatched_cli": dispatched_cli,
    }


def _check_regressions_vs_git_head(
    root: Path,
    py_trees: dict[str, tuple[ast.Module, list[str]]],
) -> list[dict[str, Any]]:
    regressions: list[dict[str, Any]] = []
    if not (root / ".git").exists():
        return regressions
    head_ok, _ = run_cmd_safe([*SAFE_GIT_PREFIX, "rev-parse", "--verify", "HEAD"], cwd=root, timeout=10)
    if not head_ok["ok"]:
        return regressions
    diff_names, _ = run_cmd_safe(
        [*SAFE_GIT_PREFIX, "diff", "--name-only", "--no-ext-diff", "HEAD", "--"],
        cwd=root,
        timeout=15,
    )
    if not diff_names["ok"]:
        return regressions

    for raw_rel in diff_names["stdout"].splitlines():
        rel = raw_rel.strip().strip('"')
        if not rel or not rel.endswith(".py") or rel not in py_trees:
            continue
        show_res, _ = run_cmd_safe([*SAFE_GIT_PREFIX, "show", f"HEAD:{rel}"], cwd=root, timeout=10)
        if not show_res["ok"] or not show_res["stdout"]:
            continue
        try:
            head_tree = ast.parse(show_res["stdout"], filename=f"HEAD:{rel}")
        except SyntaxError:
            continue
        cur_tree, cur_lines = py_trees[rel]
        head_sum = _extract_head_structural_summary(head_tree)
        cur_sum = _extract_head_structural_summary(cur_tree)

        # 1. Function hollowed compared to HEAD
        for fname, (old_stmt_cnt, old_hollow) in head_sum["funcs"].items():
            if old_hollow or old_stmt_cnt < 2:
                continue
            if fname in cur_sum["funcs"]:
                cur_stmt_cnt, cur_hollow = cur_sum["funcs"][fname]
                if cur_hollow and cur_stmt_cnt <= 1:
                    fn_line = next(
                        (
                            n.lineno
                            for n in ast.walk(cur_tree)
                            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == fname
                        ),
                        1,
                    )
                    regressions.append(
                        {
                            "file": rel,
                            "line": fn_line,
                            "kind": "function_hollowed_vs_head",
                            "severity": Severity.P0_CRITICO.value,
                            "function": fname,
                            "message": f"Function '{fname}' had {old_stmt_cnt} statements in HEAD but was hollowed/truncated in working tree.",
                            "excerpt": cur_lines[fn_line - 1].strip()[:140] if fn_line <= len(cur_lines) else "",
                        }
                    )

        # 2. Existing UI control lost its .connect(...) handler compared to HEAD
        for ctrl in sorted(head_sum["connected_controls"]):
            if ctrl in cur_sum["existing_controls"] and ctrl not in cur_sum["connected_controls"]:
                ctrl_line = next(
                    (idx for idx, ln in enumerate(cur_lines, 1) if ctrl in ln),
                    1,
                )
                regressions.append(
                    {
                        "file": rel,
                        "line": ctrl_line,
                        "kind": "ui_handler_disconnected_vs_head",
                        "severity": Severity.P1_ALTO.value,
                        "control": ctrl,
                        "message": f"UI control '{ctrl}' was wired via .connect() in HEAD, still exists, but lost its connection.",
                        "excerpt": cur_lines[ctrl_line - 1].strip()[:140] if ctrl_line <= len(cur_lines) else ctrl,
                    }
                )

        # 3. CLI subcommand still registered in add_parser but lost its dispatch branch compared to HEAD
        for cmd in sorted(head_sum["dispatched_cli"]):
            if cmd in cur_sum["cli_parsers"] and cmd not in cur_sum["dispatched_cli"]:
                cmd_line = next(
                    (idx for idx, ln in enumerate(cur_lines, 1) if cmd in ln and "add_parser" in ln),
                    1,
                )
                regressions.append(
                    {
                        "file": rel,
                        "line": cmd_line,
                        "kind": "cli_subcommand_branch_dropped_vs_head",
                        "severity": Severity.P1_ALTO.value,
                        "command": cmd,
                        "message": f"CLI subcommand '{cmd}' was dispatched in HEAD, is still in add_parser(), but its handler branch disappeared.",
                        "excerpt": cur_lines[cmd_line - 1].strip()[:140] if cmd_line <= len(cur_lines) else cmd,
                    }
                )

    return regressions


def _run_project_test_suite(root: Path, timeout_seconds: int) -> dict[str, Any]:
    """Safely execute the repository's native test suite headlessly (QT_QPA_PLATFORM=offscreen)."""
    fw = detect_test_framework(root)
    files, _ = iter_repo_files(root, include_tests=True)
    has_tests = any(is_test_file(f.relative_to(root).as_posix(), f.name) for f in files)
    if not has_tests:
        return {
            "executed": False,
            "passed": True,
            "framework": fw,
            "reason": "No test files detected in repository.",
        }

    cmd: list[str]
    if fw == "pytest":
        venv_pytest_unix = root / ".venv" / "bin" / "pytest"
        venv_pytest_win = root / ".venv" / "Scripts" / "pytest.exe"
        if venv_pytest_unix.is_file():
            cmd = [str(venv_pytest_unix), "-q"]
        elif venv_pytest_win.is_file():
            cmd = [str(venv_pytest_win), "-q"]
        else:
            cmd = [sys.executable, "-m", "pytest", "-q"]
    elif fw == "vitest":
        cmd = ["npx", "vitest", "run"]
    elif fw == "jest":
        cmd = ["npx", "jest"]
    elif fw == "phpunit":
        local_phpunit = root / "vendor" / "bin" / "phpunit"
        cmd = [str(local_phpunit)] if local_phpunit.is_file() else ["phpunit"]
    else:
        cmd = ["go", "test", "./..."]

    extra_env = {"QT_QPA_PLATFORM": os.environ.get("QT_QPA_PLATFORM", "offscreen")}
    res, note = run_cmd_safe(
        cmd,
        cwd=root,
        timeout=max(10, int(timeout_seconds)),
        extra_env=extra_env,
        max_output_chars=4000,
    )
    return {
        "executed": note.state == "executed",
        "passed": bool(res["ok"]) if note.state == "executed" else False,
        "framework": fw,
        "command": cmd,
        "returncode": res.get("returncode"),
        "stdout_preview": res.get("stdout", ""),
        "stderr_preview": res.get("stderr", ""),
        "tool_note": note.to_dict(),
    }


def analyze_functional_integrity(
    repo_root: Path,
    scope: Sequence[str] | str | None = None,
    run_project_tests: bool = False,
    test_timeout_seconds: int = 90,
    compare_git_head: bool = True,
) -> dict[str, Any]:
    """Verify UI/button wiring, anti-truncation, commands/shortcuts, entrypoints/imports, Git regressions & optional tests."""
    root = repo_root.resolve()
    all_prod_files, _ = iter_repo_files(root, include_tests=False)
    scoped_files, _ = iter_repo_files(root, scope=scope, include_tests=False) if scope else (all_prod_files, [])
    scoped_rels = {f.relative_to(root).as_posix() for f in scoped_files}

    unwired_ui_controls: list[dict[str, Any]] = []
    broken_event_handlers: list[dict[str, Any]] = []
    truncated_or_hollow_functions: list[dict[str, Any]] = []
    broken_commands_and_shortcuts: list[dict[str, Any]] = []
    broken_entrypoints_and_imports: list[dict[str, Any]] = []

    # Pass A: Build repository-wide Python AST index
    py_trees: dict[str, tuple[ast.Module, list[str]]] = {}
    module_exports: dict[str, set[str]] = defaultdict(set)
    module_is_dynamic: dict[str, bool] = {}
    all_class_methods: dict[str, set[str]] = defaultdict(set)
    all_class_bases: dict[str, list[str]] = defaultdict(list)
    custom_signals: list[dict[str, Any]] = []
    emitted_signals: set[str] = set()
    connected_signals: set[str] = set()
    externally_connected_attrs: set[str] = set()
    command_constants: list[dict[str, Any]] = []
    name_load_counts: dict[str, int] = defaultdict(int)
    local_top_pkgs: set[str] = set()
    has_fastapi_or_flask_app = False
    routers_defined: list[dict[str, Any]] = []
    mounted_router_tokens: set[str] = set()

    for fpath in all_prod_files:
        rel = fpath.relative_to(root).as_posix()
        if fpath.suffix.lower() != ".py":
            continue
        try:
            text = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        lines = text.splitlines()
        try:
            tree = ast.parse(text, filename=rel)
        except SyntaxError as exc:
            if rel in scoped_rels:
                broken_entrypoints_and_imports.append(
                    {
                        "file": rel,
                        "line": int(exc.lineno or 1),
                        "kind": "python_syntax_error",
                        "severity": Severity.P0_CRITICO.value,
                        "message": f"SyntaxError prevents module import/execution: {exc.msg}",
                        "excerpt": lines[int(exc.lineno or 1) - 1].strip()[:140]
                        if exc.lineno and exc.lineno <= len(lines)
                        else "",
                    }
                )
            continue

        py_trees[rel] = (tree, lines)
        exports, is_dyn = _collect_module_exports(tree)
        for mod_cand in _python_module_candidates(rel):
            module_exports[mod_cand] |= exports
            module_is_dynamic[mod_cand] = module_is_dynamic.get(mod_cand, False) or is_dyn
            top_pkg = mod_cand.split(".")[0]
            if fpath.name == "__init__.py" or len(mod_cand.split(".")) >= 2:
                local_top_pkgs.add(top_pkg)
            # Register submodule names onto parent package exports
            if "." in mod_cand:
                parent_mod, child_name = mod_cand.rsplit(".", 1)
                module_exports[parent_mod].add(child_name)

        # Top-level command constants & FastAPI/Flask router tracking
        for stmt in tree.body:
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                cname = stmt.targets[0].id
                if _COMMAND_CONST_RE.match(cname):
                    command_constants.append({"name": cname, "file": rel, "line": stmt.lineno})
                if isinstance(stmt.value, ast.Call):
                    cal = _dotted_name(stmt.value.func).split(".")[-1]
                    if cal in {"FastAPI", "Flask"}:
                        has_fastapi_or_flask_app = True
                    elif cal in {"APIRouter", "Blueprint"}:
                        routers_defined.append({"var": cname, "stem": fpath.stem, "file": rel, "line": stmt.lineno})
            elif isinstance(stmt, ast.ClassDef):
                all_class_bases[stmt.name].extend(_dotted_name(b).split(".")[-1] for b in stmt.bases)
                for item in stmt.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        all_class_methods[stmt.name].add(item.name)
                    elif isinstance(item, ast.Assign) and len(item.targets) == 1 and isinstance(item.targets[0], ast.Name):
                        if isinstance(item.value, ast.Call) and _dotted_name(item.value.func).split(".")[-1] in {"Signal", "pyqtSignal"}:
                            sig_name = item.targets[0].id
                            all_class_methods[stmt.name].add(sig_name)
                            custom_signals.append(
                                {"signal": sig_name, "class": stmt.name, "file": rel, "line": item.lineno}
                            )

        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                name_load_counts[node.id] += 1
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                attr = node.func.attr
                if attr == "emit" and isinstance(node.func.value, ast.Attribute):
                    emitted_signals.add(node.func.value.attr)
                elif attr == "connect" and isinstance(node.func.value, ast.Attribute):
                    sig_attr = node.func.value.attr
                    connected_signals.add(sig_attr)
                    if sig_attr in _QT_SIGNAL_ATTRS and isinstance(node.func.value.value, ast.Attribute):
                        externally_connected_attrs.add(node.func.value.value.attr)
                elif attr in {"include_router", "register_blueprint"} and node.args:
                    for inner in ast.walk(node.args[0]):
                        if isinstance(inner, ast.Name):
                            mounted_router_tokens.add(inner.id)
                        elif isinstance(inner, ast.Attribute):
                            mounted_router_tokens.add(inner.attr)
                elif attr in {"FastAPI", "Flask"}:
                    has_fastapi_or_flask_app = True

    # Pass B: Entrypoints (pyproject.toml, package.json) & Internal Python Imports
    pyproj = root / "pyproject.toml"
    if is_confined_regular_file(root, pyproj):
        try:
            pyproj_raw = pyproj.read_text(encoding="utf-8")
            pyproj_lines = pyproj_raw.splitlines()
            pdata = tomllib.loads(pyproj_raw)
            proj = pdata.get("project") or {}
            for sec_name in ("scripts", "gui-scripts"):
                for cmd_name, target_spec in (proj.get(sec_name) or {}).items():
                    if not isinstance(target_spec, str) or ":" not in target_spec:
                        continue
                    mod_str, attr_str = target_spec.split(":", 1)
                    mod_str = mod_str.strip()
                    top_attr = attr_str.strip().split(".")[0]
                    ep_line = next(
                        (idx for idx, ln in enumerate(pyproj_lines, 1) if cmd_name in ln and target_spec in ln),
                        1,
                    )
                    ep_excerpt = pyproj_lines[ep_line - 1].strip()[:140] if ep_line <= len(pyproj_lines) else f'{cmd_name} = "{target_spec}"'
                    if mod_str not in module_exports:
                        broken_entrypoints_and_imports.append(
                            {
                                "file": "pyproject.toml",
                                "line": ep_line,
                                "kind": "broken_pyproject_entrypoint",
                                "severity": Severity.P0_CRITICO.value,
                                "script": cmd_name,
                                "target": target_spec,
                                "message": f"CLI entrypoint '{cmd_name} = {target_spec}' references missing module '{mod_str}'.",
                                "excerpt": ep_excerpt,
                            }
                        )
                    elif not module_is_dynamic.get(mod_str, False) and top_attr not in module_exports[mod_str]:
                        broken_entrypoints_and_imports.append(
                            {
                                "file": "pyproject.toml",
                                "line": ep_line,
                                "kind": "broken_pyproject_entrypoint",
                                "severity": Severity.P0_CRITICO.value,
                                "script": cmd_name,
                                "target": target_spec,
                                "message": f"CLI entrypoint '{cmd_name} = {target_spec}' references missing callable '{top_attr}' in '{mod_str}'.",
                                "excerpt": ep_excerpt,
                            }
                        )
        except Exception as exc:
            logger.debug("Failed to inspect pyproject.toml scripts: %s", exc)

    pkg_json = root / "package.json"
    if is_confined_regular_file(root, pkg_json):
        try:
            pkg_raw = pkg_json.read_text(encoding="utf-8")
            pkg_lines = pkg_raw.splitlines()
            pkg_data = json.loads(pkg_raw)
            bin_field = pkg_data.get("bin")
            bin_entries: list[tuple[str, str]] = []
            if isinstance(bin_field, str):
                bin_entries.append((str(pkg_data.get("name") or "bin"), bin_field))
            elif isinstance(bin_field, dict):
                bin_entries.extend((str(k), str(v)) for k, v in bin_field.items() if isinstance(v, str))
            for bname, brel in bin_entries:
                try:
                    bpath = resolve_confined_path(root, brel)
                    exists = bpath.is_file()
                except ValueError:
                    exists = False
                if not exists:
                    b_line = next(
                        (idx for idx, ln in enumerate(pkg_lines, 1) if brel in ln),
                        1,
                    )
                    b_excerpt = pkg_lines[b_line - 1].strip()[:140] if b_line <= len(pkg_lines) else f'"{bname}": "{brel}"'
                    broken_entrypoints_and_imports.append(
                        {
                            "file": "package.json",
                            "line": b_line,
                            "kind": "broken_package_bin_entrypoint",
                            "severity": Severity.P0_CRITICO.value,
                            "script": bname,
                            "target": brel,
                            "message": f"package.json bin '{bname}' points to missing file '{brel}'.",
                            "excerpt": b_excerpt,
                        }
                    )
        except Exception as exc:
            logger.debug("Failed to inspect package.json bin: %s", exc)

    # Check internal Python imports in scoped files
    for rel in sorted(scoped_rels):
        if rel not in py_trees:
            continue
        tree, lines = py_trees[rel]
        for node in ast.walk(tree):
            if not isinstance(node, ast.ImportFrom):
                continue
            if node.module == "__future__":
                continue
            if node.level > 0:
                target_cands = _resolve_relative_module(rel, node.module, node.level)
                is_internal = True
            elif node.module and node.module.split(".")[0] in local_top_pkgs:
                target_cands = {node.module}
                is_internal = True
            else:
                is_internal = False
                target_cands = set()

            if not is_internal or not target_cands:
                continue
            matched_mod = next((c for c in target_cands if c in module_exports), None)
            if matched_mod is None:
                # Could be `from . import submod` where target_cands is the parent package
                if node.module is None and node.level > 0:
                    continue
                broken_entrypoints_and_imports.append(
                    {
                        "file": rel,
                        "line": node.lineno,
                        "kind": "missing_internal_module",
                        "severity": Severity.P0_CRITICO.value,
                        "module": node.module or "",
                        "message": f"Internal import targets non-existent local module '{node.module}'.",
                        "excerpt": lines[node.lineno - 1].strip()[:140] if node.lineno <= len(lines) else "",
                    }
                )
                continue
            if module_is_dynamic.get(matched_mod, False):
                continue
            exported = module_exports[matched_mod]
            for alias in node.names:
                if alias.name == "*":
                    continue
                if alias.name not in exported and f"{matched_mod}.{alias.name}" not in module_exports:
                    broken_entrypoints_and_imports.append(
                        {
                            "file": rel,
                            "line": node.lineno,
                            "kind": "missing_imported_symbol",
                            "severity": Severity.P0_CRITICO.value,
                            "module": matched_mod,
                            "symbol": alias.name,
                            "message": f"Symbol '{alias.name}' imported from '{matched_mod}' does not exist in target module.",
                            "excerpt": lines[node.lineno - 1].strip()[:140] if node.lineno <= len(lines) else "",
                        }
                    )

    # Pass C & D: Per-file LLM truncation markers, Python UI/truncation/commands, and Web buttons
    for fpath in scoped_files:
        rel = fpath.relative_to(root).as_posix()
        ext = fpath.suffix.lower()
        try:
            text = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        lines = text.splitlines()

        if ext not in {".md", ".txt", ".rst", ".adoc", ".json"}:
            for idx, ln in enumerate(lines, 1):
                if _LLM_TRUNCATION_MARKER_RE.match(ln):
                    truncated_or_hollow_functions.append(
                        {
                            "file": rel,
                            "line": idx,
                            "kind": "llm_truncation_placeholder",
                            "severity": Severity.P0_CRITICO.value,
                            "message": "Code truncation placeholder comment detected (possible incomplete AI/manual edit).",
                            "excerpt": ln.strip()[:140],
                        }
                    )

        if ext == ".py" and rel in py_trees:
            tree, py_lines = py_trees[rel]
            _analyze_python_file_ui_and_truncation(
                rel,
                py_lines,
                tree,
                all_class_methods=all_class_methods,
                all_class_bases=all_class_bases,
                externally_connected_attrs=externally_connected_attrs,
                unwired_ui_controls=unwired_ui_controls,
                broken_event_handlers=broken_event_handlers,
                truncated_or_hollow_functions=truncated_or_hollow_functions,
                broken_commands_and_shortcuts=broken_commands_and_shortcuts,
            )
        elif ext in _WEB_UI_EXTS:
            _analyze_web_buttons(rel, text, lines, unwired_ui_controls, broken_event_handlers)

    # Pass E: Cross-file orphan command constants, disconnected emitted signals, unmounted API routers
    for cc in command_constants:
        if cc["file"] not in scoped_rels:
            continue
        if name_load_counts.get(cc["name"], 0) == 0:
            py_lines = py_trees[cc["file"]][1]
            broken_commands_and_shortcuts.append(
                {
                    "file": cc["file"],
                    "line": cc["line"],
                    "kind": "orphan_command_constant",
                    "severity": Severity.P2_MEDIO.value,
                    "command": cc["name"],
                    "message": f"Command constant '{cc['name']}' is defined but never referenced or dispatched in production code.",
                    "excerpt": py_lines[cc["line"] - 1].strip()[:140] if cc["line"] <= len(py_lines) else "",
                }
            )

    for sig in custom_signals:
        if sig["file"] not in scoped_rels:
            continue
        sname = sig["signal"]
        if sname in emitted_signals and sname not in connected_signals:
            py_lines = py_trees[sig["file"]][1]
            broken_commands_and_shortcuts.append(
                {
                    "file": sig["file"],
                    "line": sig["line"],
                    "kind": "emitted_signal_never_connected",
                    "severity": Severity.P2_MEDIO.value,
                    "signal": sname,
                    "class": sig["class"],
                    "message": f"Custom signal '{sig['class']}.{sname}' is emitted in code but never connected via .connect() anywhere in the repository.",
                    "excerpt": py_lines[sig["line"] - 1].strip()[:140] if sig["line"] <= len(py_lines) else "",
                }
            )

    if has_fastapi_or_flask_app:
        for rt in routers_defined:
            if rt["file"] not in scoped_rels:
                continue
            rt_tree, rt_lines = py_trees[rt["file"]]
            has_routes_on_var = any(
                isinstance(n, ast.Call)
                and isinstance(n.func, ast.Attribute)
                and isinstance(n.func.value, ast.Name)
                and n.func.value.id == rt["var"]
                and n.func.attr.lower() in {"get", "post", "put", "patch", "delete", "route", "api_route", "websocket"}
                for n in ast.walk(rt_tree)
            )
            if has_routes_on_var and rt["var"] not in mounted_router_tokens and rt["stem"] not in mounted_router_tokens:
                broken_commands_and_shortcuts.append(
                    {
                        "file": rt["file"],
                        "line": rt["line"],
                        "kind": "unmounted_api_router",
                        "severity": Severity.P1_ALTO.value,
                        "router": rt["var"],
                        "message": f"Router '{rt['var']}' defines endpoints but is never mounted via include_router()/register_blueprint().",
                        "excerpt": rt_lines[rt["line"] - 1].strip()[:140] if rt["line"] <= len(rt_lines) else "",
                    }
                )

    # Pass F: Functional regressions compared to git HEAD
    regressions_vs_git_head = _check_regressions_vs_git_head(root, py_trees) if compare_git_head else []

    # Pass G: Optional safe project test-suite execution
    test_execution: dict[str, Any] = (
        _run_project_test_suite(root, test_timeout_seconds)
        if run_project_tests
        else {"executed": False, "passed": True, "reason": "Skipped (pass run_project_tests=True to execute tests)."}
    )

    all_issues = (
        unwired_ui_controls
        + broken_event_handlers
        + truncated_or_hollow_functions
        + broken_commands_and_shortcuts
        + broken_entrypoints_and_imports
        + regressions_vs_git_head
    )
    blocking_count = sum(
        1 for item in all_issues if item.get("severity") in {Severity.P0_CRITICO.value, Severity.P1_ALTO.value}
    )
    tests_ok = bool(test_execution.get("passed", True)) if test_execution.get("executed") else True
    functional_health_passed = blocking_count == 0 and tests_ok

    return {
        "files_analyzed": len(scoped_files),
        "functional_health_passed": functional_health_passed,
        "total_issues": len(all_issues),
        "blocking_issues_count": blocking_count,
        "metrics": {
            "unwired_ui_controls": len(unwired_ui_controls),
            "broken_event_handlers": len(broken_event_handlers),
            "truncated_or_hollow_functions": len(truncated_or_hollow_functions),
            "broken_commands_and_shortcuts": len(broken_commands_and_shortcuts),
            "broken_entrypoints_and_imports": len(broken_entrypoints_and_imports),
            "regressions_vs_git_head": len(regressions_vs_git_head),
        },
        "unwired_ui_controls": unwired_ui_controls[:60],
        "broken_event_handlers": broken_event_handlers[:60],
        "truncated_or_hollow_functions": truncated_or_hollow_functions[:60],
        "broken_commands_and_shortcuts": broken_commands_and_shortcuts[:60],
        "broken_entrypoints_and_imports": broken_entrypoints_and_imports[:60],
        "regressions_vs_git_head": regressions_vs_git_head[:40],
        "test_execution": test_execution,
    }
