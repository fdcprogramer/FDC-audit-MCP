"""Functional & Behavioral Integrity test suite for fdc-audit v1.2.2."""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
from pathlib import Path

from fdc_audit_mcp import server
from fdc_audit_mcp.editing_guardrails import floor_guard_diff


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", *args],
        cwd=str(repo),
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def _init_git(repo: Path) -> None:
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "QA")
    _git(repo, "config", "user.email", "qa@example.com")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "initial")


def test_01_ui_buttons_qt_tkinter_web_and_zero_false_positives_on_valid_wiring(tmp_path: Path) -> None:
    """Detect unwired buttons, broken slots, accidental calls, arity mismatches & no-ops without false positives."""
    repo = tmp_path / "ui_wiring_repo"
    repo.mkdir()

    # Broken Qt window + valid Qt buttons (external controller, QDialogButtonBox, setMenu, factory)
    (repo / "qt_window.py").write_text(
        '''"""Qt UI sample with both broken and valid button wiring."""

class Window:
    def __init__(self) -> None:
        self.btn_orphan = QPushButton("Orphan")
        self.btn_accidental = QPushButton("Accidental")
        self.btn_accidental.clicked.connect(self.save_now())

        self.btn_missing_slot = QPushButton("Missing")
        self.btn_missing_slot.clicked.connect(self._does_not_exist)

        self.btn_noop = QPushButton("NoOp")
        self.btn_noop.clicked.connect(lambda: None)

        self.btn_arity = QPushButton("BadArity")
        self.btn_arity.clicked.connect(self._needs_two_args)

        self.btn_valid_local = QPushButton("Valid")
        self.btn_valid_local.clicked.connect(self.save_now)

        self.btn_valid_external = QPushButton("External")
        self.btn_valid_menu = QPushButton("Menu")
        self.btn_valid_menu.setMenu(self.menu)

        btn_box_child = QPushButton("DialogOK")
        self.button_box.addButton(btn_box_child)

    def make_button(self):
        btn_factory = QPushButton("Factory")
        return btn_factory

    def save_now(self) -> None:
        self.saved = True

    def _needs_two_args(self, first: int, second: int) -> None:
        self.total = first + second
''',
        encoding="utf-8",
    )
    (repo / "controller.py").write_text(
        '''"""Controller wiring external button."""

def wire(win) -> None:
    win.btn_valid_external.clicked.connect(win.save_now)
''',
        encoding="utf-8",
    )
    (repo / "tk_panel.py").write_text(
        '''"""Tkinter panel with unwired and wired buttons."""
import tkinter as tk

def build(root) -> None:
    btn_dead = tk.Button(root, text="Dead")
    btn_ok = tk.Button(root, text="OK", command=root.quit)
    btn_dead.pack()
    btn_ok.pack()
''',
        encoding="utf-8",
    )
    (repo / "Panel.tsx").write_text(
        '''export function Panel() {
  function emptyHandler() {}
  const realHandler = () => { console.info("ok"); };
  return (
    <div>
      <button type="button">Dead Button</button>
      <button type="button" onClick={() => {}}>Empty Inline</button>
      <button type="button" onClick={emptyHandler}>Empty Named</button>
      <button type="button" onClick={realHandler}>Working</button>
      <form onSubmit={realHandler}>
        <button>Form Submit Default</button>
      </form>
    </div>
  );
}
''',
        encoding="utf-8",
    )

    res = server.audit_functional_integrity(repo_root=str(repo), compare_git_head=False)
    assert res["functional_health_passed"] is False

    unwired_controls = {(u["kind"], u.get("control", "")) for u in res["unwired_ui_controls"]}
    assert ("unwired_qt_control", "self.btn_orphan") in unwired_controls
    assert ("unwired_tkinter_button", "btn_dead") in unwired_controls
    assert any(u["kind"] == "unwired_web_button" and u["file"] == "Panel.tsx" for u in res["unwired_ui_controls"])

    # Valid buttons MUST NOT be flagged as unwired
    flagged_qt_names = {u.get("control") for u in res["unwired_ui_controls"]}
    assert "self.btn_valid_local" not in flagged_qt_names
    assert "self.btn_valid_external" not in flagged_qt_names
    assert "self.btn_valid_menu" not in flagged_qt_names
    assert "btn_box_child" not in flagged_qt_names
    assert "btn_factory" not in flagged_qt_names
    assert "btn_ok" not in flagged_qt_names

    handler_kinds = {h["kind"] for h in res["broken_event_handlers"]}
    assert "accidental_call_in_signal_connect" in handler_kinds
    assert "missing_connected_slot_method" in handler_kinds
    assert "noop_signal_handler" in handler_kinds
    assert "signal_slot_arity_mismatch" in handler_kinds
    assert "noop_web_click_handler" in handler_kinds
    assert "noop_web_named_handler" in handler_kinds


def test_02_truncated_hollow_return_contract_and_floor_guard_llm_marker(tmp_path: Path) -> None:
    """Detect LLM truncation markers, hollow functions, broken return annotations & dangling expressions."""
    repo = tmp_path / "trunc_repo"
    repo.mkdir()
    (repo / "base.py").write_text(
        '''"""Clean initial file."""

def compute(x: int) -> int:
    val = x * 2
    return val + 1
''',
        encoding="utf-8",
    )
    _init_git(repo)

    llm_marker = "# ... " + "existing code"
    (repo / "broken_funcs.py").write_text(
        f'''"""Module with truncated and hollow functions."""

def hollow_worker(data: str) -> None:
    pass

def missing_return(x: int) -> dict[str, int]:
    doubled = x * 2
    doubled + 1

def returns_none_wrongly(flag: bool) -> list[str]:
    if flag:
        return None
    return ["ok"]

def truncated_helper() -> int:
    {llm_marker}
    return 1
''',
        encoding="utf-8",
    )

    res = server.audit_functional_integrity(repo_root=str(repo), compare_git_head=False)
    kinds = {t["kind"] for t in res["truncated_or_hollow_functions"]}
    assert "hollow_function_body" in kinds
    assert "missing_return_for_typed_function" in kinds
    assert "none_returned_for_non_optional_return_type" in kinds
    assert "dangling_expression_at_end_of_function" in kinds
    assert "llm_truncation_placeholder" in kinds

    # Floor Guard MUST also block LLM truncation marker in untracked/modified files
    fg = floor_guard_diff(repo)
    assert fg["floor_guard_passed"] is False
    assert any(v["kind"] == "llm_code_truncation_marker" for v in fg["violations"])


def test_03_commands_kglobalaccel_cli_entrypoints_imports_and_unmounted_router(tmp_path: Path) -> None:
    """Detect inactive KGlobalAccel uint32 4 flag, orphan commands, unhandled CLI subcommands, broken entrypoints/imports & unmounted routers."""
    repo = tmp_path / "cmd_repo"
    (repo / "src" / "demoapp").mkdir(parents=True)
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "demoapp"\nversion = "0.1.0"\n'
        '[project.scripts]\n'
        'demo-ok = "demoapp.cli:main"\n'
        'demo-broken = "demoapp.cli:missing_entry"\n',
        encoding="utf-8",
    )
    (repo / "src" / "demoapp" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "src" / "demoapp" / "helpers.py").write_text("def valid_fn() -> int:\n    return 1\n", encoding="utf-8")
    (repo / "src" / "demoapp" / "cli.py").write_text(
        '''"""CLI with handled and unhandled subcommands plus broken import."""
import argparse
from demoapp.helpers import valid_fn, renamed_deleted_fn

COMANDO_ORPHAN = "ORPHAN_CMD"

def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd")
    sub.add_parser("run")
    sub.add_parser("export")
    args = parser.parse_args()
    if args.cmd == "run":
        return valid_fn()
    return 0
''',
        encoding="utf-8",
    )
    (repo / "src" / "demoapp" / "shortcuts.py").write_text(
        '''"""Desktop shortcuts with inactive KGlobalAccel flag 4."""
import subprocess

def register_kde() -> None:
    subprocess.run(["gdbus", "call", "--method", "org.kde.KGlobalAccel.setShortcut", "a", "b", "uint32 4"], check=False)
''',
        encoding="utf-8",
    )
    (repo / "src" / "demoapp" / "api.py").write_text(
        '''"""FastAPI app with unmounted router."""
app = FastAPI()
orphan_router = APIRouter()

@orphan_router.get("/orphan")
def get_orphan() -> dict[str, bool]:
    return {"ok": True}
''',
        encoding="utf-8",
    )

    res = server.audit_functional_integrity(repo_root=str(repo), compare_git_head=False)
    cmd_kinds = {c["kind"] for c in res["broken_commands_and_shortcuts"]}
    ep_kinds = {e["kind"] for e in res["broken_entrypoints_and_imports"]}

    assert "inactive_kde_global_shortcut_flag" in cmd_kinds
    assert "orphan_command_constant" in cmd_kinds
    assert "unhandled_cli_subcommand" in cmd_kinds
    assert "unmounted_api_router" in cmd_kinds
    assert "broken_pyproject_entrypoint" in ep_kinds
    assert "missing_imported_symbol" in ep_kinds

    # Verify switching uint32 4 -> uint32 6 clears inactive_kde_global_shortcut_flag
    (repo / "src" / "demoapp" / "shortcuts.py").write_text(
        '''"""Desktop shortcuts with active KGlobalAccel flag 6."""
import subprocess

def register_kde() -> None:
    subprocess.run(["gdbus", "call", "--method", "org.kde.KGlobalAccel.setShortcut", "a", "b", "uint32 6"], check=False)
''',
        encoding="utf-8",
    )
    res2 = server.audit_functional_integrity(repo_root=str(repo), compare_git_head=False)
    assert not any(c["kind"] == "inactive_kde_global_shortcut_flag" for c in res2["broken_commands_and_shortcuts"])


def test_04_git_head_functional_regression_and_cli_blocking_and_test_runner(tmp_path: Path) -> None:
    """Detect hollowed function & disconnected UI button vs git HEAD, verify CLI check blocks & run_project_tests works."""
    repo = tmp_path / "reg_repo"
    (repo / "tests").mkdir(parents=True)
    app = repo / "app.py"
    app.write_text(
        '''"""Working app in HEAD."""

def process_order(price: int, qty: int) -> int:
    subtotal = price * qty
    return subtotal + 5


class Dialog:
    def __init__(self) -> None:
        self.btn_save = QPushButton("Save")
        self.btn_save.clicked.connect(self.on_save)

    def on_save(self) -> None:
        self.saved = True
''',
        encoding="utf-8",
    )
    (repo / "tests" / "test_app.py").write_text(
        "from app import process_order\n\ndef test_order() -> None:\n    assert process_order(10, 2) == 25\n",
        encoding="utf-8",
    )
    _init_git(repo)

    # 1. Healthy baseline with run_project_tests=True passes 100%
    clean_res = server.audit_functional_integrity(
        repo_root=str(repo),
        run_project_tests=True,
        compare_git_head=True,
    )
    assert clean_res["functional_health_passed"] is True
    assert clean_res["test_execution"]["executed"] is True
    assert clean_res["test_execution"]["passed"] is True

    # 2. Simulate accidental regression: hollow process_order & disconnect btn_save.clicked.connect
    app.write_text(
        '''"""Regressed app."""

def process_order(price: int, qty: int) -> int:
    pass


class Dialog:
    def __init__(self) -> None:
        self.btn_save = QPushButton("Save")

    def on_save(self) -> None:
        self.saved = True
''',
        encoding="utf-8",
    )

    reg_res = server.audit_functional_integrity(
        repo_root=str(repo),
        run_project_tests=True,
        compare_git_head=True,
    )
    assert reg_res["functional_health_passed"] is False
    reg_kinds = {r["kind"] for r in reg_res["regressions_vs_git_head"]}
    assert "function_hollowed_vs_head" in reg_kinds
    assert "ui_handler_disconnected_vs_head" in reg_kinds
    assert reg_res["test_execution"]["executed"] is True
    assert reg_res["test_execution"]["passed"] is False

    # 3. CLI `fdc-audit check` catches functional breakage and exits with code 1
    chk = subprocess.run(
        [sys.executable, "-m", "fdc_audit_mcp.cli", "check", str(repo), "--fail-on", "P0,P1", "--json"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert chk.returncode == 1
    chk_data = json.loads(chk.stdout)
    assert chk_data["functional_issues"] >= 2
    assert chk_data["blocking_findings"] >= 1

    # 4. MCP JSON-RPC call_tool works cleanly with structured_output
    mcp_res = asyncio.run(
        server.mcp.call_tool("audit_functional_integrity", {"repo_root": str(repo), "compare_git_head": True})
    )
    assert mcp_res.is_error is False
    payload = mcp_res.structured_content or json.loads(mcp_res.content[0].text)
    assert payload["functional_health_passed"] is False
    assert payload["blocking_issues_count"] >= 2
