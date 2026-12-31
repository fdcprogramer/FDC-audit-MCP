"""Exhaustive Tool-by-Tool (18/18), Self-Cleanliness Zero-Garbage, macOS Symlink & Python 3.11-3.13 Fidelity Suite (v1.2.4)."""

from __future__ import annotations

import ast
import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from fdc_audit_mcp import server
from fdc_audit_mcp.clean_code_perf import analyze_clean_code_and_perf
from fdc_audit_mcp.safe_exec import resolve_audit_dir


def test_01_self_cleanliness_zero_garbage_and_zero_dead_symbols() -> None:
    """Verify fdc-audit's own repository achieves 0 across all 12 cleanliness/perf defect metrics and 0 dead top-level symbols."""
    own_repo = Path(__file__).resolve().parent.parent
    cc = analyze_clean_code_and_perf(own_repo)
    m = cc["metrics"]

    zero_expected = (
        "unreachable_code",
        "unused_imports",
        "debug_statements",
        "commented_code_blocks",
        "duplicate_function_clusters",
        "trivial_wrappers",
        "missing_docstrings_public_or_complex",
        "redundant_comments",
        "n_plus_one_candidates",
        "sync_blocking_in_async",
        "resource_leaks",
        "binary_byte_safety_risks",
    )
    for key in zero_expected:
        assert m[key] == 0, f"Own repo self-cleanliness regression on '{key}': {cc.get(key)}"

    # Verify zero dead top-level symbols across src/fdc_audit_mcp/*.py
    src_files = sorted((own_repo / "src" / "fdc_audit_mcp").glob("*.py"))
    all_texts = {p.name: p.read_text(encoding="utf-8") for p in src_files}
    test_texts = "\n".join(p.read_text(encoding="utf-8") for p in (own_repo / "tests").glob("*.py"))
    dead: list[str] = []

    for p in src_files:
        tree = ast.parse(all_texts[p.name], filename=p.name)
        for node in tree.body:
            names: list[tuple[str, int]] = []
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if getattr(node, "decorator_list", None):
                    continue
                names.append((node.name, node.lineno))
            elif isinstance(node, ast.Assign):
                for t in node.targets:
                    if isinstance(t, ast.Name):
                        names.append((t.id, node.lineno))
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                names.append((node.target.id, node.lineno))
            for name, lineno in names:
                if name in {"__all__", "__version__", "main"}:
                    continue
                own_loads = sum(
                    1
                    for n in ast.walk(tree)
                    if (isinstance(n, ast.Name) and n.id == name and isinstance(n.ctx, ast.Load))
                    or (isinstance(n, ast.Attribute) and n.attr == name)
                )
                other_hits = sum(1 for fn, txt in all_texts.items() if fn != p.name and name in txt)
                if own_loads == 0 and other_hits == 0 and name not in test_texts:
                    dead.append(f"{p.name}:{lineno}:{name}")

    assert dead == [], f"Dead top-level symbols detected: {dead}"


def test_02_macos_os_parent_symlink_allowed_while_leaf_symlink_blocked(tmp_path: Path) -> None:
    """Ensure absolute paths under OS-level symlinked parents (like macOS /tmp -> /private/tmp) work while leaf symlinks fail."""
    repo = tmp_path / "repo"
    repo.mkdir()
    if os.name == "nt":
        resolved = resolve_audit_dir(repo, str(tmp_path / "abs_audit"))
        assert resolved == (tmp_path / "abs_audit").resolve()
        return

    real_private = tmp_path / "private_tmp"
    real_private.mkdir()
    fake_os_tmp = tmp_path / "os_tmp"
    fake_os_tmp.symlink_to(real_private)

    # Parent is a symlink (simulating macOS /tmp -> /private/tmp), leaf does not exist yet -> MUST succeed
    resolved_parent_sym = resolve_audit_dir(repo, str(fake_os_tmp / "my_audit"))
    assert resolved_parent_sym == (real_private / "my_audit").resolve()

    # Leaf itself IS a symlink -> MUST be rejected
    leaf_sym = real_private / "symlink_audit"
    target_dir = tmp_path / "other_dir"
    target_dir.mkdir()
    leaf_sym.symlink_to(target_dir)
    with pytest.raises(ValueError, match="symlink"):
        resolve_audit_dir(repo, str(leaf_sym))


def test_03_official_python_311_312_313_version_docs_and_ast_feature_version(tmp_path: Path) -> None:
    """Contrast check_version_docs against official Python 3.11, 3.12, and 3.13 language & stdlib specifications."""
    # 1. Python 3.12 target: catches distutils, utcfromtimestamp, ast.Str, typing.ByteString
    repo312 = tmp_path / "py312_repo"
    repo312.mkdir()
    (repo312 / "pyproject.toml").write_text('[project]\nname="p312"\nrequires-python=">=3.12"\n', encoding="utf-8")
    (repo312 / "legacy.py").write_text(
        "import distutils\n"
        "import ast\n"
        "from datetime import datetime\n"
        "from typing import ByteString\n\n"
        "def f(ts: float, node):\n"
        "    dt = datetime.utcfromtimestamp(ts)\n"
        "    ok = isinstance(node, ast.Str)\n"
        "    return dt, ok, ByteString\n",
        encoding="utf-8",
    )
    res312 = server.audit_check_version_docs(repo_root=str(repo312))
    ids312 = {h["rule_id"] for h in res312["version_deprecation_hits"]}
    assert "PY312-REMOVED-STDLIB" in ids312
    assert "PY312-UTC-NOW" in ids312
    assert "PY312-DEPRECATED-AST-NODES" in ids312
    assert "PY312-TYPING-BYTESTRING" in ids312

    # 2. Python 3.13 target: catches PEP 594 removed stdlib (`import cgi`, `import telnetlib`)
    repo313 = tmp_path / "py313_repo"
    repo313.mkdir()
    (repo313 / "pyproject.toml").write_text('[project]\nname="p313"\nrequires-python=">=3.13"\n', encoding="utf-8")
    (repo313 / "dead_bat.py").write_text("import cgi\nimport telnetlib\n", encoding="utf-8")
    res313 = server.audit_check_version_docs(repo_root=str(repo313))
    ids313 = {h["rule_id"] for h in res313["version_deprecation_hits"]}
    assert "PY313-PEP594-REMOVED-STDLIB" in ids313

    # 3. Python 3.11 target: does NOT flag `import cgi` (still in 3.11), and on Python 3.12+ catches PEP 695 `type Alias = int`
    repo311 = tmp_path / "py311_repo"
    repo311.mkdir()
    (repo311 / "pyproject.toml").write_text('[project]\nname="p311"\nrequires-python="==3.11.*"\n', encoding="utf-8")
    (repo311 / "ok311.py").write_text("import cgi\n\nX = cgi\n", encoding="utf-8")
    if sys.version_info >= (3, 12):
        (repo311 / "too_new.py").write_text("type UserId = int\n", encoding="utf-8")
    res311 = server.audit_check_version_docs(repo_root=str(repo311))
    ids311 = {h["rule_id"] for h in res311["version_deprecation_hits"]}
    assert "PY313-PEP594-REMOVED-STDLIB" not in ids311
    if sys.version_info >= (3, 12):
        assert "PY-TARGET-SYNTAX-INCOMPATIBLE" in ids311


def test_04_all_18_mcp_tools_end_to_end_approval_via_call_tool(tmp_path: Path) -> None:
    """Invoke every single one of the 18 MCP tools via MCPServer.call_tool and assert schema + domain contract."""
    repo = tmp_path / "full_18_repo"
    repo.mkdir()
    (repo / "pyproject.toml").write_text(
        '[project]\nname="full18"\nversion="0.1.0"\nrequires-python=">=3.11"\ndependencies=["fastapi>=0.115.0"]\n',
        encoding="utf-8",
    )
    (repo / "app.py").write_text(
        '"""Sample API."""\n'
        "def query_user(db, uid: str):\n"
        '    """Run raw query."""\n'
        '    return db.execute(f"SELECT * FROM users WHERE id = {uid}")\n',
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@local"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)

    audit_dir = repo / ".fdc-audit"
    invoked: set[str] = set()

    def call(name: str, args: dict) -> dict:
        invoked.add(name)
        res = asyncio.run(server.mcp.call_tool(name, args))
        assert res.is_error is False, f"Tool {name} returned is_error=True: {res}"
        payload = res.structured_content or json.loads(res.content[0].text)
        assert isinstance(payload, dict)
        return payload

    # 1..18 every registered tool
    init_p = call("audit_init_and_recon", {"repo_root": str(repo), "audit_dir": str(audit_dir)})
    unit_id = init_p["units"][0]["unit_id"]
    call("audit_generate_sbom", {"repo_root": str(repo), "audit_dir": str(audit_dir)})
    ev_p = call(
        "audit_verify_evidence",
        {
            "repo_root": str(repo),
            "file_rel": "app.py",
            "start_line": 2,
            "end_line": 4,
            "literal_excerpt": "db.execute",
        },
    )
    assert ev_p["verified"] is True
    dis_p = call(
        "audit_disprove_candidate",
        {
            "repo_root": str(repo),
            "file_rel": "app.py",
            "start_line": 2,
            "end_line": 4,
            "category": "sqli",
            "claim_summary": "Unsanitized SQL interpolation",
        },
    )
    assert dis_p["verification_token"].startswith("vtok1.")
    rec_p = call(
        "audit_record_finding",
        {
            "repo_root": str(repo),
            "audit_dir": str(audit_dir),
            "finding_id": "F-18-01",
            "title": "SQL injection in query_user",
            "domain": "security",
            "category": "sqli",
            "verdict": "confirmado",
            "severity": "P0_critico",
            "file_rel": "app.py",
            "start_line": 2,
            "end_line": 4,
            "literal_excerpt": "db.execute",
            "summary": "Direct f-string SQL query.",
            "verification_token": dis_p["verification_token"],
            "reachability": "query_user()",
            "input_control": "uid param",
            "impact": "SQLi",
            "remediation": "Use bound SQL parameters.",
            "cwe_id": "CWE-89",
            "attack_id": "T1190",
        },
    )
    assert rec_p["accepted"] is True
    call("audit_check_version_docs", {"repo_root": str(repo), "audit_dir": str(audit_dir)})
    call("audit_convergence_block", {"repo_root": str(repo), "block_id": unit_id, "audit_dir": str(audit_dir), "action": "status"})
    call("audit_clean_code_and_perf", {"repo_root": str(repo), "audit_dir": str(audit_dir)})
    call("audit_polyglot_and_concurrency", {"repo_root": str(repo), "audit_dir": str(audit_dir)})
    call("audit_security_whitebox", {"repo_root": str(repo), "audit_dir": str(audit_dir), "scan_git_history": False})
    call("audit_security_redteam", {"repo_root": str(repo), "audit_dir": str(audit_dir)})
    call(
        "audit_primitives_and_chains",
        {
            "repo_root": str(repo),
            "audit_dir": str(audit_dir),
            "action": "record",
            "primitive_id": "P-1",
            "title": "Raw SQL sink",
            "file_rel": "app.py",
            "line": 4,
            "grants": "db_read",
            "requires": "user_input",
        },
    )
    call("audit_frontend_uiux", {"repo_root": str(repo), "audit_dir": str(audit_dir)})
    call("audit_deploy_and_migrations", {"repo_root": str(repo), "audit_dir": str(audit_dir)})
    call("audit_inspect_vps_and_manifest", {"repo_root": str(repo), "audit_dir": str(audit_dir)})
    call("audit_functional_integrity", {"repo_root": str(repo), "audit_dir": str(audit_dir), "compare_git_head": False})
    call("edit_assisted_guardrails", {"repo_root": str(repo), "mode": "preflight", "target_file": "app.py", "audit_dir": str(audit_dir)})
    call("audit_generate_deliverables", {"repo_root": str(repo), "audit_dir": str(audit_dir), "report_language": "es"})

    registered = {t.name for t in server.mcp._tool_manager.list_tools()}
    assert invoked == registered
    assert len(invoked) == 18
