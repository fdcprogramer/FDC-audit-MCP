"""Release Contract Test Suite for fdc-audit v1.2.0 (Block 10 — Mandatory Launch Invariants)."""

from __future__ import annotations

import asyncio
import json
import subprocess
import tomllib
from pathlib import Path
from typing import Any

import pytest

import fdc_audit_mcp
from fdc_audit_mcp import server

EXPECTED_16_TOOLS = {
    "audit_init_and_recon",
    "audit_generate_sbom",
    "audit_verify_evidence",
    "audit_disprove_candidate",
    "audit_record_finding",
    "audit_check_version_docs",
    "audit_convergence_block",
    "audit_clean_code_and_perf",
    "audit_polyglot_and_concurrency",
    "audit_security_whitebox",
    "audit_security_redteam",
    "audit_primitives_and_chains",
    "audit_frontend_uiux",
    "audit_functional_integrity",
    "audit_deploy_and_migrations",
    "audit_inspect_vps_and_manifest",
    "edit_assisted_guardrails",
    "audit_generate_deliverables",
}

CATEGORICAL_ENUM_FIELDS = {
    "severity",
    "verdict",
    "exposure",
    "asset_criticality",
    "report_language",
    "action",
    "unit_status",
    "mode",
    "manifest_action",
}


def _has_enum(prop_schema: dict[str, Any]) -> bool:
    if isinstance(prop_schema.get("enum"), list) and len(prop_schema["enum"]) > 0:
        return True
    for branch in prop_schema.get("anyOf") or []:
        if isinstance(branch, dict) and isinstance(branch.get("enum"), list) and len(branch["enum"]) > 0:
            return True
    return False


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", *args],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def test_01_mcp_schema_16_tools_descriptions_enums_annotations_and_manifest_protection(tmp_path: Path) -> None:
    tools = server.mcp._tool_manager.list_tools()
    tool_map = {t.name: t for t in tools}

    # Exact 16 tools
    assert set(tool_map.keys()) == EXPECTED_16_TOOLS

    # Every property of inputSchema across all 16 tools has non-empty description,
    # every categorical field exports enum, and openWorldHint is True ONLY on the 2 network-capable tools.
    for name, tool in tool_map.items():
        schema = tool.parameters
        props = schema.get("properties") or {}
        assert props, f"Tool {name} has no inputSchema properties"
        for prop_name, prop_def in props.items():
            desc = (prop_def.get("description") or "").strip()
            assert desc, f"Tool {name}.{prop_name} is missing a non-empty description"
            if prop_name in CATEGORICAL_ENUM_FIELDS:
                assert _has_enum(prop_def), f"Tool {name}.{prop_name} must export 'enum' in JSON Schema: {prop_def}"

        ann = tool.annotations
        assert ann is not None, f"Tool {name} missing ToolAnnotations"
        expected_open_world = name in {"audit_security_whitebox", "audit_security_redteam", "audit_inspect_vps_and_manifest"}
        assert bool(ann.open_world_hint) is expected_open_world, (
            f"Tool {name} openWorldHint={ann.open_world_hint}, expected {expected_open_world}"
        )

    # audit_record_finding: verification_token in required, disprove_checked removed
    rec_schema = tool_map["audit_record_finding"].parameters
    assert "verification_token" in (rec_schema.get("required") or [])
    assert "disprove_checked" not in (rec_schema.get("properties") or {})

    # audit_inspect_vps_and_manifest: manifest_action default == "skip" and never overwrites prior .manifest-integridad.sha256
    vps_schema = tool_map["audit_inspect_vps_and_manifest"].parameters
    assert vps_schema["properties"]["manifest_action"]["default"] == "skip"

    repo = tmp_path / "vps_repo"
    repo.mkdir()
    (repo / "app.py").write_text('"""App."""\n\ndef main() -> int:\n    return 0\n', encoding="utf-8")
    audit_dir = repo / ".fdc-audit"
    audit_dir.mkdir()
    sentinel = "ORIGINAL_INTEGRITY_MANIFEST_DO_NOT_OVERWRITE\n"
    root_manifest = repo / ".manifest-integridad.sha256"
    audit_manifest = audit_dir / ".manifest-integridad.sha256"
    root_manifest.write_text(sentinel, encoding="utf-8")
    audit_manifest.write_text(sentinel, encoding="utf-8")

    vps_res = server.audit_inspect_vps_and_manifest(repo_root=str(repo), audit_dir=str(audit_dir))
    assert vps_res["manifest"]["action"] == "skipped"
    assert root_manifest.read_text(encoding="utf-8") == sentinel
    assert audit_manifest.read_text(encoding="utf-8") == sentinel
    assert not (audit_dir / "sha256-manifest.json").exists()


def test_02_disprove_without_excerpt_or_prior_verify_emits_no_token(tmp_path: Path) -> None:
    repo = tmp_path / "disprove_repo"
    repo.mkdir()
    (repo / "service.py").write_text("def query(user: str) -> str:\n    return f'SELECT * FROM t WHERE u={user}'\n", encoding="utf-8")

    dis = server.audit_disprove_candidate(
        repo_root=str(repo),
        file_rel="service.py",
        start_line=1,
        end_line=2,
        category="sqli",
        claim_summary="Unverified candidate without excerpt or prior audit_verify_evidence",
    )
    assert dis["evidence_verified"] is False
    assert dis["verification_token"] == ""
    assert "NO verification_token" in dis["verification_note"]


def test_03_record_finding_aliases_and_rechazado_nonexistent_file(tmp_path: Path) -> None:
    repo = tmp_path / "alias_repo"
    repo.mkdir()
    (repo / "vuln.py").write_text("def run(cmd: str) -> str:\n    return cmd\n", encoding="utf-8")
    audit_dir = tmp_path / "alias_audit"

    dis = server.audit_disprove_candidate(
        repo_root=str(repo),
        file_rel="vuln.py",
        start_line=1,
        end_line=2,
        category="command_injection",
        claim_summary="Alias normalization test",
        literal_excerpt="return cmd",
    )
    token = dis["verification_token"]
    assert token.startswith("vtok1.")

    # Direct Python call with aliases: severity="P0" -> "P0_critico", verdict="confirmed" -> "confirmado"
    rec_py = server.audit_record_finding(
        repo_root=str(repo),
        audit_dir=str(audit_dir),
        finding_id="F-ALIAS-1",
        title="Alias test direct",
        domain="security",
        category="command_injection",
        verdict="confirmed",  # type: ignore[arg-type]
        severity="P0",  # type: ignore[arg-type]
        file_rel="vuln.py",
        start_line=1,
        end_line=2,
        literal_excerpt="return cmd",
        summary="Command injection alias test",
        verification_token=token,
        reachability="Direct call",
        input_control="User string",
        impact="RCE",
        remediation="Validate and avoid shell execution.",
    )
    assert rec_py["accepted"] is True
    assert rec_py["record"]["severity"] == "P0_critico"
    assert rec_py["record"]["verdict"] == "confirmado"

    # MCP call_tool with English aliases: severity="critical" -> "P0_critico", verdict="confirmed" -> "confirmado"
    mcp_res = asyncio.run(
        server.mcp.call_tool(
            "audit_record_finding",
            {
                "repo_root": str(repo),
                "audit_dir": str(audit_dir),
                "finding_id": "F-ALIAS-2",
                "title": "Alias test MCP",
                "domain": "security",
                "category": "command_injection",
                "verdict": "confirmed",
                "severity": "critical",
                "file_rel": "vuln.py",
                "start_line": 1,
                "end_line": 2,
                "literal_excerpt": "return cmd",
                "summary": "MCP alias test",
                "verification_token": token,
                "reachability": "Direct call",
                "input_control": "User string",
                "impact": "RCE",
                "remediation": "Use allowlist.",
            },
        )
    )
    assert mcp_res.is_error is False
    payload = mcp_res.structured_content or json.loads(mcp_res.content[0].text)
    assert payload["accepted"] is True
    assert payload["record"]["severity"] == "P0_critico"
    assert payload["record"]["verdict"] == "confirmado"

    # Reject verdict="rechazado" when neutralized_by points to a non-existent file
    bad_ref = server.audit_record_finding(
        repo_root=str(repo),
        audit_dir=str(audit_dir),
        finding_id="F-BAD-REF",
        title="Fake defense citation",
        domain="security",
        category="command_injection",
        verdict="rechazado",
        severity="P1_alto",
        file_rel="vuln.py",
        start_line=1,
        end_line=2,
        literal_excerpt="return cmd",
        summary="Citing missing defense file",
        verification_token=token,
        neutralized_by="does_not_exist.py:10",
    )
    assert bad_ref["accepted"] is False
    assert "does not exist" in bad_ref["error"]


def test_04_convergence_block_rejects_unchanged_sha256_and_noqa_cheat(tmp_path: Path) -> None:
    repo = tmp_path / "conv_repo"
    repo.mkdir()
    target = repo / "auth.py"
    target.write_text('"""Auth module."""\n\ndef check(token: str) -> bool:\n    return token == "hardcoded"\n', encoding="utf-8")
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test")
    _git(repo, "config", "user.email", "test@local")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "init")

    audit_dir = repo / ".fdc-audit"
    init_res = server.audit_init_and_recon(repo_root=str(repo), audit_dir=str(audit_dir))
    unit_id = init_res["units"][0]["unit_id"]

    dis = server.audit_disprove_candidate(
        repo_root=str(repo),
        file_rel="auth.py",
        start_line=3,
        end_line=4,
        category="auth",
        claim_summary="Hardcoded token check",
        literal_excerpt='return token == "hardcoded"',
    )
    rec = server.audit_record_finding(
        repo_root=str(repo),
        audit_dir=str(audit_dir),
        finding_id="F-P0",
        title="Hardcoded auth token",
        domain="security",
        category="auth",
        verdict="confirmado",
        severity="P0_critico",
        file_rel="auth.py",
        start_line=3,
        end_line=4,
        literal_excerpt='return token == "hardcoded"',
        summary="Hardcoded secret token",
        verification_token=dis["verification_token"],
        reachability="check()",
        input_control="token arg",
        impact="Auth bypass",
        remediation="Compare HMAC digest against env secret.",
        unit_id=unit_id,
    )
    assert rec["accepted"] is True

    # 1. File NOT changed on disk -> convergence MUST reject closing F-P0
    unchanged_res = server.audit_convergence_block(
        repo_root=str(repo),
        block_id=unit_id,
        audit_dir=str(audit_dir),
        action="re_audit",
        resolved_finding_ids=["F-P0"],
    )
    assert unchanged_res["ok"] is False
    assert unchanged_res["error"] == "PHYSICAL_VERIFICATION_FAILED_UNCHANGED_SHA256"
    assert unchanged_res["block"]["can_advance"] is False
    assert any(u["finding_id"] == "F-P0" for u in unchanged_res["unchanged_findings"])

    # 2. File modified by adding a lint suppression -> Floor Guard MUST block closing F-P0
    suppression = "#" + " noqa"
    target.write_text(
        f'"""Auth module."""\n\ndef check(token: str) -> bool:\n    return bool(token)  {suppression}\n',
        encoding="utf-8",
    )
    cheat_res = server.audit_convergence_block(
        repo_root=str(repo),
        block_id=unit_id,
        audit_dir=str(audit_dir),
        action="re_audit",
        resolved_finding_ids=["F-P0"],
    )
    assert cheat_res["ok"] is False
    assert cheat_res["error"] == "FLOOR_GUARD_VIOLATION_BLOCKED_CONVERGENCE"
    assert cheat_res["floor_guard_passed"] is False
    assert cheat_res["block"]["can_advance"] is False
    assert any(v["kind"] == "new_lint_or_type_suppression" for v in cheat_res["floor_guard_violations"])

    # 3. Clean real fix (no suppressions) -> convergence succeeds!
    target.write_text(
        '"""Auth module."""\nimport hmac\nimport os\n\ndef check(token: str) -> bool:\n    expected = os.getenv("AUTH_TOKEN", "")\n    return bool(expected) and hmac.compare_digest(token, expected)\n',
        encoding="utf-8",
    )
    clean_res = server.audit_convergence_block(
        repo_root=str(repo),
        block_id=unit_id,
        audit_dir=str(audit_dir),
        action="re_audit",
        resolved_finding_ids=["F-P0"],
    )
    assert clean_res["ok"] is True
    assert clean_res["floor_guard_passed"] is True
    assert clean_res["block"]["can_advance"] is True
    assert clean_res["block"]["status"] == "cubierto"


def test_05_init_and_recon_partitions_over_20_files_without_truncating(tmp_path: Path) -> None:
    repo = tmp_path / "many_files_repo"
    src = repo / "src"
    src.mkdir(parents=True)
    for idx in range(25):
        (src / f"mod_{idx:02d}.py").write_text(f'"""Module {idx}."""\n\nVALUE = {idx}\n', encoding="utf-8")

    res = server.audit_init_and_recon(repo_root=str(repo), max_files=12)
    assert res["ledger_summary"]["total_files"] == 25
    assert len(res["units"]) >= 3
    all_partitioned = [f for u in res["units"] for f in u["files"]]
    assert len(all_partitioned) == 25
    assert all(len(u["files"]) <= 12 for u in res["units"])


def test_06_ledger_summary_resource_tracks_last_audited_repo_across_chdir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "audited_repo"
    repo.mkdir()
    (repo / "alpha.py").write_text('"""Alpha."""\n\nX = 1\n', encoding="utf-8")
    (repo / "beta.py").write_text('"""Beta."""\n\nY = 2\n', encoding="utf-8")

    other_dir = tmp_path / "unrelated_cwd"
    other_dir.mkdir()

    server.audit_init_and_recon(repo_root=str(repo))
    monkeypatch.chdir(other_dir)

    summary = json.loads(server.resource_ledger_summary())
    assert Path(summary["repo_root"]).resolve() == repo.resolve()
    assert summary["total_files"] == 2
    assert summary["total_units"] >= 1


def test_07_deliverables_marks_missing_pillars_as_untested_surface(tmp_path: Path) -> None:
    repo = tmp_path / "partial_audit_repo"
    repo.mkdir()
    (repo / "main.py").write_text('"""Main."""\n\ndef add(a: int, b: int) -> int:\n    return a + b\n', encoding="utf-8")

    # Execute ONLY Pillar 2 (audit_init_and_recon), leaving Pillars 1, 3, 4, 5, 6, 7 unexecuted
    server.audit_init_and_recon(repo_root=str(repo))
    deliv = server.audit_generate_deliverables(repo_root=str(repo), project_name="PartialApp", report_language="es")

    assert "pillar_2_recon_and_sbom" in deliv["summary"]["executed_pillars"]
    untested = set(deliv["summary"]["untested_pillars"])
    assert "pillar_5_security_whitebox" in untested
    assert "pillar_6_frontend_uiux" in untested
    assert "pillar_3_clean_code_and_perf" in untested

    report_text = Path(deliv["deliverables"]["forensic_report_md"]).read_text(encoding="utf-8")
    assert "Superficie Realmente Auditada vs. Superficie No Probada" in report_text
    assert "Superficie No Probada" in report_text
    assert "pillar_5_security_whitebox" in report_text


def test_08_version_single_source_matches_pyproject_and_server_instructions() -> None:
    pyproject_path = Path(__file__).resolve().parent.parent / "pyproject.toml"
    pyproject_ver = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))["project"]["version"]
    assert pyproject_ver == "1.2.4"
    assert fdc_audit_mcp.__version__ == "1.2.4"
    assert fdc_audit_mcp.__version__ == pyproject_ver
    assert f"v{fdc_audit_mcp.__version__}" in server.SERVER_INSTRUCTIONS
    assert f"v{fdc_audit_mcp.__version__}" in (server.mcp.instructions or "")
