"""Forensic Hardening & Multi-Engine Compatibility Suite for fdc-audit v1.2.1 (Rev. D)."""

from __future__ import annotations

import asyncio
import json
import shutil
import socket
import subprocess
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

from fdc_audit_mcp import server
from fdc_audit_mcp.editing_guardrails import floor_guard_diff
from fdc_audit_mcp.safe_exec import sha256_file
from fdc_audit_mcp.security_whitebox import analyze_security_whitebox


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


def _init_git(repo: Path) -> None:
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test")
    _git(repo, "config", "user.email", "test@local")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "init")


def test_01_flat_array_schemas_direct_vs_mcp_parity_and_payload_budget(tmp_path: Path) -> None:
    tools = {t.name: t for t in server.mcp._tool_manager.list_tools()}
    array_props_by_tool = {
        "audit_init_and_recon": ("scope", "exclude"),
        "audit_record_finding": ("traffic_evidence_ids",),
        "audit_convergence_block": ("resolved_finding_ids",),
        "audit_clean_code_and_perf": ("scope",),
        "audit_polyglot_and_concurrency": ("scope",),
        "audit_security_whitebox": ("scope",),
        "audit_security_redteam": ("scope", "authorized_hosts", "probe_paths"),
        "audit_frontend_uiux": ("scope",),
        "audit_functional_integrity": ("scope",),
    }

    for tool_name, prop_names in array_props_by_tool.items():
        props = tools[tool_name].parameters["properties"]
        for prop_name in prop_names:
            schema = props[prop_name]
            assert schema.get("type") == "array", f"{tool_name}.{prop_name} must be flat array: {schema}"
            assert "anyOf" not in schema, f"{tool_name}.{prop_name} must not use nullable anyOf: {schema}"

    # Verify audit_security_redteam has ZERO anyOf across ALL properties (including object headers)
    rt_props = tools["audit_security_redteam"].parameters["properties"]
    for pname, pdef in rt_props.items():
        assert "anyOf" not in pdef, f"audit_security_redteam.{pname} must not use anyOf: {pdef}"
    for hdr_prop in ("low_privilege_headers", "high_privilege_headers"):
        assert rt_props[hdr_prop].get("type") == "object"
        assert rt_props[hdr_prop].get("default") == {}

    repo = tmp_path / "flat_repo"
    (repo / "src").mkdir(parents=True)
    (repo / "other").mkdir(parents=True)
    (repo / "src" / "a.py").write_text('"""A."""\n\nX = 1\n', encoding="utf-8")
    (repo / "other" / "b.py").write_text('"""B."""\n\nY = 2\n', encoding="utf-8")

    # Direct Python calls: omitted, None, "src", '["src"]', ["src"]
    r_omitted = server.audit_init_and_recon(repo_root=str(repo))
    assert r_omitted["ledger_summary"]["total_files"] == 2
    assert all("file_hashes" not in u for u in r_omitted["units"])
    disk_ledger = json.loads((repo / ".fdc-audit" / "coverage-ledger.json").read_text(encoding="utf-8"))
    assert all("file_hashes" in u and len(u["file_hashes"]) >= 1 for u in disk_ledger["units"])

    r_none = server.audit_clean_code_and_perf(repo_root=str(repo), scope=None)
    assert r_none["files_analyzed"] == 2
    r_str = server.audit_clean_code_and_perf(repo_root=str(repo), scope="src")
    assert r_str["files_analyzed"] == 1
    r_json_str = server.audit_clean_code_and_perf(repo_root=str(repo), scope='["src"]')
    assert r_json_str["files_analyzed"] == 1
    r_list = server.audit_clean_code_and_perf(repo_root=str(repo), scope=["src"])
    assert r_list["files_analyzed"] == 1

    # MCP call_tool: omitted and ["src"]
    mcp_omitted = asyncio.run(server.mcp.call_tool("audit_clean_code_and_perf", {"repo_root": str(repo)}))
    assert mcp_omitted.is_error is False
    omitted_data = mcp_omitted.structured_content or json.loads(mcp_omitted.content[0].text)
    assert omitted_data["files_analyzed"] == 2

    mcp_scoped = asyncio.run(
        server.mcp.call_tool("audit_clean_code_and_perf", {"repo_root": str(repo), "scope": ["src"]})
    )
    assert mcp_scoped.is_error is False
    scoped_data = mcp_scoped.structured_content or json.loads(mcp_scoped.content[0].text)
    assert scoped_data["files_analyzed"] == 1


def test_02_cyclonedx_v15_purl_sarif_fingerprints_and_multiline_pem_redaction(tmp_path: Path) -> None:
    repo = tmp_path / "standards_repo"
    repo.mkdir()
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "demo"\nversion = "0.1.0"\ndependencies = ["uvicorn~=0.30.0", "click!=8.0.0"]\n',
        encoding="utf-8",
    )
    (repo / "package.json").write_text(
        json.dumps({"name": "web", "dependencies": {"@types/node": "^20.11.0"}}),
        encoding="utf-8",
    )
    (repo / "go.mod").write_text(
        "module example.com/demo\n\ngo 1.22\n\n"
        "require github.com/pkg/errors v0.9.1\n\n"
        "require (\n\tgolang.org/x/crypto v0.21.0\n)\n",
        encoding="utf-8",
    )
    (repo / "uv.lock").write_text(
        'version = 1\n\n'
        '[[package]]\nname = "local-editable"\nversion = "0.1.0"\nsource = { editable = "." }\n\n'
        '[[package]]\nname = "local-virtual"\nversion = "0.1.0"\nsource = { virtual = "." }\n\n'
        '[[package]]\nname = "httpx"\nversion = "0.27.2"\nsource = { registry = "https://pypi.org/simple" }\n',
        encoding="utf-8",
    )

    pem_begin = "-----BEGIN " + "RSA PRIVATE KEY-----"
    pem_end = "-----END " + "RSA PRIVATE KEY-----"
    secret_b64 = "MIIEpAIBAAKCAQEA7V1x9z0FakeKeyMaterialBase64Line1"
    key_file = repo / "keys.py"
    key_file.write_text(
        f'KEY = """\n{pem_begin}\n{secret_b64}\nFakeKeyMaterialBase64Line2==\n{pem_end}\n"""\n',
        encoding="utf-8",
    )

    audit_dir = tmp_path / "standards_audit"
    sbom_res = server.audit_generate_sbom(repo_root=str(repo), audit_dir=str(audit_dir))
    sbom_doc = json.loads(Path(sbom_res["sbom_path"]).read_text(encoding="utf-8"))

    assert sbom_doc["$schema"] == "http://cyclonedx.org/schema/bom-1.5.schema.json"
    tools_meta = sbom_doc["metadata"]["tools"]
    assert isinstance(tools_meta, dict) and "components" in tools_meta
    assert tools_meta["components"][0]["author"] == "FDC"
    assert "vendor" not in tools_meta["components"][0]

    purls = {c["purl"] for c in sbom_doc["components"]}
    comp_names = {c["name"] for c in sbom_doc["components"]}
    assert "pkg:npm/%40types/node@20.11.0" in purls
    assert "pkg:golang/github.com/pkg/errors@0.9.1" in purls
    assert "pkg:golang/golang.org/x/crypto@0.21.0" in purls
    assert "httpx" in comp_names
    assert "local-editable" not in comp_names
    assert "local-virtual" not in comp_names

    # Record PEM finding, verify multiline Base64 redaction across findings.json, SARIF & Markdown,
    # and verify partialFingerprints invariance when shifting lines above the finding.
    dis1 = server.audit_disprove_candidate(
        repo_root=str(repo),
        file_rel="keys.py",
        start_line=1,
        end_line=6,
        category="private_key_exposure",
        claim_summary="Hardcoded private key",
        literal_excerpt=pem_begin,
    )
    rec1 = server.audit_record_finding(
        repo_root=str(repo),
        audit_dir=str(audit_dir),
        finding_id="F-PEM",
        title="Embedded RSA private key",
        domain="crypto",
        category="private_key_exposure",
        verdict="confirmado",
        severity="P0_critico",
        file_rel="keys.py",
        start_line=1,
        end_line=6,
        literal_excerpt=pem_begin,
        summary="Private key committed to source.",
        verification_token=dis1["verification_token"],
        reachability="Loaded at import",
        input_control="Static secret",
        impact="Key compromise",
        remediation="Load key from secret manager.",
        cwe_id="CWE-798",
    )
    assert rec1["accepted"] is True

    deliv1 = server.audit_generate_deliverables(repo_root=str(repo), audit_dir=str(audit_dir), project_name="Std")
    findings_raw = Path(deliv1["deliverables"]["findings_json"]).read_text(encoding="utf-8")
    sarif_raw = Path(deliv1["deliverables"]["sarif_v210"]).read_text(encoding="utf-8")
    report_raw = Path(deliv1["deliverables"]["forensic_report_md"]).read_text(encoding="utf-8")

    for blob in (findings_raw, sarif_raw, report_raw):
        assert secret_b64 not in blob
        assert "FakeKeyMaterialBase64Line2" not in blob

    sarif1 = json.loads(sarif_raw)
    driver = sarif1["runs"][0]["tool"]["driver"]
    assert driver["semanticVersion"] == "1.2.4"
    res1 = sarif1["runs"][0]["results"][0]
    assert res1["locations"][0]["physicalLocation"]["artifactLocation"]["uriBaseId"] == "%SRCROOT%"
    fp1 = res1["partialFingerprints"]["fdcAuditFindingHash/v1"]
    assert len(fp1) == 32
    assert "primaryLocationLineHash" not in res1["partialFingerprints"]

    # Insert 5 comment lines above the PEM key and verify fingerprint stays identical
    key_file.write_text(
        "# line 1\n# line 2\n# line 3\n# line 4\n# line 5\n" + key_file.read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    dis2 = server.audit_disprove_candidate(
        repo_root=str(repo),
        file_rel="keys.py",
        start_line=6,
        end_line=11,
        category="private_key_exposure",
        claim_summary="Hardcoded private key shifted",
        literal_excerpt=pem_begin,
    )
    rec2 = server.audit_record_finding(
        repo_root=str(repo),
        audit_dir=str(audit_dir),
        finding_id="F-PEM",
        title="Embedded RSA private key",
        domain="crypto",
        category="private_key_exposure",
        verdict="confirmado",
        severity="P0_critico",
        file_rel="keys.py",
        start_line=6,
        end_line=11,
        literal_excerpt=pem_begin,
        summary="Private key committed to source.",
        verification_token=dis2["verification_token"],
        reachability="Loaded at import",
        input_control="Static secret",
        impact="Key compromise",
        remediation="Load key from secret manager.",
        cwe_id="CWE-798",
    )
    assert rec2["accepted"] is True
    deliv2 = server.audit_generate_deliverables(repo_root=str(repo), audit_dir=str(audit_dir), project_name="Std")
    sarif2 = json.loads(Path(deliv2["deliverables"]["sarif_v210"]).read_text(encoding="utf-8"))
    fp2 = sarif2["runs"][0]["results"][0]["partialFingerprints"]["fdcAuditFindingHash/v1"]
    assert fp2 == fp1


def test_03_floor_guard_staged_case_insensitive_devnull_prose_and_cli_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    noqa_lo = "#" + " noqa"
    noqa_hi = "#" + " NOQA"
    nosec_lo = "#" + " nosec"
    vacuous_assert = "assert " + "True"

    repo = tmp_path / "fg_repo"
    repo.mkdir()
    (repo / "active.py").write_text('"""Active."""\n\nA = 1\nB = 2\n', encoding="utf-8")
    (repo / "swap.py").write_text(f'"""Swap."""\n\nX = 1  {noqa_lo}\n', encoding="utf-8")
    (repo / "old_deleted.py").write_text(f'"""Old."""\n\nOLD = 1  {noqa_lo}\n', encoding="utf-8")
    (repo / "README.md").write_text(
        "# Docs\nassert one\nassert two\nassert three\nassert four\n",
        encoding="utf-8",
    )
    _init_git(repo)

    # 1. Graceful degradation when git binary is unavailable
    orig_which = shutil.which
    monkeypatch.setattr(shutil, "which", lambda name, *a, **kw: None if name == "git" else orig_which(name, *a, **kw))
    no_git_res = floor_guard_diff(repo)
    assert no_git_res["ok"] is True
    assert no_git_res["floor_guard_passed"] is True
    monkeypatch.setattr(shutil, "which", orig_which)

    # 2. Prose edits in README.md (removing 'assert' lines and adding prose with noqa/assert True) MUST NOT fail
    (repo / "README.md").write_text(
        f"# Updated Docs\nNever use {noqa_lo} or {vacuous_assert} in production.\n",
        encoding="utf-8",
    )
    prose_res = floor_guard_diff(repo)
    assert prose_res["floor_guard_passed"] is True
    assert prose_res["violations"] == []

    # 3. Delete old_deleted.py (+++ /dev/null with noqa), add noqa & NOQA to active.py,
    #    swap noqa -> noqa + nosec in swap.py, and STAGE with `git add`!
    (repo / "old_deleted.py").unlink()
    (repo / "active.py").write_text(
        f'"""Active."""\n\nA = 1  {noqa_lo}\nB = 2  {noqa_hi}\n',
        encoding="utf-8",
    )
    (repo / "swap.py").write_text(
        f'"""Swap."""\n\nX = 1  {noqa_lo}  {nosec_lo}\n',
        encoding="utf-8",
    )
    _git(repo, "add", "-A")

    fg = floor_guard_diff(repo)
    assert fg["floor_guard_passed"] is False
    supp_violations = [v for v in fg["violations"] if v["kind"] == "new_lint_or_type_suppression"]
    active_supps = [v for v in supp_violations if v["file"] == "active.py"]
    swap_supps = [v for v in supp_violations if v["file"] == "swap.py"]
    assert len(active_supps) == 2
    assert any(v.get("suppression_type") == "nosec" for v in swap_supps)

    # 4. CLI `fdc-audit check` returns 1 due to Floor Guard, and 0 with `--no-floor-guard`
    chk_fail = subprocess.run(
        [sys.executable, "-m", "fdc_audit_mcp.cli", "check", str(repo), "--fail-on", "P0,P1", "--json"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert chk_fail.returncode == 1
    chk_fail_data = json.loads(chk_fail.stdout)
    assert chk_fail_data["floor_guard_passed"] is False
    assert len(chk_fail_data["floor_guard_violations"]) >= 3

    chk_bypass = subprocess.run(
        [sys.executable, "-m", "fdc_audit_mcp.cli", "check", str(repo), "--fail-on", "P0,P1", "--no-floor-guard", "--json"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert chk_bypass.returncode == 0
    assert json.loads(chk_bypass.stdout)["passed"] is True


def test_04_convergence_blocks_covered_bypass_warns_excerpt_and_autopopulates_unit_id(tmp_path: Path) -> None:
    repo = tmp_path / "conv_bypass_repo"
    repo.mkdir()
    app = repo / "app.py"
    app.write_text(
        '"""App."""\n\ndef run_query(db, user_id: str):\n    q = f"SELECT * FROM users WHERE id = {user_id}"\n    return db.execute(q)\n',
        encoding="utf-8",
    )
    _init_git(repo)

    audit_dir = repo / ".fdc-audit"
    init_res = server.audit_init_and_recon(repo_root=str(repo), audit_dir=str(audit_dir))
    unit_id = init_res["units"][0]["unit_id"]

    # Record P0 finding WITHOUT passing unit_id -> auto-populated from coverage-ledger.json!
    dis = server.audit_disprove_candidate(
        repo_root=str(repo),
        file_rel="app.py",
        start_line=3,
        end_line=5,
        category="sqli",
        claim_summary="SQLi in run_query",
        literal_excerpt='q = f"SELECT * FROM users WHERE id = {user_id}"',
    )
    rec = server.audit_record_finding(
        repo_root=str(repo),
        audit_dir=str(audit_dir),
        finding_id="F-AUTO",
        title="SQLi in run_query",
        domain="security",
        category="sqli",
        verdict="confirmado",
        severity="P0_critico",
        file_rel="app.py",
        start_line=3,
        end_line=5,
        literal_excerpt='q = f"SELECT * FROM users WHERE id = {user_id}"',
        summary="Unsanitized SQL interpolation.",
        verification_token=dis["verification_token"],
        reachability="run_query()",
        input_control="user_id",
        impact="SQLi",
        remediation="Use bind parameters.",
    )
    assert rec["accepted"] is True
    assert rec["record"]["unit_id"] == unit_id

    # Attempt bypass via action="set_unit_status", unit_status="covered" while F-AUTO is open -> BLOCKED!
    bypass = server.audit_convergence_block(
        repo_root=str(repo),
        block_id=unit_id,
        audit_dir=str(audit_dir),
        action="set_unit_status",
        unit_status="covered",
    )
    assert bypass["ok"] is False
    assert bypass["error"] == "OPEN_BLOCKING_FINDINGS_PREVENT_COVERED_STATUS"
    assert any(b["id"] == "F-AUTO" for b in bypass["open_blocking_p0_p1"])

    # Change SHA-256 on disk without removing the original vulnerable excerpt -> warning emitted
    app.write_text(app.read_text(encoding="utf-8") + "\n# harmless comment\n", encoding="utf-8")
    warn_res = server.audit_convergence_block(
        repo_root=str(repo),
        block_id=unit_id,
        audit_dir=str(audit_dir),
        action="re_audit",
        resolved_finding_ids=["F-AUTO"],
    )
    assert warn_res["ok"] is True
    assert len(warn_res["excerpt_still_present_warnings"]) == 1
    assert warn_res["excerpt_still_present_warnings"][0]["finding_id"] == "F-AUTO"

    # CLI check --audit-dir auto-populates unit_id on CLI-001
    cli_audit = tmp_path / "cli_audit_dir"
    subprocess.run(
        [
            sys.executable,
            "-m",
            "fdc_audit_mcp.cli",
            "check",
            str(repo),
            "--audit-dir",
            str(cli_audit),
            "--no-floor-guard",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    cli_findings = json.loads((cli_audit / "findings.json").read_text(encoding="utf-8"))["findings"]
    assert len(cli_findings) >= 1
    assert cli_findings[0]["unit_id"] == unit_id


def test_05_pydantic_v2_precision_without_import_and_nested_sync_helper_in_async(tmp_path: Path) -> None:
    repo = tmp_path / "pydantic_async_repo"
    repo.mkdir()
    (repo / "requirements.txt").write_text("pydantic>=2.9.0\n", encoding="utf-8")
    (repo / "handler.py").write_text(
        '''"""Handler using model instance imported elsewhere (no pydantic word in file)."""
import time


def process(resp, item, Item, raw):
    data = resp.json()
    d1 = item.dict()
    d2 = Item.parse_obj(raw)
    d3 = item.json(by_alias=True)
    return data, d1, d2, d3


async def fetch_async():
    def _worker():
        time.sleep(1)
        return 42
    return _worker()
''',
        encoding="utf-8",
    )

    vdocs = server.audit_check_version_docs(repo_root=str(repo))
    pyd_hits = [h for h in vdocs["version_deprecation_hits"] if h["rule_id"] == "PYDANTIC-V2-DICT"]
    hit_lines = {h["line"] for h in pyd_hits}
    assert 6 not in hit_lines  # resp.json() MUST NOT trigger
    assert {7, 8, 9}.issubset(hit_lines)  # .dict(), .parse_obj(), .json(by_alias=True) MUST trigger

    clean = server.audit_clean_code_and_perf(repo_root=str(repo))
    assert clean["sync_blocking_in_async"] == []


def test_06_vps_log_confinement_dual_manifest_dns_and_ssrf_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "vps_sec_repo"
    repo.mkdir()
    app = repo / "app.py"
    app.write_text('"""App."""\n\nVAL = 1\n', encoding="utf-8")
    audit_dir = repo / ".fdc-audit"
    audit_dir.mkdir()

    # 1. log_file path traversal blocked
    log_res = server.audit_inspect_vps_and_manifest(
        repo_root=str(repo), audit_dir=str(audit_dir), log_file="../outside.log"
    )
    assert "error" in log_res["log_5xx_summary"]

    # 2. sha256sum text format manifest verification succeeds
    manifest_file = repo / ".manifest-integridad.sha256"
    manifest_file.write_text(f"{sha256_file(app)}  app.py\n", encoding="utf-8")
    ver_ok = server.audit_inspect_vps_and_manifest(
        repo_root=str(repo), audit_dir=str(audit_dir), manifest_action="verify"
    )
    assert ver_ok["manifest"]["integrity_ok"] is True

    # 3. Corrupt, empty (0 bytes), comment-only, and bad-shape JSON manifests return Invalid manifest format without TypeError
    for bad_content in ("", "# only comment\n", "not-a-valid-line\n", "[1, 2]", '{"bad": 1}'):
        manifest_file.write_text(bad_content, encoding="utf-8")
        ver_bad = server.audit_inspect_vps_and_manifest(
            repo_root=str(repo), audit_dir=str(audit_dir), manifest_action="verify"
        )
        assert ver_bad["manifest"]["integrity_ok"] is False
        assert ver_bad["manifest"]["error"] == "Invalid manifest format."

    # 4. DNS_RESOLUTION_FAILED handled cleanly
    def _fail_dns(*args: Any, **kwargs: Any) -> Any:
        raise socket.gaierror(-2, "Name or service not known")

    monkeypatch.setattr(socket, "getaddrinfo", _fail_dns)
    dns_res = server.audit_inspect_vps_and_manifest(
        repo_root=str(repo), audit_dir=str(audit_dir), target_url="https://nonexistent.invalid/"
    )
    assert "DNS_RESOLUTION_FAILED" in dns_res["vps_http_check"]["error"]

    # 5. SSRF blocks: IPv4 metadata, IPv4-mapped IPv6 metadata, NAT64 metadata (even with allow_private_target=True) & loopback
    for meta_url in (
        "http://169.254.169.254/latest/meta-data/",
        "http://[::ffff:169.254.169.254]/",
        "http://[64:ff9b::a9fe:a9fe]/",
    ):
        meta_res = server.audit_inspect_vps_and_manifest(
            repo_root=str(repo),
            audit_dir=str(audit_dir),
            target_url=meta_url,
            allow_private_target=True,
        )
        assert meta_res["vps_http_check"]["error"] == "SSRF_BLOCKED_METADATA_OR_LINK_LOCAL"

    loop_res = server.audit_inspect_vps_and_manifest(
        repo_root=str(repo),
        audit_dir=str(audit_dir),
        target_url="http://127.0.0.1:8000/",
        allow_private_target=False,
    )
    assert loop_res["vps_http_check"]["error"] == "SSRF_BLOCKED_PRIVATE_TARGET"


def test_07_honest_executed_pillars_and_polyglot_js_ts_routes(tmp_path: Path) -> None:
    repo = tmp_path / "poly_honest_repo"
    (repo / "routes").mkdir(parents=True)
    (repo / "src" / "api").mkdir(parents=True)
    (repo / "routes" / "orders.ts").write_text(
        'router.get("/api/orders", (req, res) => res.json([]));\n',
        encoding="utf-8",
    )
    (repo / "src" / "api" / "client.ts").write_text(
        'export const fetchMissing = () => fetch("/api/missing");\n',
        encoding="utf-8",
    )

    audit_dir = repo / ".fdc-audit"
    server.audit_generate_sbom(repo_root=str(repo), audit_dir=str(audit_dir))
    server.audit_security_whitebox(repo_root=str(repo), audit_dir=str(audit_dir), scan_git_history=False)

    receipts = json.loads((audit_dir / "executed-pillars.json").read_text(encoding="utf-8"))
    for tool_key in ("audit_generate_sbom", "audit_security_whitebox"):
        rec = receipts["by_tool"][tool_key]
        for opt_tool in ("syft", "semgrep", "bandit", "gitleaks", "trivy"):
            assert opt_tool not in rec["external_tools_executed"]
        combined = set(rec["external_tools_available_not_invoked"]) | set(rec["degraded_to_native_python"])
        assert len(combined) >= 1

    poly = server.audit_polyglot_and_concurrency(repo_root=str(repo), audit_dir=str(audit_dir))
    assert poly["backend_route_count"] >= 1
    assert poly["frontend_api_call_count"] >= 1
    assert any(c["raw_path"] == "/api/missing" for c in poly["orphan_frontend_api_calls"])


def test_08_polyglot_osv_batch_collection(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = tmp_path / "osv_poly_repo"
    repo.mkdir()
    (repo / "requirements.txt").write_text(
        'requests[socks]==2.31.0 ; python_version >= "3.11" # pinned\n'
        "flask==3.0.0 \\\n"
        "  --hash=sha256:deadbeef\n",
        encoding="utf-8",
    )
    (repo / "uv.lock").write_text(
        'version = 1\n\n'
        '[[package]]\nname = "flask"\nversion = "3.0.0"\nsource = { registry = "https://pypi.org/simple" }\n\n'
        '[[package]]\nname = "pydantic"\nversion = "2.10.0"\nsource = { registry = "https://pypi.org/simple" }\n\n'
        '[[package]]\nname = "local-edit"\nversion = "0.1.0"\nsource = { editable = "." }\n\n'
        '[[package]]\nname = "local-virt"\nversion = "0.1.0"\nsource = { virtual = "." }\n',
        encoding="utf-8",
    )
    (repo / "package-lock.json").write_text(
        json.dumps(
            {
                "name": "web",
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "web", "version": "1.0.0"},
                    "node_modules/lodash": {"version": "4.17.20"},
                    "node_modules/local-pkg": {"version": "0.1.0", "link": True},
                },
            }
        ),
        encoding="utf-8",
    )
    (repo / "go.mod").write_text(
        "module example.com/app\n\ngo 1.22\n\nrequire github.com/gin-gonic/gin v1.9.1\n",
        encoding="utf-8",
    )

    captured_queries: list[dict[str, Any]] = []

    class _MockResp:
        status_code = 200

        def __init__(self, queries: list[dict[str, Any]]) -> None:
            self._queries = queries

        def json(self) -> dict[str, Any]:
            results = []
            for q in self._queries:
                if q["package"]["name"] == "lodash":
                    results.append({"vulns": [{"id": "GHSA-test-lodash"}]})
                else:
                    results.append({})
            return {"results": results}

    def _mock_post(self: httpx.Client, url: str, *, json: dict[str, Any], **kwargs: Any) -> _MockResp:
        assert "osv.dev/v1/querybatch" in url
        captured_queries.extend(json["queries"])
        return _MockResp(json["queries"])

    monkeypatch.setattr(httpx.Client, "post", _mock_post)

    sec = analyze_security_whitebox(repo, scan_git_history=False, allow_osv_network=True)
    tuples = [(q["package"]["ecosystem"], q["package"]["name"], q["version"]) for q in captured_queries]

    assert ("PyPI", "requests", "2.31.0") in tuples
    assert tuples.count(("PyPI", "flask", "3.0.0")) == 1
    assert ("PyPI", "pydantic", "2.10.0") in tuples
    assert ("npm", "lodash", "4.17.20") in tuples
    assert ("Go", "github.com/gin-gonic/gin", "1.9.1") in tuples
    assert not any(name in {"local-edit", "local-virt", "local-pkg", ""} for _, name, _ in tuples)

    assert len(sec["sca_osv_vulnerabilities"]) == 1
    vuln = sec["sca_osv_vulnerabilities"][0]
    assert vuln["ecosystem"] == "npm"
    assert vuln["package"] == "lodash"
    assert vuln["version"] == "4.17.20"
    assert "GHSA-test-lodash" in vuln["vuln_ids"]
