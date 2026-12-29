"""Zero-Defect Seal test suite for fdc-audit v1.2.1 (Rev. E)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

from fdc_audit_mcp.cli import _cmd_check
from fdc_audit_mcp.editing_guardrails import floor_guard_diff
from fdc_audit_mcp.reporting import build_sarif_v210
from fdc_audit_mcp.safe_exec import sha256_file
from fdc_audit_mcp.security_whitebox import _collect_osv_packages
from fdc_audit_mcp.server import (
    audit_check_version_docs,
    audit_convergence_block,
    audit_disprove_candidate,
    audit_frontend_uiux,
    audit_generate_sbom,
    audit_init_and_recon,
    audit_inspect_vps_and_manifest,
    audit_primitives_and_chains,
    audit_record_finding,
    audit_security_whitebox,
    audit_verify_evidence,
)


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )


def _init_git_repo(repo: Path) -> None:
    _git(repo, "init")
    _git(repo, "config", "user.email", "qa@example.com")
    _git(repo, "config", "user.name", "QA")


def test_git_hardening_cwe88_and_rename_detection(tmp_path: Path) -> None:
    """Verify CWE-88 base_ref blocking, diff.external/prefix hardening, and git mv rename detection."""
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)
    (repo / "src" / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    (repo / "tests" / "test_a.py").write_text("def test_a() -> None:\n    assert 1 + 1 == 2\n", encoding="utf-8")
    (repo / "tests" / "test_b.py").write_text("def test_b() -> None:\n    assert 2 + 2 == 4\n", encoding="utf-8")
    _init_git_repo(repo)
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")

    # 1. CWE-88 option injection blocked fail-closed without creating output file
    pwn_file = tmp_path / "pwn.txt"
    cwe88 = floor_guard_diff(repo, base_ref=f"--output={pwn_file}")
    assert cwe88["ok"] is False
    assert cwe88["floor_guard_passed"] is False
    assert not pwn_file.exists()

    # 2. Local .git/config diff.external + mnemonicPrefix + noprefix cannot hijack or blind Floor Guard
    ext_marker = tmp_path / "ext_ran.txt"
    ext_script = tmp_path / "fake_ext_diff.py"
    ext_script.write_text(
        f"from pathlib import Path\nPath({str(ext_marker)!r}).write_text('ran', encoding='utf-8')\n",
        encoding="utf-8",
    )
    _git(repo, "config", "diff.external", f"{sys.executable} {ext_script}")
    _git(repo, "config", "diff.mnemonicPrefix", "true")
    _git(repo, "config", "diff.noprefix", "true")

    noqa_tok = "#" + " noqa"
    (repo / "src" / "app.py").write_text(
        f"def add(a: int, b: int) -> int:\n    return a + b  {noqa_tok}\n",
        encoding="utf-8",
    )
    fg = floor_guard_diff(repo)
    assert not ext_marker.exists()
    assert fg["ok"] is True
    assert fg["floor_guard_passed"] is False
    assert any(v["kind"] == "new_lint_or_type_suppression" for v in fg["violations"])

    # Restore app.py and remove diff.external for rename tests
    _git(repo, "checkout", "--", "src/app.py")

    # 3. git mv test file -> non-test path triggers deleted_test_file
    _git(repo, "mv", "tests/test_a.py", "src/not_a_test.txt")
    fg_bad_mv = floor_guard_diff(repo)
    assert fg_bad_mv["ok"] is True
    assert fg_bad_mv["floor_guard_passed"] is False
    assert any(v["kind"] == "deleted_test_file" for v in fg_bad_mv["violations"])

    # 4. Revert bad rename and test valid test -> test rename passes cleanly
    _git(repo, "reset", "--hard", "HEAD")
    _git(repo, "mv", "tests/test_b.py", "tests/test_renamed.py")
    fg_ok_mv = floor_guard_diff(repo)
    assert fg_ok_mv["ok"] is True
    assert fg_ok_mv["floor_guard_passed"] is True
    assert not fg_ok_mv["violations"]


def test_fail_closed_gate_in_cli_and_convergence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify CLI check and convergence block both fail closed when floor_guard_diff returns ok=False."""
    repo = tmp_path / "repo"
    repo.mkdir()
    app = repo / "app.py"
    app.write_text("def run(x: str) -> str:\n    return x\n", encoding="utf-8")
    _init_git_repo(repo)
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init")

    audit_dir = repo / ".fdc-audit"
    audit_init_and_recon(str(repo), audit_dir=str(audit_dir))
    dis = audit_disprove_candidate(
        repo_root=str(repo),
        file_rel="app.py",
        start_line=2,
        end_line=2,
        category="validation",
        claim_summary="Missing input validation",
        literal_excerpt="return x",
    )
    rec = audit_record_finding(
        repo_root=str(repo),
        audit_dir=str(audit_dir),
        finding_id="F-FC-001",
        title="Unvalidated input",
        domain="security",
        category="validation",
        verdict="confirmado",
        severity="P1_alto",
        file_rel="app.py",
        start_line=2,
        end_line=2,
        literal_excerpt="return x",
        summary="Input is returned unvalidated.",
        verification_token=dis["verification_token"],
        reachability="Direct call to run()",
        input_control="Caller controls x",
        impact="Downstream confusion",
        remediation="Validate x before returning.",
    )
    assert rec["accepted"] is True

    # Modify file so SHA-256 changes, then force floor_guard_diff to fail with ok=False
    app.write_text("def run(x: str) -> str:\n    return x.strip()\n", encoding="utf-8")

    fake_fail = {
        "ok": False,
        "floor_guard_passed": False,
        "error": "simulated git failure",
        "changed_files": [],
        "untracked_files_checked": [],
        "deleted_files_checked": [],
        "violations": [],
        "syntax_errors": [],
    }
    monkeypatch.setattr("fdc_audit_mcp.cli.floor_guard_diff", lambda *a, **kw: fake_fail)
    monkeypatch.setattr("fdc_audit_mcp.ledger.floor_guard_diff", lambda *a, **kw: fake_fail)

    rc = _cmd_check(str(repo), fail_on="P0,P1", as_json=True)
    assert rc == 1

    conv = audit_convergence_block(
        repo_root=str(repo),
        audit_dir=str(audit_dir),
        block_id="u001",
        action="re_audit",
        resolved_finding_ids=["F-FC-001"],
    )
    assert conv["ok"] is False
    assert conv["floor_guard_passed"] is False


def test_css_color_level_4_wcag22(tmp_path: Path) -> None:
    """Verify CSS Color Level 4 4/8-digit hex handling and malformed hex tolerance in WCAG 2.2."""
    repo = tmp_path / "ui_repo"
    repo.mkdir()
    (repo / "styles.css").write_text(
        ".bad { color: #888f; background-color: #999f; }\n"
        ".semi { color: #0008; background-color: #fff8; }\n"
        ".typo { color: #12345; background-color: #ffffff; }\n",
        encoding="utf-8",
    )
    res = audit_frontend_uiux(str(repo))
    failures = res["wcag_contrast_failures"]
    assert any(f["fg"].lower() == "#888f" and f["bg"].lower() == "#999f" for f in failures)
    assert not any(f["fg"].lower() == "#0008" for f in failures)


def test_repo_root_validation_and_symlink_confinement(tmp_path: Path) -> None:
    """Verify empty/missing repo_root raises cleanly without phantom dirs and external symlinks are ignored."""
    with pytest.raises(ValueError):
        audit_init_and_recon("")

    missing = tmp_path / "does_not_exist"
    with pytest.raises(ValueError):
        audit_init_and_recon(str(missing))
    assert not missing.exists()
    assert not (missing / ".fdc-audit").exists()

    with pytest.raises(ValueError):
        audit_verify_evidence("", "app.py", 1, 1, "x")
    with pytest.raises(ValueError):
        audit_disprove_candidate(str(missing), "app.py", 1, 1, "sqli", "test")

    # External symlinks for package.json and .manifest-integridad.sha256 must not be read
    outside_pkg = tmp_path / "outside_pkg.json"
    outside_pkg.write_text(json.dumps({"dependencies": {"leaked-pkg": "9.9.9"}}), encoding="utf-8")
    outside_manifest = tmp_path / "outside.sha256"
    outside_manifest.write_text("0" * 64 + "  app.py\n", encoding="utf-8")

    repo = tmp_path / "sym_repo"
    repo.mkdir()
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    try:
        os.symlink(outside_pkg, repo / "package.json")
        os.symlink(outside_manifest, repo / ".manifest-integridad.sha256")
    except OSError:
        return

    sbom = audit_generate_sbom(str(repo), audit_dir=str(repo / ".fdc-audit"))
    sbom_data = json.loads(Path(sbom["sbom_path"]).read_text(encoding="utf-8"))
    comp_names = [c["name"] for c in sbom_data["components"]]
    assert "leaked-pkg" not in comp_names

    vps = audit_inspect_vps_and_manifest(
        str(repo),
        audit_dir=str(repo / ".fdc-audit"),
        manifest_action="verify",
    )
    assert vps["manifest"]["integrity_ok"] is False
    assert "not found" in vps["manifest"].get("error", "").lower()


def test_extended_ssrf_utf8_bom_and_logfile(tmp_path: Path) -> None:
    """Verify malformed URLs, 6to4/NAT64-local metadata SSRF blocks, UTF-8 BOM manifest, missing log_file & invalid action."""
    repo = tmp_path / "vps_repo"
    repo.mkdir()
    app = repo / "app.py"
    app.write_text("print_safe = 1\n", encoding="utf-8")
    audit_dir = repo / ".fdc-audit"

    for bad_url in (
        "http://[::1",
        "https://example.com:99999",
        "https://user:pass@example.com/",
    ):
        res = audit_inspect_vps_and_manifest(str(repo), audit_dir=str(audit_dir), target_url=bad_url)
        assert res["vps_http_check"]["error"] == "INVALID_TARGET_URL"

    for meta_url in (
        "http://[2002:a9fe:a9fe::1]/",
        "http://[64:ff9b:1::a9fe:a9fe]/",
    ):
        res = audit_inspect_vps_and_manifest(
            str(repo),
            audit_dir=str(audit_dir),
            target_url=meta_url,
            allow_private_target=True,
        )
        assert res["vps_http_check"]["error"] == "SSRF_BLOCKED_METADATA_OR_LINK_LOCAL"

    # UTF-8 BOM manifest in sha256sum format
    digest = sha256_file(app)
    (repo / ".manifest-integridad.sha256").write_text(f"\ufeff{digest}  app.py\n", encoding="utf-8")
    bom_res = audit_inspect_vps_and_manifest(str(repo), audit_dir=str(audit_dir), manifest_action="verify")
    assert bom_res["manifest"]["integrity_ok"] is True

    # Missing log_file and invalid manifest_action return clean errors
    invalid_action: Any = "invalid"
    miss_res = audit_inspect_vps_and_manifest(
        str(repo),
        audit_dir=str(audit_dir),
        manifest_action=invalid_action,
        log_file="logs/missing.log",
    )
    assert miss_res["manifest"]["ok"] is False
    assert "Invalid manifest_action" in miss_res["manifest"]["error"]
    assert "not found" in miss_res["log_5xx_summary"]["error"].lower()


def test_pep508_version_bounds_pypi_purl_and_gomod_blocks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify PEP 508 extras, version upper bounds, PyPI PURL normalization, go.mod block parsing & OSV 503 note."""
    # 1. FastAPI with extras activates FASTAPI-ON-EVENT
    repo_fast = tmp_path / "fast_repo"
    repo_fast.mkdir()
    (repo_fast / "pyproject.toml").write_text(
        '[project]\nname = "demo"\nversion = "0.1.0"\ndependencies = ["fastapi[standard]>=0.115.0"]\n',
        encoding="utf-8",
    )
    (repo_fast / "main.py").write_text(
        'from fastapi import FastAPI\napp = FastAPI()\n@app.on_event("startup")\nasync def start():\n    return None\n',
        encoding="utf-8",
    )
    vfast = audit_check_version_docs(str(repo_fast))
    assert any(h["rule_id"] == "FASTAPI-ON-EVENT" for h in vfast["version_deprecation_hits"])

    # 2. Pydantic v1 pinned in requirements.txt must NOT trigger PYDANTIC-V2-DICT
    repo_p1 = tmp_path / "p1_repo"
    repo_p1.mkdir()
    (repo_p1 / "requirements.txt").write_text("pydantic==1.10.18\nMy_Package.Name==1.2.0\n", encoding="utf-8")
    (repo_p1 / "model.py").write_text("def dump(m):\n    return m.dict()\n", encoding="utf-8")
    vp1 = audit_check_version_docs(str(repo_p1))
    assert not any(h["rule_id"] == "PYDANTIC-V2-DICT" for h in vp1["version_deprecation_hits"])

    # 3. SBOM normalizes PyPI PURL and ignores go.mod exclude/replace blocks
    (repo_p1 / "go.mod").write_text(
        "module example.com/app\n\n"
        "go 1.22\n\n"
        "require (\n"
        "    github.com/gin-gonic/gin v1.9.1\n"
        ")\n\n"
        "exclude (\n"
        "    github.com/excluded/mod v0.1.0\n"
        ")\n\n"
        "replace (\n"
        "    github.com/old/replaced v1.0.0 => github.com/new/fork v1.0.1\n"
        ")\n",
        encoding="utf-8",
    )
    sbom = audit_generate_sbom(str(repo_p1), audit_dir=str(repo_p1 / ".fdc-audit"))
    sbom_data = json.loads(Path(sbom["sbom_path"]).read_text(encoding="utf-8"))
    purls = {c["purl"] for c in sbom_data["components"]}
    assert "pkg:pypi/my-package-name@1.2.0" in purls
    assert "pkg:golang/github.com/gin-gonic/gin@1.9.1" in purls
    assert not any("excluded/mod" in p for p in purls)
    assert not any("old/replaced" in p for p in purls)

    osv_pkgs = _collect_osv_packages(repo_p1)
    go_osv_names = {name for eco, name, _ver in osv_pkgs if eco == "Go"}
    assert "github.com/gin-gonic/gin" in go_osv_names
    assert "github.com/excluded/mod" not in go_osv_names
    assert "github.com/old/replaced" not in go_osv_names

    # 4. OSV HTTP 503 records explicit tool_note error
    class _FakeResp:
        status_code = 503

        def json(self) -> dict[str, Any]:
            return {}

    class _FakeClient:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        def __enter__(self) -> _FakeClient:
            return self

        def __exit__(self, *args: Any) -> None:
            return None

        def post(self, *args: Any, **kwargs: Any) -> _FakeResp:
            return _FakeResp()

    monkeypatch.setattr(httpx, "Client", _FakeClient)
    sec = audit_security_whitebox(
        str(repo_p1),
        audit_dir=str(repo_p1 / ".fdc-audit"),
        scan_git_history=False,
        allow_osv_network=True,
    )
    assert any(
        n.get("tool") == "osv.dev" and n.get("state") == "error" and "503" in str(n.get("note", ""))
        for n in sec["tool_notes"]
    )


def test_indented_pem_redaction_unknown_ids_nan_cvss_primitives_and_stdio_jsonrpc(tmp_path: Path) -> None:
    """Verify indented PEM redaction before SARIF truncation, unknown resolved IDs, NaN cvss_base, primitives validation & stdio JSON-RPC."""
    # 1. Indented PEM truncated before END must leak zero Base64 lines in SARIF
    pem_hdr = "-----BEGIN " + "RSA PRIVATE KEY-----"
    b64_line = "    MIIEowIBAAKCAQEA7V8z9xK1pQ2rS3tU4vW5xY6zA7bC8dE9fG0hI1jK2lM3nO4p"
    long_indented_pem = pem_hdr + "\n" + "\n".join([b64_line] * 8)
    sarif = build_sarif_v210(
        [
            {
                "id": "F-PEM-1",
                "title": "PEM leak",
                "domain": "secrets",
                "category": "private_key",
                "verdict": "confirmado",
                "severity": "P0_critico",
                "summary": "Key embedded",
                "evidence": {
                    "file": "keys/demo.py",
                    "start_line": 5,
                    "end_line": 2,
                    "literal_excerpt": long_indented_pem,
                },
            }
        ]
    )
    res0 = sarif["runs"][0]["results"][0]
    snippet = res0["locations"][0]["physicalLocation"]["region"]["snippet"]["text"]
    assert "MIIEowIBAAKCAQEA" not in snippet
    assert "[REDACTED]" in snippet
    assert res0["locations"][0]["physicalLocation"]["region"]["endLine"] >= 5

    # 2. Unknown resolved_finding_ids, NaN cvss_base, empty finding_id, and empty primitive_id
    repo = tmp_path / "misc_repo"
    repo.mkdir()
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    audit_dir = repo / ".fdc-audit"
    audit_init_and_recon(str(repo), audit_dir=str(audit_dir))

    conv = audit_convergence_block(
        repo_root=str(repo),
        audit_dir=str(audit_dir),
        block_id="u001",
        action="re_audit",
        resolved_finding_ids=["F-NO-EXISTE"],
    )
    assert conv["ok"] is False
    assert "UNKNOWN_RESOLVED_FINDING_IDS" in conv["error"]

    dis = audit_disprove_candidate(
        repo_root=str(repo),
        file_rel="app.py",
        start_line=1,
        end_line=1,
        category="general",
        claim_summary="Test claim",
        literal_excerpt="x = 1",
    )
    nan_rec = audit_record_finding(
        repo_root=str(repo),
        audit_dir=str(audit_dir),
        finding_id="F-NAN",
        title="NaN score",
        domain="general",
        category="general",
        verdict="confirmado",
        severity="P2_medio",
        file_rel="app.py",
        start_line=1,
        end_line=1,
        literal_excerpt="x = 1",
        summary="Test",
        verification_token=dis["verification_token"],
        reachability="r",
        input_control="i",
        impact="im",
        remediation="rem",
        cvss_base=float("nan"),
    )
    assert nan_rec["accepted"] is False

    empty_id_rec = audit_record_finding(
        repo_root=str(repo),
        audit_dir=str(audit_dir),
        finding_id="",
        title="Empty ID",
        domain="general",
        category="general",
        verdict="confirmado",
        severity="P2_medio",
        file_rel="app.py",
        start_line=1,
        end_line=1,
        literal_excerpt="x = 1",
        summary="Test",
        verification_token=dis["verification_token"],
        reachability="r",
        input_control="i",
        impact="im",
        remediation="rem",
    )
    assert empty_id_rec["accepted"] is False

    bad_prim = audit_primitives_and_chains(
        audit_dir=str(audit_dir),
        action="record",
        primitive_id="",
        title="Missing id",
        grants="x",
        requires="y",
    )
    assert bad_prim["ok"] is False

    # 3. fdc-audit serve over stdio keeps stdout 100% pure JSON-RPC on initialize & server/discover
    init_req = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "pytest", "version": "1.0"},
            },
        }
    )
    inited_notif = json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"})
    discover_req = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "server/discover", "params": {}})
    proc = subprocess.run(
        [sys.executable, "-m", "fdc_audit_mcp.cli", "serve"],
        input=f"{init_req}\n{inited_notif}\n{discover_req}\n",
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=15,
    )
    stdout_lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    assert len(stdout_lines) >= 1
    parsed_msgs = [json.loads(ln) for ln in stdout_lines]
    assert all(m.get("jsonrpc") == "2.0" for m in parsed_msgs)
    init_resp = next((m for m in parsed_msgs if m.get("id") == 1), None)
    assert init_resp is not None and "result" in init_resp
    disc_resp = next((m for m in parsed_msgs if m.get("id") == 2), None)
    if disc_resp is not None:
        assert "result" in disc_resp or "error" in disc_resp
