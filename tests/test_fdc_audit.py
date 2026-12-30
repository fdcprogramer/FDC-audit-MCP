"""Industrial-grade test suite for fdc-audit (8 pillars, cryptographic anti-skip gate, AST blast radius, unbreakable Floor Guard, MCP protocol & dual CLI)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from fdc_audit_mcp import server
from fdc_audit_mcp.frontend_uiux import wcag_contrast_ratio
from fdc_audit_mcp.safe_exec import is_test_file, resolve_confined_path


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


def _make_sample_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "sample_app"
    repo.mkdir()
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "demo"\nrequires-python = ">=3.12"\ndependencies = ["fastapi>=0.115.0", "pydantic>=2.9.0"]\n',
        encoding="utf-8",
    )
    (repo / "requirements.txt").write_text("fastapi==0.115.0\npydantic==2.9.0\n", encoding="utf-8")
    (repo / ".env.example").write_text("DATABASE_URL=postgres://localhost/demo\n", encoding="utf-8")
    (repo / "CONSTRAINTS.md").write_text(
        "# Quality Constraints\n- test_coverage >= 85%\n- max_complexity <= 10\n- wcag_contrast >= 4.5\n",
        encoding="utf-8",
    )

    # Package with __init__.py __all__ re-export (should NOT trigger unused_imports)
    pkg = repo / "pkg"
    pkg.mkdir()
    (pkg / "helpers.py").write_text(
        '"""Helper utilities."""\n\n'
        "def compute_discount(amount: int) -> int:\n"
        "    return max(0, amount - 5)\n",
        encoding="utf-8",
    )
    (pkg / "__init__.py").write_text(
        'from .helpers import compute_discount\n\n__all__ = ["compute_discount"]\n',
        encoding="utf-8",
    )

    # Safe Qt-like .exec() and constant-tuple SQL allowlist (MUST NOT trigger false positives)
    (repo / "safe_desktop.py").write_text(
        '''"""Desktop dialog and allowlisted cleanup."""

ALLOWED_TABLES = ("logs", "temp_cache")


class DummyDialog:
    def exec(self) -> int:
        return 0


def run_dialog_and_clean(conn, flag: bool = False) -> int:
    dlg = DummyDialog()
    rc = dlg.exec()
    for table in ALLOWED_TABLES:
        conn.execute(f"DELETE FROM {table};")
    placeholders = ", ".join("?" for _ in ALLOWED_TABLES)
    conn.execute(f"DELETE FROM sqlite_sequence WHERE name IN ({placeholders});", ALLOWED_TABLES)
    cond = "active = 1" if flag else "active = 0"
    conn.execute(
        f"""
        SELECT id FROM logs
        WHERE {cond};
        """
    )
    return rc
''',
        encoding="utf-8",
    )

    # Backend with multiple intentional defects across Pillars 1, 3, 4, 5, 7
    (repo / "app.py").write_text(
        '''import os
import json
import time
import struct
import pickle
from datetime import datetime
from fastapi import FastAPI, Depends
from pkg.helpers import compute_discount

app = FastAPI()
DEBUG = True
SECRET_TOKEN = os.getenv("UNLISTED_SECRET_KEY")

def require_admin():
    return True

@app.on_event("startup")
def on_startup():
    pass

@app.get("/api/admin/users")
def list_users(admin=Depends(require_admin)):
    return {"user_id": 1, "total_amount": compute_discount(20)}

@app.get("/api/admin/export")
def export_users(tenant_id: str, filter_name: str = ""):
    query = f"SELECT * FROM users WHERE name = '{filter_name}'"
    db.execute(query)
    return {"ok": True}

@app.post("/api/orders/buy")
async def buy_item(price: float, payload: bytes):
    time.sleep(1)
    print("debug order")
    val = struct.unpack("<I", payload)
    stock -= 1
    now = datetime.utcnow()
    for i in range(10):
        db.execute("SELECT * FROM items")
    data = pickle.loads(payload)
    f = open("tmp.txt", "r")
    return {"price": price, "val": val, "now": now, "data": data}
    dead_line = 123

def dup_a(x, y):
    a = x + y
    b = a * 2
    c = b - 1
    if c > 0:
        return c
    return 0

def dup_b(m, n):
    p = m + n
    q = p * 2
    r = q - 1
    if r > 0:
        return r
    return 0
''',
        encoding="utf-8",
    )

    # Tests in BOTH English and Spanish conventions
    tests_dir = repo / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_helpers.py").write_text(
        "from pkg.helpers import compute_discount\n\n"
        "def test_discount():\n"
        "    assert compute_discount(10) == 5\n",
        encoding="utf-8",
    )
    pruebas_dir = repo / "pruebas"
    pruebas_dir.mkdir()
    (pruebas_dir / "prueba_descuento.py").write_text(
        "from pkg.helpers import compute_discount\n\n"
        "def test_descuento_es():\n"
        "    assert compute_discount(20) == 15\n",
        encoding="utf-8",
    )

    # Frontend JS + CSS + TSX + Qt QSS
    web = repo / "web"
    web.mkdir()
    (web / "client.js").write_text(
        '''const API = "http://127.0.0.1:8000";
localStorage.setItem("session_token", "abc");
fetch("/api/orders/nonexistent");
fetch("/api/admin/users");
const totalAmount = 42;
console.log("debug");
''',
        encoding="utf-8",
    )
    (web / "styles.css").write_text(
        ''':root { --brand: #112233; }
.bad-contrast { color: #999999; background-color: #aaaaaa; }
.no-focus { outline: none; transition: all 0.2s; }
''',
        encoding="utf-8",
    )
    (web / "theme.qss").write_text(
        "QPushButton { color: #888888; background-color: #999999; }\n",
        encoding="utf-8",
    )
    (web / "Dashboard.tsx").write_text(
        '''export function Dashboard() {
  fetch("/api/admin/users");
  return (
    <div onClick={() => alert(1)}>
      <img src="/logo.png" />
      <Card><Card><Card><table><tr><td>100</td></tr></table></Card></Card></Card>
    </div>
  );
}
''',
        encoding="utf-8",
    )

    # Destructive SQL migration + Dockerfile + docker-compose + Nginx
    mig = repo / "migrations"
    mig.mkdir()
    (mig / "001_bad.sql").write_text(
        "DROP TABLE old_orders;\nALTER TABLE users ADD COLUMN role TEXT NOT NULL;\nCREATE INDEX idx_u ON users(email);\n",
        encoding="utf-8",
    )
    (repo / "Dockerfile").write_text("FROM python:latest\nCOPY . /app\n", encoding="utf-8")
    (repo / "docker-compose.yml").write_text("services:\n  api:\n    ports:\n      - '8000:8000'\n", encoding="utf-8")
    (repo / "nginx.conf").write_text(
        'server {\n  server_tokens on;\n  add_header X-Frame-Options "DENY";\n  location / { proxy_pass http://api; }\n}\n',
        encoding="utf-8",
    )

    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test")
    _git(repo, "config", "user.email", "test@local")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "init")
    return repo


def test_pillar1_anti_hallucination_cryptographic_token_and_prove_it(tmp_path: Path) -> None:
    repo = _make_sample_repo(tmp_path)
    audit_dir = tmp_path / "audit_out"

    # 1. Init recon & ledger
    init_res = server.audit_init_and_recon(str(repo), str(audit_dir))
    assert init_res["ledger_summary"]["total_units"] >= 1
    assert "fastapi" in init_res["recon"]["frameworks"]
    unit_id = init_res["units"][0]["unit_id"]

    # 2. Hallucinated excerpt MUST be rejected
    bad_ev = server.audit_verify_evidence(str(repo), "app.py", 1, 5, "this_line_does_not_exist()")
    assert bad_ev["verified"] is False
    assert "HALLUCINATION_REJECTED" in bad_ev["reason"]

    # 3. Missing or forged verification_token MUST be rejected by Anti-Skip Gate
    for bad_token in ("", "vtok1.deadbeef", "forged_token"):
        rej = server.audit_record_finding(
            repo_root=str(repo),
            audit_dir=str(audit_dir),
            finding_id="F-SKIP",
            title="Attempted skip",
            domain="security",
            category="sqli",
            verdict="confirmado",
            severity="P0_critico",
            file_rel="app.py",
            start_line=25,
            end_line=31,
            literal_excerpt="db.execute(query)",
            summary="Unsanitized SQL query",
            verification_token=bad_token,
            reachability="GET /api/admin/export",
            input_control="filter_name query param",
            impact="Full DB read",
            remediation="Use parameterized SQL queries.",
        )
        assert rej["accepted"] is False
        assert rej["error"] == "ANTI_SKIP_VERIFICATION_TOKEN_REQUIRED"

    # 4. Two-step verification: verify_evidence -> disprove_candidate mints cryptographic token
    good_ev = server.audit_verify_evidence(str(repo), "app.py", 25, 31, "db.execute(query)")
    assert good_ev["verified"] is True
    assert good_ev["syntax"]["ok"] is True

    disprove = server.audit_disprove_candidate(
        str(repo), "app.py", 25, 31, "sqli", "SQL injection in export_users"
    )
    assert disprove["evidence_verified"] is True
    assert disprove["disprove_completed"] is True
    token_sqli = disprove["verification_token"]
    assert token_sqli.startswith("vtok1.")

    # 5. Token bound to app.py:25-31 MUST NOT work for another range (app.py:20-23)
    wrong_range = server.audit_record_finding(
        repo_root=str(repo),
        audit_dir=str(audit_dir),
        finding_id="F-WRONG",
        title="Mismatched token range",
        domain="security",
        category="rate_limit",
        verdict="requiere_validacion",
        severity="P1_alto",
        file_rel="app.py",
        start_line=20,
        end_line=24,
        literal_excerpt="def list_users",
        summary="Wrong token reuse",
        verification_token=token_sqli,
        holds_if="Holds if proxy lacks rate limiting",
    )
    assert wrong_range["accepted"] is False
    assert wrong_range["error"] == "ANTI_SKIP_VERIFICATION_TOKEN_REQUIRED"

    # 6. Valid token + confirmed P0_critico -> accepted + auto-generated Prove-It pytest scaffold
    ok_conf = server.audit_record_finding(
        repo_root=str(repo),
        audit_dir=str(audit_dir),
        finding_id="F-001",
        title="SQLi in export_users",
        domain="security",
        category="sqli",
        verdict="confirmado",
        severity="P0_critico",
        file_rel="app.py",
        start_line=25,
        end_line=31,
        literal_excerpt="db.execute(query)",
        summary="Unsanitized f-string SQL query",
        verification_token=token_sqli,
        reachability="GET /api/admin/export",
        input_control="filter_name query param",
        impact="Full DB read",
        remediation="Use parameterized SQL bind parameters.",
        cwe_id="CWE-89",
        cvss_base=8.8,
        exposure="internet",
        asset_criticality="critical",
        unit_id=unit_id,
    )
    assert ok_conf["accepted"] is True
    assert ok_conf["record"]["cwe_id"] == "CWE-89"
    assert ok_conf["record"]["cvss_adjusted"] == 10.0
    assert ok_conf["record"]["test_framework"] == "pytest"
    assert "def test_regression_f_001" in ok_conf["record"]["prove_it_test"]

    # 7. Consolidated 1-step verification (passing literal_excerpt directly to audit_disprove_candidate)
    dis_val = server.audit_disprove_candidate(
        str(repo),
        "app.py",
        20,
        24,
        "rate_limit",
        "External WAF assumption",
        literal_excerpt="def list_users",
    )
    assert dis_val["evidence_verified"] is True
    tok_val = dis_val["verification_token"]
    assert tok_val.startswith("vtok1.")

    ok_val = server.audit_record_finding(
        repo_root=str(repo),
        audit_dir=str(audit_dir),
        finding_id="F-002",
        title="External WAF assumption",
        domain="security",
        category="rate_limit",
        verdict="requiere_validacion",
        severity="P1_alto",
        file_rel="app.py",
        start_line=20,
        end_line=24,
        literal_excerpt="def list_users",
        summary="Depends on upstream Nginx limit_req",
        verification_token=tok_val,
        holds_if="Holds if upstream proxy does not enforce limit_req on /api/admin/*",
        unit_id=unit_id,
    )
    assert ok_val["accepted"] is True
    assert ok_val["record"]["severity"] == "info"
    assert ok_val["record"]["potential_severity"] == "P1_alto"

    ok_ref = server.audit_record_finding(
        repo_root=str(repo),
        audit_dir=str(audit_dir),
        finding_id="F-003",
        title="Auth on list_users",
        domain="security",
        category="auth",
        verdict="rechazado",
        severity="P1_alto",
        file_rel="app.py",
        start_line=20,
        end_line=24,
        literal_excerpt="def list_users",
        summary="Checked auth guard",
        verification_token=tok_val,
        neutralized_by="app.py:22",
        disprove_notes="Enforced by Depends(require_admin)",
        unit_id=unit_id,
    )
    assert ok_ref["accepted"] is True

    # 8. Modifying file on disk invalidates previously minted token (SHA-256 mismatch)
    with (repo / "app.py").open("a", encoding="utf-8") as fh:
        fh.write("\n# trailing edit\n")
    stale_rej = server.audit_record_finding(
        repo_root=str(repo),
        audit_dir=str(audit_dir),
        finding_id="F-STALE",
        title="Stale token after edit",
        domain="security",
        category="sqli",
        verdict="confirmado",
        severity="P1_alto",
        file_rel="app.py",
        start_line=25,
        end_line=31,
        literal_excerpt="db.execute(query)",
        summary="File changed since token minting",
        verification_token=token_sqli,
        reachability="GET /api/admin/export",
        input_control="filter_name",
        impact="DB read",
        remediation="Use bind parameters.",
    )
    assert stale_rej["accepted"] is False
    assert stale_rej["error"] == "ANTI_SKIP_VERIFICATION_TOKEN_REQUIRED"

    # 9. Convergence loop holds advancement while P0 is open, then unlocks once resolved on modified file
    c1 = server.audit_convergence_block(str(repo), unit_id, audit_dir=str(audit_dir), action="start_audit", max_iterations=2)
    assert c1["block"]["can_advance"] is False
    c2 = server.audit_convergence_block(
        str(repo), unit_id, audit_dir=str(audit_dir), action="re_audit", max_iterations=2, resolved_finding_ids=["F-001"]
    )
    assert c2["block"]["can_advance"] is True
    assert c2["block"]["status"] == "cubierto"

    # 10. Version docs check catches @app.on_event and datetime.utcnow
    vdocs = server.audit_check_version_docs(str(repo))
    rule_ids = {h["rule_id"] for h in vdocs["version_deprecation_hits"]}
    assert "FASTAPI-ON-EVENT" in rule_ids
    assert "PY312-UTC-NOW" in rule_ids


def test_ast_false_positive_immunity_and_pillars_2_to_8(tmp_path: Path) -> None:
    repo = _make_sample_repo(tmp_path)
    audit_dir = tmp_path / "audit_out"

    # Cross-platform path confinement rejects traversal
    try:
        resolve_confined_path(repo, "../outside.txt")
        raise AssertionError("Path traversal should have been rejected")
    except ValueError:
        pass

    # Pillar 2: CycloneDX v1.5 SBOM
    sbom = server.audit_generate_sbom(str(repo), str(audit_dir))
    assert sbom["bom_format"] == "CycloneDX 1.5"
    assert sbom["component_count"] >= 2
    sbom_doc = json.loads(Path(sbom["sbom_path"]).read_text(encoding="utf-8"))
    assert sbom_doc["bomFormat"] == "CycloneDX"
    assert sbom_doc["specVersion"] == "1.5"
    assert all("purl" in c for c in sbom_doc["components"])

    # Pillar 3: Clean code, __all__ immunity, AST duplicates, perf & binary bounds
    clean = server.audit_clean_code_and_perf(str(repo))
    assert clean["metrics"]["unreachable_code"] >= 1
    assert clean["metrics"]["unused_imports"] >= 1
    assert not any(u["file"] == "pkg/__init__.py" for u in clean["unused_imports"])
    assert clean["metrics"]["duplicate_function_clusters"] >= 1
    assert clean["metrics"]["sync_blocking_in_async"] >= 1
    assert clean["metrics"]["n_plus_one_candidates"] >= 1
    assert clean["metrics"]["resource_leaks"] >= 1
    assert clean["metrics"]["binary_byte_safety_risks"] >= 1

    # Pillar 4: Polyglot contracts & concurrency
    poly = server.audit_polyglot_and_concurrency(str(repo))
    assert len(poly["orphan_frontend_api_calls"]) >= 1
    assert len(poly["snake_vs_camel_mismatches"]) >= 1
    assert len(poly["money_float_precision_risks"]) >= 1
    assert len(poly["missing_transactional_locks"]) >= 1

    # Pillar 5: AST-backed White-Box Security (NO false positives on safe_desktop.py!)
    sec = server.audit_security_whitebox(str(repo), scan_git_history=True, allow_osv_network=False)
    assert sec["domain_hits_count"] >= 3
    assert not any(h["file"] == "safe_desktop.py" for h in sec["domain_hits"])
    assert any(h["file"] == "app.py" and h["cwe_id"] == "CWE-89" for h in sec["domain_hits"])
    assert len(sec["sibling_auth_outliers"]) >= 1
    assert len(sec["scope_substitution_hits"]) >= 1

    # Pillar 6: Exact WCAG 2.2 AA contrast math + QSS support
    assert wcag_contrast_ratio("#000000", "#ffffff") == 21.0
    assert wcag_contrast_ratio("#767676", "#ffffff") >= 4.5
    assert wcag_contrast_ratio("#777777", "#ffffff") < 4.5
    ui = server.audit_frontend_uiux(str(repo))
    assert ui["qss_files_analyzed"] >= 1
    assert any(f["file"] == "web/theme.qss" for f in ui["wcag_contrast_failures"])
    assert any(f["file"] == "web/styles.css" for f in ui["wcag_contrast_failures"])

    # Pillar 7: Destructive Expand-Contract migrations + Env parity + Infra + SHA-256 manifest
    dep = server.audit_deploy_and_migrations(str(repo))
    assert len(dep["migration_expand_contract_risks"]) >= 2
    assert any(u["var"] == "UNLISTED_SECRET_KEY" for u in dep["env_parity"]["undocumented_in_example"])
    assert len(dep["infra_hardening_issues"]) >= 3

    m_gen = server.audit_inspect_vps_and_manifest(str(repo), str(audit_dir), manifest_action="generate")
    assert m_gen["manifest"]["file_count"] >= 5
    m_ver = server.audit_inspect_vps_and_manifest(str(repo), str(audit_dir), manifest_action="verify")
    assert m_ver["manifest"]["integrity_ok"] is True

    # Pillar 8: Bilingual Deliverables (es + en) & SARIF v2.1.0 schema check
    server.audit_init_and_recon(str(repo), str(audit_dir))
    deliv_es = server.audit_generate_deliverables(str(repo), str(audit_dir), project_name="DemoApp", report_language="es")
    assert "Reporte Forense" in Path(deliv_es["deliverables"]["forensic_report_md"]).read_text(encoding="utf-8")

    deliv_en = server.audit_generate_deliverables(str(repo), str(audit_dir), project_name="DemoApp", report_language="en")
    assert "Forensic Audit Report" in Path(deliv_en["deliverables"]["forensic_report_md"]).read_text(encoding="utf-8")

    sarif = json.loads(Path(deliv_en["deliverables"]["sarif_v210"]).read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"].endswith("sarif-2.1.0.json")
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "fdc-audit"


def test_deep_blast_radius_preflight_and_unbreakable_floor_guard(tmp_path: Path) -> None:
    repo = _make_sample_repo(tmp_path)

    # 1. Deep AST preflight on pkg/helpers.py finds app.py importer, __init__.py re-exporter,
    #    dependent frontend consumers of /api/admin/users, and BOTH English & Spanish test files!
    pre = server.edit_assisted_guardrails(
        str(repo), mode="preflight", target_file="pkg/helpers.py", symbol="compute_discount"
    )
    assert pre["ok"] is True
    assert "app.py" in pre["importers"]
    assert "pkg/__init__.py" in pre["re_exporters"]
    assert "tests/test_helpers.py" in pre["related_tests"]
    assert "pruebas/prueba_descuento.py" in pre["related_tests"]
    assert any(c["called_route"] == "/api/admin/users" for c in pre["dependent_frontend_consumers"])
    assert any(c["file"] == "app.py" and c["enclosing"] == "list_users" for c in pre["symbol_callers"])

    # 2. Unbreakable Floor Guard catches:
    #    a) Untracked new file (??) with # nosec and vacuous assert True
    (repo / "new_untracked.py").write_text(
        "def bad():\n    x = 1  # nosec\n    assert True\n",
        encoding="utf-8",
    )
    #    b) Deleted test file (--diff-filter=D)
    (repo / "tests" / "test_helpers.py").unlink()
    #    c) Weakened CONSTRAINTS.md thresholds (>= 85 -> >= 60 and <= 10 -> <= 25)
    (repo / "CONSTRAINTS.md").write_text(
        "# Quality Constraints\n- test_coverage >= 60%\n- max_complexity <= 25\n- wcag_contrast >= 4.5\n",
        encoding="utf-8",
    )

    fg = server.edit_assisted_guardrails(str(repo), mode="floor_guard")
    assert fg["ok"] is True
    assert fg["floor_guard_passed"] is False
    kinds = {v["kind"] for v in fg["violations"]}
    assert "new_lint_or_type_suppression" in kinds
    assert "vacuous_assertion" in kinds
    assert "deleted_test_file" in kinds
    assert "constraints_threshold_weakened" in kinds
    assert "new_untracked.py" in fg["untracked_files_checked"]


def test_stdio_mcp_protocol_annotations_prompts_resources_and_cli(tmp_path: Path) -> None:
    """Verify stdio JSON-RPC protocol (16 annotated tools, 4 prompts, 5 resources) + dual CLI (`doctor`, `check`)."""
    # 1. MCP stdio JSON-RPC handshake
    proc = subprocess.Popen(
        [sys.executable, "-m", "fdc_audit_mcp.cli", "serve"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    assert proc.stdin and proc.stdout
    try:
        init_req = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "pytest", "version": "1.1"},
            },
        }
        proc.stdin.write(json.dumps(init_req) + "\n")
        proc.stdin.flush()
        init_resp = json.loads(proc.stdout.readline())
        assert init_resp.get("id") == 1
        assert "fdc-audit" in (init_resp["result"].get("instructions") or "").lower()

        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}) + "\n")
        proc.stdin.flush()
        list_resp = json.loads(proc.stdout.readline())
        tools = list_resp["result"]["tools"]
        assert len(tools) == 18
        for t in tools:
            assert t.get("annotations") is not None, f"Missing ToolAnnotations on {t['name']}"
            assert "readOnlyHint" in t["annotations"]
            assert t.get("outputSchema") is not None, f"Missing outputSchema on {t['name']}"

        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 3, "method": "prompts/list", "params": {}}) + "\n")
        proc.stdin.flush()
        prompt_names = {p["name"] for p in json.loads(proc.stdout.readline())["result"]["prompts"]}
        assert {
            "auditoria_completa_convergente",
            "auditoria_rapida_diff",
            "pentesting_caja_blanca",
            "pentesting_red_team",
            "certificar_despliegue_vps",
        }.issubset(prompt_names)

        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 4, "method": "resources/list", "params": {}}) + "\n")
        proc.stdin.flush()
        res_uris = {r["uri"] for r in json.loads(proc.stdout.readline())["result"]["resources"]}
        assert {
            "audit://ledger/summary",
            "audit://findings/open",
            "audit://env/tools-status",
            "fdc-audit://docs/features",
            "fdc-audit://docs/implementations",
        }.issubset(res_uris)

        proc.stdin.write(
            json.dumps({"jsonrpc": "2.0", "id": 5, "method": "resources/read", "params": {"uri": "audit://env/tools-status"}}) + "\n"
        )
        proc.stdin.flush()
        env_read = json.loads(proc.stdout.readline())
        env_payload = json.loads(env_read["result"]["contents"][0]["text"])
        assert env_payload["offline_taxonomies"]["healthy"] is True
    finally:
        proc.terminate()
        proc.wait(timeout=5)

    # 2. Standalone CLI: `fdc-audit doctor --json`
    doc_res = subprocess.run(
        [sys.executable, "-m", "fdc_audit_mcp.cli", "doctor", "--json"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert doc_res.returncode == 0
    doc_json = json.loads(doc_res.stdout)
    assert doc_json["offline_taxonomies"]["cwe_entries"] > 0

    # 3. Standalone CLI: `fdc-audit check <dirty_repo> --fail-on P0,P1 --sarif <out>` -> exit 1 + valid SARIF
    dirty_repo = _make_sample_repo(tmp_path)
    sarif_out = tmp_path / "cli_out.sarif"
    chk_fail = subprocess.run(
        [
            sys.executable,
            "-m",
            "fdc_audit_mcp.cli",
            "check",
            str(dirty_repo),
            "--fail-on",
            "P0,P1",
            "--sarif",
            str(sarif_out),
            "--json",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert chk_fail.returncode == 1
    chk_json = json.loads(chk_fail.stdout)
    assert chk_json["blocking_findings"] >= 1
    assert sarif_out.is_file()
    sarif_data = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif_data["version"] == "2.1.0"
    assert len(sarif_data["runs"][0]["results"]) >= 1

    # 4. Standalone CLI on a clean repo -> exit 0
    clean_repo = tmp_path / "clean_repo"
    clean_repo.mkdir()
    (clean_repo / "main.py").write_text('"""Clean module."""\n\ndef add(a: int, b: int) -> int:\n    return a + b\n', encoding="utf-8")
    chk_ok = subprocess.run(
        [sys.executable, "-m", "fdc_audit_mcp.cli", "check", str(clean_repo), "--fail-on", "P0,P1"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert chk_ok.returncode == 0


def test_dot_directories_secret_redaction_multiline_css_and_self_audit(tmp_path: Path) -> None:
    """Lock edge cases: .github/ dot-paths, line-range neutralized_by, CLI secret redaction, multiline CSS, PHP test names, binary untracked ignore & zero-noise self-audit."""
    # 1. PHP test naming precision (never misclassify contest.php or latest.php)
    assert is_test_file("src/contest.php") is False
    assert is_test_file("src/latest.php") is False
    assert is_test_file("tests/AuthTest.php") is True
    assert is_test_file("src/AuthTest.php") is True
    assert is_test_file("pruebas/prueba_boveda.py") is True

    # 2. Repo with .github/workflows/ci.yml, hardcoded AWS key, multiline CSS contrast failure & untracked binary .png
    repo = tmp_path / "edge_repo"
    repo.mkdir()
    wf_dir = repo / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "ci.yml").write_text(
        "name: CI\non: [push]\npermissions:\n  contents: write\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@main\n",
        encoding="utf-8",
    )
    fake_aws = "AKIA" + "9X7M2K4P8Q1R3T5V"
    (repo / "config.py").write_text(f'AWS_KEY = "{fake_aws}"\n', encoding="utf-8")
    (repo / "style.css").write_text(
        ".card {\n  color: #888888;\n  background-color: #999999;\n}\n",
        encoding="utf-8",
    )
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test")
    _git(repo, "config", "user.email", "test@local")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "init")

    # Untracked binary .png MUST be ignored by floor_guard (no false violations)
    (repo / "icon.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
    fg_bin = server.edit_assisted_guardrails(str(repo), mode="floor_guard")
    assert fg_bin["floor_guard_passed"] is True
    assert "icon.png" not in fg_bin["untracked_files_checked"]

    # .github/workflows/ci.yml MUST be included in ledger AND verifiable/recordable with verification_token
    audit_dir = tmp_path / "edge_audit"
    init_res = server.audit_init_and_recon(str(repo), str(audit_dir))
    all_ledger_files = [f for u in init_res["units"] for f in u["files"]]
    assert ".github/workflows/ci.yml" in all_ledger_files

    dis_gh = server.audit_disprove_candidate(
        str(repo),
        ".github/workflows/ci.yml",
        3,
        5,
        "ci_supply_chain",
        "Over-broad contents: write permission",
        literal_excerpt="contents: write",
    )
    assert dis_gh["evidence_verified"] is True
    assert dis_gh["verification_token"].startswith("vtok1.")

    rec_gh = server.audit_record_finding(
        repo_root=str(repo),
        audit_dir=str(audit_dir),
        finding_id="F-GH",
        title="Broad CI permissions",
        domain="06_ci_cd_supply_chain",
        category="ci_supply_chain",
        verdict="confirmado",
        severity="P2_medio",
        file_rel=".github/workflows/ci.yml",
        start_line=3,
        end_line=5,
        literal_excerpt="contents: write",
        summary="Workflow grants contents: write globally.",
        verification_token=dis_gh["verification_token"],
        reachability="All PRs",
        input_control="CI trigger",
        impact="Token write scope",
        remediation="Set contents: read at workflow level.",
    )
    assert rec_gh["accepted"] is True
    assert rec_gh["record"]["evidence"]["file"] == ".github/workflows/ci.yml"

    # Line-range neutralized_by ("file:start-end") accepted on rechazado
    rec_range = server.audit_record_finding(
        repo_root=str(repo),
        audit_dir=str(audit_dir),
        finding_id="F-RANGE",
        title="Refuted with range citation",
        domain="06_ci_cd_supply_chain",
        category="ci_supply_chain",
        verdict="rechazado",
        severity="P2_medio",
        file_rel=".github/workflows/ci.yml",
        start_line=3,
        end_line=5,
        literal_excerpt="contents: write",
        summary="Refuted test",
        verification_token=dis_gh["verification_token"],
        neutralized_by=".github/workflows/ci.yml:3-4",
    )
    assert rec_range["accepted"] is True

    # CLI check catches BOTH hardcoded secret (P0) AND multiline CSS contrast failure (P2) AND redacts raw secret in SARIF!
    sarif_path = tmp_path / "edge.sarif"
    chk = subprocess.run(
        [
            sys.executable,
            "-m",
            "fdc_audit_mcp.cli",
            "check",
            str(repo),
            "--fail-on",
            "P0,P1",
            "--sarif",
            str(sarif_path),
            "--json",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert chk.returncode == 1
    sarif_raw = sarif_path.read_text(encoding="utf-8")
    assert fake_aws not in sarif_raw, "Raw secret MUST be redacted in SARIF output!"
    assert "[REDACTED]" in sarif_raw
    sarif_obj = json.loads(sarif_raw)
    rule_ids = {r["ruleId"] for r in sarif_obj["runs"][0]["results"]}
    assert "CWE-798" in rule_ids
    assert "wcag_contrast" in rule_ids

    # 3. Self-Audit Zero-Noise Gate on fdc-audit's own repository
    own_repo = Path(__file__).resolve().parent.parent
    self_chk = subprocess.run(
        [sys.executable, "-m", "fdc_audit_mcp.cli", "check", str(own_repo), "--fail-on", "P0,P1,P2,P3", "--json"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert self_chk.returncode == 0, f"Self-audit failed: {self_chk.stdout} {self_chk.stderr}"
    self_json = json.loads(self_chk.stdout)
    assert self_json["passed"] is True
    assert self_json["recorded_findings"] == 0
    assert self_json["version_deprecations"] == 0
    assert "sqlite" not in self_json["frameworks"]
    assert "tkinter" not in self_json["frameworks"]
