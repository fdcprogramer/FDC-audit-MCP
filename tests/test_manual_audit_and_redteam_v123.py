"""Manual Line-by-Line Audit Regression Suite & Red Team Engine Suite for fdc-audit v1.2.3."""

from __future__ import annotations

import asyncio
import http.server
import json
import os
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

import pytest

from fdc_audit_mcp import server
from fdc_audit_mcp.anti_hallucination import _spec_allows_min_version, redact_secrets_in_text
from fdc_audit_mcp.models import (
    compute_adjusted_cvss,
    lookup_attack,
    lookup_cwe,
    normalize_headers_dict,
    normalize_str_tuple,
)
from fdc_audit_mcp.safe_exec import resolve_audit_dir


def test_01_manual_audit_core_models_safe_exec_and_anti_hallucination_fixes(tmp_path: Path) -> None:
    # 1. Leading-zero CWE normalization
    cwe89 = lookup_cwe("CWE-089")
    assert cwe89 is not None and cwe89["id"] == "CWE-89"

    # 2. Offline MITRE ATT&CK taxonomy lookup
    t1190 = lookup_attack("t1190")
    assert t1190 is not None and t1190["id"] == "T1190"
    assert "Exploit Public-Facing Application" in t1190["name"]

    # 3. compute_adjusted_cvss rejects bool instead of scoring True as 1.0
    bad_bool: Any = True
    with pytest.raises(ValueError):
        compute_adjusted_cvss(bad_bool)

    # 4. normalize_str_tuple ignores nested dicts/bools inside JSON arrays
    assert normalize_str_tuple('["src", {"bad": 1}, true, null, "api"]') == ("src", "api")

    # 5. scope=["/"] and scope=["./"] scan repository files instead of returning 0
    repo = tmp_path / "scope_repo"
    repo.mkdir()
    (repo / "mod.py").write_text('"""Module."""\n\nX = 1\n', encoding="utf-8")
    r_slash = server.audit_clean_code_and_perf(repo_root=str(repo), scope=["/"])
    assert r_slash["files_analyzed"] == 1
    r_dotslash = server.audit_clean_code_and_perf(repo_root=str(repo), scope=["./"])
    assert r_dotslash["files_analyzed"] == 1

    # 6. resolve_audit_dir rejects null byte
    with pytest.raises(ValueError):
        resolve_audit_dir(repo, "/tmp/bad\x00dir")

    # 7. _spec_allows_min_version 3-tuple patch comparison: <3.12.5 allows Python 3.12
    assert _spec_allows_min_version(">=3.11,<3.12.5", (3, 12)) is True
    assert _spec_allows_min_version(">=3.10,<3.12", (3, 12)) is False

    # 8. Expanded secret redaction (JWT, sk- API key, Slack token, DB URI password)
    fake_jwt = "eyJ" + "hbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc1234567890def"
    fake_sk = "sk-" + "1234567890abcdefghijklmno"
    fake_slack = "xoxb-" + "12345678901-abcdefghijk"
    fake_db = "postgres://" + "admin:SuperSecretPass99@db.internal:5432/prod"
    redacted = redact_secrets_in_text(f"{fake_jwt} | {fake_sk} | {fake_slack} | {fake_db}")
    for secret in (fake_jwt, fake_sk, fake_slack, "SuperSecretPass99"):
        assert secret not in redacted
    assert "[REDACTED]" in redacted


def test_02_manual_audit_clean_code_polyglot_uiux_and_whitebox_ast_fixes(tmp_path: Path) -> None:
    repo = tmp_path / "fixes_repo"
    (repo / "api").mkdir(parents=True)
    (repo / "web").mkdir(parents=True)

    # Decorated property & trivial wrapper immunity + prose comments with parens
    (repo / "api" / "service.py").write_text(
        '"""Service module."""\n'
        "from fastapi import APIRouter\n"
        "from subprocess import run\n"
        "import ssl\n"
        "import tarfile\n"
        "import tempfile\n"
        "import requests\n\n"
        'router = APIRouter(prefix="/api/orders")\n\n'
        "class Item:\n"
        '    """Item wrapper."""\n'
        "    def __init__(self, raw: int) -> None:\n"
        "        self._raw = raw\n\n"
        "    @property\n"
        "    def value(self) -> int:\n"
        '        """Return raw value."""\n'
        "        return self._get_raw()\n\n"
        "    def _get_raw(self) -> int:\n"
        "        return self._raw\n\n"
        "# Note (1): explain business rule (high priority)\n"
        "# Note (2): check totals (before tax)\n"
        "# Note (3): apply discounts (if active)\n"
        "# Note (4): log receipt (async queue)\n"
        "# Note (5): notify user (email channel)\n"
        '@router.get("/list")\n'
        "def list_orders(cmd: str, url: str, archive: str) -> dict:\n"
        '    """List orders."""\n'
        "    run(cmd, shell=True)\n"
        "    requests.get(url, verify=False)\n"
        "    _ctx = ssl._create_unverified_context()\n"
        "    _tmp = tempfile.mktemp()\n"
        "    with tarfile.open(archive) as tf:\n"
        '        tf.extractall("/tmp/out")\n'
        '    return {"order_id": 1}\n',
        encoding="utf-8",
    )

    # Frontend calling prefixed router route + standard JS built-in localStorage + 3 sibling cards + CSS comment
    (repo / "web" / "orders.tsx").write_text(
        "import React, { useState } from 'react';\n"
        "export function Orders() {\n"
        "  const [items, setItems] = useState([]);\n"
        "  const tok = localStorage.getItem('token');\n"
        "  fetch('/api/orders/list');\n"
        "  return (\n"
        "    <div>\n"
        '      <div class="card">One</div>\n'
        '      <div class="card">Two</div>\n'
        '      <div class="card">Three</div>\n'
        "      <button type=\"button\" onClick={() => setItems([])}>Refresh</button>\n"
        "    </div>\n"
        "  );\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "web" / "styles.css").write_text(
        "/* color: #888888; background-color: #999999; */\n"
        ".ok { color: #000000; background-color: #ffffff; }\n",
        encoding="utf-8",
    )

    # 1. Clean code: @property not flagged as trivial wrapper, prose comments not flagged as commented code
    clean = server.audit_clean_code_and_perf(repo_root=str(repo))
    assert not any(w["name"] == "value" for w in clean["trivial_wrappers"])
    assert len(clean["commented_code_blocks"]) == 0

    # 2. Polyglot: APIRouter(prefix="/api/orders") resolves "/api/orders/list" (no false orphan call)
    poly = server.audit_polyglot_and_concurrency(repo_root=str(repo))
    assert not any(c["called_path"] == "/api/orders/list" for c in poly["orphan_frontend_api_calls"])

    # 3. Whitebox AST: catches `from subprocess import run; run(..., shell=True)`, verify=False, unverified ssl, mktemp, tarfile.extractall
    sec = server.audit_security_whitebox(repo_root=str(repo), scan_git_history=False)
    cwes = {h["cwe_id"] for h in sec["domain_hits"]}
    assert "CWE-78" in cwes
    assert "CWE-295" in cwes
    assert "CWE-377" in cwes
    assert "CWE-22" in cwes

    # 4. UI/UX: 3 sibling <div class="card">...</div> NOT flagged as nested; commented CSS NOT flagged for WCAG
    ui = server.audit_frontend_uiux(repo_root=str(repo))
    assert len(ui["excessive_card_nesting"]) == 0
    assert len(ui["wcag_contrast_failures"]) == 0


def test_03_manual_audit_functional_integrity_fixes_and_cli_real_line_verification(tmp_path: Path) -> None:
    repo = tmp_path / "func_fix_repo"
    repo.mkdir()
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "demo"\nversion = "0.1.0"\n\n[project.scripts]\ndemo-cli = "missing_pkg.main:run"\n',
        encoding="utf-8",
    )
    (repo / "window.py").write_text(
        '"""Qt window."""\n'
        "class MainWin:\n"
        '    """Window."""\n'
        "    def __init__(self, btn) -> None:\n"
        "        self.btn = btn\n"
        "        self.btn.clicked.connect(self.save_bool())\n\n"
        "    def save_bool(self) -> bool:\n"
        '        """Persist and return ok flag."""\n'
        "        ok = True\n"
        "        return ok\n",
        encoding="utf-8",
    )
    (repo / "page.html").write_text(
        "<form><button type='submit'>Submit</button></form>\n"
        "<div><button>Orphan Outside Form</button></div>\n",
        encoding="utf-8",
    )

    fi = server.audit_functional_integrity(repo_root=str(repo), compare_git_head=False)
    assert fi["functional_health_passed"] is False

    # 1. save_bool() returning `ok: bool` is NOT a callable factory -> caught as immediate call in connect!
    assert any(h["kind"] == "accidental_call_in_signal_connect" for h in fi["broken_event_handlers"])

    # 2. <button> outside <form>...</form> is caught even when another <form> exists in the same file
    assert any(h["kind"] == "unwired_web_button" for h in fi["unwired_ui_controls"])

    # 3. broken_pyproject_entrypoint has exact real line number (>1) so CLI check records it instead of dropping!
    ep_hits = [h for h in fi["broken_entrypoints_and_imports"] if h["kind"] == "broken_pyproject_entrypoint"]
    assert len(ep_hits) == 1
    assert ep_hits[0]["line"] == 6

    chk = subprocess.run(
        [sys.executable, "-m", "fdc_audit_mcp.cli", "check", str(repo), "--fail-on", "P0,P1", "--no-floor-guard", "--json"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert chk.returncode == 1
    data = json.loads(chk.stdout)
    assert data["blocking_findings"] >= 2


def test_04_redteam_static_vectors_attack_chains_and_record_finding_with_attack_id(tmp_path: Path) -> None:
    repo = tmp_path / "rt_static_repo"
    (repo / "backend").mkdir(parents=True)
    (repo / "frontend").mkdir(parents=True)

    (repo / "backend" / "api.py").write_text(
        '"""Vulnerable API."""\n'
        "from fastapi import FastAPI, Request\n"
        "import jwt\n"
        "from jinja2 import Template\n\n"
        "app = FastAPI()\n"
        'app.add_middleware(None, allow_origins=["*"], allow_credentials=True)\n\n'
        '@app.post("/api/admin/promote")\n'
        "def promote_user(payload, request: Request):\n"
        '    """Promote without server-side auth."""\n'
        "    ip = request.headers.get('X-Forwarded-For')\n"
        "    token_data = jwt.decode(ip, 'pub', algorithms=['RS256', 'HS256'])\n"
        "    if payload.redirect_uri.startswith('https://trusted.example'):\n"
        "        pass\n"
        "    user.update(**payload.model_dump())\n"
        "    html = Template(f'Hello {payload.name}').render()\n"
        "    return {'ok': True, 'data': token_data, 'html': html}\n",
        encoding="utf-8",
    )
    (repo / "frontend" / "AdminPanel.tsx").write_text(
        "export function AdminPanel({ user }: any) {\n"
        "  if (!user.role) return null;\n"
        "  const promote = () => fetch('/api/admin/promote', { method: 'POST' });\n"
        "  return <button type='button' onClick={promote}>Promote</button>;\n"
        "}\n",
        encoding="utf-8",
    )

    audit_dir = tmp_path / "rt_audit"
    rt = server.audit_security_redteam(repo_root=str(repo), audit_dir=str(audit_dir), exposure="internet")
    assert rt["mode"] == "greybox_static"
    assert rt["adversarial_vectors_count"] >= 5

    kinds = {v["kind"] for v in rt["adversarial_vectors"]}
    assert "mass_assignment_over_posting" in kinds
    assert "jwt_algorithm_confusion_or_none" in kinds
    assert "oauth_redirect_uri_prefix_bypass" in kinds
    assert "rate_limit_ip_header_spoofing" in kinds
    assert "cors_credentialed_wildcard_or_reflection" in kinds
    assert "server_side_template_injection" in kinds

    # Client-side auth gate bypass detected
    assert len(rt["client_side_auth_gate_bypasses"]) >= 1
    assert rt["client_side_auth_gate_bypasses"][0]["cwe_id"] == "CWE-602"

    # Kill chains and safe harnesses generated
    chain_ids = {c["chain_id"] for c in rt["attack_chains"]}
    assert "RT-CHAIN-CLIENT-GATE-BYPASS" in chain_ids
    assert "RT-CHAIN-MASS-ASSIGNMENT-PRIVESC" in chain_ids
    assert "RT-CHAIN-JWT-FORGERY" in chain_ids
    assert len(rt["reproduction_harnesses"]) >= 3

    # Record a finding with MITRE ATT&CK ID and verify it appears in Forensic Report
    dis = server.audit_disprove_candidate(
        repo_root=str(repo),
        file_rel="backend/api.py",
        start_line=13,
        end_line=14,
        category="jwt_algorithm_confusion_or_none",
        claim_summary="JWT accepts RS256 and HS256",
        literal_excerpt="algorithms=['RS256', 'HS256']",
    )
    rec = server.audit_record_finding(
        repo_root=str(repo),
        audit_dir=str(audit_dir),
        finding_id="RT-001",
        title="JWT RS256/HS256 algorithm confusion",
        domain="security_redteam",
        category="jwt_algorithm_confusion_or_none",
        verdict="confirmado",
        severity="P0_critico",
        file_rel="backend/api.py",
        start_line=13,
        end_line=14,
        literal_excerpt="algorithms=['RS256', 'HS256']",
        summary="JWT decode accepts both asymmetric RS256 and symmetric HS256.",
        verification_token=dis["verification_token"],
        reachability="POST /api/admin/promote",
        input_control="Bearer token",
        impact="Token forgery / privilege escalation",
        remediation="Pin algorithms=['RS256'] strictly.",
        cwe_id="CWE-347",
        wstg_id="WSTG-ATHN-10",
        attack_id="T1550.001",
    )
    assert rec["accepted"] is True
    assert rec["record"]["attack_id"] == "T1550.001"
    assert rec["record"]["attack_name"]

    deliv = server.audit_generate_deliverables(repo_root=str(repo), audit_dir=str(audit_dir), report_language="es")
    report_md = Path(deliv["deliverables"]["forensic_report_md"]).read_text(encoding="utf-8")
    assert "T1550.001" in report_md
    assert "pillar_9_security_redteam" in deliv["summary"]["executed_pillars"]


def test_05_redteam_scope_gate_and_live_http_probing_against_local_ephemeral_server(tmp_path: Path) -> None:
    repo = tmp_path / "rt_live_repo"
    repo.mkdir()
    (repo / "app.py").write_text('"""App."""\n\nX = 1\n', encoding="utf-8")
    audit_dir = tmp_path / "rt_live_audit"

    # 1. Scope Gate MUST block non-loopback host not listed in authorized_hosts
    blocked = server.audit_security_redteam(
        repo_root=str(repo),
        audit_dir=str(audit_dir),
        target_base_url="https://example.invalid",
        authorized_hosts=(),
    )
    assert blocked["scope_gate"]["allowed"] is False
    assert blocked["scope_gate"]["reason"] == "OUT_OF_AUTHORIZED_SCOPE"
    assert blocked["live_http_probes"]["executed"] is False

    # 2. Scope Gate MUST block cloud metadata even when allow_private_target=True and host is listed
    meta_blocked = server.audit_security_redteam(
        repo_root=str(repo),
        audit_dir=str(audit_dir),
        target_base_url="http://169.254.169.254",
        authorized_hosts=["169.254.169.254"],
        allow_private_target=True,
    )
    assert meta_blocked["scope_gate"]["allowed"] is False
    assert meta_blocked["live_http_probes"]["executed"] is False

    # 3. Local ephemeral HTTP test server on 127.0.0.1 simulating CORS reflection, /.env exposure,
    #    SPA HTML 200 fallback on /.git/HEAD, GraphQL introspection, and BOLA on /api/admin/secret
    class _Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_args: Any) -> None:
            return

        def _drain_request_body(self) -> None:
            try:
                content_len = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                content_len = 0
            if content_len > 0:
                _ = self.rfile.read(content_len)

        def _cors(self) -> None:
            origin = self.headers.get("Origin")
            if origin:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Credentials", "true")

        def _send_bytes(self, code: int, content_type: str, body: bytes, *, cors: bool = False) -> None:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            if cors:
                self._cors()
            self.end_headers()
            if body:
                self.wfile.write(body)
            self.wfile.flush()

        def do_GET(self) -> None:
            self._drain_request_body()
            if self.path == "/.env":
                body = b"DATABASE_URL=postgres://user:pass@localhost/db\nSECRET_KEY=demo123\n"
                self._send_bytes(200, "text/plain", body, cors=True)
                return
            if self.path == "/.git/HEAD":
                # SPA HTML 200 fallback -> must NOT be reported as exposed .git/HEAD!
                body = b"<!doctype html><html><body>SPA Index</body></html>"
                self._send_bytes(200, "text/html", body, cors=True)
                return
            if self.path == "/api/admin/secret":
                # BOLA: returns identical privileged data for both low-priv and high-priv tokens
                body = json.dumps({"admin_secret_records": [1, 2, 3], "tenant": "all"}).encode()
                self._send_bytes(200, "application/json", body)
                return
            self._send_bytes(404, "text/plain", b"", cors=True)

        def do_POST(self) -> None:
            self._drain_request_body()
            if self.path == "/graphql":
                body = json.dumps({"data": {"__schema": {"types": [{"name": "Query"}]}}}).encode()
                self._send_bytes(200, "application/json", body)
                return
            self._send_bytes(404, "text/plain", b"")

        def do_TRACE(self) -> None:
            self._drain_request_body()
            self._send_bytes(405, "text/plain", b"")

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        live = server.audit_security_redteam(
            repo_root=str(repo),
            audit_dir=str(audit_dir),
            target_base_url=f"http://127.0.0.1:{port}",
            allow_private_target=True,
            probe_paths=["/api/admin/secret"],
            low_privilege_headers={"Authorization": "Bearer low-priv-demo"},
            high_privilege_headers={"Authorization": "Bearer high-priv-demo"},
            max_requests=20,
        )
    finally:
        httpd.shutdown()
        httpd.server_close()

    assert live["mode"] == "redteam_live_authorized"
    assert live["scope_gate"]["allowed"] is True
    probes = live["live_http_probes"]
    assert probes["executed"] is True
    assert probes["receipts_count"] >= 5

    # /.env confirmed exposed, /.git/HEAD SPA HTML fallback NOT falsely confirmed
    exposed_paths = {e["path"] for e in probes["confirmed_exposures"]}
    assert "/.env" in exposed_paths
    assert "/.git/HEAD" not in exposed_paths

    # CORS reflection, GraphQL introspection, and two-identity BOLA confirmed
    assert any(c["kind"] == "cors_origin_reflection_or_cred_wildcard" for c in probes["cors_findings"])
    assert any(g["kind"] == "graphql_introspection_enabled" for g in probes["graphql_findings"])
    assert any(a["kind"] == "potential_bola_or_bfla_identical_privileged_response" for a in probes["auth_differential_findings"])

    # Traffic receipts file written with SHA-256 hashes
    ev_path = Path(live["traffic_evidence_file"])
    assert ev_path.is_file()
    ev_data = json.loads(ev_path.read_text(encoding="utf-8"))
    assert len(ev_data["receipts"]) >= 5
    assert all(len(r["response_sha256"]) == 64 for r in ev_data["receipts"])

    # Doctor reports offline ATT&CK taxonomy > 700 techniques
    doc = subprocess.run(
        [sys.executable, "-m", "fdc_audit_mcp.cli", "doctor", "--json"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert doc.returncode == 0
    doc_json = json.loads(doc.stdout)
    assert doc_json["offline_taxonomies"]["attack_entries"] > 700
    assert doc_json["offline_taxonomies"]["healthy"] is True

    # 4. Fail-closed traffic_evidence_ids verification in audit_record_finding + SARIF/Report binding
    dis_app = server.audit_disprove_candidate(
        repo_root=str(repo),
        file_rel="app.py",
        start_line=1,
        end_line=3,
        category="bola",
        claim_summary="Live BOLA confirmed with traffic receipts",
        literal_excerpt="X = 1",
    )
    # Fabricated receipt ID MUST be rejected fail-closed
    bad_tr = server.audit_record_finding(
        repo_root=str(repo),
        audit_dir=str(audit_dir),
        finding_id="RT-FAKE-TR",
        title="Fabricated traffic receipt",
        domain="security_redteam",
        category="bola",
        verdict="confirmado",
        severity="P1_alto",
        file_rel="app.py",
        start_line=1,
        end_line=3,
        literal_excerpt="X = 1",
        summary="Attempt to cite nonexistent traffic ID.",
        verification_token=dis_app["verification_token"],
        reachability="GET /api/admin/secret",
        input_control="Bearer token",
        impact="Unauthorized data read",
        remediation="Enforce server-side role check.",
        traffic_evidence_ids=["RT-EV-999"],
    )
    assert bad_tr["accepted"] is False
    assert bad_tr["error"] == "UNVERIFIED_TRAFFIC_EVIDENCE_ID"

    # Real captured receipt ID MUST be accepted and exported to SARIF + Forensic Report
    real_tid = ev_data["receipts"][0]["evidence_id"]
    ok_tr = server.audit_record_finding(
        repo_root=str(repo),
        audit_dir=str(audit_dir),
        finding_id="RT-REAL-TR",
        title="Verified live exposure with SHA-256 receipt",
        domain="security_redteam",
        category="bola",
        verdict="confirmado",
        severity="P1_alto",
        file_rel="app.py",
        start_line=1,
        end_line=3,
        literal_excerpt="X = 1",
        summary="Confirmed live exposure bound to captured receipt.",
        verification_token=dis_app["verification_token"],
        reachability="GET /api/admin/secret",
        input_control="Bearer token",
        impact="Unauthorized data read",
        remediation="Enforce server-side role check.",
        attack_id="T1078",
        wstg_id="WSTG-ATHZ-02",
        traffic_evidence_ids=[real_tid],
    )
    assert ok_tr["accepted"] is True
    assert ok_tr["record"]["traffic_receipts"][0]["evidence_id"] == real_tid

    deliv = server.audit_generate_deliverables(repo_root=str(repo), audit_dir=str(audit_dir), report_language="es")
    sarif_obj = json.loads(Path(deliv["deliverables"]["sarif_v210"]).read_text(encoding="utf-8"))
    props = sarif_obj["runs"][0]["results"][0]["properties"]
    assert props["attack_id"] == "T1078"
    assert props["wstg_id"] == "WSTG-ATHZ-02"
    assert real_tid in props["traffic_evidence_ids"]
    rep_md = Path(deliv["deliverables"]["forensic_report_md"]).read_text(encoding="utf-8")
    assert real_tid in rep_md


def test_06_scope_gate_loopback_malformed_url_symlinks_crlf_and_expanded_redteam_vectors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "hardening_repo"
    repo.mkdir()
    (repo / "api.py").write_text(
        '"""Docstring mentioning graphiql=True and jwt.get_unverified_claims() must NOT trigger false positives."""\n'
        "# Comment mentioning collection.find(req.body) must NOT trigger\n"
        "import jwt\n"
        "from fastapi import FastAPI, WebSocket\n\n"
        "app = FastAPI()\n"
        "def check_tok(tok: str):\n"
        "    return jwt.decode(tok, options={'verify_signature': False})\n\n"
        "def mongo_lookup(db, request):\n"
        "    return db.users.find_one(request.json)\n\n"
        "gql_cfg = dict(graphiql=True)\n\n"
        '@app.websocket("/ws/live")\n'
        "async def ws_live(websocket: WebSocket):\n"
        "    await websocket.accept()\n"
        "    return await websocket.receive_text()\n",
        encoding="utf-8",
    )

    # 1. CRLF injection rejected in normalize_headers_dict
    with pytest.raises(ValueError):
        normalize_headers_dict({"X-Test": "ok\r\nEvil: injected"})
    assert normalize_headers_dict('{"Authorization": "Bearer abc"}') == {"Authorization": "Bearer abc"}

    # 2. Loopback blocked when allow_private_target=False + malformed URL returns INVALID_TARGET_URL cleanly
    audit_dir = tmp_path / "hardening_audit"
    lb_blocked = server.audit_security_redteam(
        repo_root=str(repo),
        audit_dir=str(audit_dir),
        target_base_url="http://127.0.0.1:9999",
        allow_private_target=False,
    )
    assert lb_blocked["scope_gate"]["allowed"] is False
    assert lb_blocked["scope_gate"]["reason"] == "LOOPBACK_REQUIRES_ALLOW_PRIVATE_TARGET"

    bad_url = server.audit_security_redteam(
        repo_root=str(repo),
        audit_dir=str(audit_dir),
        target_base_url="http://[::1",
        allow_private_target=True,
    )
    assert bad_url["scope_gate"]["allowed"] is False
    assert bad_url["scope_gate"]["reason"] == "INVALID_TARGET_URL"

    # 3. Relative symlink .fdc-audit inside repo_root rejected even when cwd is another directory
    if os.name != "nt":
        outside_dir = tmp_path / "outside_target"
        outside_dir.mkdir()
        (repo / ".fdc-audit").symlink_to(outside_dir)
        other_cwd = tmp_path / "unrelated_cwd"
        other_cwd.mkdir()
        monkeypatch.chdir(other_cwd)
        with pytest.raises(ValueError, match="symlink"):
            resolve_audit_dir(repo, ".fdc-audit")
        (repo / ".fdc-audit").unlink()

    # 4. Expanded Red Team vectors detected while docstring/comment lines are ignored
    rt = server.audit_security_redteam(repo_root=str(repo), audit_dir=str(audit_dir))
    kinds = {v["kind"] for v in rt["adversarial_vectors"]}
    assert "jwt_algorithm_confusion_or_none" in kinds
    assert "nosql_operator_injection" in kinds
    assert "graphql_introspection_or_ide_enabled" in kinds
    assert "websocket_missing_origin_or_auth" in kinds
    # Lines 1 and 2 (docstring & comment) must NEVER appear in adversarial_vectors
    assert not any(v["line"] in (1, 2) for v in rt["adversarial_vectors"])


def test_07_full_9_pillar_coverage_and_mcp_wire_prompts_resources_and_call_tool(tmp_path: Path) -> None:
    repo = tmp_path / "full_9p_repo"
    repo.mkdir()
    (repo / "main.py").write_text('"""Clean app."""\n\ndef add(a: int, b: int) -> int:\n    """Add two integers."""\n    return a + b\n', encoding="utf-8")
    audit_dir = repo / ".fdc-audit"

    # Run all 9 pillars via MCP call_tool to verify structuredContent & outputSchema conformance
    for tool_name, args in (
        ("audit_init_and_recon", {"repo_root": str(repo), "audit_dir": str(audit_dir)}),
        ("audit_generate_sbom", {"repo_root": str(repo), "audit_dir": str(audit_dir)}),
        ("audit_check_version_docs", {"repo_root": str(repo), "audit_dir": str(audit_dir)}),
        ("audit_clean_code_and_perf", {"repo_root": str(repo), "audit_dir": str(audit_dir)}),
        ("audit_polyglot_and_concurrency", {"repo_root": str(repo), "audit_dir": str(audit_dir)}),
        ("audit_security_whitebox", {"repo_root": str(repo), "audit_dir": str(audit_dir), "scan_git_history": False}),
        ("audit_security_redteam", {"repo_root": str(repo), "audit_dir": str(audit_dir)}),
        ("audit_frontend_uiux", {"repo_root": str(repo), "audit_dir": str(audit_dir)}),
        ("audit_deploy_and_migrations", {"repo_root": str(repo), "audit_dir": str(audit_dir)}),
        ("audit_functional_integrity", {"repo_root": str(repo), "audit_dir": str(audit_dir), "compare_git_head": False}),
    ):
        res = asyncio.run(server.mcp.call_tool(tool_name, args))
        assert res.is_error is False, f"Tool {tool_name} failed via MCP call_tool"
        assert res.structured_content is not None

    # Mark single ledger unit covered so 0 untested pillars & 0 pending units
    init_ledger = json.loads((audit_dir / "coverage-ledger.json").read_text(encoding="utf-8"))
    uid = init_ledger["units"][0]["unit_id"]
    server.audit_convergence_block(str(repo), uid, audit_dir=str(audit_dir), action="set_unit_status", unit_status="covered")

    deliv = server.audit_generate_deliverables(repo_root=str(repo), audit_dir=str(audit_dir), report_language="es")
    assert deliv["summary"]["untested_pillars"] == []
    rep_es = Path(deliv["deliverables"]["forensic_report_md"]).read_text(encoding="utf-8")
    assert "Los 9 pilares de inspección" in rep_es

    # Verify all 5 prompts and all 5 resources render cleanly via MCP SDK
    prompts = asyncio.run(server.mcp.list_prompts())
    assert len(prompts) == 5
    for p in prompts:
        req_args = {a.name: str(repo) for a in (p.arguments or []) if a.required}
        pr = asyncio.run(server.mcp.get_prompt(p.name, req_args))
        assert len(pr.messages) >= 1

    resources = asyncio.run(server.mcp.list_resources())
    assert len(resources) == 5
    for r in resources:
        rr = asyncio.run(server.mcp.read_resource(str(r.uri)))
        assert rr

