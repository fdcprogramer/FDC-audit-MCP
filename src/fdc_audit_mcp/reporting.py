"""Pillar 8: Session Traceability Journal, JSON + SARIF v2.1.0, Bilingual Forensic Audit Report & Adaptive PRR Runbook."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from . import __version__
from .anti_hallucination import load_findings, redact_secrets_in_text
from .deploy_vps import audit_deploy_and_migrations
from .ledger import CANONICAL_PILLARS, load_executed_pillars
from .models import ReportLanguage, Severity, Verdict, logger, utc_now_iso
from .recon_sbom import scan_architecture_and_entrypoints
from .safe_exec import SAFE_GIT_PREFIX, clean_rel_posix, run_cmd_safe
from .security_whitebox import manage_primitives_and_chains

_SEVERITY_RANK = {
    Severity.P0_CRITICO.value: 0,
    Severity.P1_ALTO.value: 1,
    Severity.P2_MEDIO.value: 2,
    Severity.P3_BAJO.value: 3,
    Severity.INFO.value: 4,
}


def _git_head(repo_root: Path) -> str:
    res, _ = run_cmd_safe([*SAFE_GIT_PREFIX, "rev-parse", "--verify", "HEAD"], cwd=repo_root, timeout=10)
    return res["stdout"].strip() if res["ok"] else "no-git"


def build_sarif_v210(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Build a schema-valid SARIF v2.1.0 payload from recorded findings."""
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in findings:
        if f.get("verdict") == Verdict.RECHAZADO.value:
            continue
        rule_id = f.get("cwe_id") or f.get("category") or f.get("id", "unknown")
        if rule_id not in rules_map:
            rules_map[rule_id] = {
                "id": rule_id,
                "name": f.get("cwe_name") or f.get("category") or rule_id,
                "shortDescription": {"text": f.get("title", rule_id)},
            }
        ev = f.get("evidence") or {}
        snippet_text = redact_secrets_in_text(str(ev.get("literal_excerpt") or ""))[:300]
        norm_snippet = " ".join(snippet_text.split())
        uri = clean_rel_posix(str(ev.get("file") or "unknown")) or "unknown"
        s_line = max(1, int(ev.get("start_line") or 1))
        e_line = max(s_line, int(ev.get("end_line") or s_line))
        fingerprint = hashlib.sha256(f"{rule_id}|{uri}|{norm_snippet}".encode()).hexdigest()[:32]
        results.append(
            {
                "ruleId": rule_id,
                "level": {
                    Severity.P0_CRITICO.value: "error",
                    Severity.P1_ALTO.value: "error",
                    Severity.P2_MEDIO.value: "warning",
                    Severity.P3_BAJO.value: "note",
                    Severity.INFO.value: "note",
                }.get(f.get("severity", "info"), "warning"),
                "message": {
                    "text": f"[{f.get('verdict')}] {f.get('title')}: {f.get('summary')}"
                    + (f" ({f['holds_if']})" if f.get("holds_if") else "")
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": uri,
                                "uriBaseId": "%SRCROOT%",
                            },
                            "region": {
                                "startLine": s_line,
                                "endLine": e_line,
                                "snippet": {"text": snippet_text},
                            },
                        }
                    }
                ],
                "partialFingerprints": {
                    "fdcAuditFindingHash/v1": fingerprint,
                },
                "properties": {
                    "finding_id": f.get("id"),
                    "domain": f.get("domain"),
                    "verdict": f.get("verdict"),
                    "severity": f.get("severity"),
                    "potential_severity": f.get("potential_severity") or "",
                    "cvss_adjusted": f.get("cvss_adjusted"),
                    "wstg_id": f.get("wstg_id") or "",
                    "attack_id": f.get("attack_id") or "",
                    "attack_name": f.get("attack_name") or "",
                    "traffic_evidence_ids": [
                        r.get("evidence_id")
                        for r in (f.get("traffic_receipts") or [])
                        if isinstance(r, dict) and r.get("evidence_id")
                    ],
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "fdc-audit",
                        "version": __version__,
                        "semanticVersion": __version__,
                        "informationUri": "https://modelcontextprotocol.io",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def _is_desktop_target(recon: dict[str, Any]) -> bool:
    fws = set(recon.get("frameworks") or [])
    desktop_fws = {"pyside6", "pyqt6", "tkinter", "electron", "tauri", "flutter"}
    web_fws = {"fastapi", "django", "flask", "express", "fastify", "nestjs", "next"}
    return bool(fws & desktop_fws) and not bool(fws & web_fws)


def generate_all_deliverables(
    repo_root: Path,
    audit_dir: Path,
    project_name: str = "",
    cleanliness_metrics: dict[str, Any] | None = None,
    report_language: ReportLanguage = "es",
) -> dict[str, Any]:
    """Generate Pillar 8 deliverables: session journal, findings.json, SARIF v2.1.0, Forensic Report & Adaptive PRR Runbook."""
    root = repo_root.resolve()
    audit_dir.mkdir(parents=True, exist_ok=True)
    proj = project_name or root.name
    now = utc_now_iso()
    commit = _git_head(root)
    is_en = report_language == "en"

    findings = load_findings(audit_dir)
    ledger: dict[str, Any] = {}
    lpath = audit_dir / "coverage-ledger.json"
    if lpath.is_file():
        try:
            ledger = json.loads(lpath.read_text(encoding="utf-8"))
        except Exception as exc:
            logger.debug("Failed to read coverage-ledger.json: %s", exc)
            ledger = {}

    prim_data = manage_primitives_and_chains(audit_dir, action="analyze")
    recon = scan_architecture_and_entrypoints(root)
    deploy_info = audit_deploy_and_migrations(root)
    is_desktop = _is_desktop_target(recon)
    pillar_receipts = load_executed_pillars(audit_dir)
    by_pillar = pillar_receipts.get("by_pillar") or {}
    by_tool = pillar_receipts.get("by_tool") or {}
    missing_pillars = [p for p in CANONICAL_PILLARS if p["id"] not in by_pillar]

    confirmed = [f for f in findings if f.get("verdict") == Verdict.CONFIRMADO.value]
    needs_val = [f for f in findings if f.get("verdict") == Verdict.REQUIERE_VALIDACION.value]
    refuted = [f for f in findings if f.get("verdict") == Verdict.RECHAZADO.value]
    fixed = [f for f in findings if f.get("status") == "fixed"]

    # 1. Session Journal (append-only JSONL + Markdown)
    history_jsonl = audit_dir / "audit-history.jsonl"
    prev_entry = None
    if history_jsonl.is_file():
        prev_lines = [ln for ln in history_jsonl.read_text(encoding="utf-8").splitlines() if ln.strip()]
        if prev_lines:
            try:
                prev_entry = json.loads(prev_lines[-1])
            except Exception as exc:
                logger.debug("Failed to parse previous session journal entry: %s", exc)
                prev_entry = None

    prev_confirmed = int(prev_entry.get("confirmed_count", 0)) if isinstance(prev_entry, dict) else 0
    session_entry = {
        "timestamp": now,
        "project": proj,
        "git_commit": commit,
        "report_language": report_language,
        "units_total": ledger.get("total_units", 0),
        "units_status": ledger.get("status_counts", {}),
        "confirmed_count": len(confirmed),
        "requires_validation_count": len(needs_val),
        "refuted_count": len(refuted),
        "fixed_count": len(fixed),
        "delta_confirmed_vs_prev": len(confirmed) - prev_confirmed if isinstance(prev_entry, dict) else 0,
        "executed_pillars": sorted(by_pillar.keys()),
        "executed_tools": sorted(by_tool.keys()),
        "untested_pillars": [p["id"] for p in missing_pillars],
    }
    with history_jsonl.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(session_entry, ensure_ascii=False) + "\n")

    journal_md = audit_dir / "BITACORA_SESIONES.md"
    if not journal_md.is_file():
        header = f"# Auditable Session Journal — {proj}\n\n" if is_en else f"# Bitácora Auditable de Sesiones — {proj}\n\n"
        journal_md.write_text(header, encoding="utf-8")
    with journal_md.open("a", encoding="utf-8") as jm:
        if is_en:
            jm.write(
                f"## Session {now}\n"
                f"- **Evaluated Commit:** `{commit}`\n"
                f"- **Ledger Coverage:** {ledger.get('total_units', 0)} units — `{ledger.get('status_counts', {})}`\n"
                f"- **Findings:** Confirmed `{len(confirmed)}` (Δ `{session_entry['delta_confirmed_vs_prev']:+d}`) · "
                f"Requires validation `{len(needs_val)}` · Refuted `{len(refuted)}` · Fixed `{len(fixed)}`\n\n"
            )
        else:
            jm.write(
                f"## Sesión {now}\n"
                f"- **Commit evaluado:** `{commit}`\n"
                f"- **Cobertura (Ledger):** {ledger.get('total_units', 0)} unidades — `{ledger.get('status_counts', {})}`\n"
                f"- **Hallazgos:** Confirmados `{len(confirmed)}` (Δ `{session_entry['delta_confirmed_vs_prev']:+d}`) · "
                f"Requieren validación `{len(needs_val)}` · Rechazados `{len(refuted)}` · Corregidos `{len(fixed)}`\n\n"
            )

    # 2. SARIF v2.1.0
    sarif_path = audit_dir / "audit.sarif"
    sarif_obj = build_sarif_v210(findings)
    sarif_path.write_text(json.dumps(sarif_obj, indent=2, ensure_ascii=False), encoding="utf-8")

    # 3. Forensic Audit Report (Markdown — es or en)
    untested_units = [
        u for u in ledger.get("units", []) if u.get("status") in {"planificado", "diferido", "bloqueado"}
    ]
    if is_en:
        report_lines = [
            f"# Forensic Audit Report — {proj}",
            "",
            f"- **Date (UTC):** {now}",
            f"- **Evaluated Commit:** `{commit}`",
            f"- **Detected Stack:** Languages `{recon['languages']}` · Frameworks `{recon['frameworks']}`",
            f"- **Summary:** Confirmed **{len(confirmed)}** · Requires validation **{len(needs_val)}** · Refuted **{len(refuted)}** · Fixed **{len(fixed)}**",
            "",
            "## 1. Confirmed Findings (Disk-Verified Evidence)",
            "",
        ]
    else:
        report_lines = [
            f"# Reporte Forense de Auditoría — {proj}",
            "",
            f"- **Fecha (UTC):** {now}",
            f"- **Commit evaluado:** `{commit}`",
            f"- **Stack detectado:** Lenguajes `{recon['languages']}` · Frameworks `{recon['frameworks']}`",
            f"- **Resumen:** Confirmados **{len(confirmed)}** · Requieren validación **{len(needs_val)}** · Rechazados **{len(refuted)}** · Corregidos **{len(fixed)}**",
            "",
            "## 1. Hallazgos Confirmados (Evidencia Verificada en Disco)",
            "",
        ]

    if not confirmed:
        report_lines.append("_No confirmed findings recorded in this pass._\n" if is_en else "_No se registraron hallazgos confirmados en esta pasada._\n")
    else:
        for f in sorted(confirmed, key=lambda x: _SEVERITY_RANK.get(x.get("severity", "info"), 99)):
            ev = f.get("evidence") or {}
            if is_en:
                report_lines.extend(
                    [
                        f"### [{f.get('severity', 'info')}] {f.get('id', 'unknown')} — {f.get('title', '')}",
                        f"- **Domain / Category:** `{f.get('domain', '')}` / `{f.get('category', '')}` · **Status:** `{f.get('status', 'open')}`",
                        f"- **Verified Location:** `{ev.get('file', 'unknown')}:{ev.get('start_line', 1)}-{ev.get('end_line', 1)}` (SHA-256 `{str(ev.get('file_sha256') or '')[:12]}`)",
                        f"- **CWE / Adjusted CVSS v3.1:** `{f.get('cwe_id') or 'N/A'}` ({f.get('cwe_name') or '-'}) · Base `{f.get('cvss_base')}` → Adjusted `{f.get('cvss_adjusted')}`",
                        *(
                            [f"- **MITRE ATT&CK:** `{f.get('attack_id')}` ({f.get('attack_name') or '-'})"]
                            if f.get("attack_id")
                            else []
                        ),
                        *(
                            [
                                "- **Bound HTTP Traffic Receipts (SHA-256):** "
                                + ", ".join(
                                    f"`{r.get('evidence_id')}` ({r.get('method')} {r.get('path')} → {r.get('status_code')}, sha256 `{str(r.get('response_sha256') or '')[:12]}`)"
                                    for r in (f.get("traffic_receipts") or [])
                                    if isinstance(r, dict)
                                )
                            ]
                            if f.get("traffic_receipts")
                            else []
                        ),
                        f"- **Reachability:** {f.get('reachability')}",
                        f"- **Input Control:** {f.get('input_control')}",
                        f"- **Impact:** {f.get('impact')}",
                        "- **Literal Excerpt:**",
                        "```",
                        redact_secrets_in_text((ev.get("literal_excerpt") or "").strip()),
                        "```",
                        f"- **Minimal Effective Remediation:** {f.get('remediation') or 'Pending details'}",
                    ]
                )
            else:
                report_lines.extend(
                    [
                        f"### [{f.get('severity', 'info')}] {f.get('id', 'unknown')} — {f.get('title', '')}",
                        f"- **Dominio / Categoría:** `{f.get('domain', '')}` / `{f.get('category', '')}` · **Estado:** `{f.get('status', 'open')}`",
                        f"- **Ubicación verificada:** `{ev.get('file', 'unknown')}:{ev.get('start_line', 1)}-{ev.get('end_line', 1)}` (SHA-256 `{str(ev.get('file_sha256') or '')[:12]}`)",
                        f"- **CWE / CVSS v3.1 ajustado:** `{f.get('cwe_id') or 'N/A'}` ({f.get('cwe_name') or '-'}) · Base `{f.get('cvss_base')}` → Ajustado `{f.get('cvss_adjusted')}`",
                        *(
                            [f"- **MITRE ATT&CK:** `{f.get('attack_id')}` ({f.get('attack_name') or '-'})"]
                            if f.get("attack_id")
                            else []
                        ),
                        *(
                            [
                                "- **Recibos HTTP Vinculados (SHA-256):** "
                                + ", ".join(
                                    f"`{r.get('evidence_id')}` ({r.get('method')} {r.get('path')} → {r.get('status_code')}, sha256 `{str(r.get('response_sha256') or '')[:12]}`)"
                                    for r in (f.get("traffic_receipts") or [])
                                    if isinstance(r, dict)
                                )
                            ]
                            if f.get("traffic_receipts")
                            else []
                        ),
                        f"- **Alcanzabilidad:** {f.get('reachability')}",
                        f"- **Control de entrada:** {f.get('input_control')}",
                        f"- **Impacto:** {f.get('impact')}",
                        "- **Extracto literal:**",
                        "```",
                        redact_secrets_in_text((ev.get("literal_excerpt") or "").strip()),
                        "```",
                        f"- **Remediación mínima efectiva:** {f.get('remediation') or 'Pendiente de detallar'}",
                    ]
                )
            if f.get("prove_it_test"):
                lang_hint = "python" if f.get("test_framework") == "pytest" else (
                    "php" if f.get("test_framework") == "phpunit" else (
                        "go" if f.get("test_framework") == "go_test" else "typescript"
                    )
                )
                label = "Prove-It Regression Test Scaffold" if is_en else "Plantilla de Prueba de Regresión (Prove-It)"
                report_lines.extend(
                    [
                        f"- **{label} (`{f.get('test_framework', 'pytest')}`):**",
                        f"```{lang_hint}",
                        f["prove_it_test"].strip(),
                        "```",
                    ]
                )
            report_lines.append("")

    report_lines.extend(["## 2. Primitive Chaining" if is_en else "## 2. Encadenamiento de Primitivas", ""])
    if not prim_data["chains"]:
        report_lines.append("_No multi-module primitive chains detected._\n" if is_en else "_No se detectaron cadenas de primitivas multi-módulo._\n")
    else:
        for ch in prim_data["chains"]:
            if is_en:
                report_lines.append(
                    f"- **{ch['chain']}** (bridge `{ch['bridge_tokens']}`): `{ch['step_1']['file']}` grants *{ch['step_1']['grants']}* → `{ch['step_2']['file']}` consumes for *{ch['step_2']['final_grants']}*"
                )
            else:
                report_lines.append(
                    f"- **{ch['chain']}** (puente `{ch['bridge_tokens']}`): `{ch['step_1']['file']}` otorga *{ch['step_1']['grants']}* → `{ch['step_2']['file']}` consume para *{ch['step_2']['final_grants']}*"
                )
        report_lines.append("")

    report_lines.extend(
        [
            "## 3. Owner Questions (Requires External Validation)"
            if is_en
            else "## 3. Preguntas para el Propietario (Requieren Validación Externa)",
            "",
        ]
    )
    if not needs_val:
        report_lines.append("_No pending external conditions._\n" if is_en else "_Sin condiciones externas pendientes._\n")
    else:
        for f in needs_val:
            ev = f.get("evidence") or {}
            pot = f" [potential: `{f['potential_severity']}`]" if f.get("potential_severity") else ""
            report_lines.append(
                f"- **{f.get('id', 'unknown')} — {f.get('title', '')}** (`{ev.get('file', 'unknown')}:{ev.get('start_line', 1)}`){pot}: **{f.get('holds_if', '')}** — {f.get('summary', '')}"
            )
        report_lines.append("")

    report_lines.extend(["## 4. Refuted Candidates (Disprove Pass)" if is_en else "## 4. Candidatos Refutados (Disprove Pass)", ""])
    if not refuted:
        report_lines.append("_No refuted candidates recorded._\n" if is_en else "_Sin candidatos refutados registrados._\n")
    else:
        for f in refuted:
            by_lbl = "neutralized by" if is_en else "neutralizado por"
            report_lines.append(
                f"- **{f.get('id', 'unknown')} — {f.get('title', '')}**: {by_lbl} `{f.get('neutralized_by', '')}` — {f.get('disprove_notes') or f.get('summary', '')}"
            )
        report_lines.append("")

    report_lines.extend(
        [
            "## 5. Actually Audited Surface vs. Untested Surface"
            if is_en
            else "## 5. Superficie Realmente Auditada vs. Superficie No Probada",
            "",
            "### 5.1 Actually Audited Surface (Receipts in `executed-pillars.json`)"
            if is_en
            else "### 5.1 Superficie Realmente Auditada (Recibos en `executed-pillars.json`)",
            "",
        ]
    )
    if not by_tool:
        report_lines.append(
            "_No pillar execution receipts recorded in `executed-pillars.json`._\n"
            if is_en
            else "_No hay recibos de ejecución registrados en `executed-pillars.json`._\n"
        )
    else:
        for tool_name, rec in sorted(by_tool.items()):
            ext_cli = ", ".join(rec.get("external_tools_executed") or []) or ("none" if is_en else "ninguno")
            avail_not_inv = ", ".join(rec.get("external_tools_available_not_invoked") or []) or ("none" if is_en else "ninguno")
            degraded = ", ".join(rec.get("degraded_to_native_python") or []) or ("none" if is_en else "ninguno")
            if is_en:
                report_lines.append(
                    f"- **`{tool_name}`** (`{rec.get('pillar')}`): executed at `{rec.get('timestamp')}` · "
                    f"scope `{rec.get('scope')}` · items inspected `{rec.get('items_inspected', 0)}` · "
                    f"external CLI executed: `{ext_cli}` · available not invoked: `{avail_not_inv}` · native fallback: `{degraded}`"
                )
            else:
                report_lines.append(
                    f"- **`{tool_name}`** (`{rec.get('pillar')}`): ejecutado `{rec.get('timestamp')}` · "
                    f"alcance `{rec.get('scope')}` · elementos inspeccionados `{rec.get('items_inspected', 0)}` · "
                    f"CLI externos ejecutados: `{ext_cli}` · disponibles no invocados: `{avail_not_inv}` · fallback Python nativo: `{degraded}`"
                )
        report_lines.append("")

    report_lines.extend(
        [
            "### 5.2 Untested Surface (Missing Pillar Receipts & Pending Units)"
            if is_en
            else "### 5.2 Superficie No Probada (Pilares Sin Recibo y Unidades Pendientes)",
            "",
        ]
    )
    if not missing_pillars and not untested_units:
        total_pillars = len(CANONICAL_PILLARS)
        report_lines.append(
            f"_All {total_pillars} inspection pillars have execution receipts and all ledger units are covered._\n"
            if is_en
            else f"_Los {total_pillars} pilares de inspección tienen recibo de ejecución y todas las unidades del libro mayor figuran cubiertas._\n"
        )
    else:
        for mp in missing_pillars:
            label = mp["label_en"] if is_en else mp["label_es"]
            tools_str = ", ".join(f"`{t}`" for t in mp["tools"])
            if is_en:
                report_lines.append(f"- **Untested pillar `{mp['id']}`** ({label}): no receipt found in `executed-pillars.json` (tools: {tools_str}).")
            else:
                report_lines.append(f"- **Pilar no probado `{mp['id']}`** ({label}): sin recibo en `executed-pillars.json` (herramientas: {tools_str}).")
        for u in untested_units[:50]:
            if not isinstance(u, dict):
                continue
            u_files = u.get("files") or []
            if is_en:
                report_lines.append(
                    f"- Unit `{u.get('unit_id', '')}` (`{u.get('directory', '')}`): status **{u.get('status', '')}** ({len(u_files)} files) — {u.get('note', '')}"
                )
            else:
                report_lines.append(
                    f"- Unidad `{u.get('unit_id', '')}` (`{u.get('directory', '')}`): estado **{u.get('status', '')}** ({len(u_files)} archivos) — {u.get('note', '')}"
                )
        report_lines.append("")

    if cleanliness_metrics:
        report_lines.extend(
            [
                "## 6. Cleanliness & Complexity Metrics" if is_en else "## 6. Métricas de Limpieza y Complejidad",
                "",
                "```json",
                json.dumps(cleanliness_metrics, indent=2),
                "```",
                "",
            ]
        )

    forensic_path = audit_dir / "REPORTE_FORENSE_AUDITORIA.md"
    forensic_path.write_text("\n".join(report_lines), encoding="utf-8")

    # 4. Adaptive Production Readiness Runbook (PRR — Desktop/AppImage vs Web/VPS)
    env_p = deploy_info["env_parity"]
    if is_en:
        prr_lines = [
            f"# Production Readiness & Deployment Runbook (PRR) — {proj}",
            "",
            f"- **Generated (UTC):** {now} · **Commit:** `{commit}` · **Target Profile:** `{'Desktop / Local App' if is_desktop else 'Web / VPS Service'}`",
            "",
            "## 1. Environment Variables & Parity",
            f"- Variables detected in code: **{env_p['vars_in_code_count']}** · In `.env.example`: **{env_p['vars_in_example_count']}**",
            "",
        ]
    else:
        prr_lines = [
            f"# Runbook de Configuración y Despliegue en Producción (PRR) — {proj}",
            "",
            f"- **Generado (UTC):** {now} · **Commit:** `{commit}` · **Perfil Detectado:** `{'Aplicación de Escritorio / Local' if is_desktop else 'Servicio Web / VPS'}`",
            "",
            "## 1. Variables de Entorno Requeridas y Paridad",
            f"- Variables detectadas en código: **{env_p['vars_in_code_count']}** · En `.env.example`: **{env_p['vars_in_example_count']}**",
            "",
        ]

    if env_p["undocumented_in_example"]:
        prr_lines.append(
            "### Undocumented variables in `.env.example` (fix before release)"
            if is_en
            else "### Variables sin documentar en `.env.example` (corregir antes de desplegar)"
        )
        for item in env_p["undocumented_in_example"]:
            seen = "first read at" if is_en else "primera lectura en"
            prr_lines.append(f"- `{item['var']}` ({seen} `{item['first_seen']}`)")
        prr_lines.append("")
    else:
        prr_lines.append("_No pending `.env.example` discrepancies._\n" if is_en else "_Sin discrepancias pendientes contra `.env.example`._\n")

    if is_desktop:
        if is_en:
            prr_lines.extend(
                [
                    "## 2. Pre-Release Integrity & Local Data Backup",
                    "```bash",
                    "# Verify cryptographic manifest and package checksums before publishing",
                    "sha256sum -c SHA256SUMS.txt",
                    "```",
                    "",
                    "## 3. Desktop Packaging & Runtime Hardening Checklist",
                    "- Enforce `umask 0o077` / `0600` permissions on local database, vault, and key files.",
                    "- Use `mkdtemp()` for temporary extraction directories in `/tmp`.",
                    "- Require `https://` for non-loopback remote endpoints and bound HTTP response sizes.",
                    "",
                    "## 4. Rollback Plan",
                    "1. Keep previous signed release artifact and checksums archived.",
                    "2. Restore prior local database/vault snapshot verified via SHA-256 before downgrading.",
                    "",
                ]
            )
        else:
            prr_lines.extend(
                [
                    "## 2. Integridad Pre-Lanzamiento y Respaldo de Datos Locales",
                    "```bash",
                    "# Verificar manifiesto criptográfico y sumas SHA-256 de paquetes antes de publicar",
                    "sha256sum -c SHA256SUMS.txt",
                    "```",
                    "",
                    "## 3. Lista de Endurecimiento para Empaquetado y Runtime de Escritorio",
                    "- Mantener permisos `0600`/`0700` sobre bases de datos locales, bóvedas cifradas y llaves.",
                    "- Usar `mkdtemp()` para directorios temporales en `/tmp` evitando rutas predecibles.",
                    "- Exigir `https://` en endpoints remotos fuera de loopback y acotar tamaños de respuesta HTTP.",
                    "",
                    "## 4. Plan de Rollback",
                    "1. Conservar archivado el instalador/paquete anterior y su `SHA256SUMS.txt`.",
                    "2. Restaurar la copia de seguridad previa de la base de datos/bóveda verificada con `sha256sum -c`.",
                    "",
                ]
            )
    else:
        if is_en:
            prr_lines.extend(
                [
                    "## 2. Mandatory Pre-Deployment Backup (Database & Volumes)",
                    "```bash",
                    "STAMP=$(date +%Y-%m-%d_%H%M)",
                    'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" | gzip > "backup_db_${STAMP}.sql.gz"',
                    'sha256sum "backup_db_${STAMP}.sql.gz" > "backup_db_${STAMP}.sql.gz.sha256"',
                    'tar -czf "backup_data_${STAMP}.tar.gz" ./data ./keys',
                    "```",
                    "",
                    "## 3. Hardened Templates (Nginx + Docker + `DOCKER-USER` Firewall)",
                    "```nginx",
                    "server_tokens off;",
                    "# Define each security header at ONE layer only (avoid duplicate headers, COUNT=1)",
                    'add_header X-Frame-Options "DENY" always;',
                    'add_header X-Content-Type-Options "nosniff" always;',
                    'add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
                    'add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;',
                    "location ~ /\\.(git|env) { deny all; return 404; }",
                    "```",
                    "```bash",
                    "# Prevent Docker port-publishing bypass of host firewall rules (bind internal ports to 127.0.0.1)",
                    "sudo iptables -C DOCKER-USER -i eth0 -m conntrack --ctstate NEW -j DROP 2>/dev/null || \\",
                    "  sudo iptables -I DOCKER-USER 1 -i eth0 -m conntrack --ctstate NEW -j DROP",
                    "```",
                    "",
                    "## 4. Post-Deployment Read-Only Verification",
                    "```bash",
                    "curl -sSI https://YOUR_DOMAIN/ | grep -iE 'strict-transport|content-security|x-frame|x-content-type'",
                    "curl -sSo /dev/null -w '%{http_code}\\n' https://YOUR_DOMAIN/.git/HEAD   # must be 404",
                    "curl -sSo /dev/null -w '%{http_code}\\n' https://YOUR_DOMAIN/.env        # must be 404",
                    "```",
                    "",
                    "## 5. Rollback Plan",
                    "1. Stop the new release (`docker compose down` or `systemctl stop <service>`).",
                    "2. Restore the previous commit/tag verified via `sha256-manifest.json`.",
                    "3. If a schema migration ran, restore `backup_db_${STAMP}.sql.gz` after `sha256sum -c`.",
                    "4. Start services and re-run section 4 read-only health checks.",
                    "",
                ]
            )
        else:
            prr_lines.extend(
                [
                    "## 2. Respaldo Previo Obligatorio (Base de Datos y Volúmenes)",
                    "```bash",
                    "STAMP=$(date +%Y-%m-%d_%H%M)",
                    'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" | gzip > "backup_db_${STAMP}.sql.gz"',
                    'sha256sum "backup_db_${STAMP}.sql.gz" > "backup_db_${STAMP}.sql.gz.sha256"',
                    'tar -czf "backup_data_${STAMP}.tar.gz" ./data ./keys',
                    "```",
                    "",
                    "## 3. Plantillas Endurecidas (Nginx + Docker + Firewall `DOCKER-USER`)",
                    "```nginx",
                    "server_tokens off;",
                    "# Evitar cabeceras duplicadas: definir cada cabecera de seguridad en UN solo nivel (COUNT=1)",
                    'add_header X-Frame-Options "DENY" always;',
                    'add_header X-Content-Type-Options "nosniff" always;',
                    'add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
                    'add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;',
                    "location ~ /\\.(git|env) { deny all; return 404; }",
                    "```",
                    "```bash",
                    "# Bloquear bypass de firewall desde contenedores Docker (publicar puertos solo en 127.0.0.1)",
                    "sudo iptables -C DOCKER-USER -i eth0 -m conntrack --ctstate NEW -j DROP 2>/dev/null || \\",
                    "  sudo iptables -I DOCKER-USER 1 -i eth0 -m conntrack --ctstate NEW -j DROP",
                    "```",
                    "",
                    "## 4. Verificación Post-Despliegue (Solo Lectura)",
                    "```bash",
                    "curl -sSI https://TU_DOMINIO/ | grep -iE 'strict-transport|content-security|x-frame|x-content-type'",
                    "curl -sSo /dev/null -w '%{http_code}\\n' https://TU_DOMINIO/.git/HEAD   # debe ser 404",
                    "curl -sSo /dev/null -w '%{http_code}\\n' https://TU_DOMINIO/.env        # debe ser 404",
                    "```",
                    "",
                    "## 5. Plan de Rollback",
                    "1. Detener la nueva versión (`docker compose down` o `systemctl stop <servicio>`).",
                    "2. Restaurar el tag/commit previo verificado mediante su manifiesto `sha256-manifest.json`.",
                    "3. Si hubo migración de esquema, restaurar `backup_db_${STAMP}.sql.gz` tras verificar `sha256sum -c`.",
                    "4. Levantar servicios y repetir las pruebas de salud de la sección 4.",
                    "",
                ]
            )

    prr_path = audit_dir / "RUNBOOK_DESPLIEGUE_VPS.md"
    prr_path.write_text("\n".join(prr_lines), encoding="utf-8")

    return {
        "audit_dir": str(audit_dir),
        "report_language": report_language,
        "deliverables": {
            "findings_json": str(audit_dir / "findings.json"),
            "sarif_v210": str(sarif_path),
            "session_journal_jsonl": str(history_jsonl),
            "session_journal_md": str(journal_md),
            "forensic_report_md": str(forensic_path),
            "vps_prr_runbook_md": str(prr_path),
        },
        "summary": session_entry,
    }
