"""Dual-Mode CLI & MCP Server Entrypoint for `fdc-audit` (`serve`, `doctor`, `check`)."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path
from typing import Any

from . import __version__
from .anti_hallucination import (
    check_version_docs,
    run_disprove_pass,
    validate_and_record_finding,
    verify_evidence_on_disk,
)
from .clean_code_perf import analyze_clean_code_and_perf
from .deploy_vps import audit_deploy_and_migrations
from .editing_guardrails import floor_guard_diff
from .frontend_uiux import analyze_frontend_uiux
from .functional_integrity import analyze_functional_integrity
from .ledger import init_or_update_coverage_ledger, record_pillar_execution
from .models import ReportLanguage, Severity, normalize_severity
from .polyglot_contracts import analyze_polyglot_and_concurrency
from .recon_sbom import generate_cyclonedx_sbom, scan_architecture_and_entrypoints
from .reporting import build_sarif_v210, generate_all_deliverables
from .safe_exec import collect_environment_doctor
from .security_redteam import analyze_security_redteam
from .security_whitebox import analyze_security_whitebox


def _parse_fail_on(raw: str) -> set[str]:
    result: set[str] = set()
    valid = {s.value for s in Severity}
    for part in (raw or "").split(","):
        norm = str(normalize_severity(part))
        if norm in valid:
            result.add(norm)
    return result or {Severity.P0_CRITICO.value, Severity.P1_ALTO.value}


def _cmd_serve() -> int:
    from .server import mcp

    mcp.run(transport="stdio")
    return 0


def _cmd_doctor(as_json: bool = False) -> int:
    info = collect_environment_doctor()
    if as_json:
        sys.stdout.write(json.dumps(info, indent=2, ensure_ascii=False) + "\n")
    else:
        plat = info["platform"]
        tax = info["offline_taxonomies"]
        sys.stdout.write(
            f"fdc-audit v{info['fdc_audit_version']} — Environment Doctor\n"
            f"OS: {plat['system']} {plat['release']} ({plat['machine']}) | Python: {plat['python_version']}\n"
            f"Offline Taxonomies: CWE={tax['cwe_entries']} | WSTG={tax['wstg_entries']} | ATT&CK={tax['attack_entries']} | Healthy={tax['healthy']}\n"
            f"Optional External Scanners ({info['scanners_available']}/{info['scanners_total']} installed):\n"
        )
        for sc in info["scanners"]:
            status = f"INSTALLED ({sc['version']})" if sc["available"] else "FALLBACK -> native_python_analyzer"
            sys.stdout.write(f"  - {sc['tool']:12s}: {status}\n")
    return 0 if info["offline_taxonomies"]["healthy"] else 1


def _record_deterministic_hit(
    audit_dir: Path,
    repo_root: Path,
    *,
    finding_id: str,
    title: str,
    domain: str,
    category: str,
    severity: str,
    file_rel: str,
    line: int,
    excerpt: str,
    summary: str,
    end_line: int | None = None,
    cwe_id: str = "",
    wstg_id: str = "",
    attack_id: str = "",
    cvss_base: float | None = None,
    remediation: str = "",
    report_language: ReportLanguage = "es",
) -> dict[str, Any] | None:
    if not file_rel or line < 1 or not excerpt.strip():
        return None
    el = max(line, end_line or line)
    ev = verify_evidence_on_disk(repo_root, file_rel, line, el, excerpt)
    if not ev.get("verified"):
        return None
    dis = run_disprove_pass(repo_root, file_rel, line, el, category, summary)
    token = str(dis.get("verification_token") or "")
    if not token:
        return None
    rec = validate_and_record_finding(
        audit_dir,
        repo_root,
        finding_id=finding_id,
        title=title,
        domain=domain,
        category=category,
        verdict="confirmado",
        severity=severity,
        file_rel=file_rel,
        start_line=line,
        end_line=el,
        literal_excerpt=excerpt,
        summary=summary,
        verification_token=token,
        reachability=f"Detected statically at {file_rel}:{line}.",
        input_control="Verified deterministically via static AST/pattern analysis.",
        impact=summary,
        remediation=remediation or "Apply secure coding fix and verify with regression test.",
        disprove_notes=f"Deterministic CLI check ({dis.get('total_defenses_found', 0)} candidate repo defenses inspected).",
        cwe_id=cwe_id,
        wstg_id=wstg_id,
        attack_id=attack_id,
        cvss_base=cvss_base,
        report_language=report_language,
    )
    return rec.get("record") if rec.get("accepted") else None


def _cmd_check(
    target: str,
    fail_on: str = "P0,P1",
    sarif_out: str = "",
    audit_dir_arg: str = "",
    report_language: ReportLanguage = "es",
    as_json: bool = False,
    no_floor_guard: bool = False,
) -> int:
    repo_root = Path(target).resolve()
    if not repo_root.is_dir():
        sys.stderr.write(f"[fdc-audit] ERROR: target path is not a directory: {repo_root}\n")
        return 2

    fail_severities = _parse_fail_on(fail_on)
    tmp_ctx = None
    if audit_dir_arg:
        audit_dir = Path(audit_dir_arg).resolve()
        audit_dir.mkdir(parents=True, exist_ok=True)
    else:
        tmp_ctx = tempfile.TemporaryDirectory(prefix="fdc-audit-check-")
        audit_dir = Path(tmp_ctx.name)

    try:
        recon = scan_architecture_and_entrypoints(repo_root)
        if audit_dir_arg:
            ledger = init_or_update_coverage_ledger(repo_root, audit_dir)
            record_pillar_execution(
                audit_dir,
                tool_name="audit_init_and_recon",
                pillar_id="pillar_2_recon_and_sbom",
                items_inspected=int(ledger.get("total_files", 0)),
            )
        sbom = generate_cyclonedx_sbom(repo_root, audit_dir)
        clean = analyze_clean_code_and_perf(repo_root)
        poly = analyze_polyglot_and_concurrency(repo_root)
        sec = analyze_security_whitebox(repo_root, scan_git_history=False, allow_osv_network=False)
        redteam = analyze_security_redteam(repo_root, audit_dir)
        ui = analyze_frontend_uiux(repo_root)
        dep = audit_deploy_and_migrations(repo_root)
        vdocs = check_version_docs(repo_root)
        func_int = analyze_functional_integrity(repo_root, compare_git_head=not no_floor_guard)
        if not no_floor_guard and (repo_root / ".git").exists():
            fg = floor_guard_diff(repo_root)
        else:
            fg = {"ok": True, "floor_guard_passed": True, "violations": [], "syntax_errors": []}
        fg_ok = True if no_floor_guard else (bool(fg.get("ok", False)) and bool(fg.get("floor_guard_passed", False)))

        recorded: list[dict[str, Any]] = []
        seq = 0

        def next_id() -> str:
            nonlocal seq
            seq += 1
            return f"CLI-{seq:03d}"

        for hit in sec.get("domain_hits", []):
            rec = _record_deterministic_hit(
                audit_dir,
                repo_root,
                finding_id=next_id(),
                title=f"{hit['domain']}: {hit['message'][:80]}",
                domain=hit["domain"],
                category=hit["domain"],
                severity=hit.get("recommended_severity", Severity.P1_ALTO.value),
                file_rel=hit["file"],
                line=int(hit["line"]),
                excerpt=hit["excerpt"],
                summary=hit["message"],
                cwe_id=hit.get("cwe_id", ""),
                cvss_base=hit.get("cvss_base"),
                report_language=report_language,
            )
            if rec:
                recorded.append(rec)

        for hit in redteam.get("adversarial_vectors", []):
            sev = str(hit.get("recommended_severity", Severity.P1_ALTO.value))
            if sev not in {Severity.P0_CRITICO.value, Severity.P1_ALTO.value}:
                continue
            rec = _record_deterministic_hit(
                audit_dir,
                repo_root,
                finding_id=next_id(),
                title=f"RedTeam ({hit['kind']}): {str(hit.get('message', ''))[:70]}",
                domain="security_redteam",
                category=str(hit.get("kind", "redteam")),
                severity=sev,
                file_rel=str(hit.get("file", "")),
                line=int(hit.get("line", 1)),
                excerpt=str(hit.get("excerpt", "")),
                summary=str(hit.get("message", "")),
                cwe_id=str(hit.get("cwe_id", "")),
                wstg_id=str(hit.get("wstg_id", "")),
                attack_id=str(hit.get("attack_id", "")),
                cvss_base=hit.get("cvss_base"),
                report_language=report_language,
            )
            if rec:
                recorded.append(rec)

        for hit in redteam.get("client_side_auth_gate_bypasses", []):
            be_file = str(hit.get("backend_file") or "")
            be_line = int(hit.get("backend_line") or 1)
            be_excerpt = ""
            try:
                be_lines = (repo_root / be_file).read_text(encoding="utf-8", errors="replace").splitlines()
                if 1 <= be_line <= len(be_lines):
                    be_excerpt = be_lines[be_line - 1].strip()
            except OSError:
                be_excerpt = ""
            rec = _record_deterministic_hit(
                audit_dir,
                repo_root,
                finding_id=next_id(),
                title=f"RedTeam (client_side_auth_gate_bypass): {hit.get('route', '')}",
                domain="security_redteam",
                category="client_side_auth_gate_bypass",
                severity=Severity.P1_ALTO.value,
                file_rel=be_file,
                line=be_line,
                excerpt=be_excerpt,
                summary=str(hit.get("message", "")),
                cwe_id=str(hit.get("cwe_id", "CWE-602")),
                wstg_id=str(hit.get("wstg_id", "WSTG-ATHZ-02")),
                attack_id=str(hit.get("attack_id", "T1078")),
                cvss_base=7.5,
                remediation="Enforce server-side authentication and authorization guard on the backend route.",
                report_language=report_language,
            )
            if rec:
                recorded.append(rec)

        for hit in sec.get("secrets_working_tree", []):
            sec_line = int(hit["line"])
            sec_excerpt = ""
            try:
                sec_lines = (repo_root / hit["file"]).read_text(encoding="utf-8", errors="replace").splitlines()
                if 1 <= sec_line <= len(sec_lines):
                    sec_excerpt = sec_lines[sec_line - 1].strip()
            except OSError:
                sec_excerpt = ""
            rec = _record_deterministic_hit(
                audit_dir,
                repo_root,
                finding_id=next_id(),
                title=f"Hardcoded secret detected ({hit['kind']})",
                domain="secrets",
                category="hardcoded_secret",
                severity=Severity.P0_CRITICO.value,
                file_rel=hit["file"],
                line=sec_line,
                excerpt=sec_excerpt,
                summary=f"Potential hardcoded credential ({hit['kind']}) in working tree.",
                cwe_id="CWE-798",
                cvss_base=9.1,
                report_language=report_language,
            )
            if rec:
                recorded.append(rec)

        for hit in dep.get("migration_expand_contract_risks", []):
            sev = Severity.P1_ALTO.value if hit["kind"] in {"drop_table", "truncate_table", "not_null_without_default"} else Severity.P2_MEDIO.value
            rec = _record_deterministic_hit(
                audit_dir,
                repo_root,
                finding_id=next_id(),
                title=f"Destructive migration ({hit['kind']})",
                domain="deploy_migrations",
                category=hit["kind"],
                severity=sev,
                file_rel=hit["file"],
                line=int(hit["line"]),
                excerpt=hit["excerpt"],
                summary=f"Migration violates Expand-Contract safety ({hit['kind']}).",
                remediation="Split into additive Expand phase, backfill, and delayed Contract cleanup.",
                report_language=report_language,
            )
            if rec:
                recorded.append(rec)

        for hit in ui.get("wcag_contrast_failures", []):
            rec = _record_deterministic_hit(
                audit_dir,
                repo_root,
                finding_id=next_id(),
                title=f"WCAG 2.2 AA contrast failure ({hit['ratio']}:1 < 4.5:1)",
                domain="frontend_uiux",
                category="wcag_contrast",
                severity=Severity.P2_MEDIO.value,
                file_rel=hit["file"],
                line=int(hit["line"]),
                end_line=int(hit.get("end_line", hit["line"])),
                excerpt=hit["fg"],
                summary=f"Color pair {hit['fg']} on {hit['bg']} has contrast {hit['ratio']}:1 (< 4.5:1).",
                remediation="Adjust foreground/background tokens to achieve >= 4.5:1 contrast.",
                report_language=report_language,
            )
            if rec:
                recorded.append(rec)

        for bucket_name in (
            "broken_entrypoints_and_imports",
            "unwired_ui_controls",
            "broken_event_handlers",
            "truncated_or_hollow_functions",
            "broken_commands_and_shortcuts",
            "regressions_vs_git_head",
        ):
            for hit in func_int.get(bucket_name, []):
                sev = str(hit.get("severity") or Severity.P2_MEDIO.value)
                if sev not in {Severity.P0_CRITICO.value, Severity.P1_ALTO.value}:
                    continue
                rec = _record_deterministic_hit(
                    audit_dir,
                    repo_root,
                    finding_id=next_id(),
                    title=f"Functional integrity ({hit['kind']}): {str(hit.get('message', ''))[:70]}",
                    domain="functional_integrity",
                    category=str(hit.get("kind", "functional_integrity")),
                    severity=sev,
                    file_rel=str(hit.get("file", "")),
                    line=int(hit.get("line", 1)),
                    excerpt=str(hit.get("excerpt", "")),
                    summary=str(hit.get("message", "")),
                    remediation="Restore complete function logic, UI/button handler wiring, or command/entrypoint dispatch and add a regression test.",
                    report_language=report_language,
                )
                if rec:
                    recorded.append(rec)

        if audit_dir_arg:
            record_pillar_execution(audit_dir, tool_name="audit_check_version_docs", pillar_id="pillar_1_version_and_verification", items_inspected=len(vdocs.get("declared_versions") or {}))
            record_pillar_execution(audit_dir, tool_name="audit_generate_sbom", pillar_id="pillar_2_recon_and_sbom", tool_notes=sbom.get("tool_notes"), items_inspected=int(sbom.get("component_count", 0)))
            record_pillar_execution(audit_dir, tool_name="audit_clean_code_and_perf", pillar_id="pillar_3_clean_code_and_perf", items_inspected=int(clean.get("files_analyzed", 0)))
            record_pillar_execution(audit_dir, tool_name="audit_polyglot_and_concurrency", pillar_id="pillar_4_polyglot_and_concurrency", items_inspected=int(poly.get("backend_route_count", 0)) + int(poly.get("frontend_api_call_count", 0)))
            record_pillar_execution(audit_dir, tool_name="audit_security_whitebox", pillar_id="pillar_5_security_whitebox", tool_notes=sec.get("tool_notes"), items_inspected=int(sec.get("domain_hits_count", 0)))
            record_pillar_execution(audit_dir, tool_name="audit_frontend_uiux", pillar_id="pillar_6_frontend_uiux", items_inspected=int(ui.get("ui_files_analyzed", 0)) + int(ui.get("qss_files_analyzed", 0)))
            record_pillar_execution(audit_dir, tool_name="audit_deploy_and_migrations", pillar_id="pillar_7_deploy_and_vps", items_inspected=len(dep.get("migration_expand_contract_risks") or []) + len(dep.get("infra_hardening_issues") or []))
            record_pillar_execution(audit_dir, tool_name="audit_functional_integrity", pillar_id="pillar_8_functional_integrity", items_inspected=int(func_int.get("files_analyzed", 0)))
            record_pillar_execution(audit_dir, tool_name="audit_security_redteam", pillar_id="pillar_9_security_redteam", items_inspected=int(redteam.get("files_analyzed", 0)))
            generate_all_deliverables(
                repo_root,
                audit_dir,
                cleanliness_metrics=clean.get("metrics"),
                report_language=report_language,
            )

        sarif_written = ""
        if sarif_out:
            sp = Path(sarif_out).resolve()
            sp.parent.mkdir(parents=True, exist_ok=True)
            sp.write_text(json.dumps(build_sarif_v210(recorded), indent=2, ensure_ascii=False), encoding="utf-8")
            sarif_written = str(sp)

        blocking = [f for f in recorded if f.get("severity") in fail_severities]
        passed = (len(blocking) == 0) and fg_ok
        summary_obj: dict[str, Any] = {
            "repo_root": str(repo_root),
            "frameworks": recon.get("frameworks", []),
            "sbom_components": sbom.get("component_count", 0),
            "recorded_findings": len(recorded),
            "blocking_findings": len(blocking),
            "fail_on": sorted(fail_severities),
            "floor_guard_passed": fg_ok,
            "floor_guard_violations": fg.get("violations", []),
            "floor_guard_syntax_errors": fg.get("syntax_errors", []),
            "version_deprecations": vdocs.get("total_hits", 0),
            "functional_issues": func_int.get("total_issues", 0),
            "redteam_vectors": redteam.get("adversarial_vectors_count", 0),
            "polyglot_orphan_calls": len(poly.get("orphan_frontend_api_calls", [])),
            "sarif_path": sarif_written,
            "passed": passed,
        }

        if as_json:
            sys.stdout.write(json.dumps(summary_obj, indent=2, ensure_ascii=False) + "\n")
        else:
            status_word = "PASS" if summary_obj["passed"] else "FAIL"
            sys.stdout.write(
                f"fdc-audit check [{status_word}] — {repo_root.name}\n"
                f"  Findings verified: {len(recorded)} | Blocking ({','.join(sorted(fail_severities))}): {len(blocking)}\n"
                f"  SBOM components: {sbom.get('component_count', 0)} | Version deprecations: {vdocs.get('total_hits', 0)} | Floor Guard: {'PASS' if fg_ok else 'FAIL'}\n"
            )
            if sarif_written:
                sys.stdout.write(f"  SARIF v2.1.0 written to: {sarif_written}\n")
            for b in blocking[:20]:
                ev = b["evidence"]
                sys.stdout.write(f"  - [{b['severity']}] {b['id']} {ev['file']}:{ev['start_line']} — {b['title']}\n")
            if not fg_ok:
                if not fg.get("ok", True):
                    sys.stdout.write(f"  - [floor_guard_error] {fg.get('error', 'Floor Guard execution failed')}\n")
                for v in (fg.get("violations") or [])[:20]:
                    sys.stdout.write(f"  - [floor_guard] {v.get('kind')} {v.get('file')}: {v.get('line_excerpt', '')}\n")
                for serr in (fg.get("syntax_errors") or [])[:20]:
                    sys.stdout.write(f"  - [syntax_error] {serr.get('file')}:{serr.get('line')}: {serr.get('error', '')}\n")

        return 0 if summary_obj["passed"] else 1
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fdc-audit",
        description="FDC Audit — Cross-Platform Full-Application Audit MCP Server & Standalone CLI",
    )
    parser.add_argument("--version", action="version", version=f"fdc-audit {__version__}")
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("serve", help="Start the MCP server over stdio JSON-RPC (default).")

    doc_p = sub.add_parser("doctor", help="Check OS, Python runtime, taxonomies, and optional external scanners.")
    doc_p.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")

    chk_p = sub.add_parser("check", help="Run the deterministic static audit pipeline on a repository path.")
    chk_p.add_argument("path", help="Target repository directory to audit.")
    chk_p.add_argument("--fail-on", default="P0,P1", help="Comma-separated severities that trigger exit code 1 (default: P0,P1).")
    chk_p.add_argument("--sarif", default="", help="Optional output path for SARIF v2.1.0 file.")
    chk_p.add_argument("--audit-dir", default="", help="Optional directory to persist full audit deliverables.")
    chk_p.add_argument(
        "--report-language",
        choices=("es", "en"),
        default="es",
        help="Language for human-facing Markdown reports (default: es).",
    )
    chk_p.add_argument(
        "--no-floor-guard",
        action="store_true",
        dest="no_floor_guard",
        help="Skip Floor Guard git diff regression checks during check.",
    )
    chk_p.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON summary to stdout.")
    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    cmd = args.command or "serve"
    if cmd == "serve":
        raise SystemExit(_cmd_serve())
    if cmd == "doctor":
        raise SystemExit(_cmd_doctor(as_json=bool(args.as_json)))
    if cmd == "check":
        raise SystemExit(
            _cmd_check(
                target=args.path,
                fail_on=args.fail_on,
                sarif_out=args.sarif,
                audit_dir_arg=args.audit_dir,
                report_language=args.report_language,
                as_json=bool(args.as_json),
                no_floor_guard=bool(args.no_floor_guard),
            )
        )
    parser.print_help(sys.stderr)
    raise SystemExit(2)


if __name__ == "__main__":
    main()
