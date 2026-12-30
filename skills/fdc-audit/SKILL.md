---
name: fdc-audit
description: >-
  Orchestrates the `fdc-audit` MCP server & CLI for full-application audits (9 pillars:
  cryptographic anti-hallucination gate, SBOM/recon, clean code & perf, polyglot contracts &
  concurrency, 11-domain AST white-box security, authorized Red Team & MITRE ATT&CK assessment,
  WCAG 2.2 AA web/QSS UI-UX, functional integrity, Expand-Contract migrations & VPS hardening,
  bilingual SARIF/PRR deliverables) and safe assisted code editing
  (AST blast-radius preflight & unbreakable floor guard).
---

# FDC Audit — Full-Application Audit & Assisted Editing

Use the `fdc-audit` MCP tools deterministically **before** reasoning or making conclusions about code.

## Mode 1: Assisted Code Editing (Daily Safe Workflow)

1. **Preflight before editing:** Call `edit_assisted_guardrails(mode="preflight", repo_root=..., target_file=..., symbol=...)` to map AST importers, re-exporters, symbol callers, dependent API/frontend consumers, and exact tests to run.
2. **Make minimal, contract-preserving edits.**
3. **Floor Guard after editing:** Call `edit_assisted_guardrails(mode="floor_guard", repo_root=...)` to inspect `git diff`, deleted files (`--diff-filter=D`), untracked new files (`??`), and `CONSTRAINTS.md` thresholds, blocking new suppressions (`# noqa`, `# nosec`, `@ts-ignore`), deleted/skipped/focused tests (`.only`), vacuous assertions (`assert True`), stubs, debug prints, secrets, or syntax errors.

## Mode 2: Full-Application Audit (9 Pillars)

All tools default to `audit_dir=".fdc-audit"` (confined inside `repo_root` when relative) and record execution receipts in `<audit_dir>/executed-pillars.json`.

1. **Recon & Ledger:** Run `audit_init_and_recon` (partitions all files into SHA-256 units in `coverage-ledger.json` without truncating) and `audit_generate_sbom` (CycloneDX v1.5).
2. **Deterministic Multi-Domain Scans:** Run in parallel as applicable (passing the same `audit_dir`):
   - `audit_clean_code_and_perf`, `audit_polyglot_and_concurrency`, `audit_security_whitebox`, `audit_security_redteam` (grey-box attack surface, API abuse vectors, MITRE ATT&CK chains & scope-gated live HTTP probing), `audit_frontend_uiux`, `audit_deploy_and_migrations`, `audit_check_version_docs`, `audit_functional_integrity` (UI/button wiring, anti-truncation, commands/shortcuts, entrypoints/imports, `git HEAD` regressions & optional `run_project_tests=True`), `audit_inspect_vps_and_manifest` (defaults to `manifest_action="skip"` to protect existing manifests).
3. **Cryptographic Anti-Hallucination & Disprove Pass:** For every candidate finding:
   - Pass `literal_excerpt` directly into `audit_disprove_candidate` (1-step) or call `audit_verify_evidence` followed by `audit_disprove_candidate` on the exact same tuple (2-step) to mint the mandatory session **`verification_token`**.
   - Record with `audit_record_finding(..., verification_token=..., attack_id=..., traffic_evidence_ids=...)` enforcing the strict 3-state verdict (`confirmado` requiring `reachability`, `input_control`, `impact`, `remediation` + automatic *Prove-It* scaffold on P0/P1; `requiere_validacion` requiring non-empty `holds_if`; `rechazado` citing disk-verified `file:line`; optional `traffic_evidence_ids` verified fail-closed against `redteam-traffic-evidence.json`).
   - Record cross-module partial weaknesses with `audit_primitives_and_chains`.
4. **Closed-Loop Physical Convergence:** Drive `audit_convergence_block` (`start_audit` → fix on disk → `re_audit`). Closing P0/P1 findings verifies physical disk `SHA-256` change and runs `floor_guard` internally.
5. **Deliverables & On-Demand Resources:** Run `audit_generate_deliverables(..., report_language="es"|"en")` to produce `BITACORA_SESIONES.md`, `findings.json`, `audit.sarif` (v2.1.0), `REPORTE_FORENSE_AUDITORIA.md` (with verified Actually Audited vs Untested Surface from `executed-pillars.json`), and `RUNBOOK_DESPLIEGUE_VPS.md`. Inspect compact session state anytime via `audit://ledger/summary`, `audit://findings/open`, and `audit://env/tools-status`.
