"""Pillar 1: Coverage Ledger (SHA-256 incremental tracking), Closed-Loop Physical Convergence & Pillar Receipts."""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from .anti_hallucination import load_findings, save_findings
from .editing_guardrails import floor_guard_diff
from .models import (
    Severity,
    UnitStatus,
    Verdict,
    logger,
    normalize_convergence_action,
    normalize_str_tuple,
    unit_status_to_ledger_value,
    utc_now_iso,
)
from .safe_exec import (
    SAFE_GIT_PREFIX,
    is_confined_regular_file,
    iter_repo_files,
    resolve_confined_path,
    run_cmd_safe,
    sha256_file,
)

CANONICAL_PILLARS: tuple[dict[str, Any], ...] = (
    {
        "id": "pillar_1_version_and_verification",
        "label_es": "Pilar 1 — Contraste de Versiones y Validación Anti-Alucinación",
        "label_en": "Pillar 1 — Version Docs Contrast & Anti-Hallucination Validation",
        "tools": ["audit_check_version_docs", "audit_verify_evidence", "audit_disprove_candidate", "audit_record_finding"],
    },
    {
        "id": "pillar_2_recon_and_sbom",
        "label_es": "Pilar 2 — Reconocimiento Arquitectónico e Inventario SBOM",
        "label_en": "Pillar 2 — Architecture Recon & CycloneDX SBOM",
        "tools": ["audit_init_and_recon", "audit_generate_sbom"],
    },
    {
        "id": "pillar_3_clean_code_and_perf",
        "label_es": "Pilar 3 — Código Limpio, Complejidad y Rendimiento",
        "label_en": "Pillar 3 — Clean Code, Complexity & Performance",
        "tools": ["audit_clean_code_and_perf"],
    },
    {
        "id": "pillar_4_polyglot_and_concurrency",
        "label_es": "Pilar 4 — Contratos Políglotas, APIs y Concurrencia",
        "label_en": "Pillar 4 — Polyglot Contracts, APIs & Concurrency",
        "tools": ["audit_polyglot_and_concurrency"],
    },
    {
        "id": "pillar_5_security_whitebox",
        "label_es": "Pilar 5 — Ciberseguridad de Caja Blanca (11 Dominios, Secretos y SCA)",
        "label_en": "Pillar 5 — White-Box Cybersecurity (11 Domains, Secrets & SCA)",
        "tools": ["audit_security_whitebox", "audit_primitives_and_chains"],
    },
    {
        "id": "pillar_6_frontend_uiux",
        "label_es": "Pilar 6 — Calidad Frontend / Desktop UI-UX y WCAG 2.2 AA",
        "label_en": "Pillar 6 — Frontend / Desktop UI-UX & WCAG 2.2 AA",
        "tools": ["audit_frontend_uiux"],
    },
    {
        "id": "pillar_7_deploy_and_vps",
        "label_es": "Pilar 7 — Migraciones Expand-Contract, Infraestructura y Manifiesto SHA-256",
        "label_en": "Pillar 7 — Expand-Contract Migrations, Infrastructure & SHA-256 Manifest",
        "tools": ["audit_deploy_and_migrations", "audit_inspect_vps_and_manifest"],
    },
    {
        "id": "pillar_8_functional_integrity",
        "label_es": "Pilar Funcional — Integridad de Botones/UI, Comandos, Atajos y Anti-Truncado",
        "label_en": "Functional Pillar — UI/Button Wiring, Commands, Shortcuts & Anti-Truncation",
        "tools": ["audit_functional_integrity"],
    },
    {
        "id": "pillar_9_security_redteam",
        "label_es": "Pilar Red Team — Auditoría Adversarial, Superficie de Ataque y Sondeo Autorizado",
        "label_en": "Red Team Pillar — Adversarial Audit, Attack Surface & Authorized Probing",
        "tools": ["audit_security_redteam"],
    },
)


def _ledger_path(audit_dir: Path, *, create: bool = False) -> Path:
    if create:
        audit_dir.mkdir(parents=True, exist_ok=True)
    return audit_dir / "coverage-ledger.json"


def _convergence_path(audit_dir: Path, *, create: bool = False) -> Path:
    if create:
        audit_dir.mkdir(parents=True, exist_ok=True)
    return audit_dir / "convergence-state.json"


def _executed_pillars_path(audit_dir: Path, *, create: bool = False) -> Path:
    if create:
        audit_dir.mkdir(parents=True, exist_ok=True)
    return audit_dir / "executed-pillars.json"


def load_executed_pillars(audit_dir: Path) -> dict[str, Any]:
    """Read executed-pillars.json receipts without creating directories."""
    p = _executed_pillars_path(audit_dir, create=False)
    if not p.is_file():
        return {"schema_version": "1.2.1", "executions": [], "by_pillar": {}, "by_tool": {}}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            data.setdefault("executions", [])
            data.setdefault("by_pillar", {})
            data.setdefault("by_tool", {})
            return data
    except Exception as exc:
        logger.debug("Failed to load executed-pillars.json from %s: %s", p, exc)
    return {"schema_version": "1.2.1", "executions": [], "by_pillar": {}, "by_tool": {}}


def record_pillar_execution(
    audit_dir: Path,
    *,
    tool_name: str,
    pillar_id: str,
    scope: Sequence[str] | str | None = None,
    tool_notes: list[dict[str, Any]] | None = None,
    items_inspected: int = 0,
) -> Path:
    """Persist an auditable execution receipt into <audit_dir>/executed-pillars.json."""
    state = load_executed_pillars(audit_dir)
    scope_tuple = normalize_str_tuple(scope)
    external_executed = sorted(
        {str(n.get("tool", "")) for n in (tool_notes or []) if n.get("state") == "executed" and n.get("tool")}
    )
    external_available_not_invoked = sorted(
        {
            str(n.get("tool", ""))
            for n in (tool_notes or [])
            if n.get("state") == "available_not_invoked" and n.get("tool")
        }
    )
    degraded_native = sorted(
        {
            str(n.get("tool", ""))
            for n in (tool_notes or [])
            if n.get("state") not in {"executed", "available_not_invoked"} and n.get("tool")
        }
    )
    receipt = {
        "tool": tool_name,
        "pillar": pillar_id,
        "timestamp": utc_now_iso(),
        "scope": list(scope_tuple) if scope_tuple else ["."],
        "external_tools_executed": external_executed,
        "external_tools_available_not_invoked": external_available_not_invoked,
        "degraded_to_native_python": degraded_native,
        "items_inspected": max(0, int(items_inspected)),
    }
    state["schema_version"] = "1.2.1"
    state["updated_at"] = receipt["timestamp"]
    state["executions"].append(receipt)
    if len(state["executions"]) > 200:
        state["executions"] = state["executions"][-200:]
    state["by_tool"][tool_name] = receipt
    state["by_pillar"][pillar_id] = receipt
    out = _executed_pillars_path(audit_dir, create=True)
    out.write_text(json.dumps(state, indent=2, ensure_ascii=False), encoding="utf-8")
    return out


def _git_head_sha(repo_root: Path) -> str:
    res, _ = run_cmd_safe([*SAFE_GIT_PREFIX, "rev-parse", "--verify", "HEAD"], cwd=repo_root, timeout=10)
    return res["stdout"].strip() if res["ok"] else "no-git"


def init_or_update_coverage_ledger(
    repo_root: Path,
    audit_dir: Path,
    max_files: int = 12,
    max_bytes: int = 96_000,
    scope: Sequence[str] | str | None = None,
    exclude: Sequence[str] | str | None = None,
) -> dict[str, Any]:
    """Partition ALL repository files into deterministic units with SHA-256 fingerprints without truncating total files."""
    root = repo_root.resolve()
    unit_max_files = max(1, int(max_files))
    unit_max_bytes = max(1, int(max_bytes))
    scope_tuple = normalize_str_tuple(scope)
    excl_tuple = normalize_str_tuple(exclude)
    files, symlinks = iter_repo_files(root, scope=scope_tuple, exclude=excl_tuple, include_tests=False)

    # Load previous ledger if present to carry over unchanged 'cubierto' units
    prev_units_by_hash: dict[str, dict[str, Any]] = {}
    prev_file_hashes: dict[str, str] = {}
    lpath = _ledger_path(audit_dir, create=True)
    if lpath.is_file():
        try:
            old = json.loads(lpath.read_text(encoding="utf-8"))
            for u in old.get("units", []):
                if u.get("unit_sha256"):
                    prev_units_by_hash[u["unit_sha256"]] = u
                for f_rel, f_sha in (u.get("file_hashes") or {}).items():
                    prev_file_hashes[f_rel] = f_sha
        except Exception as exc:
            logger.debug("Failed to read previous ledger %s: %s", lpath, exc)

    # Group files by parent directory first, then split into <=unit_max_files and <=unit_max_bytes chunks
    by_dir: dict[str, list[Path]] = defaultdict(list)
    for fpath in files:
        rel_dir = fpath.parent.relative_to(root).as_posix()
        by_dir[rel_dir].append(fpath)

    units: list[dict[str, Any]] = []
    unit_idx = 0

    for rel_dir in sorted(by_dir):
        chunk: list[Path] = []
        chunk_bytes = 0
        for fpath in sorted(by_dir[rel_dir]):
            try:
                sz = fpath.stat().st_size
            except OSError:
                continue
            if chunk and (len(chunk) >= unit_max_files or chunk_bytes + sz > unit_max_bytes):
                unit_idx += 1
                units.append(_build_unit(unit_idx, rel_dir, chunk, root, prev_units_by_hash, prev_file_hashes))
                chunk = []
                chunk_bytes = 0
            chunk.append(fpath)
            chunk_bytes += sz
        if chunk:
            unit_idx += 1
            units.append(_build_unit(unit_idx, rel_dir, chunk, root, prev_units_by_hash, prev_file_hashes))

    status_counts: dict[str, int] = defaultdict(int)
    for u in units:
        status_counts[u["status"]] += 1

    ledger = {
        "schema_version": "1.2.1",
        "repo_root": str(root),
        "git_head": _git_head_sha(root),
        "updated_at": utc_now_iso(),
        "scope": list(scope_tuple) if scope_tuple else ["."],
        "exclude": list(excl_tuple) if excl_tuple else [],
        "total_files": len(files),
        "total_units": len(units),
        "status_counts": dict(status_counts),
        "symlinks_skipped": symlinks,
        "units": units,
    }
    lpath.write_text(json.dumps(ledger, indent=2, ensure_ascii=False), encoding="utf-8")
    return ledger


def _build_unit(
    idx: int,
    rel_dir: str,
    paths: list[Path],
    root: Path,
    prev_units_by_hash: dict[str, dict[str, Any]],
    prev_file_hashes: dict[str, str],
) -> dict[str, Any]:
    file_hashes: dict[str, str] = {}
    changed_files: list[str] = []
    total_bytes = 0
    h = hashlib.sha256()
    for p in paths:
        rel = p.relative_to(root).as_posix()
        try:
            fsha = sha256_file(p)
            total_bytes += p.stat().st_size
        except OSError:
            continue
        file_hashes[rel] = fsha
        h.update(f"{rel}:{fsha}\n".encode())
        if prev_file_hashes.get(rel) != fsha:
            changed_files.append(rel)

    unit_sha = h.hexdigest()
    prev = prev_units_by_hash.get(unit_sha)
    if prev and prev.get("status") == UnitStatus.CUBIERTO.value:
        status = UnitStatus.CUBIERTO.value
        note = "Unchanged since prior covered audit."
    else:
        status = UnitStatus.PLANIFICADO.value
        note = "New or modified files require audit." if changed_files else "Pending initial audit."

    return {
        "unit_id": f"u{idx:03d}",
        "directory": rel_dir,
        "files": list(file_hashes.keys()),
        "file_hashes": file_hashes,
        "changed_files": changed_files,
        "total_bytes": total_bytes,
        "unit_sha256": unit_sha,
        "status": status,
        "note": note,
    }


def update_unit_status(
    audit_dir: Path,
    unit_id: str,
    status: str,
    note: str = "",
) -> dict[str, Any]:
    mapped = unit_status_to_ledger_value(status)
    if mapped not in {s.value for s in UnitStatus}:
        return {"ok": False, "error": f"Invalid status '{status}'."}
    lpath = _ledger_path(audit_dir, create=False)
    if not lpath.is_file():
        return {"ok": False, "error": "coverage-ledger.json not found. Run audit_init_and_recon first."}
    ledger = json.loads(lpath.read_text(encoding="utf-8"))
    found = None
    for u in ledger.get("units", []):
        if u["unit_id"] == unit_id:
            u["status"] = mapped
            if note:
                u["note"] = note
            found = u
            break
    if not found:
        return {"ok": False, "error": f"Unit '{unit_id}' not found in ledger."}

    counts: dict[str, int] = defaultdict(int)
    for u in ledger["units"]:
        counts[u["status"]] += 1
    ledger["status_counts"] = dict(counts)
    ledger["updated_at"] = utc_now_iso()
    lpath.write_text(json.dumps(ledger, indent=2, ensure_ascii=False), encoding="utf-8")
    return {"ok": True, "unit": found, "status_counts": ledger["status_counts"]}


def _verify_finding_file_changed_on_disk(repo_root: Path, finding: dict[str, Any]) -> dict[str, Any] | None:
    """Return an error dict if the finding's file on disk still has the exact same SHA-256 as when opened."""
    ev = finding.get("evidence") or {}
    frel = str(ev.get("file") or "")
    orig_sha = str(ev.get("file_sha256") or "")
    if not frel:
        return {
            "finding_id": finding.get("id", ""),
            "file": "",
            "reason": "Finding has no recorded evidence file path.",
        }
    try:
        fpath = resolve_confined_path(repo_root, frel)
    except ValueError as exc:
        return {"finding_id": finding.get("id", ""), "file": frel, "reason": str(exc)}
    if not is_confined_regular_file(repo_root, fpath):
        return {"finding_id": finding.get("id", ""), "file": frel, "reason": f"File no longer exists or is a symlink on disk: {frel}"}
    current_sha = sha256_file(fpath)
    if orig_sha and current_sha == orig_sha:
        return {
            "finding_id": finding.get("id", ""),
            "file": frel,
            "sha256": orig_sha,
            "reason": "File SHA-256 on disk is byte-for-byte identical to when the finding was opened; fix not applied.",
        }
    return None


def manage_convergence_block(
    audit_dir: Path,
    repo_root: Path,
    block_id: str,
    action: str,
    max_iterations: int = 3,
    resolved_finding_ids: Sequence[str] | str | None = None,
    notes: str = "",
    unit_status: str = "",
) -> dict[str, Any]:
    """Closed-loop convergence controller with anti-cheat physical SHA-256 + Floor Guard verification."""
    norm_action = str(normalize_convergence_action(action))
    valid_actions = {"status", "start_audit", "mark_fixed", "re_audit", "set_unit_status"}
    if norm_action not in valid_actions:
        return {"ok": False, "error": f"Invalid action '{action}'. Use one of {sorted(valid_actions)}."}

    root = repo_root.resolve()
    cpath = _convergence_path(audit_dir, create=True)
    state: dict[str, Any] = {}
    if cpath.is_file():
        try:
            state = json.loads(cpath.read_text(encoding="utf-8"))
        except Exception as exc:
            logger.debug("Failed to read convergence state %s: %s", cpath, exc)
            state = {}
    blocks: dict[str, Any] = state.setdefault("blocks", {})
    block = blocks.setdefault(
        block_id,
        {
            "block_id": block_id,
            "phase": "auditar",
            "iteration": 0,
            "max_iterations": max_iterations,
            "can_advance": False,
            "status": UnitStatus.PLANIFICADO.value,
            "history": [],
        },
    )
    block["max_iterations"] = max_iterations

    findings = load_findings(audit_dir)
    resolved_set = set(normalize_str_tuple(resolved_finding_ids))
    excerpt_warnings: list[dict[str, Any]] = []

    if resolved_set:
        known_ids = {str(f.get("id") or "") for f in findings}
        unknown_ids = sorted(fid for fid in resolved_set if fid not in known_ids)
        if unknown_ids:
            block["can_advance"] = False
            return {
                "ok": False,
                "error": f"UNKNOWN_RESOLVED_FINDING_IDS: {unknown_ids}",
                "unchanged_findings": [],
                "excerpt_still_present_warnings": [],
                "block": block,
            }

    if norm_action == "set_unit_status" and unit_status_to_ledger_value(unit_status) == UnitStatus.CUBIERTO.value:
        open_unaddressed = [
            f
            for f in findings
            if f.get("verdict") == Verdict.CONFIRMADO.value
            and f.get("status") == "open"
            and f.get("severity") in {Severity.P0_CRITICO.value, Severity.P1_ALTO.value}
            and (not f.get("unit_id") or f.get("unit_id") == block_id)
            and f.get("id") not in resolved_set
        ]
        if open_unaddressed:
            open_p0_p1 = [
                {"id": f["id"], "severity": f["severity"], "title": f["title"], "file": (f.get("evidence") or {}).get("file", "")}
                for f in open_unaddressed
            ]
            block["can_advance"] = False
            block["open_blocking_p0_p1"] = open_p0_p1
            return {
                "ok": False,
                "error": "OPEN_BLOCKING_FINDINGS_PREVENT_COVERED_STATUS",
                "open_blocking_p0_p1": open_p0_p1,
                "excerpt_still_present_warnings": [],
                "block": block,
            }

    block_confirmed_p0_p1 = [
        f
        for f in findings
        if f.get("verdict") == Verdict.CONFIRMADO.value
        and f.get("severity") in {Severity.P0_CRITICO.value, Severity.P1_ALTO.value}
        and (not f.get("unit_id") or f.get("unit_id") == block_id)
    ]

    attempting_close_or_advance = (
        bool(resolved_set)
        or (norm_action == "re_audit" and bool(block_confirmed_p0_p1))
        or (
            norm_action == "set_unit_status"
            and unit_status_to_ledger_value(unit_status) == UnitStatus.CUBIERTO.value
            and bool(block_confirmed_p0_p1)
        )
    )

    if attempting_close_or_advance:
        # 1. Verify disk SHA-256 actually changed for every finding being resolved (and any confirmed P0/P1 on block)
        unchanged: list[dict[str, Any]] = []
        seen_fids: set[str] = set()
        candidates_to_check = [
            f
            for f in findings
            if (f.get("id") in resolved_set and f.get("status") == "open")
            or (f in block_confirmed_p0_p1 and (f.get("id") in resolved_set or f.get("status") == "fixed"))
        ]
        for f in candidates_to_check:
            fid = str(f.get("id") or "")
            if fid in seen_fids:
                continue
            seen_fids.add(fid)
            err = _verify_finding_file_changed_on_disk(root, f)
            if err is not None:
                unchanged.append(err)

        # 2. Run Floor Guard internally on Git repositories to block cheat fixes (fail-closed)
        fg_passed = True
        fg_violations: list[dict[str, Any]] = []
        fg_syntax_errors: list[dict[str, Any]] = []
        if (root / ".git").exists():
            fg = floor_guard_diff(root)
            fg_passed = bool(fg.get("ok", False)) and bool(fg.get("floor_guard_passed", False))
            fg_violations = list(fg.get("violations") or [])
            fg_syntax_errors = list(fg.get("syntax_errors") or [])

        if not fg_passed:
            block["can_advance"] = False
            block["history"].append(
                {
                    "timestamp": utc_now_iso(),
                    "action": norm_action,
                    "iteration": block["iteration"],
                    "blocked_by": "floor_guard",
                    "violations_count": len(fg_violations),
                    "notes": notes,
                }
            )
            state["updated_at"] = utc_now_iso()
            cpath.write_text(json.dumps(state, indent=2, ensure_ascii=False), encoding="utf-8")
            return {
                "ok": False,
                "error": "FLOOR_GUARD_VIOLATION_BLOCKED_CONVERGENCE",
                "floor_guard_passed": False,
                "floor_guard_violations": fg_violations,
                "floor_guard_syntax_errors": fg_syntax_errors,
                "unchanged_findings": unchanged,
                "excerpt_still_present_warnings": [],
                "block": block,
            }

        if unchanged:
            block["can_advance"] = False
            block["history"].append(
                {
                    "timestamp": utc_now_iso(),
                    "action": norm_action,
                    "iteration": block["iteration"],
                    "blocked_by": "unchanged_sha256",
                    "unchanged_count": len(unchanged),
                    "notes": notes,
                }
            )
            state["updated_at"] = utc_now_iso()
            cpath.write_text(json.dumps(state, indent=2, ensure_ascii=False), encoding="utf-8")
            return {
                "ok": False,
                "error": "PHYSICAL_VERIFICATION_FAILED_UNCHANGED_SHA256",
                "unchanged_findings": unchanged,
                "floor_guard_passed": True,
                "floor_guard_violations": [],
                "floor_guard_syntax_errors": [],
                "excerpt_still_present_warnings": [],
                "block": block,
            }

        # Physical verification and Floor Guard both passed: persist fixed statuses and check if excerpt still appears
        if resolved_set:
            changed = False
            for f in findings:
                if f.get("id") in resolved_set and f.get("status") == "open":
                    f["status"] = "fixed"
                    changed = True
                    ev = f.get("evidence") or {}
                    lit_exc = str(ev.get("literal_excerpt") or "").strip()
                    frel = str(ev.get("file") or "")
                    if lit_exc and frel:
                        try:
                            fpath = resolve_confined_path(root, frel)
                            if is_confined_regular_file(root, fpath):
                                disk_text = fpath.read_text(encoding="utf-8", errors="replace")
                                if lit_exc in disk_text:
                                    excerpt_warnings.append(
                                        {
                                            "finding_id": f.get("id", ""),
                                            "file": frel,
                                            "warning": "File SHA-256 changed, but original literal_excerpt is still present on disk; verify remediation completeness.",
                                        }
                                    )
                        except (ValueError, OSError):
                            pass
            if changed:
                save_findings(audit_dir, findings)

    if norm_action == "set_unit_status":
        if unit_status_to_ledger_value(unit_status) == UnitStatus.CUBIERTO.value:
            still_open = [
                f
                for f in findings
                if f.get("verdict") == Verdict.CONFIRMADO.value
                and f.get("status") == "open"
                and f.get("severity") in {Severity.P0_CRITICO.value, Severity.P1_ALTO.value}
                and (not f.get("unit_id") or f.get("unit_id") == block_id)
            ]
            if still_open:
                open_p0_p1 = [
                    {"id": f["id"], "severity": f["severity"], "title": f["title"], "file": (f.get("evidence") or {}).get("file", "")}
                    for f in still_open
                ]
                return {
                    "ok": False,
                    "error": "OPEN_BLOCKING_FINDINGS_PREVENT_COVERED_STATUS",
                    "open_blocking_p0_p1": open_p0_p1,
                    "excerpt_still_present_warnings": excerpt_warnings,
                    "block": block,
                }
        upd = update_unit_status(audit_dir, block_id, unit_status, note=notes)
        upd["excerpt_still_present_warnings"] = excerpt_warnings
        return upd

    blocking = [
        f
        for f in findings
        if f.get("verdict") == Verdict.CONFIRMADO.value
        and f.get("status") == "open"
        and f.get("severity") in {Severity.P0_CRITICO.value, Severity.P1_ALTO.value}
        and (not f.get("unit_id") or f.get("unit_id") == block_id)
    ]

    if norm_action == "start_audit":
        block["iteration"] += 1
        block["phase"] = "auditar"
        block["can_advance"] = False
        if blocking and block["iteration"] > block["max_iterations"]:
            block["status"] = UnitStatus.BLOQUEADO.value
            if _ledger_path(audit_dir, create=False).is_file():
                update_unit_status(
                    audit_dir,
                    block_id,
                    UnitStatus.BLOQUEADO.value,
                    note=f"Circuit breaker tripped on start_audit iteration {block['iteration']} with {len(blocking)} open P0/P1.",
                )
        else:
            block["status"] = UnitStatus.CANDIDATO.value
    elif norm_action == "mark_fixed":
        block["phase"] = "corregir"
        block["can_advance"] = False
    elif norm_action == "re_audit":
        block["phase"] = "re-auditar"
        if not blocking:
            block["status"] = UnitStatus.CUBIERTO.value
            block["can_advance"] = True
            if _ledger_path(audit_dir, create=False).is_file():
                update_unit_status(
                    audit_dir, block_id, UnitStatus.CUBIERTO.value, note="Converged with 0 open P0/P1 findings."
                )
        else:
            block["can_advance"] = False
            if block["iteration"] >= block["max_iterations"]:
                block["status"] = UnitStatus.BLOQUEADO.value
                if _ledger_path(audit_dir, create=False).is_file():
                    update_unit_status(
                        audit_dir,
                        block_id,
                        UnitStatus.BLOQUEADO.value,
                        note=f"Circuit breaker tripped after {block['iteration']} iterations with {len(blocking)} open P0/P1.",
                    )
            else:
                block["status"] = UnitStatus.CANDIDATO.value

    block["open_blocking_p0_p1"] = [
        {"id": f["id"], "severity": f["severity"], "title": f["title"], "file": f["evidence"]["file"]}
        for f in blocking
    ]
    block["history"].append(
        {
            "timestamp": utc_now_iso(),
            "action": norm_action,
            "iteration": block["iteration"],
            "open_blocking_count": len(blocking),
            "notes": notes,
        }
    )

    state["updated_at"] = utc_now_iso()
    cpath.write_text(json.dumps(state, indent=2, ensure_ascii=False), encoding="utf-8")
    return {
        "ok": True,
        "floor_guard_passed": True,
        "floor_guard_violations": [],
        "unchanged_findings": [],
        "excerpt_still_present_warnings": excerpt_warnings,
        "block": block,
    }
