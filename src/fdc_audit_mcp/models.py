"""Data models, typed MCP output schemas, CVSS v3.1 context-adjusted scoring, and offline CWE/WSTG lookup."""

from __future__ import annotations

import json
import logging
import sys
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal, TypedDict

# Configure package logging strictly to stderr so stdout stays 100% clean for JSON-RPC stdio.
logger = logging.getLogger("fdc_audit_mcp")
if not logger.handlers:
    _handler = logging.StreamHandler(sys.stderr)
    _handler.setFormatter(logging.Formatter("[fdc-audit] %(levelname)s %(message)s"))
    logger.addHandler(_handler)
    logger.setLevel(logging.INFO)

ReportLanguage = Literal["es", "en"]
SeverityInputLiteral = Literal["P0_critico", "P1_alto", "P2_medio", "P3_bajo"]
VerdictLiteral = Literal["confirmado", "requiere_validacion", "rechazado"]
ExposureLiteral = Literal["internet", "authenticated", "internal", "local"]
AssetCriticalityLiteral = Literal["critical", "high", "medium", "low"]
ConvergenceActionLiteral = Literal["status", "start_audit", "mark_fixed", "re_audit", "set_unit_status"]
UnitStatusParamLiteral = Literal["", "planned", "candidate", "covered", "deferred", "blocked"]
PrimitivesActionLiteral = Literal["record", "analyze", "list"]
GuardrailsModeLiteral = Literal["preflight", "floor_guard"]
ManifestActionLiteral = Literal["skip", "verify", "generate"]

_SEVERITY_ALIASES: dict[str, str] = {
    "p0": "P0_critico",
    "critical": "P0_critico",
    "critico": "P0_critico",
    "crítico": "P0_critico",
    "p0_critico": "P0_critico",
    "p1": "P1_alto",
    "high": "P1_alto",
    "alto": "P1_alto",
    "p1_alto": "P1_alto",
    "p2": "P2_medio",
    "medium": "P2_medio",
    "medio": "P2_medio",
    "p2_medio": "P2_medio",
    "p3": "P3_bajo",
    "low": "P3_bajo",
    "bajo": "P3_bajo",
    "p3_bajo": "P3_bajo",
}

_VERDICT_ALIASES: dict[str, str] = {
    "confirmed": "confirmado",
    "confirmado": "confirmado",
    "needs_validation": "requiere_validacion",
    "requires_validation": "requiere_validacion",
    "requiere_validacion": "requiere_validacion",
    "rejected": "rechazado",
    "refuted": "rechazado",
    "rechazado": "rechazado",
}

_EXPOSURE_ALIASES: dict[str, str] = {
    "public": "internet",
    "internet": "internet",
    "authenticated": "authenticated",
    "internal": "internal",
    "local": "local",
}

_ASSET_CRITICALITY_ALIASES: dict[str, str] = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
}

_CONVERGENCE_ACTION_ALIASES: dict[str, str] = {
    "status": "status",
    "start_audit": "start_audit",
    "start_iteration": "start_audit",
    "mark_fixed": "mark_fixed",
    "re_audit": "re_audit",
    "verify_and_advance": "re_audit",
    "set_unit_status": "set_unit_status",
}

_UNIT_STATUS_PARAM_ALIASES: dict[str, str] = {
    "": "",
    "planned": "planned",
    "planificado": "planned",
    "candidate": "candidate",
    "candidato": "candidate",
    "covered": "covered",
    "cubierto": "covered",
    "deferred": "deferred",
    "diferido": "deferred",
    "blocked": "blocked",
    "bloqueado": "blocked",
}

_UNIT_STATUS_TO_LEDGER: dict[str, str] = {
    "planned": "planificado",
    "planificado": "planificado",
    "candidate": "candidato",
    "candidato": "candidato",
    "covered": "cubierto",
    "cubierto": "cubierto",
    "deferred": "diferido",
    "diferido": "diferido",
    "blocked": "bloqueado",
    "bloqueado": "bloqueado",
}


def normalize_severity(val: Any) -> Any:
    """Normalize severity aliases (e.g. P0/critical -> P0_critico) without failing."""
    if not isinstance(val, str):
        return val
    return _SEVERITY_ALIASES.get(val.strip().lower(), val.strip())


def normalize_verdict(val: Any) -> Any:
    """Normalize verdict aliases (e.g. confirmed -> confirmado)."""
    if not isinstance(val, str):
        return val
    return _VERDICT_ALIASES.get(val.strip().lower(), val.strip())


def normalize_exposure(val: Any) -> Any:
    """Normalize exposure surface aliases (e.g. public -> internet)."""
    if not isinstance(val, str):
        return val
    return _EXPOSURE_ALIASES.get(val.strip().lower(), val.strip())


def normalize_asset_criticality(val: Any) -> Any:
    """Normalize asset criticality level."""
    if not isinstance(val, str):
        return val
    return _ASSET_CRITICALITY_ALIASES.get(val.strip().lower(), val.strip())


def normalize_report_language(val: Any) -> Any:
    """Normalize report language ('es' or 'en')."""
    if not isinstance(val, str):
        return val
    low = val.strip().lower()
    return low if low in {"es", "en"} else val.strip()


def normalize_convergence_action(val: Any) -> Any:
    """Normalize convergence action aliases (e.g. start_iteration -> start_audit)."""
    if not isinstance(val, str):
        return val
    return _CONVERGENCE_ACTION_ALIASES.get(val.strip().lower(), val.strip())


def normalize_unit_status_param(val: Any) -> Any:
    """Normalize unit_status parameter to canonical English enum values."""
    if not isinstance(val, str):
        return val
    return _UNIT_STATUS_PARAM_ALIASES.get(val.strip().lower(), val.strip())


def unit_status_to_ledger_value(val: str) -> str:
    """Translate English or Spanish unit status into internal coverage-ledger UnitStatus."""
    return _UNIT_STATUS_TO_LEDGER.get((val or "").strip().lower(), (val or "").strip())


def normalize_str_tuple(val: Any) -> Any:
    """Normalize None, single strings, JSON array strings, or iterables into a clean tuple[str, ...]."""
    if val is None:
        return ()
    if isinstance(val, (bytes, bytearray)):
        return val
    if isinstance(val, str):
        s = val.strip()
        if not s:
            return ()
        if s.startswith("[") and s.endswith("]"):
            try:
                parsed = json.loads(s)
                if isinstance(parsed, list):
                    return tuple(
                        str(x).strip()
                        for x in parsed
                        if isinstance(x, (str, int, float)) and not isinstance(x, bool) and str(x).strip()
                    )
            except (json.JSONDecodeError, ValueError):
                pass
        return (s,)
    if isinstance(val, (Sequence, set, frozenset)):
        return tuple(
            str(x).strip()
            for x in val
            if isinstance(x, (str, int, float)) and not isinstance(x, bool) and str(x).strip()
        )
    return val


def normalize_headers_dict(val: Any) -> Any:
    """Normalize None, JSON object strings, or mappings into a clean dict[str, str], rejecting CR/LF injection."""
    if val is None or val == "":
        return {}
    raw_map: Mapping[Any, Any] | None = None
    if isinstance(val, str):
        s = val.strip()
        if not s:
            return {}
        if s.startswith("{") and s.endswith("}"):
            try:
                parsed = json.loads(s)
                if isinstance(parsed, dict):
                    raw_map = parsed
            except (json.JSONDecodeError, ValueError):
                return val
        else:
            return val
    elif isinstance(val, Mapping):
        raw_map = val
    else:
        return val

    cleaned: dict[str, str] = {}
    for k, v in raw_map.items():
        if k is None or v is None:
            continue
        ks = str(k).strip()
        vs = str(v).strip()
        if not ks:
            continue
        if "\r" in ks or "\n" in ks or "\r" in vs or "\n" in vs:
            raise ValueError("Invalid CR/LF control character in HTTP header.")
        cleaned[ks] = vs
    return cleaned


class Verdict(StrEnum):
    """Canonical triple-verdict classification for audit findings."""

    CONFIRMADO = "confirmado"
    REQUIERE_VALIDACION = "requiere_validacion"
    RECHAZADO = "rechazado"


class UnitStatus(StrEnum):
    """Coverage-ledger lifecycle status for an audit unit."""

    PLANIFICADO = "planificado"
    CANDIDATO = "candidato"
    CUBIERTO = "cubierto"
    DIFERIDO = "diferido"
    BLOQUEADO = "bloqueado"


class Severity(StrEnum):
    """Canonical severity levels for audit findings."""

    P0_CRITICO = "P0_critico"
    P1_ALTO = "P1_alto"
    P2_MEDIO = "P2_medio"
    P3_BAJO = "P3_bajo"
    INFO = "info"


class ToolState(StrEnum):
    """Execution status of an optional external CLI scanner."""

    EXECUTED = "executed"
    AVAILABLE_NOT_INVOKED = "available_not_invoked"
    TOOL_UNAVAILABLE = "tool_unavailable"
    ERROR = "error"


@dataclass
class ToolCheckNote:
    """Audit note recording external scanner availability or native fallback."""

    tool: str
    state: str
    note: str
    fallback_used: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class EvidenceSpan:
    """Disk-verified file, line-range, and SHA-256 span backing a finding."""

    file: str
    start_line: int
    end_line: int
    literal_excerpt: str
    file_sha256: str = ""
    verified_on_disk: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class FindingRecord:
    """Persisted audit finding record validated through the anti-skip gate."""

    id: str
    title: str
    domain: str
    category: str
    verdict: str
    severity: str
    evidence: EvidenceSpan
    summary: str
    reachability: str = ""
    input_control: str = ""
    impact: str = ""
    remediation: str = ""
    holds_if: str = ""
    neutralized_by: str = ""
    disprove_notes: str = ""
    cwe_id: str = ""
    cwe_name: str = ""
    wstg_id: str = ""
    attack_id: str = ""
    attack_name: str = ""
    cvss_base: float | None = None
    cvss_adjusted: float | None = None
    cvss_vector: str = ""
    exposure: str = "internal"
    asset_criticality: str = "medium"
    unit_id: str = ""
    potential_severity: str = ""
    prove_it_test: str = ""
    test_framework: str = ""
    verification_token_hash: str = ""
    traffic_receipts: list[dict[str, Any]] = field(default_factory=list)
    created_at: str = field(default_factory=lambda: utc_now_iso())
    status: str = "open"  # open | fixed | refuted

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PrimitiveRecord:
    """Partial cross-module security weakness used for attack-chain synthesis."""

    id: str
    title: str
    file: str
    line: int
    grants: str
    requires: str
    domain: str
    notes: str = ""
    created_at: str = field(default_factory=lambda: utc_now_iso())

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# ---------------------------------------------------------------------------
# Typed MCP Tool Output Schemas (used with MCPServer structured_output=True)
# ---------------------------------------------------------------------------


class InitReconOutput(TypedDict, total=False):
    recon: dict[str, Any]
    ledger_summary: dict[str, Any]
    units: list[dict[str, Any]]


class SbomOutput(TypedDict, total=False):
    sbom_path: str
    bom_format: str
    component_count: int
    tool_notes: list[dict[str, Any]]
    sample_components: list[dict[str, Any]]


class VerifyEvidenceOutput(TypedDict, total=False):
    verified: bool
    reason: str
    file: str
    start_line: int
    end_line: int
    file_sha256: str
    total_lines: int
    actual_excerpt: str
    claimed_range: list[int]
    actual_lines_preview: str
    syntax: dict[str, Any]
    next_step: str


class DisproveOutput(TypedDict, total=False):
    target: str
    category: str
    claim_under_scrutiny: str
    candidate_neutralizing_defenses: list[dict[str, Any]]
    total_defenses_found: int
    adversarial_questions: list[str]
    evidence_verified: bool
    disprove_completed: bool
    verification_token: str
    verification_note: str
    evidence_details: dict[str, Any]


class RecordFindingOutput(TypedDict, total=False):
    accepted: bool
    error: str
    details: dict[str, Any]
    findings_file: str
    record: dict[str, Any]


class VersionDocsOutput(TypedDict, total=False):
    declared_versions: dict[str, str]
    version_deprecation_hits: list[dict[str, Any]]
    total_hits: int


class ConvergenceOutput(TypedDict, total=False):
    ok: bool
    error: str
    block: dict[str, Any]
    unit: dict[str, Any]
    status_counts: dict[str, int]
    unchanged_findings: list[dict[str, Any]]
    floor_guard_passed: bool
    floor_guard_violations: list[dict[str, Any]]
    floor_guard_syntax_errors: list[dict[str, Any]]
    open_blocking_p0_p1: list[dict[str, Any]]
    excerpt_still_present_warnings: list[dict[str, Any]]


class CleanCodeOutput(TypedDict, total=False):
    files_analyzed: int
    metrics: dict[str, int]
    unreachable_code: list[dict[str, Any]]
    unused_imports: list[dict[str, Any]]
    debug_statements: list[dict[str, Any]]
    commented_code_blocks: list[dict[str, Any]]
    duplicate_function_clusters: list[dict[str, Any]]
    trivial_wrappers: list[dict[str, Any]]
    missing_docstrings: list[dict[str, Any]]
    redundant_comments: list[dict[str, Any]]
    high_complexity_functions: list[dict[str, Any]]
    n_plus_one_candidates: list[dict[str, Any]]
    sync_blocking_in_async: list[dict[str, Any]]
    resource_leaks: list[dict[str, Any]]
    binary_byte_safety_risks: list[dict[str, Any]]


class PolyglotOutput(TypedDict, total=False):
    backend_route_count: int
    frontend_api_call_count: int
    orphan_frontend_api_calls: list[dict[str, Any]]
    snake_vs_camel_mismatches: list[dict[str, Any]]
    money_float_precision_risks: list[dict[str, Any]]
    naive_datetime_risks: list[dict[str, Any]]
    stack_trace_or_error_leaks: list[dict[str, Any]]
    unbounded_pagination_queries: list[dict[str, Any]]
    unrated_auth_endpoints: list[dict[str, Any]]
    missing_transactional_locks: list[dict[str, Any]]
    realtime_server_authority_risks: list[dict[str, Any]]


class SecurityWhiteboxOutput(TypedDict, total=False):
    domain_hits_count: int
    domain_hits: list[dict[str, Any]]
    sibling_auth_outliers: list[dict[str, Any]]
    scope_substitution_hits: list[dict[str, Any]]
    secrets_working_tree: list[dict[str, Any]]
    secrets_git_history: list[dict[str, Any]]
    sca_osv_vulnerabilities: list[dict[str, Any]]
    tool_notes: list[dict[str, Any]]


class PrimitivesOutput(TypedDict, total=False):
    ok: bool
    error: str
    primitives_count: int
    primitives: list[dict[str, Any]]
    chains_count: int
    chains: list[dict[str, Any]]


class FrontendUiuxOutput(TypedDict, total=False):
    ui_files_analyzed: int
    qss_files_analyzed: int
    design_tokens_detected: bool
    wcag_contrast_failures: list[dict[str, Any]]
    a11y_keyboard_aria_issues: list[dict[str, Any]]
    focus_ring_removals: list[dict[str, Any]]
    stray_hex_instead_of_tokens: list[dict[str, Any]]
    excessive_card_nesting: list[dict[str, Any]]
    missing_tabular_nums: list[dict[str, Any]]
    missing_ui_states: list[dict[str, Any]]
    cls_and_gpu_perf_issues: list[dict[str, Any]]


class DeployMigrationsOutput(TypedDict, total=False):
    migration_expand_contract_risks: list[dict[str, Any]]
    env_parity: dict[str, Any]
    infra_hardening_issues: list[dict[str, Any]]
    duplicate_security_header_risks_proxy_vs_app: list[str]


class InspectVpsOutput(TypedDict, total=False):
    timestamp: str
    manifest: dict[str, Any]
    file_permission_issues: list[dict[str, Any]]
    log_5xx_summary: dict[str, Any]
    vps_http_check: dict[str, Any]


class EditGuardrailsOutput(TypedDict, total=False):
    ok: bool
    error: str
    target_file: str
    symbol: str
    exported_symbols: list[dict[str, Any]]
    schemas_and_models: list[dict[str, Any]]
    importers: list[str]
    imported_symbols_by_file: dict[str, list[str]]
    re_exporters: list[str]
    symbol_callers: list[dict[str, Any]]
    dependent_api_routes: list[dict[str, Any]]
    dependent_frontend_consumers: list[dict[str, Any]]
    related_tests: list[str]
    recommended_test_command: str
    exposed_routes_in_file: list[dict[str, Any]]
    env_vars_read_in_file: list[str]
    open_findings_on_file: list[dict[str, Any]]
    editing_guidance: list[str]
    floor_guard_passed: bool
    changed_files: list[str]
    untracked_files_checked: list[str]
    deleted_files_checked: list[str]
    violations: list[dict[str, Any]]
    syntax_errors: list[dict[str, Any]]
    stderr: str
    tool_note: dict[str, Any]


class DeliverablesOutput(TypedDict, total=False):
    audit_dir: str
    report_language: str
    deliverables: dict[str, str]
    summary: dict[str, Any]


class FunctionalIntegrityOutput(TypedDict, total=False):
    files_analyzed: int
    functional_health_passed: bool
    total_issues: int
    blocking_issues_count: int
    metrics: dict[str, int]
    unwired_ui_controls: list[dict[str, Any]]
    broken_event_handlers: list[dict[str, Any]]
    truncated_or_hollow_functions: list[dict[str, Any]]
    broken_commands_and_shortcuts: list[dict[str, Any]]
    broken_entrypoints_and_imports: list[dict[str, Any]]
    regressions_vs_git_head: list[dict[str, Any]]
    test_execution: dict[str, Any]


class RedTeamOutput(TypedDict, total=False):
    files_analyzed: int
    mode: str
    attack_surface: dict[str, Any]
    client_side_auth_gate_bypasses: list[dict[str, Any]]
    adversarial_vectors_count: int
    adversarial_vectors: list[dict[str, Any]]
    attack_chains: list[dict[str, Any]]
    reproduction_harnesses: list[dict[str, Any]]
    live_http_probes: dict[str, Any]
    traffic_evidence_file: str
    scope_gate: dict[str, Any]


def utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


_DATA_DIR = Path(__file__).resolve().parent / "data"


@lru_cache(maxsize=4)
def _load_taxonomy(filename: str) -> dict[str, dict[str, Any]]:
    path = _DATA_DIR / filename
    if not path.is_file():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        entries = raw.get("entries", [])
        return {str(e.get("id", "")).upper(): e for e in entries if e.get("id")}
    except Exception as exc:
        logger.warning("Failed to load taxonomy %s: %s", filename, exc)
        return {}


def taxonomy_counts() -> dict[str, int]:
    """Return offline taxonomy entry counts for doctor / health checks."""
    return {
        "cwe_entries": len(_load_taxonomy("cwe.json")),
        "wstg_entries": len(_load_taxonomy("wstg.json")),
        "attack_entries": len(_load_taxonomy("attack.json")),
    }


def lookup_cwe(cwe_id: str) -> dict[str, Any] | None:
    if not cwe_id:
        return None
    norm = cwe_id.strip().upper()
    if norm.isdigit():
        norm = f"CWE-{int(norm)}"
    elif norm.startswith("CWE-") and norm[4:].isdigit():
        norm = f"CWE-{int(norm[4:])}"
    return _load_taxonomy("cwe.json").get(norm)


def lookup_wstg(wstg_id: str) -> dict[str, Any] | None:
    if not wstg_id:
        return None
    return _load_taxonomy("wstg.json").get(wstg_id.strip().upper())


def lookup_attack(attack_id: str) -> dict[str, Any] | None:
    if not attack_id:
        return None
    return _load_taxonomy("attack.json").get(attack_id.strip().upper())


def compute_adjusted_cvss(
    base_score: float,
    exposure: str = "internal",
    asset_criticality: str = "medium",
) -> dict[str, Any]:
    """Compute CVSS v3.1 score adjusted by exposure surface and asset criticality."""
    if isinstance(base_score, bool):
        raise ValueError("base_score must be a numeric float, not bool.")
    base = max(0.0, min(10.0, float(base_score)))
    exp_factors = {
        "public": 1.15,
        "internet": 1.15,
        "authenticated": 1.00,
        "internal": 0.90,
        "local": 0.78,
    }
    crit_factors = {
        "critical": 1.15,
        "high": 1.05,
        "medium": 1.00,
        "low": 0.85,
    }
    ef = exp_factors.get(exposure.lower(), 1.0)
    cf = crit_factors.get(asset_criticality.lower(), 1.0)
    adjusted = round(min(10.0, max(0.0, base * ef * cf)), 1)
    if adjusted >= 9.0:
        sev = Severity.P0_CRITICO.value
    elif adjusted >= 7.0:
        sev = Severity.P1_ALTO.value
    elif adjusted >= 4.0:
        sev = Severity.P2_MEDIO.value
    elif adjusted > 0.0:
        sev = Severity.P3_BAJO.value
    else:
        sev = Severity.INFO.value
    return {
        "cvss_base": round(base, 1),
        "cvss_adjusted": adjusted,
        "exposure": exposure.lower(),
        "asset_criticality": asset_criticality.lower(),
        "recommended_severity": sev,
    }
