"""FDC Audit MCP Server — 18 Annotated Typed Tools, 5 Resources & 5 Guided Prompts over Clean Stdio JSON-RPC."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Annotated, Literal

from mcp.types import ToolAnnotations
from pydantic import BeforeValidator, Field

try:
    from mcp.server.mcpserver import MCPServer as _BaseMCP
except ImportError:  # pragma: no cover - mcp v1 fallback
    from mcp.server.fastmcp import FastMCP as _BaseMCP  # type: ignore[no-redef]

from . import __version__
from .anti_hallucination import (
    check_version_docs,
    load_findings,
    run_disprove_pass,
    validate_and_record_finding,
    verify_evidence_on_disk,
)
from .clean_code_perf import analyze_clean_code_and_perf
from .deploy_vps import audit_deploy_and_migrations as _audit_deploy_and_migrations
from .deploy_vps import inspect_vps_and_manifest
from .editing_guardrails import floor_guard_diff, preflight_edit_impact
from .frontend_uiux import analyze_frontend_uiux
from .functional_integrity import analyze_functional_integrity
from .ledger import (
    init_or_update_coverage_ledger,
    manage_convergence_block,
    record_pillar_execution,
)
from .models import (
    AssetCriticalityLiteral,
    CleanCodeOutput,
    ConvergenceActionLiteral,
    ConvergenceOutput,
    DeliverablesOutput,
    DeployMigrationsOutput,
    DisproveOutput,
    EditGuardrailsOutput,
    ExposureLiteral,
    FrontendUiuxOutput,
    FunctionalIntegrityOutput,
    GuardrailsModeLiteral,
    InitReconOutput,
    InspectVpsOutput,
    ManifestActionLiteral,
    PolyglotOutput,
    PrimitivesActionLiteral,
    PrimitivesOutput,
    RecordFindingOutput,
    RedTeamOutput,
    ReportLanguage,
    SbomOutput,
    SecurityWhiteboxOutput,
    SeverityInputLiteral,
    UnitStatusParamLiteral,
    VerdictLiteral,
    VerifyEvidenceOutput,
    VersionDocsOutput,
    normalize_asset_criticality,
    normalize_convergence_action,
    normalize_exposure,
    normalize_headers_dict,
    normalize_report_language,
    normalize_severity,
    normalize_str_tuple,
    normalize_unit_status_param,
    normalize_verdict,
)
from .polyglot_contracts import analyze_polyglot_and_concurrency
from .recon_sbom import generate_cyclonedx_sbom, scan_architecture_and_entrypoints
from .reporting import generate_all_deliverables
from .safe_exec import collect_environment_doctor, resolve_audit_dir
from .security_redteam import analyze_security_redteam
from .security_whitebox import analyze_security_whitebox, manage_primitives_and_chains

SERVER_INSTRUCTIONS = (
    f"FDC Audit (`fdc-audit` v{__version__}) es un servidor MCP multiplataforma en Python puro para auditoría "
    "integral de aplicaciones, ciberseguridad de caja blanca y Red Team autorizado, integridad funcional y edición asistida segura.\n\n"
    "Principios obligatorios al usar estas herramientas:\n"
    "1. Ejecución determinista previa al razonamiento: ejecuta los analizadores en disco antes de emitir "
    "conclusiones sobre el código. Todos los analizadores usan `audit_dir='.fdc-audit'` por defecto y registran "
    "recibos reales de cobertura en `<audit_dir>/executed-pillars.json`.\n"
    "2. Blindaje Anti-Alucinación (Anti-Skip Gate): `audit_record_finding` exige `verification_token` como parámetro "
    "obligatorio emitido en la sesión actual tras verificar evidencia en disco + pasada adversarial:\n"
    "   - Flujo consolidado de 1 paso: llama `audit_disprove_candidate` pasando `literal_excerpt` directamente para "
    "verificar en disco, buscar defensas y obtener `verification_token` en un solo llamado.\n"
    "   - Flujo de 2 pasos: llama primero `audit_verify_evidence` sobre la tupla exacta `(repo_root, file_rel, "
    "start_line, end_line)` y después `audit_disprove_candidate` sobre exactamente la misma tupla.\n"
    "3. Triple veredicto estricto: `confirmado` (exige `reachability`, `input_control`, `impact` y `remediation`, "
    "y genera plantilla de test Prove-It en P0/P1), `requiere_validacion` (exige `holds_if` no vacío) o `rechazado` "
    "(exige `neutralized_by` en formato `archivo:línea` existente en `repo_root`).\n"
    "4. Convergencia física anti-trampa y protección de manifiesto: `audit_convergence_block` comprueba que el "
    "SHA-256 en disco cambió y corre `floor_guard` antes de cerrar hallazgos P0/P1; `audit_inspect_vps_and_manifest` "
    "usa `manifest_action='skip'` por defecto para no sobrescribir manifiestos previos.\n"
    "5. Integridad funcional y Red Team autorizado: ejecuta `audit_functional_integrity` (con `run_project_tests=True` "
    "cuando desees validar la suite real) para detectar botones/acciones sin handler, slots rotos o con aridad incompatible, "
    "funciones truncadas/huecas, comandos/atajos desconectados (incluido KGlobalAccel), entrypoints/imports rotos y "
    "regresiones frente a `HEAD`; usa `audit_security_redteam` para análisis adversarial grey-box, cadenas MITRE ATT&CK y "
    "sondeos HTTP/API autorizados y acotados con evidencia SHA-256.\n"
    "6. Edición asistida segura y recursos bajo demanda: usa `edit_assisted_guardrails(mode='preflight')` antes de "
    "editar, `mode='floor_guard'` después de editar, y consulta `audit://ledger/summary`, `audit://findings/open` "
    "y `audit://env/tools-status` para estado compacto sin saturar la ventana de contexto."
)

# Reusable official MCP ToolAnnotations profiles
# open_world_hint=True ONLY on audit_security_whitebox (optional OSV), audit_security_redteam (optional authorized target_base_url), and audit_inspect_vps_and_manifest (optional target_url).
_READ_ONLY_LOCAL = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=False,
)
_READ_ONLY_NETWORK = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=True,
)
_AUDIT_STATE_IDEMPOTENT = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=False,
)
_AUDIT_STATE_APPEND = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=False,
    idempotent_hint=False,
    open_world_hint=False,
)
_AUDIT_STATE_NETWORK = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=True,
)

# Active session context tracked for on-demand audit://* resources: (repo_root, audit_dir)
_LAST_SESSION_CONTEXT: tuple[Path, Path] | None = None


def _require_repo_dir(repo_root: str) -> Path:
    raw = (repo_root or "").strip()
    if not raw or "\x00" in raw:
        raise ValueError("repo_root cannot be empty.")
    root = Path(raw).resolve()
    if not root.is_dir():
        raise ValueError(f"repo_root does not exist or is not a directory: {repo_root}")
    return root


def _bind_session_context(repo_root: str, audit_dir: str = ".fdc-audit") -> tuple[Path, Path]:
    global _LAST_SESSION_CONTEXT
    root = _require_repo_dir(repo_root)
    out = resolve_audit_dir(root, audit_dir)
    _LAST_SESSION_CONTEXT = (root, out)
    return root, out


def _resolve_active_context() -> tuple[Path | None, Path]:
    if _LAST_SESSION_CONTEXT is not None:
        return _LAST_SESSION_CONTEXT
    env_dir = os.environ.get("FDC_AUDIT_DIR", "").strip()
    if env_dir:
        p = Path(env_dir).resolve()
        return p.parent, p
    cwd = Path.cwd().resolve()
    return cwd, (cwd / ".fdc-audit").resolve()


try:
    mcp = _BaseMCP(
        "fdc-audit",
        title="FDC Audit — Full-Application Audit, White-Box & Red-Team Security, Functional Integrity & Assisted Editing",
        description=(
            "Cross-platform MCP server for 9-pillar full-application audits, cryptographic anti-hallucination "
            "verification, authorized Red Team assessment, functional integrity, CycloneDX v1.5 SBOM, SARIF v2.1.0, "
            "PRR runbooks, and assisted code-editing guardrails."
        ),
        instructions=SERVER_INSTRUCTIONS,
        version=__version__,
    )
except TypeError:  # pragma: no cover - mcp v1 fallback
    mcp = _BaseMCP("fdc-audit")


# ---------------------------------------------------------------------------
# Pillar 1 & 2: Recon, Ledger, Anti-Hallucination, Disprove Pass, SBOM, Loop
# ---------------------------------------------------------------------------


@mcp.tool(
    name="audit_init_and_recon",
    description=(
        "Pillar 1+2: Scan repository stack, frameworks, manifests and entry points "
        "(HTTP, WebSockets, queues, cron, CLI) and initialize/sync SHA-256 coverage-ledger.json."
    ),
    annotations=_AUDIT_STATE_IDEMPOTENT,
    structured_output=True,
)
def audit_init_and_recon(
    repo_root: Annotated[str, Field(description="Absolute or relative path to the target repository root directory.")],
    audit_dir: Annotated[
        str,
        Field(description="Directory where audit artifacts are stored (default '.fdc-audit', confined inside repo_root if relative)."),
    ] = ".fdc-audit",
    max_files: Annotated[
        int,
        Field(
            description=(
                "Maximum number of files per unit in coverage-ledger.json. "
                "Controls unit partitioning only and NEVER truncates the total files scanned in the repository."
            )
        ),
    ] = 12,
    max_bytes: Annotated[
        int,
        Field(
            description=(
                "Maximum byte budget per unit in coverage-ledger.json. "
                "Controls unit partitioning only and NEVER truncates the total files scanned in the repository."
            )
        ),
    ] = 96000,
    scope: Annotated[
        tuple[str, ...],
        BeforeValidator(normalize_str_tuple),
        Field(description="Optional list of relative subdirectories/files to restrict ledger partitioning."),
    ] = (),
    exclude: Annotated[
        tuple[str, ...],
        BeforeValidator(normalize_str_tuple),
        Field(description="Optional list of relative subdirectories/files to exclude from ledger partitioning."),
    ] = (),
) -> InitReconOutput:
    root, out = _bind_session_context(repo_root, audit_dir)
    recon = scan_architecture_and_entrypoints(root)
    ledger = init_or_update_coverage_ledger(
        root, out, max_files=max_files, max_bytes=max_bytes, scope=scope, exclude=exclude
    )
    record_pillar_execution(
        out,
        tool_name="audit_init_and_recon",
        pillar_id="pillar_2_recon_and_sbom",
        scope=scope,
        items_inspected=int(ledger.get("total_files", 0)),
    )
    return {
        "recon": recon,
        "ledger_summary": {k: v for k, v in ledger.items() if k != "units"},
        "units": [{k: v for k, v in u.items() if k != "file_hashes"} for u in ledger["units"]],
    }


@mcp.tool(
    name="audit_generate_sbom",
    description="Pillar 2: Generate a CycloneDX v1.5 JSON SBOM (direct & transitive deps) with graceful scanner degradation notes.",
    annotations=_AUDIT_STATE_IDEMPOTENT,
    structured_output=True,
)
def audit_generate_sbom(
    repo_root: Annotated[str, Field(description="Path to the target repository root directory.")],
    audit_dir: Annotated[
        str,
        Field(description="Directory where sbom.cdx.json and receipts are written (default '.fdc-audit')."),
    ] = ".fdc-audit",
) -> SbomOutput:
    root, out = _bind_session_context(repo_root, audit_dir)
    res = generate_cyclonedx_sbom(root, out)
    record_pillar_execution(
        out,
        tool_name="audit_generate_sbom",
        pillar_id="pillar_2_recon_and_sbom",
        tool_notes=res.get("tool_notes"),
        items_inspected=int(res.get("component_count", 0)),
    )
    return res  # type: ignore[return-value]


@mcp.tool(
    name="audit_verify_evidence",
    description=(
        "Pillar 1 (Anti-Hallucination): Deterministically verify file existence, line range, literal code excerpt, "
        "SHA-256 hash, and AST/syntax validity directly on disk before any finding is accepted."
    ),
    annotations=_READ_ONLY_LOCAL,
    structured_output=True,
)
def audit_verify_evidence(
    repo_root: Annotated[str, Field(description="Path to the target repository root directory.")],
    file_rel: Annotated[str, Field(description="Repository-relative POSIX path to the file containing the evidence.")],
    start_line: Annotated[int, Field(description="1-based starting line number of the evidence span.")],
    end_line: Annotated[int, Field(description="1-based inclusive ending line number of the evidence span.")],
    literal_excerpt: Annotated[str, Field(description="Exact literal code snippet expected within start_line..end_line on disk.")],
) -> VerifyEvidenceOutput:
    root = _require_repo_dir(repo_root)
    return verify_evidence_on_disk(root, file_rel, start_line, end_line, literal_excerpt)  # type: ignore[return-value]


@mcp.tool(
    name="audit_disprove_candidate",
    description=(
        "Pillar 1 (Adversarial Disprove Pass): Search the repository for category-relevant & global defenses "
        "that may neutralize a candidate finding, and mint the cryptographic session verification_token required "
        "by audit_record_finding ONLY when literal_excerpt is verified inline or an exact prior audit_verify_evidence "
        "record exists in the current session."
    ),
    annotations=_READ_ONLY_LOCAL,
    structured_output=True,
)
def audit_disprove_candidate(
    repo_root: Annotated[str, Field(description="Path to the target repository root directory.")],
    file_rel: Annotated[str, Field(description="Repository-relative POSIX path to the candidate file.")],
    start_line: Annotated[int, Field(description="1-based starting line number of the candidate span.")],
    end_line: Annotated[int, Field(description="1-based inclusive ending line number of the candidate span.")],
    category: Annotated[str, Field(description="Vulnerability or quality category used to filter relevant defenses (e.g. 'sqli', 'auth', 'rate_limit').")],
    claim_summary: Annotated[str, Field(description="Concise technical statement of the candidate defect under adversarial review.")],
    literal_excerpt: Annotated[
        str,
        Field(description="Optional literal code snippet for consolidated 1-step disk verification + token minting."),
    ] = "",
) -> DisproveOutput:
    root = _require_repo_dir(repo_root)
    return run_disprove_pass(  # type: ignore[return-value]
        root,
        file_rel,
        start_line,
        end_line,
        category,
        claim_summary,
        literal_excerpt=literal_excerpt,
    )


@mcp.tool(
    name="audit_record_finding",
    description=(
        "Pillar 1 (Quality Gate, Cryptographic Anti-Skip Gate & Triple Verdict): Persist a finding ONLY when a "
        "valid mandatory session verification_token (minted after disk verification + Disprove Pass) is supplied, "
        "enforcing 'confirmado' (requiring reachability, input_control, impact, remediation + Prove-It on P0/P1), "
        "'requiere_validacion' (requiring non-empty holds_if), or 'rechazado' (requiring disk-verified 'file:line')."
    ),
    annotations=_AUDIT_STATE_IDEMPOTENT,
    structured_output=True,
)
def audit_record_finding(
    repo_root: Annotated[str, Field(description="Path to the target repository root directory.")],
    finding_id: Annotated[str, Field(description="Unique identifier for the finding (e.g. 'F-001').")],
    title: Annotated[str, Field(description="Short descriptive title of the finding.")],
    domain: Annotated[str, Field(description="Audit domain or attack class (e.g. 'security', '04_network_and_ssrf').")],
    category: Annotated[str, Field(description="Specific defect category (e.g. 'sqli', 'idor', 'wcag_contrast').")],
    verdict: Annotated[
        VerdictLiteral,
        BeforeValidator(normalize_verdict),
        Field(description="Strict triple verdict: 'confirmado', 'requiere_validacion', or 'rechazado' (aliases like 'confirmed' normalized)."),
    ],
    severity: Annotated[
        SeverityInputLiteral,
        BeforeValidator(normalize_severity),
        Field(description="Canonical severity: 'P0_critico', 'P1_alto', 'P2_medio', or 'P3_bajo' (aliases like 'P0'/'critical' normalized)."),
    ],
    file_rel: Annotated[str, Field(description="Repository-relative POSIX path to the file containing the finding.")],
    start_line: Annotated[int, Field(description="1-based starting line number verified on disk.")],
    end_line: Annotated[int, Field(description="1-based inclusive ending line number verified on disk.")],
    literal_excerpt: Annotated[str, Field(description="Exact literal code snippet verified on disk.")],
    summary: Annotated[str, Field(description="Technical explanation of the finding and its root cause.")],
    verification_token: Annotated[
        str,
        Field(description="Mandatory cryptographic HMAC-SHA256 session token minted by audit_disprove_candidate."),
    ],
    audit_dir: Annotated[
        str,
        Field(description="Directory where findings.json is stored (default '.fdc-audit', confined inside repo_root if relative)."),
    ] = ".fdc-audit",
    reachability: Annotated[str, Field(description="Required when verdict='confirmado': execution path reaching the vulnerable code.")] = "",
    input_control: Annotated[str, Field(description="Required when verdict='confirmado': how untrusted input controls the sink.")] = "",
    impact: Annotated[str, Field(description="Required when verdict='confirmado': concrete security or operational impact.")] = "",
    remediation: Annotated[str, Field(description="Required when verdict='confirmado': minimal effective remediation guidance.")] = "",
    holds_if: Annotated[str, Field(description="Required when verdict='requiere_validacion': external condition deciding exploitability.")] = "",
    neutralized_by: Annotated[str, Field(description="Required when verdict='rechazado': verified 'file:line' (or 'file:start-end') of the neutralizing defense.")] = "",
    disprove_notes: Annotated[str, Field(description="Optional notes documenting the adversarial Disprove Pass analysis.")] = "",
    cwe_id: Annotated[str, Field(description="Optional MITRE CWE identifier (e.g. 'CWE-89').")] = "",
    wstg_id: Annotated[str, Field(description="Optional OWASP WSTG identifier (e.g. 'WSTG-INPV-05').")] = "",
    attack_id: Annotated[str, Field(description="Optional MITRE ATT&CK technique identifier (e.g. 'T1190').")] = "",
    traffic_evidence_ids: Annotated[
        tuple[str, ...],
        BeforeValidator(normalize_str_tuple),
        Field(description="Optional Red Team HTTP traffic receipt IDs (e.g. ['RT-EV-002']) verified fail-closed against <audit_dir>/redteam-traffic-evidence.json."),
    ] = (),
    cvss_base: Annotated[float | None, Field(description="Optional base CVSS v3.1 score (0.0 to 10.0) for context-adjusted prioritization.")] = None,
    exposure: Annotated[
        ExposureLiteral,
        BeforeValidator(normalize_exposure),
        Field(description="Exposure surface for CVSS adjustment: 'internet', 'authenticated', 'internal', or 'local'."),
    ] = "internal",
    asset_criticality: Annotated[
        AssetCriticalityLiteral,
        BeforeValidator(normalize_asset_criticality),
        Field(description="Asset criticality for CVSS adjustment: 'critical', 'high', 'medium', or 'low'."),
    ] = "medium",
    unit_id: Annotated[str, Field(description="Optional coverage-ledger unit identifier associated with this finding.")] = "",
    report_language: Annotated[
        ReportLanguage,
        BeforeValidator(normalize_report_language),
        Field(description="Language for generated Prove-It test comments: 'es' or 'en' (default 'es')."),
    ] = "es",
) -> RecordFindingOutput:
    root, out = _bind_session_context(repo_root, audit_dir)
    res = validate_and_record_finding(
        out,
        root,
        finding_id=finding_id,
        title=title,
        domain=domain,
        category=category,
        verdict=verdict,
        severity=severity,
        file_rel=file_rel,
        start_line=start_line,
        end_line=end_line,
        literal_excerpt=literal_excerpt,
        summary=summary,
        verification_token=verification_token,
        reachability=reachability,
        input_control=input_control,
        impact=impact,
        remediation=remediation,
        holds_if=holds_if,
        neutralized_by=neutralized_by,
        disprove_notes=disprove_notes,
        cwe_id=cwe_id,
        wstg_id=wstg_id,
        attack_id=attack_id,
        traffic_evidence_ids=traffic_evidence_ids,
        cvss_base=cvss_base,
        exposure=exposure,
        asset_criticality=asset_criticality,
        unit_id=unit_id,
        report_language=report_language,
    )
    if res.get("accepted"):
        record_pillar_execution(
            out,
            tool_name="audit_record_finding",
            pillar_id="pillar_1_version_and_verification",
            items_inspected=1,
        )
    return res  # type: ignore[return-value]


@mcp.tool(
    name="audit_check_version_docs",
    description=(
        "Pillar 1: Contrast source code against declared language/framework versions in project manifests "
        "to detect deprecated or removed APIs linked to official documentation."
    ),
    annotations=_READ_ONLY_LOCAL,
    structured_output=True,
)
def audit_check_version_docs(
    repo_root: Annotated[str, Field(description="Path to the target repository root directory.")],
    audit_dir: Annotated[
        str,
        Field(description="Directory where execution receipts are recorded (default '.fdc-audit')."),
    ] = ".fdc-audit",
) -> VersionDocsOutput:
    root, out = _bind_session_context(repo_root, audit_dir)
    res = check_version_docs(root)
    record_pillar_execution(
        out,
        tool_name="audit_check_version_docs",
        pillar_id="pillar_1_version_and_verification",
        items_inspected=len(res.get("declared_versions") or {}),
    )
    return res  # type: ignore[return-value]


@mcp.tool(
    name="audit_convergence_block",
    description=(
        "Pillar 1 (Closed-Loop Convergence): Control auditar -> corregir -> re-auditar per block/unit with "
        "max_iterations safety cap, physical SHA-256 change verification, and internal Floor Guard checks before "
        "closing P0/P1 findings or advancing blocks."
    ),
    annotations=_AUDIT_STATE_APPEND,
    structured_output=True,
)
def audit_convergence_block(
    repo_root: Annotated[str, Field(description="Path to the target repository root directory.")],
    block_id: Annotated[str, Field(description="Identifier of the convergence block or coverage-ledger unit (e.g. 'u001').")],
    audit_dir: Annotated[
        str,
        Field(description="Directory storing convergence-state.json and findings.json (default '.fdc-audit')."),
    ] = ".fdc-audit",
    action: Annotated[
        ConvergenceActionLiteral,
        BeforeValidator(normalize_convergence_action),
        Field(description="Convergence action: 'status', 'start_audit', 'mark_fixed', 're_audit', or 'set_unit_status'."),
    ] = "status",
    max_iterations: Annotated[int, Field(description="Maximum audit-fix-reaudit iterations before tripping the circuit breaker.")] = 3,
    resolved_finding_ids: Annotated[
        tuple[str, ...],
        BeforeValidator(normalize_str_tuple),
        Field(description="Optional list of finding IDs claimed fixed (verified physically via disk SHA-256 change + Floor Guard)."),
    ] = (),
    notes: Annotated[str, Field(description="Optional audit notes recorded in block history or unit note.")] = "",
    unit_status: Annotated[
        UnitStatusParamLiteral,
        BeforeValidator(normalize_unit_status_param),
        Field(description="Target ledger unit status when action='set_unit_status': '', 'planned', 'candidate', 'covered', 'deferred', or 'blocked'."),
    ] = "",
) -> ConvergenceOutput:
    root, out = _bind_session_context(repo_root, audit_dir)
    return manage_convergence_block(  # type: ignore[return-value]
        out,
        root,
        block_id=block_id,
        action=action,
        max_iterations=max_iterations,
        resolved_finding_ids=resolved_finding_ids,
        notes=notes,
        unit_status=unit_status,
    )


# ---------------------------------------------------------------------------
# Pillars 3-7: Clean Code/Perf, Polyglot/Concurrency, Security, UI/UX, Deploy
# ---------------------------------------------------------------------------


@mcp.tool(
    name="audit_clean_code_and_perf",
    description=(
        "Pillar 3 + Binary Safety: Detect dead/unreachable code, unused imports (honoring __all__), debug prints, "
        "commented blocks, AST duplicate/wrapper functions, missing docstrings vs redundant comments, cyclomatic "
        "complexity, N+1 queries, sync blocking calls inside async def, resource leaks, and binary/buffer bounds risks."
    ),
    annotations=_READ_ONLY_LOCAL,
    structured_output=True,
)
def audit_clean_code_and_perf(
    repo_root: Annotated[str, Field(description="Path to the target repository root directory.")],
    scope: Annotated[
        tuple[str, ...],
        BeforeValidator(normalize_str_tuple),
        Field(description="Optional list of relative subdirectories/files to scan."),
    ] = (),
    complexity_threshold: Annotated[int, Field(description="Cyclomatic complexity threshold above which functions are flagged (default 10).")] = 10,
    audit_dir: Annotated[
        str,
        Field(description="Directory where execution receipts are recorded (default '.fdc-audit')."),
    ] = ".fdc-audit",
) -> CleanCodeOutput:
    root, out = _bind_session_context(repo_root, audit_dir)
    res = analyze_clean_code_and_perf(root, scope=scope, complexity_threshold=complexity_threshold)
    record_pillar_execution(
        out,
        tool_name="audit_clean_code_and_perf",
        pillar_id="pillar_3_clean_code_and_perf",
        scope=scope,
        items_inspected=int(res.get("files_analyzed", 0)),
    )
    return res  # type: ignore[return-value]


@mcp.tool(
    name="audit_polyglot_and_concurrency",
    description=(
        "Pillar 4: Cross-check backend vs frontend API routes and snake_case/camelCase contracts (AST-backed), "
        "float-for-money, naive datetimes, stack trace leaks, unbounded pagination, unrated auth routes, missing "
        "transactional locks (FOR UPDATE), and WebSocket/real-time server authority."
    ),
    annotations=_READ_ONLY_LOCAL,
    structured_output=True,
)
def audit_polyglot_and_concurrency(
    repo_root: Annotated[str, Field(description="Path to the target repository root directory.")],
    scope: Annotated[
        tuple[str, ...],
        BeforeValidator(normalize_str_tuple),
        Field(description="Optional list of relative subdirectories/files to scan."),
    ] = (),
    audit_dir: Annotated[
        str,
        Field(description="Directory where execution receipts are recorded (default '.fdc-audit')."),
    ] = ".fdc-audit",
) -> PolyglotOutput:
    root, out = _bind_session_context(repo_root, audit_dir)
    res = analyze_polyglot_and_concurrency(root, scope=scope)
    record_pillar_execution(
        out,
        tool_name="audit_polyglot_and_concurrency",
        pillar_id="pillar_4_polyglot_and_concurrency",
        scope=scope,
        items_inspected=int(res.get("backend_route_count", 0)) + int(res.get("frontend_api_call_count", 0)),
    )
    return res  # type: ignore[return-value]


@mcp.tool(
    name="audit_security_whitebox",
    description=(
        "Pillar 5: White-box security scan across 11 attack domains (Python AST-backed for eval/exec/deser/SQLi), "
        "sibling-route auth matrix (IDOR/priv-esc), scope substitution, working-tree & Git-history secret scanning, "
        "optional CLI/OSV SCA with graceful degradation, offline CWE enrichment, and exposure-adjusted CVSS v3.1."
    ),
    annotations=_READ_ONLY_NETWORK,
    structured_output=True,
)
def audit_security_whitebox(
    repo_root: Annotated[str, Field(description="Path to the target repository root directory.")],
    scope: Annotated[
        tuple[str, ...],
        BeforeValidator(normalize_str_tuple),
        Field(description="Optional list of relative subdirectories/files to scan."),
    ] = (),
    exposure: Annotated[
        ExposureLiteral,
        BeforeValidator(normalize_exposure),
        Field(description="Exposure surface for CVSS scoring: 'internet', 'authenticated', 'internal', or 'local'."),
    ] = "internal",
    asset_criticality: Annotated[
        AssetCriticalityLiteral,
        BeforeValidator(normalize_asset_criticality),
        Field(description="Asset criticality for CVSS scoring: 'critical', 'high', 'medium', or 'low'."),
    ] = "high",
    scan_git_history: Annotated[bool, Field(description="Whether to scan recent Git commit diffs for leaked secrets.")] = True,
    allow_osv_network: Annotated[bool, Field(description="Whether to allow outbound polyglot CVE queries to api.osv.dev for PyPI, npm, and Go dependencies.")] = False,
    audit_dir: Annotated[
        str,
        Field(description="Directory where execution receipts are recorded (default '.fdc-audit')."),
    ] = ".fdc-audit",
) -> SecurityWhiteboxOutput:
    root, out = _bind_session_context(repo_root, audit_dir)
    res = analyze_security_whitebox(
        root,
        scope=scope,
        exposure=exposure,
        asset_criticality=asset_criticality,
        scan_git_history=scan_git_history,
        allow_osv_network=allow_osv_network,
    )
    record_pillar_execution(
        out,
        tool_name="audit_security_whitebox",
        pillar_id="pillar_5_security_whitebox",
        scope=scope,
        tool_notes=res.get("tool_notes"),
        items_inspected=int(res.get("domain_hits_count", 0))
        + len(res.get("secrets_working_tree") or [])
        + len(res.get("secrets_git_history") or []),
    )
    return res  # type: ignore[return-value]


@mcp.tool(
    name="audit_security_redteam",
    description=(
        "Pillar 9 (Authorized Red Team & Adversarial Assessment): Harvest grey-box attack surface, detect "
        "client-side-only auth gates, API/protocol abuse vectors (mass assignment, JWT alg confusion, OAuth "
        "redirect_uri bypass, IP header spoofing, credentialed CORS, SSTI, XXE) mapped to MITRE ATT&CK, OWASP WSTG "
        "and CWE, synthesize multi-step kill-chains & safe reproduction harnesses, and optionally run strictly "
        "scope-gated non-destructive HTTP/API probing with SHA-256 traffic receipts."
    ),
    annotations=_READ_ONLY_NETWORK,
    structured_output=True,
)
def audit_security_redteam(
    repo_root: Annotated[str, Field(description="Path to the target repository root directory.")],
    scope: Annotated[
        tuple[str, ...],
        BeforeValidator(normalize_str_tuple),
        Field(description="Optional list of relative subdirectories/files to scan."),
    ] = (),
    exposure: Annotated[
        ExposureLiteral,
        BeforeValidator(normalize_exposure),
        Field(description="Exposure surface for CVSS scoring: 'internet', 'authenticated', 'internal', or 'local'."),
    ] = "internet",
    asset_criticality: Annotated[
        AssetCriticalityLiteral,
        BeforeValidator(normalize_asset_criticality),
        Field(description="Asset criticality for CVSS scoring: 'critical', 'high', 'medium', or 'low'."),
    ] = "high",
    target_base_url: Annotated[
        str,
        Field(description="Optional authorized http(s):// base URL for non-destructive live HTTP/API adversarial probing."),
    ] = "",
    authorized_hosts: Annotated[
        tuple[str, ...],
        BeforeValidator(normalize_str_tuple),
        Field(description="Explicit allowlist of authorized target hostnames required before live probing any non-loopback target_base_url."),
    ] = (),
    allow_private_target: Annotated[
        bool,
        Field(description="Allow probing loopback/private staging targets (cloud metadata and link-local ranges remain unconditionally blocked)."),
    ] = False,
    probe_paths: Annotated[
        tuple[str, ...],
        BeforeValidator(normalize_str_tuple),
        Field(description="Optional API paths (e.g. '/api/admin/users') to test for two-identity BOLA/BFLA authorization differentials."),
    ] = (),
    low_privilege_headers: Annotated[
        dict[str, str],
        BeforeValidator(normalize_headers_dict),
        Field(
            description="Optional HTTP headers for a low-privilege test identity used in read-only BOLA/BFLA checks.",
            json_schema_extra={"default": {}},
        ),
    ] = None,
    high_privilege_headers: Annotated[
        dict[str, str],
        BeforeValidator(normalize_headers_dict),
        Field(
            description="Optional HTTP headers for a high-privilege baseline identity used in read-only BOLA/BFLA checks.",
            json_schema_extra={"default": {}},
        ),
    ] = None,
    max_requests: Annotated[
        int,
        Field(description="Hard cap on total outbound HTTP requests sent during live probing (clamped between 1 and 25, default 12)."),
    ] = 12,
    audit_dir: Annotated[
        str,
        Field(description="Directory where execution receipts and redteam-traffic-evidence.json are recorded (default '.fdc-audit')."),
    ] = ".fdc-audit",
) -> RedTeamOutput:
    root, out = _bind_session_context(repo_root, audit_dir)
    res = analyze_security_redteam(
        root,
        out,
        scope=scope,
        exposure=exposure,
        asset_criticality=asset_criticality,
        target_base_url=target_base_url,
        authorized_hosts=authorized_hosts,
        allow_private_target=allow_private_target,
        probe_paths=probe_paths,
        low_privilege_headers=low_privilege_headers,
        high_privilege_headers=high_privilege_headers,
        max_requests=max_requests,
    )
    record_pillar_execution(
        out,
        tool_name="audit_security_redteam",
        pillar_id="pillar_9_security_redteam",
        scope=scope,
        items_inspected=int(res.get("files_analyzed", 0)),
    )
    return RedTeamOutput(
        files_analyzed=int(res.get("files_analyzed", 0)),
        mode=str(res.get("mode", "greybox_static")),
        attack_surface=dict(res.get("attack_surface") or {}),
        client_side_auth_gate_bypasses=list(res.get("client_side_auth_gate_bypasses") or []),
        adversarial_vectors_count=int(res.get("adversarial_vectors_count", 0)),
        adversarial_vectors=list(res.get("adversarial_vectors") or []),
        attack_chains=list(res.get("attack_chains") or []),
        reproduction_harnesses=list(res.get("reproduction_harnesses") or []),
        live_http_probes=dict(res.get("live_http_probes") or {}),
        traffic_evidence_file=str(res.get("traffic_evidence_file", "")),
        scope_gate=dict(res.get("scope_gate") or {}),
    )


@mcp.tool(
    name="audit_primitives_and_chains",
    description=(
        "Pillar 5 (Primitive Chaining): Record partial cross-module weaknesses (action='record'), list stored "
        "primitives (action='list'), or compute multi-step attack chains (action='analyze')."
    ),
    annotations=_AUDIT_STATE_IDEMPOTENT,
    structured_output=True,
)
def audit_primitives_and_chains(
    audit_dir: Annotated[
        str,
        Field(description="Directory storing primitives.json (default '.fdc-audit', confined inside repo_root if relative)."),
    ] = ".fdc-audit",
    action: Annotated[
        PrimitivesActionLiteral,
        Field(description="Operation to perform: 'record', 'analyze', or 'list' (default 'analyze')."),
    ] = "analyze",
    primitive_id: Annotated[str, Field(description="Unique identifier for the primitive when action='record' (e.g. 'P-001').")] = "",
    title: Annotated[str, Field(description="Short title describing the partial weakness when action='record'.")] = "",
    file_rel: Annotated[str, Field(description="Repository-relative file path where the primitive occurs.")] = "",
    line: Annotated[int, Field(description="1-based line number of the primitive.")] = 1,
    grants: Annotated[str, Field(description="Capability or state granted by exploiting this primitive.")] = "",
    requires: Annotated[str, Field(description="Precondition or capability required to trigger this primitive.")] = "",
    domain: Annotated[str, Field(description="Security domain label for this primitive (default 'general').")] = "general",
    notes: Annotated[str, Field(description="Optional context notes for this primitive.")] = "",
    repo_root: Annotated[str, Field(description="Optional repository root path used to resolve relative audit_dir.")] = "",
) -> PrimitivesOutput:
    if repo_root.strip():
        _root, out = _bind_session_context(repo_root, audit_dir)
    else:
        base_root, _ = _resolve_active_context()
        out = resolve_audit_dir(base_root or Path.cwd().resolve(), audit_dir)
    prim = None
    if action == "record":
        prim = {
            "id": primitive_id,
            "title": title,
            "file": file_rel,
            "line": line,
            "grants": grants,
            "requires": requires,
            "domain": domain,
            "notes": notes,
        }
    return manage_primitives_and_chains(out, action=action, primitive=prim)  # type: ignore[return-value]


@mcp.tool(
    name="audit_frontend_uiux",
    description=(
        "Pillar 6 (UI/UX & Desktop QSS Quality): Audit WCAG 2.2 AA contrast ratios (web CSS/HTML/JSX/TSX + Qt QSS), "
        "keyboard/ARIA accessibility, focus ring removals, card nesting depth, stray hex vs design tokens, "
        "tabular-nums on tables, loading/empty/error states, CLS image dimensions, and GPU-safe animations."
    ),
    annotations=_READ_ONLY_LOCAL,
    structured_output=True,
)
def audit_frontend_uiux(
    repo_root: Annotated[str, Field(description="Path to the target repository root directory.")],
    scope: Annotated[
        tuple[str, ...],
        BeforeValidator(normalize_str_tuple),
        Field(description="Optional list of relative subdirectories/files to scan."),
    ] = (),
    audit_dir: Annotated[
        str,
        Field(description="Directory where execution receipts are recorded (default '.fdc-audit')."),
    ] = ".fdc-audit",
) -> FrontendUiuxOutput:
    root, out = _bind_session_context(repo_root, audit_dir)
    res = analyze_frontend_uiux(root, scope=scope)
    record_pillar_execution(
        out,
        tool_name="audit_frontend_uiux",
        pillar_id="pillar_6_frontend_uiux",
        scope=scope,
        items_inspected=int(res.get("ui_files_analyzed", 0)) + int(res.get("qss_files_analyzed", 0)),
    )
    return res  # type: ignore[return-value]


@mcp.tool(
    name="audit_deploy_and_migrations",
    description=(
        "Pillar 7: Audit SQL/ORM migrations under Expand-Contract (blocking DROP/TRUNCATE/un-defaulted NOT NULL), "
        "cross-check env vars vs .env.example, detect debug/localhost leaks, and harden Dockerfile, docker-compose "
        "(DOCKER-USER firewall bypass), Nginx/Caddy (duplicate headers COUNT=1), and systemd."
    ),
    annotations=_READ_ONLY_LOCAL,
    structured_output=True,
)
def audit_deploy_and_migrations(
    repo_root: Annotated[str, Field(description="Path to the target repository root directory.")],
    audit_dir: Annotated[
        str,
        Field(description="Directory where execution receipts are recorded (default '.fdc-audit')."),
    ] = ".fdc-audit",
) -> DeployMigrationsOutput:
    root, out = _bind_session_context(repo_root, audit_dir)
    res = _audit_deploy_and_migrations(root)
    record_pillar_execution(
        out,
        tool_name="audit_deploy_and_migrations",
        pillar_id="pillar_7_deploy_and_vps",
        items_inspected=len(res.get("migration_expand_contract_risks") or [])
        + len(res.get("infra_hardening_issues") or [])
        + int((res.get("env_parity") or {}).get("vars_in_code_count", 0)),
    )
    return res  # type: ignore[return-value]


@mcp.tool(
    name="audit_inspect_vps_and_manifest",
    description=(
        "Pillar 7: Inspect sensitive file permissions, 5xx logs, optional read-only TLS/security headers on target_url, "
        "and optionally verify or generate the SHA-256 integrity manifest (defaults to manifest_action='skip' to "
        "protect any existing integrity manifest from accidental overwrites)."
    ),
    annotations=_AUDIT_STATE_NETWORK,
    structured_output=True,
)
def audit_inspect_vps_and_manifest(
    repo_root: Annotated[str, Field(description="Path to the target repository root directory.")],
    audit_dir: Annotated[
        str,
        Field(description="Directory for manifest storage and execution receipts (default '.fdc-audit')."),
    ] = ".fdc-audit",
    manifest_action: Annotated[
        ManifestActionLiteral,
        Field(description="Manifest operation: 'skip' (default, never overwrites), 'verify' (read-only), or 'generate' (explicit write)."),
    ] = "skip",
    target_url: Annotated[str, Field(description="Optional http(s):// URL for non-aggressive read-only TLS, header, and exposure checks.")] = "",
    log_file: Annotated[str, Field(description="Optional local log file path (confined inside repo_root) to scan for recent 5xx errors.")] = "",
    allow_private_target: Annotated[
        bool,
        Field(description="Allow inspecting private or loopback targets on target_url for local/LAN staging (cloud metadata link-local addresses remain blocked)."),
    ] = False,
) -> InspectVpsOutput:
    root, out = _bind_session_context(repo_root, audit_dir)
    res = inspect_vps_and_manifest(
        root,
        out,
        manifest_action=manifest_action,
        target_url=target_url,
        log_file=log_file,
        allow_private_target=allow_private_target,
    )
    record_pillar_execution(
        out,
        tool_name="audit_inspect_vps_and_manifest",
        pillar_id="pillar_7_deploy_and_vps",
        items_inspected=int((res.get("manifest") or {}).get("file_count", 0))
        + len(res.get("file_permission_issues") or []),
    )
    return res  # type: ignore[return-value]


@mcp.tool(
    name="audit_functional_integrity",
    description=(
        "Functional & Behavioral Integrity: Verify the application will not break at runtime — detects unwired UI "
        "buttons/actions/shortcuts (Qt PySide6/PyQt6, Tkinter, React/Vue/HTML), broken or mismatched signal/slot "
        "handlers, accidental immediate calls in .connect(fn()), truncated/hollow functions & LLM ellipsis markers, "
        "broken return contracts, unhandled CLI/IPC/KGlobalAccel commands, unmounted API routers, broken entrypoints "
        "& internal imports, regressions vs git HEAD, and optionally runs the project's test suite headlessly."
    ),
    annotations=_READ_ONLY_LOCAL,
    structured_output=True,
)
def audit_functional_integrity(
    repo_root: Annotated[str, Field(description="Path to the target repository root directory.")],
    scope: Annotated[
        tuple[str, ...],
        BeforeValidator(normalize_str_tuple),
        Field(description="Optional list of relative subdirectories/files to scan."),
    ] = (),
    run_project_tests: Annotated[
        bool,
        Field(description="Whether to execute the repository's native test suite headlessly (QT_QPA_PLATFORM=offscreen)."),
    ] = False,
    test_timeout_seconds: Annotated[
        int,
        Field(description="Maximum timeout in seconds when run_project_tests=True (default 90)."),
    ] = 90,
    compare_git_head: Annotated[
        bool,
        Field(description="Whether to compare modified Python files against git HEAD to catch hollowed functions or disconnected UI handlers."),
    ] = True,
    audit_dir: Annotated[
        str,
        Field(description="Directory where execution receipts are recorded (default '.fdc-audit')."),
    ] = ".fdc-audit",
) -> FunctionalIntegrityOutput:
    root, out = _bind_session_context(repo_root, audit_dir)
    res = analyze_functional_integrity(
        root,
        scope=scope,
        run_project_tests=run_project_tests,
        test_timeout_seconds=test_timeout_seconds,
        compare_git_head=compare_git_head,
    )
    record_pillar_execution(
        out,
        tool_name="audit_functional_integrity",
        pillar_id="pillar_8_functional_integrity",
        scope=scope,
        items_inspected=int(res.get("files_analyzed", 0)),
    )
    return FunctionalIntegrityOutput(
        files_analyzed=int(res.get("files_analyzed", 0)),
        functional_health_passed=bool(res.get("functional_health_passed", False)),
        total_issues=int(res.get("total_issues", 0)),
        blocking_issues_count=int(res.get("blocking_issues_count", 0)),
        metrics=dict(res.get("metrics") or {}),
        unwired_ui_controls=list(res.get("unwired_ui_controls") or []),
        broken_event_handlers=list(res.get("broken_event_handlers") or []),
        truncated_or_hollow_functions=list(res.get("truncated_or_hollow_functions") or []),
        broken_commands_and_shortcuts=list(res.get("broken_commands_and_shortcuts") or []),
        broken_entrypoints_and_imports=list(res.get("broken_entrypoints_and_imports") or []),
        regressions_vs_git_head=list(res.get("regressions_vs_git_head") or []),
        test_execution=dict(res.get("test_execution") or {}),
    )


# ---------------------------------------------------------------------------
# Assisted Code-Editing Guardrails & Pillar 8 Deliverables
# ---------------------------------------------------------------------------


@mcp.tool(
    name="edit_assisted_guardrails",
    description=(
        "Assisted Code Editing: mode='preflight' computes structural AST/multi-language blast radius (importers, "
        "symbol callers, dependent API/frontend routes, tests to run, env vars, open findings) BEFORE editing; "
        "mode='floor_guard' inspects git diff, deleted files (--diff-filter=D), untracked files (??), and "
        "CONSTRAINTS.md thresholds AFTER editing to block regressions."
    ),
    annotations=_READ_ONLY_LOCAL,
    structured_output=True,
)
def edit_assisted_guardrails(
    repo_root: Annotated[str, Field(description="Path to the target repository root directory.")],
    mode: Annotated[
        GuardrailsModeLiteral,
        Field(description="Guardrail mode: 'preflight' (pre-edit blast radius) or 'floor_guard' (post-edit regression gate)."),
    ] = "preflight",
    target_file: Annotated[str, Field(description="Repository-relative file path to analyze when mode='preflight'.")] = "",
    symbol: Annotated[str, Field(description="Optional symbol/function/class name to trace callers for when mode='preflight'.")] = "",
    audit_dir: Annotated[
        str,
        Field(description="Directory containing findings.json for open-finding cross-checks (default '.fdc-audit')."),
    ] = ".fdc-audit",
    base_ref: Annotated[str, Field(description="Optional Git base ref (branch/commit) for diff comparison when mode='floor_guard'.")] = "",
) -> EditGuardrailsOutput:
    root, out = _bind_session_context(repo_root, audit_dir)
    if mode == "preflight":
        return preflight_edit_impact(  # type: ignore[return-value]
            root, target_file=target_file, symbol=symbol, audit_dir=out if (out / "findings.json").is_file() else None
        )
    if mode == "floor_guard":
        return floor_guard_diff(root, base_ref=base_ref)  # type: ignore[return-value]
    return {"ok": False, "error": f"Unknown mode '{mode}'. Use 'preflight' or 'floor_guard'."}


@mcp.tool(
    name="audit_generate_deliverables",
    description=(
        "Pillar 8: Update auditable session journal (audit-history.jsonl + BITACORA_SESIONES.md) and export "
        "findings.json, SARIF v2.1.0 (audit.sarif), Forensic Audit Report (with verified executed-pillars.json "
        "coverage vs Untested Surface), and Adaptive Deployment Runbook (PRR) in Spanish ('es') or English ('en')."
    ),
    annotations=_AUDIT_STATE_APPEND,
    structured_output=True,
)
def audit_generate_deliverables(
    repo_root: Annotated[str, Field(description="Path to the target repository root directory.")],
    audit_dir: Annotated[
        str,
        Field(description="Directory where all Pillar 8 deliverables are written (default '.fdc-audit')."),
    ] = ".fdc-audit",
    project_name: Annotated[str, Field(description="Optional human-readable project name displayed in reports (defaults to repo folder name).")] = "",
    report_language: Annotated[
        ReportLanguage,
        BeforeValidator(normalize_report_language),
        Field(description="Language for human-facing Markdown reports: 'es' or 'en' (default 'es')."),
    ] = "es",
) -> DeliverablesOutput:
    root, out = _bind_session_context(repo_root, audit_dir)
    clean_data = analyze_clean_code_and_perf(root)
    return generate_all_deliverables(  # type: ignore[return-value]
        root,
        out,
        project_name=project_name,
        cleanliness_metrics=clean_data.get("metrics"),
        report_language=report_language,
    )


# ---------------------------------------------------------------------------
# On-Demand MCP Resources (Context-Window Safe)
# ---------------------------------------------------------------------------


@mcp.resource(
    "audit://ledger/summary",
    name="audit_ledger_summary",
    title="Coverage Ledger Summary",
    description="Compact JSON summary of the active session's coverage-ledger.json (or FDC_AUDIT_DIR / cwd/.fdc-audit).",
    mime_type="application/json",
)
def resource_ledger_summary() -> str:
    """Return a compact JSON summary of the active coverage ledger."""
    repo_root, active = _resolve_active_context()
    lpath = active / "coverage-ledger.json"
    if not lpath.is_file():
        return json.dumps(
            {
                "repo_root": str(repo_root) if repo_root else None,
                "active_audit_dir": str(active),
                "status": "no_active_ledger",
                "total_files": 0,
                "total_units": 0,
                "hint": "Run audit_init_and_recon(repo_root, audit_dir) or set FDC_AUDIT_DIR.",
            },
            indent=2,
            ensure_ascii=False,
        )
    try:
        ledger = json.loads(lpath.read_text(encoding="utf-8"))
    except Exception as exc:
        return json.dumps(
            {"repo_root": str(repo_root) if repo_root else None, "active_audit_dir": str(active), "status": "corrupted_ledger", "error": str(exc)},
            indent=2,
            ensure_ascii=False,
        )
    pending_units = [
        {
            "unit_id": u.get("unit_id", ""),
            "directory": u.get("directory", ""),
            "status": u.get("status", ""),
            "files_count": len(u.get("files") or []),
        }
        for u in ledger.get("units") or []
        if isinstance(u, dict) and u.get("status") != "cubierto"
    ][:25]
    return json.dumps(
        {
            "repo_root": ledger.get("repo_root") or (str(repo_root) if repo_root else None),
            "active_audit_dir": str(active),
            "git_head": ledger.get("git_head"),
            "updated_at": ledger.get("updated_at"),
            "total_files": ledger.get("total_files", 0),
            "total_units": ledger.get("total_units", 0),
            "status_counts": ledger.get("status_counts", {}),
            "pending_units_sample": pending_units,
        },
        indent=2,
        ensure_ascii=False,
    )


@mcp.resource(
    "audit://findings/open",
    name="audit_findings_open",
    title="Open Audit Findings",
    description="Compact JSON list of open findings in the active session's findings.json (or FDC_AUDIT_DIR / cwd/.fdc-audit).",
    mime_type="application/json",
)
def resource_findings_open() -> str:
    """Return a compact JSON list of open findings in the active audit session."""
    repo_root, active = _resolve_active_context()
    if not (active / "findings.json").is_file():
        return json.dumps(
            {
                "repo_root": str(repo_root) if repo_root else None,
                "active_audit_dir": str(active),
                "status": "no_active_findings",
                "open_count": 0,
                "findings": [],
                "hint": "Run an audit tool with audit_dir first.",
            },
            indent=2,
            ensure_ascii=False,
        )
    all_findings = load_findings(active)
    open_items = [
        {
            "id": f.get("id"),
            "severity": f.get("severity"),
            "potential_severity": f.get("potential_severity", ""),
            "verdict": f.get("verdict"),
            "title": f.get("title"),
            "file": (f.get("evidence") or {}).get("file"),
            "start_line": (f.get("evidence") or {}).get("start_line"),
            "cwe_id": f.get("cwe_id", ""),
            "attack_id": f.get("attack_id", ""),
        }
        for f in all_findings
        if f.get("status") == "open"
    ]
    return json.dumps(
        {
            "repo_root": str(repo_root) if repo_root else None,
            "active_audit_dir": str(active),
            "open_count": len(open_items),
            "findings": open_items[:50],
        },
        indent=2,
        ensure_ascii=False,
    )


@mcp.resource(
    "audit://env/tools-status",
    name="audit_env_tools_status",
    title="Environment & Optional Scanners Status",
    description="Cross-platform runtime diagnostics and availability of optional external scanners vs native Python engine.",
    mime_type="application/json",
)
def resource_env_tools_status() -> str:
    return json.dumps(collect_environment_doctor(), indent=2, ensure_ascii=False)


@mcp.resource(
    "fdc-audit://docs/features",
    name="fdc_audit_features",
    title="FDC Audit Features",
    description="Complete capabilities of the 9 audit pillars, cryptographic anti-skip gate, dual CLI, and assisted editing guardrails.",
    mime_type="text/markdown",
)
def resource_features() -> str:
    return (
        f"# FDC Audit (`fdc-audit` v{__version__}) — Features\n\n"
        "1. **Anti-Hallucination & Cryptographic Anti-Skip Gate:** disk verification (`audit_verify_evidence`) + "
        "category-filtered adversarial Disprove Pass (`audit_disprove_candidate`) minting a session HMAC-SHA256 "
        "`verification_token` required by `audit_record_finding`, plus Prove-It regression test scaffolds for P0/P1 "
        "and physical SHA-256 + Floor Guard convergence checks.\n"
        "2. **Cross-Platform Recon, Executed-Pillar Receipts & CycloneDX v1.5 SBOM:** pure Python (`pathlib`, UTF-8, "
        "`shell=False`, clean JSON-RPC `stdout`), standardized `audit_dir='.fdc-audit'`, `executed-pillars.json` "
        "receipts, and dual CLI (`fdc-audit serve|doctor|check`).\n"
        "3. **Clean Code, Perf & Binary Bounds:** AST dead code, `__all__`-aware unused imports, AST duplicate clusters, "
        "cyclomatic complexity, N+1, sync-in-async, descriptor leaks, and `struct.unpack` bounds checks.\n"
        "4. **Polyglot Contracts & Concurrency:** AST backend↔frontend route & naming checks, Decimal money precision, "
        "UTC datetimes, pagination, rate-limits, transactional locks, and WebSocket server authority.\n"
        "5. **White-Box & Red-Team Cybersecurity:** 11 white-box attack domains (Python AST-backed), sibling-route "
        "auth matrix, scope substitution, primitive chaining, working-tree + Git-history secrets, offline CWE/WSTG/MITRE ATT&CK, "
        "CVSS v3.1, and `audit_security_redteam` for grey-box attack surface, API abuse vectors, kill-chains & scope-gated live HTTP probing.\n"
        "6. **Frontend & Desktop UI/UX:** exact WCAG 2.2 AA contrast math for web CSS/HTML/JSX/TSX and Qt QSS, "
        "keyboard/ARIA, focus rings, tokens, card nesting, `tabular-nums`, states, CLS, and GPU-safe animations.\n"
        "7. **Deployment, Migrations & VPS:** Expand-Contract migrations, `.env.example` parity, Dockerfile/Compose "
        "(`DOCKER-USER`)/Nginx (`COUNT=1`)/systemd hardening, read-only TLS/headers checks, and safe-by-default SHA-256 manifest (`manifest_action='skip'`).\n"
        "8. **Functional & Behavioral Integrity (`audit_functional_integrity`):** verifies unwired UI buttons/actions "
        "(Qt/Tkinter/Web), broken or arity-mismatched signal/slot handlers, truncated/hollow functions & LLM ellipsis "
        "markers, broken return contracts, unhandled CLI/IPC/KGlobalAccel commands, broken entrypoints/internal imports, "
        "regressions vs `git HEAD`, and optional headless project test execution.\n"
        "9. **Deliverables & Assisted Editing Guardrails:** bilingual (`es`/`en`) Forensic Report (with Actually Audited vs Untested Surface), "
        "Adaptive PRR Runbook, SARIF v2.1.0, Session Journal, structural AST Blast-Radius `preflight`, and unbreakable `floor_guard`.\n"
    )


@mcp.resource(
    "fdc-audit://docs/implementations",
    name="fdc_audit_implementations",
    title="Implementation & Usage Guide",
    description="Practical scenarios for IDEs, AI agents, CI/CD pipelines, and production release readiness.",
    mime_type="text/markdown",
)
def resource_implementations() -> str:
    return (
        "# FDC Audit — Implementation Guide\n\n"
        "1. **Daily Safe Editing in IDEs:** run `edit_assisted_guardrails(mode='preflight')` before editing and "
        "`edit_assisted_guardrails(mode='floor_guard')` afterward to block suppressions, deleted tests, untracked leaks, or weakened `CONSTRAINTS.md` thresholds.\n"
        "2. **Convergent Full-Application Audit:** invoke prompt `auditoria_completa_convergente` to audit block-by-block "
        "until 0 open P0/P1 defects remain and generate SARIF v2.1.0 + CycloneDX v1.5 + Forensic Report.\n"
        "3. **CI/CD Gate:** run `fdc-audit check . --fail-on P0,P1 --sarif audit.sarif` in GitHub Actions or GitLab CI.\n"
        "4. **Environment Diagnostics:** run `fdc-audit doctor` or read `audit://env/tools-status`.\n"
    )


# ---------------------------------------------------------------------------
# 5 Native Guided MCP Prompts
# ---------------------------------------------------------------------------


@mcp.prompt(
    name="auditoria_completa_convergente",
    description="Ejecuta los 9 pilares por bloques en bucle cerrado hasta dejar 0 hallazgos bloqueantes (P0/P1).",
)
def prompt_auditoria_completa_convergente(
    repo_root: str,
    audit_dir: str = ".fdc-audit",
    report_language: Literal["es", "en"] = "es",
) -> str:
    return (
        f"Ejecuta una auditoría completa convergente (9 pilares) sobre `{repo_root}` escribiendo artefactos en `{audit_dir}`:\n"
        "1. Llama `audit_init_and_recon` y `audit_generate_sbom`.\n"
        "2. Ejecuta en paralelo los analizadores deterministas pasando el mismo `audit_dir`: `audit_clean_code_and_perf`, "
        "`audit_polyglot_and_concurrency`, `audit_security_whitebox`, `audit_security_redteam`, `audit_frontend_uiux`, "
        "`audit_deploy_and_migrations`, `audit_check_version_docs` y `audit_functional_integrity` (con `run_project_tests=True` para validar ejecución real).\n"
        "3. Para cada bloque del libro mayor (`coverage-ledger.json`), controla el ciclo con `audit_convergence_block` "
        "(`start_audit` -> corregir en disco -> `re_audit`): por cada candidato ejecuta `audit_disprove_candidate` con "
        "`literal_excerpt` (o `audit_verify_evidence` + `audit_disprove_candidate`) para obtener el `verification_token` "
        "obligatorio y persiste con `audit_record_finding`.\n"
        "4. No avances de bloque mientras existan hallazgos `confirmado` abiertos de severidad `P0_critico` o `P1_alto`.\n"
        f"5. Cierra con `audit_generate_deliverables(repo_root='{repo_root}', audit_dir='{audit_dir}', report_language='{report_language}')`."
    )


@mcp.prompt(
    name="auditoria_rapida_diff",
    description="Audita únicamente cambios recientes (git diff + archivos nuevos sin rastrear) con validación adversarial y Floor Guard.",
)
def prompt_auditoria_rapida_diff(
    repo_root: str,
    audit_dir: str = ".fdc-audit",
    base_ref: str = "",
) -> str:
    return (
        f"Ejecuta una auditoría rápida enfocada en los cambios recientes de `{repo_root}` (base_ref=`{base_ref or 'working-tree'}`):\n"
        f"1. Llama `edit_assisted_guardrails(mode='floor_guard', repo_root='{repo_root}', base_ref='{base_ref}')` para detectar "
        "supresiones, tests omitidos/eliminados, archivos sin rastrear (`??`), relajación en `CONSTRAINTS.md` o errores AST.\n"
        "2. Para cada archivo modificado o nuevo de alto riesgo, ejecuta `edit_assisted_guardrails(mode='preflight')` para mapear su radio de impacto.\n"
        f"3. Corre `audit_security_whitebox`, `audit_clean_code_and_perf` y `audit_functional_integrity` acotados a los archivos tocados (`scope=[...]`, `audit_dir='{audit_dir}'`).\n"
        f"4. Valida cualquier candidato con `audit_disprove_candidate(literal_excerpt=...)` para emitir `verification_token` y persiste en `{audit_dir}` con `audit_record_finding`."
    )


@mcp.prompt(
    name="pentesting_caja_blanca",
    description="Pentesting interno de caja blanca enfocado en los 11 dominios de ataque, fronteras de confianza y encadenamiento de primitivas.",
)
def prompt_pentesting_caja_blanca(
    repo_root: str,
    audit_dir: str = ".fdc-audit",
    exposure: ExposureLiteral = "internet",
    asset_criticality: AssetCriticalityLiteral = "high",
) -> str:
    return (
        f"Realiza un pentesting interno de caja blanca sobre `{repo_root}` guardando evidencia en `{audit_dir}`:\n"
        f"1. Ejecuta `audit_init_and_recon(repo_root='{repo_root}', audit_dir='{audit_dir}')` para mapear fronteras de confianza y superficies de entrada.\n"
        f"2. Ejecuta `audit_security_whitebox(repo_root='{repo_root}', audit_dir='{audit_dir}', exposure='{exposure}', asset_criticality='{asset_criticality}', scan_git_history=True)`.\n"
        "3. Revisa los 11 dominios de ataque, la matriz de autorización entre rutas hermanas (IDOR/escalada) y sustitución de alcance.\n"
        "4. Registra debilidades parciales entre módulos con `audit_primitives_and_chains(action='record')` y calcula cadenas multi-paso.\n"
        "5. Somete cada candidato a `audit_disprove_candidate(literal_excerpt=...)` (o `audit_verify_evidence` + `audit_disprove_candidate`) para emitir `verification_token`, "
        "registra con `audit_record_finding` (incluyendo plantilla Prove-It para P0/P1) y genera SARIF + Reporte Forense."
    )


@mcp.prompt(
    name="pentesting_red_team",
    description="Evaluación Red Team autorizada (grey-box + sondeo HTTP/API acotado) con mapeo MITRE ATT&CK, OWASP WSTG y cadenas de ataque.",
)
def prompt_pentesting_red_team(
    repo_root: str,
    audit_dir: str = ".fdc-audit",
    target_base_url: str = "",
    authorized_hosts: str = "",
    exposure: ExposureLiteral = "internet",
) -> str:
    return (
        f"Realiza una evaluación Red Team autorizada sobre `{repo_root}` registrando evidencia en `{audit_dir}`:\n"
        f"1. Ejecuta `audit_init_and_recon(repo_root='{repo_root}', audit_dir='{audit_dir}')` para mapear superficies de ataque.\n"
        f"2. Ejecuta `audit_security_redteam(repo_root='{repo_root}', audit_dir='{audit_dir}', exposure='{exposure}', "
        f"target_base_url='{target_base_url}', authorized_hosts='{authorized_hosts}')` para identificar vectores adversariales, "
        "bypasses de auth solo en cliente, cadenas MITRE ATT&CK y (si se autorizó `target_base_url`) sondeos HTTP/API no destructivos con recibos SHA-256.\n"
        "3. Cruza los vectores hallados con `audit_security_whitebox` y registra primitivas encadenables en `audit_primitives_and_chains`.\n"
        "4. Valida cada hallazgo mediante `audit_disprove_candidate(literal_excerpt=...)` para emitir `verification_token` "
        "y persiste con `audit_record_finding(..., attack_id=...)` incluyendo pruebas Prove-It en P0/P1.\n"
        f"5. Genera el informe forense y SARIF con `audit_generate_deliverables(repo_root='{repo_root}', audit_dir='{audit_dir}')`."
    )


@mcp.prompt(
    name="certificar_despliegue_vps",
    description="Audita migraciones Expand-Contract, paridad .env, infraestructura Docker/Nginx/systemd y genera el Runbook PRR.",
)
def prompt_certificar_despliegue_vps(
    repo_root: str,
    audit_dir: str = ".fdc-audit",
    target_url: str = "",
    report_language: Literal["es", "en"] = "es",
) -> str:
    return (
        f"Certifica la preparación para producción (PRR) de `{repo_root}` registrando artefactos en `{audit_dir}`:\n"
        f"1. Ejecuta `audit_deploy_and_migrations(repo_root='{repo_root}', audit_dir='{audit_dir}')` para auditar migraciones Expand-Contract, paridad `.env.example`, "
        "Dockerfile, `docker-compose.yml` (`DOCKER-USER`), Nginx/Caddy (cabeceras duplicadas `COUNT=1`) y systemd.\n"
        f"2. Ejecuta `audit_inspect_vps_and_manifest(repo_root='{repo_root}', audit_dir='{audit_dir}', manifest_action='verify', target_url='{target_url}')` "
        "(o `manifest_action='generate'` solo si deseas crear explícitamente un nuevo manifiesto SHA-256).\n"
        "3. Valida cualquier riesgo detectado mediante `audit_disprove_candidate(literal_excerpt=...)` (`verification_token`) y `audit_record_finding`.\n"
        f"4. Genera el Runbook PRR final con `audit_generate_deliverables(repo_root='{repo_root}', audit_dir='{audit_dir}', report_language='{report_language}')`."
    )


def main() -> None:
    """Delegate to the unified dual-mode CLI entrypoint (`serve` by default)."""
    from .cli import main as cli_main

    cli_main()


if __name__ == "__main__":
    main()
