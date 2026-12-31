"""Pillar 1: Anti-Hallucination Engine, Cryptographic Anti-Skip Gate, Adversarial Disprove Pass, Prove-It Tests & Version Docs."""

from __future__ import annotations

import ast
import hashlib
import hmac
import io
import json
import math
import re
import secrets
import sys
import tokenize
import tomllib
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from .models import (
    EvidenceSpan,
    FindingRecord,
    ReportLanguage,
    Severity,
    Verdict,
    compute_adjusted_cvss,
    logger,
    lookup_attack,
    lookup_cwe,
    lookup_wstg,
    normalize_asset_criticality,
    normalize_exposure,
    normalize_report_language,
    normalize_severity,
    normalize_str_tuple,
    normalize_verdict,
)
from .safe_exec import (
    clean_rel_posix,
    is_confined_regular_file,
    iter_repo_files,
    resolve_confined_path,
    run_cmd_safe,
    sha256_file,
    strip_ansi_and_truncate,
)

# Ephemeral per-session 256-bit cryptographic secret for Anti-Skip verification tokens.
_SESSION_HMAC_SECRET: bytes = secrets.token_bytes(32)
# Verified disk evidence registry: (resolved_root, norm_rel, start_line, clamped_end) -> file_sha256
_VERIFIED_EVIDENCE: dict[tuple[str, str, int, int], str] = {}
# Issued session tokens: token -> metadata dict
_ISSUED_TOKENS: dict[str, dict[str, Any]] = {}

_REDACT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b"),
    re.compile(r"\bsk-(?:live|test|proj|ant)?[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----"
        r"(?:[\s\S]*?-----END [^\r\n-]+-----|(?:[\r\n]+[ \t]*[A-Za-z0-9+/=:,.-]+)+)?"
    ),
    re.compile(
        r"((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/@]+:)([^@\s/]+)(@)"
    ),
    re.compile(r"(?i)(\b(?:api_key|secret_key|password|passwd|jwt_secret|auth_token)\s*[:=]\s*[\"'])([A-Za-z0-9_\-+/=]{16,})([\"'])"),
)


def redact_secrets_in_text(text: str) -> str:
    """Mask raw credential tokens so findings.json and audit.sarif never leak live secrets."""
    out = text
    for rx in _REDACT_PATTERNS:
        if rx.groups == 3:
            out = rx.sub(r"\1[REDACTED]\3", out)
        else:
            out = rx.sub(lambda m: m.group(0)[:4] + "...[REDACTED]", out)
    return out


def _norm_rel(file_rel: str, repo_root: Path | None = None) -> str:
    if repo_root is not None:
        try:
            return resolve_confined_path(repo_root, file_rel).relative_to(repo_root.resolve()).as_posix()
        except ValueError:
            pass
    return clean_rel_posix(file_rel)


def _compute_verification_token(
    root_str: str,
    norm_rel: str,
    start_line: int,
    end_line: int,
    file_sha256: str,
) -> str:
    payload = f"{root_str}|{norm_rel}|{start_line}|{end_line}|{file_sha256}"
    mac = hmac.new(_SESSION_HMAC_SECRET, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"vtok1.{mac}"


def _normalize_ws(text: str) -> str:
    return "\n".join(line.strip() for line in text.strip().splitlines() if line.strip())


def verify_evidence_on_disk(
    repo_root: Path,
    file_rel: str,
    start_line: int,
    end_line: int,
    literal_excerpt: str,
) -> dict[str, Any]:
    """Deterministically verify file existence, line range, literal code excerpt, SHA-256 & syntax."""
    if start_line < 1 or end_line < start_line:
        return {
            "verified": False,
            "reason": f"Invalid line range {start_line}-{end_line}.",
        }
    try:
        path = resolve_confined_path(repo_root, file_rel)
    except ValueError as exc:
        return {"verified": False, "reason": str(exc)}

    if not is_confined_regular_file(repo_root, path):
        return {"verified": False, "reason": f"File does not exist or is a symlink on disk: {file_rel}"}

    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return {"verified": False, "reason": f"Cannot read file: {exc}"}

    lines = content.splitlines()
    if start_line > len(lines):
        return {
            "verified": False,
            "reason": f"start_line {start_line} exceeds file length ({len(lines)} lines).",
            "total_lines": len(lines),
        }

    clamped_end = min(end_line, len(lines))
    actual_slice = "\n".join(lines[start_line - 1 : clamped_end])
    file_hash = sha256_file(path)

    excerpt_clean = literal_excerpt.strip()
    if not excerpt_clean:
        return {"verified": False, "reason": "literal_excerpt cannot be empty."}

    matched = excerpt_clean in actual_slice or _normalize_ws(excerpt_clean) in _normalize_ws(actual_slice)
    syntax_status = _check_file_syntax(path, content)

    if not matched:
        return {
            "verified": False,
            "reason": "HALLUCINATION_REJECTED: literal_excerpt does not match actual disk lines at the claimed range.",
            "file": _norm_rel(file_rel),
            "file_sha256": file_hash,
            "claimed_range": [start_line, end_line],
            "actual_lines_preview": strip_ansi_and_truncate(actual_slice, max_chars=600),
            "syntax": syntax_status,
        }

    root_str = str(repo_root.resolve())
    norm_rel = _norm_rel(file_rel, repo_root)
    _VERIFIED_EVIDENCE[(root_str, norm_rel, start_line, clamped_end)] = file_hash

    return {
        "verified": True,
        "file": norm_rel,
        "start_line": start_line,
        "end_line": clamped_end,
        "file_sha256": file_hash,
        "total_lines": len(lines),
        "actual_excerpt": strip_ansi_and_truncate(actual_slice, max_chars=2000),
        "syntax": syntax_status,
        "next_step": "Call audit_disprove_candidate on this exact target to obtain the cryptographic verification_token.",
    }


def _check_file_syntax(path: Path, content: str) -> dict[str, Any]:
    ext = path.suffix.lower()
    if ext == ".py":
        try:
            ast.parse(content, filename=str(path))
            return {"ok": True, "checker": "python_ast"}
        except SyntaxError as exc:
            return {"ok": False, "checker": "python_ast", "error": f"Line {exc.lineno}: {exc.msg}"}
    if ext == ".json":
        try:
            json.loads(content)
            return {"ok": True, "checker": "json"}
        except json.JSONDecodeError as exc:
            return {"ok": False, "checker": "json", "error": str(exc)}
    if ext == ".toml":
        try:
            tomllib.loads(content)
            return {"ok": True, "checker": "tomllib"}
        except Exception as exc:
            return {"ok": False, "checker": "tomllib", "error": str(exc)}
    if ext in {".js", ".mjs", ".cjs"}:
        res, note = run_cmd_safe(["node", "--check", str(path)], cwd=path.parent, timeout=15)
        if note.state == "executed":
            return {
                "ok": res["ok"],
                "checker": "node_check",
                "error": strip_ansi_and_truncate(res["stderr"], max_chars=300) if not res["ok"] else "",
            }
        return {"ok": True, "checker": "skipped_no_node"}
    return {"ok": True, "checker": "not_applicable"}


_CODE_EXTS = frozenset({".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".rs", ".java", ".kt", ".cs", ".php", ".rb"})
_PROXY_EXTS = frozenset({".conf", ".yml", ".yaml", ""})

# (defense_type, compiled_regex, allowed_exts_or_None, relevant_category_keywords)
_DEFENSE_PATTERNS: list[tuple[str, re.Pattern[str], frozenset[str] | None, tuple[str, ...]]] = [
    (
        "global_middleware",
        re.compile(r"\b(add_middleware|app\.use\(|before_request|MIDDLEWARE\s*=|Depends\()"),
        _CODE_EXTS,
        ("auth", "idor", "csrf", "cors", "rate", "xss", "sqli", "injection", "access", "security"),
    ),
    (
        "auth_guard",
        re.compile(r"\b(require_admin|require_auth|login_required|get_current_user|verify_jwt|@permission_required|authorize|isAuthenticated)\b", re.I),
        _CODE_EXTS,
        ("auth", "idor", "priv", "access", "jwt", "oauth", "session", "scope"),
    ),
    (
        "schema_validator",
        re.compile(r"\b(BaseModel|Field\(|z\.object\(|Joi\.object|ValidationPipe|pydantic|marshmallow)\b"),
        _CODE_EXTS,
        ("validation", "schema", "injection", "sqli", "xss", "input", "payload", "csv", "deser"),
    ),
    (
        "rate_limit",
        re.compile(r"\b(limit_req|RateLimiter|SlowApi|@limiter\.limit|rateLimit|Throttle)\b", re.I),
        _CODE_EXTS | _PROXY_EXTS,
        ("rate", "dos", "brute", "auth", "redos", "resource"),
    ),
    (
        "csrf_or_cors",
        re.compile(r"\b(CORSMiddleware|CSRFProtect|csrf_exempt|SameSite|HttpOnly)\b", re.I),
        _CODE_EXTS,
        ("csrf", "cors", "cookie", "session", "auth", "xss"),
    ),
    (
        "sql_parameterized",
        re.compile(r"\b(?:execute|executemany|query|prepare|exec)\s*\([^)]*(?:\?|%s|:\w+|\$\d+)[^)]*,\s*[\(\[\{]"),
        _CODE_EXTS,
        ("sql", "sqli", "injection", "db", "query"),
    ),
    (
        "nginx_security",
        re.compile(r"\b(limit_req_zone|deny\s+all|Content-Security-Policy|X-Frame-Options|Strict-Transport-Security)\b"),
        _PROXY_EXTS | _CODE_EXTS,
        ("header", "xss", "clickjack", "tls", "https", "rate", "exposure", "http", "transport"),
    ),
    (
        "network_or_url_guard",
        re.compile(r"\b(urlparse|ip_address|is_private|is_loopback|ESQUEMAS_PERMITIDOS|ALLOWED_HOSTS|ssl\.create_default_context)\b"),
        _CODE_EXTS,
        ("ssrf", "http", "tls", "transport", "network", "url", "cleartext"),
    ),
]


def run_disprove_pass(
    repo_root: Path,
    file_rel: str,
    start_line: int,
    end_line: int,
    category: str,
    claim_summary: str,
    literal_excerpt: str = "",
) -> dict[str, Any]:
    """Adversarial Disprove Pass: search repo for category-relevant & global defenses, minting verification_token when disk evidence is verified."""
    root = repo_root.resolve()
    root_str = str(root)
    norm_rel = _norm_rel(file_rel, root)

    # Support consolidated low-friction flow: if literal_excerpt is supplied, verify disk evidence inline first.
    evidence_verified = False
    evidence_details: dict[str, Any] = {}
    actual_end = end_line
    current_sha = ""

    if literal_excerpt.strip():
        ev = verify_evidence_on_disk(root, norm_rel, start_line, end_line, literal_excerpt)
        evidence_details = ev
        if ev.get("verified"):
            evidence_verified = True
            actual_end = int(ev["end_line"])
            current_sha = str(ev["file_sha256"])
    else:
        try:
            target_path = resolve_confined_path(root, norm_rel)
        except ValueError:
            target_path = None
        if target_path and is_confined_regular_file(root, target_path):
            total_lines = len(target_path.read_text(encoding="utf-8", errors="replace").splitlines())
            clamped_end = min(end_line, total_lines)
            disk_sha = sha256_file(target_path)
            recorded_sha = _VERIFIED_EVIDENCE.get((root_str, norm_rel, start_line, clamped_end))
            if recorded_sha and hmac.compare_digest(recorded_sha, disk_sha):
                evidence_verified = True
                actual_end = clamped_end
                current_sha = disk_sha

    files, _ = iter_repo_files(root, include_tests=False)
    target_parent = Path(norm_rel).parent.as_posix()
    files.sort(
        key=lambda p: (
            0
            if p.relative_to(root).as_posix() == norm_rel
            else (1 if p.relative_to(root).parent.as_posix() == target_parent else 2),
            p.relative_to(root).as_posix(),
        )
    )
    cat_low = (category or "").lower()
    defenses: list[dict[str, Any]] = []

    for fpath in files:
        rel = fpath.relative_to(root).as_posix()
        ext = fpath.suffix.lower()
        try:
            lines = fpath.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for idx, line in enumerate(lines, 1):
            for kind, rx, allowed_exts, cat_keywords in _DEFENSE_PATTERNS:
                if allowed_exts is not None and ext not in allowed_exts and fpath.name.lower() != "caddyfile":
                    continue
                is_global = kind in {"global_middleware", "auth_guard"}
                cat_match = not cat_low or any(kw in cat_low for kw in cat_keywords)
                if not (is_global or cat_match):
                    continue
                if rx.search(line):
                    defenses.append(
                        {
                            "defense_type": kind,
                            "location": f"{rel}:{idx}",
                            "excerpt": strip_ansi_and_truncate(line.strip(), max_chars=160),
                            "same_file": rel == norm_rel,
                            "category_match": cat_match,
                        }
                    )
                    if len(defenses) >= 80:
                        break
            if len(defenses) >= 80:
                break
        if len(defenses) >= 80:
            break

    defenses.sort(
        key=lambda d: (
            0 if d["same_file"] else 1,
            0 if d["category_match"] else 1,
            d["defense_type"],
            d["location"],
        )
    )

    verification_token = ""
    verification_note = (
        "NO verification_token minted: neither a valid literal_excerpt nor a prior session "
        "audit_verify_evidence match for this exact (repo_root, file_rel, start_line, end_line, sha256) was found. "
        "Run audit_verify_evidence first or pass literal_excerpt directly to audit_disprove_candidate."
    )
    if evidence_verified and current_sha:
        verification_token = _compute_verification_token(root_str, norm_rel, start_line, actual_end, current_sha)
        _ISSUED_TOKENS[verification_token] = {
            "repo_root": root_str,
            "file": norm_rel,
            "start_line": start_line,
            "end_line": actual_end,
            "file_sha256": current_sha,
            "category": category,
            "defenses_count": len(defenses),
        }
        verification_note = "Both disk evidence verification and adversarial Disprove Pass completed; pass verification_token to audit_record_finding."

    result: dict[str, Any] = {
        "target": f"{norm_rel}:{start_line}-{actual_end}",
        "category": category,
        "claim_under_scrutiny": claim_summary,
        "candidate_neutralizing_defenses": defenses[:40],
        "total_defenses_found": len(defenses),
        "evidence_verified": evidence_verified,
        "disprove_completed": True,
        "verification_token": verification_token,
        "verification_note": verification_note,
        "adversarial_questions": [
            "Does a global middleware, router dependency, or reverse-proxy rule already block untrusted input before reaching this line?",
            "Does a strict schema validator (Pydantic/Zod/TypeScript/SQL parameter) neutralize the payload shape?",
            "Is the path actually reachable by a lower-trust principal, or only by an already-trusted admin/same-principal?",
            "If an external control (Nginx/WAF/env config) decides exploitability, downgrade to `requiere_validacion` with an exact `Holds if ...` condition.",
        ],
    }
    if evidence_details and not evidence_verified:
        result["evidence_details"] = evidence_details
    return result


def detect_test_framework(repo_root: Path) -> str:
    """Detect the primary test framework of a repository for Prove-It regression test scaffolding."""
    root = repo_root.resolve()
    pkg_json = root / "package.json"
    if is_confined_regular_file(root, pkg_json):
        try:
            text = pkg_json.read_text(encoding="utf-8", errors="replace").lower()
            if '"vitest"' in text:
                return "vitest"
            if '"jest"' in text:
                return "jest"
        except OSError as exc:
            logger.debug("Could not read package.json for test framework detection: %s", exc)
    if is_confined_regular_file(root, root / "composer.json"):
        return "phpunit"
    if is_confined_regular_file(root, root / "go.mod"):
        return "go_test"
    return "pytest"


def generate_prove_it_template(
    framework: str,
    finding_id: str,
    title: str,
    file_rel: str,
    start_line: int,
    category: str,
    cwe_id: str,
    language: ReportLanguage = "es",
) -> str:
    """Generate a concrete Prove-It regression test skeleton adapted to the detected test framework."""
    safe_id = re.sub(r"[^a-zA-Z0-9]+", "_", finding_id.lower()).strip("_") or "finding"
    cwe_tag = cwe_id or category or "security"
    comment = (
        f"Prueba de regresión (Prove-It) para {finding_id} ({cwe_tag}) en {file_rel}:{start_line} — {title}"
        if language == "es"
        else f"Prove-It regression test for {finding_id} ({cwe_tag}) at {file_rel}:{start_line} — {title}"
    )
    if framework == "vitest":
        return (
            f"import {{ describe, expect, it }} from 'vitest';\n\n"
            f"// {comment}\n"
            f"describe('regression_{safe_id}', () => {{\n"
            f"  it('rejects unsafe input or unauthorized access for {finding_id}', async () => {{\n"
            f"    // Arrange: invoke the handler/function at {file_rel}:{start_line} with adversarial input\n"
            f"    const blocked = true; // Replace with real call result\n"
            f"    expect(blocked).toBe(true);\n"
            f"  }});\n"
            f"}});\n"
        )
    if framework == "jest":
        return (
            f"// {comment}\n"
            f"describe('regression_{safe_id}', () => {{\n"
            f"  test('enforces mitigation for {finding_id} ({cwe_tag})', async () => {{\n"
            f"    // Arrange: call target at {file_rel}:{start_line} with boundary/untrusted input\n"
            f"    const mitigated = true; // Replace with real assertion\n"
            f"    expect(mitigated).toBe(true);\n"
            f"  }});\n"
            f"}});\n"
        )
    if framework == "phpunit":
        cls_name = "Regression" + "".join(p.capitalize() for p in safe_id.split("_")) + "Test"
        return (
            f"<?php\n// {comment}\n"
            f"use PHPUnit\\Framework\\TestCase;\n\n"
            f"final class {cls_name} extends TestCase\n{{\n"
            f"    public function testMitigationFor{safe_id}(): void\n"
            f"    {{\n"
            f"        // Arrange: exercise {file_rel}:{start_line} with adversarial payload\n"
            f"        $this->assertTrue(true, 'Replace with assertion proving {finding_id} is mitigated');\n"
            f"    }}\n"
            f"}}\n"
        )
    if framework == "go_test":
        fn_name = "TestRegression" + "".join(p.capitalize() for p in safe_id.split("_"))
        return (
            f"// {comment}\n"
            f"func {fn_name}(t *testing.T) {{\n"
            f"\t// Exercise {file_rel}:{start_line} with untrusted/boundary input and assert safe rejection.\n"
            f"\tif false {{\n"
            f"\t\tt.Fatalf(\"regression failed for {finding_id} ({cwe_tag})\")\n"
            f"\t}}\n"
            f"}}\n"
        )
    return (
        f"import pytest\n\n"
        f"# {comment}\n"
        f"def test_regression_{safe_id}() -> None:\n"
        f'    """Verify {finding_id} ({cwe_tag}) at {file_rel}:{start_line} stays mitigated."""\n'
        f"    # Arrange: invoke target at {file_rel}:{start_line} with untrusted/boundary input\n"
        f"    # Act & Assert: verify unsafe payload is rejected or neutralized\n"
        f"    pytest.fail('Implement real Prove-It assertion against {file_rel}:{start_line}')\n"
    )


def _findings_path(audit_dir: Path, *, create: bool = False) -> Path:
    if create:
        audit_dir.mkdir(parents=True, exist_ok=True)
    return audit_dir / "findings.json"


def load_findings(audit_dir: Path) -> list[dict[str, Any]]:
    p = _findings_path(audit_dir, create=False)
    if not p.is_file():
        return []
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data.get("findings", []) if isinstance(data, dict) else []
    except Exception as exc:
        logger.debug("Failed to load findings from %s: %s", p, exc)
        return []


def save_findings(audit_dir: Path, findings: list[dict[str, Any]]) -> Path:
    p = _findings_path(audit_dir, create=True)
    p.write_text(json.dumps({"findings": findings}, indent=2, ensure_ascii=False), encoding="utf-8")
    return p


def validate_and_record_finding(
    audit_dir: Path,
    repo_root: Path,
    *,
    finding_id: str,
    title: str,
    domain: str,
    category: str,
    verdict: str,
    severity: str,
    file_rel: str,
    start_line: int,
    end_line: int,
    literal_excerpt: str,
    summary: str,
    verification_token: str,
    reachability: str = "",
    input_control: str = "",
    impact: str = "",
    remediation: str = "",
    holds_if: str = "",
    neutralized_by: str = "",
    disprove_notes: str = "",
    cwe_id: str = "",
    wstg_id: str = "",
    attack_id: str = "",
    traffic_evidence_ids: Sequence[str] | str | None = None,
    cvss_base: float | None = None,
    exposure: str = "internal",
    asset_criticality: str = "medium",
    unit_id: str = "",
    report_language: ReportLanguage = "es",
) -> dict[str, Any]:
    """Quality Gate, Cryptographic Anti-Skip Gate & Triple-Verdict Enforcer before persisting any finding."""
    finding_id = (finding_id or "").strip()
    if not finding_id:
        return {"accepted": False, "error": "finding_id cannot be empty."}

    verdict = str(normalize_verdict(verdict))
    severity = str(normalize_severity(severity))
    exposure = str(normalize_exposure(exposure))
    asset_criticality = str(normalize_asset_criticality(asset_criticality))
    norm_lang: ReportLanguage = "en" if str(normalize_report_language(report_language)) == "en" else "es"

    if cvss_base is not None:
        if isinstance(cvss_base, bool):
            return {"accepted": False, "error": "Invalid cvss_base: must be numeric, not bool."}
        try:
            cb_val = float(cvss_base)
        except (TypeError, ValueError):
            return {"accepted": False, "error": "Invalid cvss_base: must be numeric."}
        if not math.isfinite(cb_val) or cb_val < 0.0 or cb_val > 10.0:
            return {
                "accepted": False,
                "error": "Invalid cvss_base: must be a finite number between 0.0 and 10.0.",
            }
        cvss_base = cb_val

    if verdict not in {v.value for v in Verdict}:
        return {"accepted": False, "error": f"Invalid verdict '{verdict}'. Must be confirmado, requiere_validacion, or rechazado."}

    allowed_input_severities = {
        Severity.P0_CRITICO.value,
        Severity.P1_ALTO.value,
        Severity.P2_MEDIO.value,
        Severity.P3_BAJO.value,
    }
    if severity not in allowed_input_severities:
        return {"accepted": False, "error": f"Invalid severity '{severity}'. Must be one of {sorted(allowed_input_severities)}."}

    # 1. Deterministic disk verification (anti-hallucination gate)
    ev_check = verify_evidence_on_disk(repo_root, file_rel, start_line, end_line, literal_excerpt)
    if not ev_check.get("verified"):
        return {
            "accepted": False,
            "error": "ANTI_HALLUCINATION_GATE_REJECTED",
            "details": ev_check,
        }

    # 2. Cryptographic Anti-Skip Gate: require valid session verification_token minted after BOTH disk check + Disprove Pass
    root_str = str(repo_root.resolve())
    norm_rel = _norm_rel(file_rel, repo_root)
    expected_token = _compute_verification_token(
        root_str, norm_rel, int(ev_check["start_line"]), int(ev_check["end_line"]), str(ev_check["file_sha256"])
    )
    token_str = (verification_token or "").strip()
    if (
        not token_str
        or token_str not in _ISSUED_TOKENS
        or not hmac.compare_digest(token_str, expected_token)
    ):
        return {
            "accepted": False,
            "error": "ANTI_SKIP_VERIFICATION_TOKEN_REQUIRED",
            "details": {
                "reason": (
                    "Missing, forged, mismatched, or stale verification_token. "
                    "You must execute audit_verify_evidence and audit_disprove_candidate on this exact "
                    "file/line range in the current session (and the file SHA-256 must remain unchanged)."
                ),
                "target": f"{norm_rel}:{ev_check['start_line']}-{ev_check['end_line']}",
            },
        }

    # 3. Triple-verdict contract checks
    potential_severity = ""
    if verdict == Verdict.CONFIRMADO.value:
        missing = [
            name
            for name, val in (
                ("reachability", reachability),
                ("input_control", input_control),
                ("impact", impact),
                ("remediation", remediation),
            )
            if not val.strip()
        ]
        if missing:
            return {
                "accepted": False,
                "error": f"Quality Gate rejected 'confirmado': missing required fields {missing}.",
            }

    elif verdict == Verdict.REQUIERE_VALIDACION.value:
        if not holds_if.strip():
            return {
                "accepted": False,
                "error": "Quality Gate rejected 'requiere_validacion': holds_if must be non-empty.",
            }
        potential_severity = severity
        severity = Severity.INFO.value

    elif verdict == Verdict.RECHAZADO.value:
        m = re.match(r"^(.+?):(\d+)(?:-(\d+))?$", neutralized_by.strip())
        if not m:
            return {
                "accepted": False,
                "error": "Quality Gate rejected 'rechazado': neutralized_by must cite 'archivo:línea' of the neutralizing defense.",
            }
        def_file, def_line_str, def_end_str = m.group(1), m.group(2), m.group(3)
        try:
            def_path = resolve_confined_path(repo_root, def_file)
            if not is_confined_regular_file(repo_root, def_path):
                return {"accepted": False, "error": f"neutralized_by file does not exist or is a symlink: {def_file}"}
            total_def_lines = len(def_path.read_text(encoding="utf-8", errors="replace").splitlines())
            def_start = int(def_line_str)
            def_end = int(def_end_str) if def_end_str else def_start
            if def_start < 1 or def_start > total_def_lines or def_end < def_start or def_end > total_def_lines:
                return {
                    "accepted": False,
                    "error": f"neutralized_by line {def_line_str} out of range for {def_file} ({total_def_lines} lines).",
                }
        except ValueError as exc:
            return {"accepted": False, "error": str(exc)}
        severity = Severity.INFO.value

    # 3b. Fail-closed verification of optional Red Team HTTP traffic receipt IDs
    bound_traffic_receipts: list[dict[str, Any]] = []
    req_traffic_ids = normalize_str_tuple(traffic_evidence_ids)
    if req_traffic_ids:
        ev_file = audit_dir / "redteam-traffic-evidence.json"
        if ev_file.is_symlink() or not ev_file.is_file():
            return {
                "accepted": False,
                "error": "UNVERIFIED_TRAFFIC_EVIDENCE_ID",
                "details": {
                    "missing_ids": list(req_traffic_ids),
                    "reason": "Traffic evidence IDs must exist in redteam-traffic-evidence.json from an authorized live probe in audit_dir.",
                },
            }
        try:
            ev_payload = json.loads(ev_file.read_text(encoding="utf-8"))
            receipts_by_id = {
                str(r.get("evidence_id")): r
                for r in (ev_payload.get("receipts") or [])
                if isinstance(r, dict) and r.get("evidence_id")
            }
        except Exception as exc:
            return {
                "accepted": False,
                "error": "UNVERIFIED_TRAFFIC_EVIDENCE_ID",
                "details": {"missing_ids": list(req_traffic_ids), "reason": f"Could not parse traffic evidence file: {exc}"},
            }
        missing_tids = [tid for tid in req_traffic_ids if tid not in receipts_by_id]
        if missing_tids:
            return {
                "accepted": False,
                "error": "UNVERIFIED_TRAFFIC_EVIDENCE_ID",
                "details": {
                    "missing_ids": missing_tids,
                    "reason": "Traffic evidence IDs must exist in redteam-traffic-evidence.json from an authorized live probe in audit_dir.",
                },
            }
        seen_tids: set[str] = set()
        for tid in req_traffic_ids:
            if tid in seen_tids:
                continue
            seen_tids.add(tid)
            r = receipts_by_id[tid]
            bound_traffic_receipts.append(
                {
                    "evidence_id": tid,
                    "role": str(r.get("role", "")),
                    "method": str(r.get("method", "")),
                    "path": str(r.get("path", "")),
                    "status_code": r.get("status_code"),
                    "response_sha256": str(r.get("response_sha256", "")),
                }
            )

    # 4. Enrich with offline CWE/WSTG/ATT&CK + CVSS v3.1 context adjustment + Prove-It regression test for P0/P1
    cwe_info = lookup_cwe(cwe_id) if cwe_id else None
    wstg_info = lookup_wstg(wstg_id) if wstg_id else None
    attack_info = lookup_attack(attack_id) if attack_id else None
    cvss_adjusted = None
    if cvss_base is not None:
        cvss_res = compute_adjusted_cvss(cvss_base, exposure=exposure, asset_criticality=asset_criticality)
        cvss_adjusted = cvss_res["cvss_adjusted"]

    test_fw = ""
    prove_it = ""
    if verdict == Verdict.CONFIRMADO.value and severity in {Severity.P0_CRITICO.value, Severity.P1_ALTO.value}:
        test_fw = detect_test_framework(repo_root)
        prove_it = generate_prove_it_template(
            framework=test_fw,
            finding_id=finding_id,
            title=title,
            file_rel=norm_rel,
            start_line=int(ev_check["start_line"]),
            category=category,
            cwe_id=cwe_info["id"] if cwe_info else cwe_id,
            language=norm_lang,
        )

    stored_excerpt = redact_secrets_in_text(str(ev_check["actual_excerpt"]))

    resolved_unit_id = unit_id.strip()
    if not resolved_unit_id:
        lpath = audit_dir / "coverage-ledger.json"
        if lpath.is_file():
            try:
                ldata = json.loads(lpath.read_text(encoding="utf-8"))
                for u in ldata.get("units") or []:
                    if norm_rel in (u.get("files") or []):
                        resolved_unit_id = str(u.get("unit_id") or "")
                        break
            except Exception as exc:
                logger.debug("Could not auto-resolve unit_id from ledger: %s", exc)

    record = FindingRecord(
        id=finding_id,
        title=title,
        domain=domain,
        category=category,
        verdict=verdict,
        severity=severity,
        evidence=EvidenceSpan(
            file=norm_rel,
            start_line=int(ev_check["start_line"]),
            end_line=int(ev_check["end_line"]),
            literal_excerpt=stored_excerpt,
            file_sha256=str(ev_check["file_sha256"]),
            verified_on_disk=True,
        ),
        summary=summary,
        reachability=reachability,
        input_control=input_control,
        impact=impact,
        remediation=remediation,
        holds_if=holds_if,
        neutralized_by=neutralized_by,
        disprove_notes=disprove_notes,
        cwe_id=cwe_info["id"] if cwe_info else cwe_id,
        cwe_name=cwe_info["name"] if cwe_info else "",
        wstg_id=wstg_info["id"] if wstg_info else wstg_id,
        attack_id=attack_info["id"] if attack_info else attack_id,
        attack_name=attack_info["name"] if attack_info else "",
        cvss_base=cvss_base,
        cvss_adjusted=cvss_adjusted,
        exposure=exposure,
        asset_criticality=asset_criticality,
        unit_id=resolved_unit_id,
        potential_severity=potential_severity,
        prove_it_test=prove_it,
        test_framework=test_fw,
        verification_token_hash=hashlib.sha256(token_str.encode()).hexdigest()[:16],
        traffic_receipts=bound_traffic_receipts,
        status="refuted" if verdict == Verdict.RECHAZADO.value else "open",
    )

    findings = load_findings(audit_dir)
    findings = [f for f in findings if f.get("id") != finding_id]
    findings.append(record.to_dict())
    out_path = save_findings(audit_dir, findings)

    return {
        "accepted": True,
        "findings_file": str(out_path),
        "record": record.to_dict(),
    }


_DEPRECATION_RULES: list[dict[str, Any]] = [
    {
        "id": "PY312-UTC-NOW",
        "ecosystem": "python",
        "applies_when": "python>=3.12",
        "min_python": (3, 12),
        "pattern": re.compile(r"\bdatetime\.(?:utcnow|utcfromtimestamp)\s*\("),
        "message": "datetime.utcnow() / datetime.utcfromtimestamp() are deprecated in Python 3.12+; use datetime.now(timezone.utc) / datetime.fromtimestamp(ts, timezone.utc).",
        "doc_url": "https://docs.python.org/3.12/library/datetime.html#datetime.datetime.utcnow",
    },
    {
        "id": "PY312-REMOVED-STDLIB",
        "ecosystem": "python",
        "applies_when": "python>=3.12",
        "min_python": (3, 12),
        "pattern": re.compile(r"^\s*(?:import\s+(?:imp|distutils|asynchat|asyncore|smtpd)\b|from\s+(?:imp|distutils|asynchat|asyncore|smtpd)(?:\.\w+)*\s+import\b)"),
        "message": "Standard library module removed in Python 3.12 (imp, distutils, asynchat, asyncore, smtpd).",
        "doc_url": "https://docs.python.org/3.12/whatsnew/3.12.html#removed",
    },
    {
        "id": "PY312-DEPRECATED-AST-NODES",
        "ecosystem": "python",
        "applies_when": "python>=3.12",
        "min_python": (3, 12),
        "pattern": re.compile(r"\bast\.(?:Num|Str|Bytes|NameConstant|Ellipsis)\b"),
        "message": "ast.Num/Str/Bytes/NameConstant/Ellipsis are deprecated in Python 3.12 (removed in 3.14); use ast.Constant.",
        "doc_url": "https://docs.python.org/3.12/library/ast.html#ast.Num",
    },
    {
        "id": "PY312-TYPING-BYTESTRING",
        "ecosystem": "python",
        "applies_when": "python>=3.12",
        "min_python": (3, 12),
        "pattern": re.compile(r"\btyping\.ByteString\b|^\s*from\s+typing\s+import\s+[^\n]*\bByteString\b"),
        "message": "typing.ByteString is deprecated in Python 3.12 (removed in 3.14); use collections.abc.Buffer or bytes | bytearray | memoryview.",
        "doc_url": "https://docs.python.org/3.12/whatsnew/3.12.html#typing",
    },
    {
        "id": "PY313-PEP594-REMOVED-STDLIB",
        "ecosystem": "python",
        "applies_when": "python>=3.13",
        "min_python": (3, 13),
        "pattern": re.compile(
            r"^\s*(?:import\s+(?:cgi|cgitb|crypt|imghdr|mailcap|msilib|nis|nntplib|ossaudiodev|pipes|sndhdr|spwd|sunau|telnetlib|uu|xdrlib)\b|"
            r"from\s+(?:cgi|cgitb|crypt|imghdr|mailcap|msilib|nis|nntplib|ossaudiodev|pipes|sndhdr|spwd|sunau|telnetlib|uu|xdrlib)(?:\.\w+)*\s+import\b)"
        ),
        "message": "PEP 594 dead-battery stdlib module removed in Python 3.13.",
        "doc_url": "https://docs.python.org/3.13/whatsnew/3.13.html#pep-594-remove-dead-batteries-from-the-standard-library",
    },
    {
        "id": "PYDANTIC-V2-DICT",
        "ecosystem": "pydantic",
        "applies_when": "pydantic>=2",
        "pattern": re.compile(
            r"\.(?:dict|parse_obj|from_orm)\s*\(|"
            r"\.json\s*\(\s*(?:exclude_unset|exclude_defaults|exclude_none|by_alias|include|exclude|encoder|models_as_dict)\b"
        ),
        "message": "Pydantic v1 .dict()/.parse_obj()/.from_orm()/.json(...) deprecated in v2; use .model_dump() / .model_validate() / .model_dump_json().",
        "doc_url": "https://docs.pydantic.dev/latest/migration/#changes-to-pydanticbasemodel",
    },
    {
        "id": "PYDANTIC-V2-VALIDATOR",
        "ecosystem": "pydantic",
        "applies_when": "pydantic>=2",
        "pattern": re.compile(r"@(validator|root_validator)\b"),
        "message": "Pydantic v1 @validator/@root_validator deprecated in v2; use @field_validator / @model_validator.",
        "doc_url": "https://docs.pydantic.dev/latest/migration/#validators",
    },
    {
        "id": "FASTAPI-ON-EVENT",
        "ecosystem": "fastapi",
        "applies_when": "fastapi>=0.93",
        "pattern": re.compile(r"@\w+\.on_event\s*\(\s*[\"'](startup|shutdown)[\"']"),
        "message": "FastAPI @app.on_event('startup'/'shutdown') is deprecated; use lifespan async context manager.",
        "doc_url": "https://fastapi.tiangolo.com/advanced/events/",
    },
    {
        "id": "NODE-NEW-BUFFER",
        "ecosystem": "node",
        "applies_when": "node>=10",
        "pattern": re.compile(r"\bnew\s+Buffer\s*\("),
        "message": "new Buffer() is deprecated and unsafe; use Buffer.from() or Buffer.alloc().",
        "doc_url": "https://nodejs.org/api/deprecations.html#dep0005-buffer-constructor",
    },
    {
        "id": "JS-SUBSTR",
        "ecosystem": "javascript",
        "applies_when": "es2020+",
        "pattern": re.compile(r"\.substr\s*\("),
        "message": "String.prototype.substr() is legacy/deprecated; use .slice() or .substring().",
        "doc_url": "https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/String/substr",
    },
]


def _strip_python_comments_and_strings(text: str) -> dict[int, str]:
    """Return a map of 1-based line number -> code text with Python STRING and COMMENT spans blanked out."""
    chars_by_line: list[list[str]] = [list(ln) for ln in text.splitlines()]
    try:
        for tok in tokenize.generate_tokens(io.StringIO(text).readline):
            if tok.type not in {tokenize.COMMENT, tokenize.STRING}:
                continue
            s_line, s_col = tok.start
            e_line, e_col = tok.end
            for ln_no in range(s_line, e_line + 1):
                if not (1 <= ln_no <= len(chars_by_line)):
                    continue
                row = chars_by_line[ln_no - 1]
                start_c = s_col if ln_no == s_line else 0
                end_c = e_col if ln_no == e_line else len(row)
                for c in range(max(0, start_c), min(len(row), end_c)):
                    row[c] = " "
    except (tokenize.TokenError, IndentationError):
        return {idx: ln for idx, ln in enumerate(text.splitlines(), 1)}
    return {idx: "".join(row) for idx, row in enumerate(chars_by_line, 1)}


def _norm_pypi_key(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def _spec_allows_min_version(spec: str, min_major_minor: tuple[int, int]) -> bool:
    """Return False when a PEP 440 specifier explicitly pins or caps the version below min_major_minor."""
    raw = (spec or "").strip()
    if not raw or raw == "*":
        return True
    clause_rx = re.compile(r"^\s*(===|==|~=|!=|<=|>=|<|>)\s*v?(\d+)(?:\.(\d+|\*))?(?:\.(\d+|\*))?")
    for clause in raw.split(","):
        m = clause_rx.match(clause)
        if not m:
            continue
        op = m.group(1)
        maj = int(m.group(2))
        min_raw = m.group(3)
        pat_raw = m.group(4)
        if op in ("==", "==="):
            min_hi = 999999 if (min_raw is None or min_raw == "*") else int(min_raw)
            if (maj, min_hi) < min_major_minor:
                return False
        elif op == "~=":
            if pat_raw is not None and min_raw not in (None, "*"):
                upper = (maj, int(min_raw) + 1)
            else:
                upper = (maj + 1, 0)
            if upper <= min_major_minor:
                return False
        elif op == "<":
            min_v = 0 if (min_raw is None or min_raw == "*") else int(min_raw)
            pat_v = 0 if (pat_raw is None or pat_raw == "*") else int(pat_raw)
            if (maj, min_v, pat_v) <= (min_major_minor[0], min_major_minor[1], 0):
                return False
        elif op == "<=":
            min_hi = 999999 if (min_raw is None or min_raw == "*") else int(min_raw)
            if (maj, min_hi) < min_major_minor:
                return False
    return True


def _extract_min_python_minor(spec: str) -> int | None:
    """Extract the lowest declared Python 3.x minor version from a PEP 440 requires-python specifier."""
    raw = (spec or "").strip()
    if not raw or raw == "*":
        return None
    clause_rx = re.compile(r"^\s*(===|==|~=|>=)\s*v?3\.(\d+)")
    minors: list[int] = []
    for clause in raw.split(","):
        m = clause_rx.match(clause)
        if m:
            minors.append(int(m.group(2)))
    return min(minors) if minors else None


def check_version_docs(repo_root: Path) -> dict[str, Any]:
    """Extract declared framework/language versions from manifests and check version-specific deprecations."""
    root = repo_root.resolve()
    declared: dict[str, str] = {}
    pep508_decl_rx = re.compile(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*([<>=!~].*)?$")

    pyproj = root / "pyproject.toml"
    if is_confined_regular_file(root, pyproj):
        try:
            data = tomllib.loads(pyproj.read_text(encoding="utf-8"))
            proj = data.get("project", {})
            if proj.get("requires-python"):
                declared["python"] = str(proj["requires-python"]).strip()
            for dep in proj.get("dependencies", []):
                clean_dep = str(dep).split("#", 1)[0].split(";", 1)[0].strip()
                m = pep508_decl_rx.match(clean_dep)
                if m:
                    declared[_norm_pypi_key(m.group(1))] = (m.group(2) or "*").strip()
        except Exception as exc:
            logger.debug("Failed to parse pyproject.toml in check_version_docs: %s", exc)

    for req in sorted(root.glob("requirements*.txt")):
        if not is_confined_regular_file(root, req):
            continue
        logical_lines: list[str] = []
        buf = ""
        for raw_ln in req.read_text(encoding="utf-8", errors="replace").splitlines():
            if raw_ln.rstrip().endswith("\\"):
                buf += raw_ln.rstrip()[:-1] + " "
            else:
                logical_lines.append(buf + raw_ln)
                buf = ""
        if buf:
            logical_lines.append(buf)
        for line in logical_lines:
            clean = line.split("#", 1)[0].split(";", 1)[0].strip()
            if not clean or clean.startswith("-"):
                continue
            m = pep508_decl_rx.match(clean)
            if m:
                declared.setdefault(_norm_pypi_key(m.group(1)), (m.group(2) or "*").strip())

    pkg_json = root / "package.json"
    if is_confined_regular_file(root, pkg_json):
        try:
            pkg = json.loads(pkg_json.read_text(encoding="utf-8"))
            if isinstance(pkg.get("engines"), dict) and pkg["engines"].get("node"):
                declared["node"] = str(pkg["engines"]["node"])
            for section in ("dependencies", "devDependencies"):
                for k, v in (pkg.get(section) or {}).items():
                    declared[k.lower()] = str(v)
        except Exception as exc:
            logger.debug("Failed to parse package.json in check_version_docs: %s", exc)

    go_mod = root / "go.mod"
    if is_confined_regular_file(root, go_mod):
        m = re.search(r"^go\s+(\S+)", go_mod.read_text(encoding="utf-8", errors="replace"), re.M)
        if m:
            declared["go"] = m.group(1)

    hits: list[dict[str, Any]] = []
    min_py_minor = _extract_min_python_minor(declared.get("python", ""))
    files, _ = iter_repo_files(repo_root, include_tests=False)
    for fpath in files:
        rel = fpath.relative_to(root).as_posix()
        ext = fpath.suffix.lower()
        try:
            text = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        lines = text.splitlines()

        # Target-version Python syntax fidelity check via official ast.parse(..., feature_version=(3, min_minor))
        if ext == ".py" and min_py_minor is not None and min_py_minor < sys.version_info.minor:
            try:
                ast.parse(text, filename=rel)
                current_valid = True
            except SyntaxError:
                current_valid = False
            if current_valid:
                try:
                    ast.parse(text, filename=rel, feature_version=(3, min_py_minor))
                except SyntaxError as exc:
                    err_ln = int(exc.lineno or 1)
                    hits.append(
                        {
                            "rule_id": "PY-TARGET-SYNTAX-INCOMPATIBLE",
                            "ecosystem": "python",
                            "declared_version": declared.get("python", ""),
                            "file": rel,
                            "line": err_ln,
                            "excerpt": lines[err_ln - 1].strip()[:140] if 1 <= err_ln <= len(lines) else "",
                            "message": f"Syntax requires newer Python than declared '{declared.get('python', '')}': {exc.msg}",
                            "official_doc_url": f"https://docs.python.org/3.{min_py_minor}/whatsnew/",
                        }
                    )

        py_code_lines = _strip_python_comments_and_strings(text) if ext == ".py" else None
        for idx, line in enumerate(lines, 1):
            scan_line = py_code_lines.get(idx, "") if py_code_lines is not None else line
            if not scan_line:
                continue
            for rule in _DEPRECATION_RULES:
                eco = rule["ecosystem"]
                if eco in {"python", "pydantic", "fastapi"} and ext != ".py":
                    continue
                if eco in {"node", "javascript"} and ext not in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}:
                    continue
                if eco in {"pydantic", "fastapi"} and eco not in declared:
                    continue
                if rule.get("min_python") and "python" in declared:
                    if not _spec_allows_min_version(declared["python"], rule["min_python"]):
                        continue
                elif rule["id"] in {"PYDANTIC-V2-DICT", "PYDANTIC-V2-VALIDATOR"}:
                    if not _spec_allows_min_version(declared.get("pydantic", "*"), (2, 0)):
                        continue
                elif rule["id"] == "FASTAPI-ON-EVENT":
                    if not _spec_allows_min_version(declared.get("fastapi", "*"), (0, 93)):
                        continue
                # For Python rules that match string arguments like @app.on_event("startup"), check raw line only when code tokens confirm the call/decorator
                target_line = line if rule["id"] == "FASTAPI-ON-EVENT" and "on_event" in scan_line else scan_line
                if rule["pattern"].search(target_line):
                    hits.append(
                        {
                            "rule_id": rule["id"],
                            "ecosystem": eco,
                            "declared_version": declared.get(eco, "implicit"),
                            "file": rel,
                            "line": idx,
                            "excerpt": line.strip()[:140],
                            "message": rule["message"],
                            "official_doc_url": rule["doc_url"],
                        }
                    )
                    if len(hits) >= 100:
                        break
            if len(hits) >= 100:
                break

    return {
        "declared_versions": declared,
        "version_deprecation_hits": hits,
        "total_hits": len(hits),
    }
