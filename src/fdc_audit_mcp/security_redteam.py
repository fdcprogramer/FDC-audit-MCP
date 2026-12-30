"""Red Team & Authorized Adversarial Security Engine: Grey-Box Attack Surface, API Abuse Vectors, MITRE ATT&CK Mapping & Traffic-Bound Live Probing."""

from __future__ import annotations

import ast
import hashlib
import io
import json
import re
import tokenize
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

from .anti_hallucination import redact_secrets_in_text
from .deploy_vps import _validate_target_url_ssrf
from .models import (
    compute_adjusted_cvss,
    lookup_attack,
    lookup_cwe,
    lookup_wstg,
    normalize_asset_criticality,
    normalize_exposure,
    normalize_headers_dict,
    normalize_str_tuple,
    utc_now_iso,
)
from .safe_exec import iter_repo_files, strip_ansi_and_truncate

_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})

_BACKEND_EXTS = frozenset({".py", ".js", ".ts", ".mjs", ".cjs", ".go", ".php", ".rb", ".java"})
_FRONTEND_EXTS = frozenset({".js", ".jsx", ".ts", ".tsx", ".vue", ".svelte"})

_ROUTE_RE = re.compile(
    r"@(?P<py_obj>\w+)\.(?P<py_m>get|post|put|patch|delete|websocket)\s*\(\s*[\"'](?P<py_p>/[^\"']*)[\"']|"
    r"\b(?P<js_obj>app|router)\.(?P<js_m>get|post|put|patch|delete|ws)\s*\(\s*[\"'](?P<js_p>/[^\"']*)[\"']"
)
_ROUTER_PREFIX_RE = re.compile(
    r"\b(\w+)\s*=\s*(?:APIRouter|Blueprint)\s*\([^)]*(?:prefix|url_prefix)\s*=\s*[\"'](/[^\"']*)[\"']"
)
_AUTH_GUARD_RE = re.compile(
    r"\b(Depends\(|require_admin|require_auth|get_current_user|login_required|permission_required|verify_jwt|authorize|isAuthenticated)\b",
    re.I,
)
_CLIENT_AUTH_GATE_RE = re.compile(
    r"\b(PrivateRoute|RequireAuth|isAdmin|is_admin|user\.role|localStorage\.getItem\s*\(\s*[\"'][^\"']*(?:token|auth|role)|v-if\s*=\s*[\"'][^\"']*(?:admin|auth|perm))",
    re.I,
)
_FRONTEND_API_CALL_RE = re.compile(
    r"(?:fetch|axios\.(?:get|post|put|patch|delete)|apiFetch)\s*\(\s*[`\"'](/api/[^`\"'?#]+)"
)
_UPLOAD_MARKER_RE = re.compile(r"\b(UploadFile|multer\(|FormData\(|request\.files|multipart/form-data)\b")

_ADVERSARIAL_RULES: list[dict[str, Any]] = [
    {
        "kind": "mass_assignment_over_posting",
        "cwe": "CWE-915",
        "wstg": "WSTG-INPV-20",
        "attack": "T1078",
        "cvss_base": 8.1,
        "exts": _BACKEND_EXTS,
        "pattern": re.compile(
            r"(?:Object\.assign\s*\([^,]+,\s*req\.body|\.create\s*\(\s*req\.body\s*\)|\.update\s*\(\s*req\.body\s*\)|"
            r"\*\*\s*(?:payload|body|data|request\.json)\.(?:model_dump|dict)\s*\(\s*\)|"
            r"\.update\s*\(\s*\*\*\s*(?:data|payload|body|req_data)\s*\))"
        ),
        "message": "Direct binding of raw request payload into ORM/model creation or update without an explicit field allowlist (Mass Assignment risk).",
        "harness_template": "curl -sS -X PATCH '{TARGET_BASE_URL}/api/profile' -H 'Authorization: Bearer {LOW_PRIV_TOKEN}' -H 'Content-Type: application/json' -d '{\"role\":\"admin\",\"is_admin\":true}'",
    },
    {
        "kind": "jwt_algorithm_confusion_or_none",
        "cwe": "CWE-347",
        "wstg": "WSTG-ATHN-10",
        "attack": "T1550.001",
        "cvss_base": 8.8,
        "exts": _BACKEND_EXTS,
        "pattern": re.compile(
            r"(?:algorithms\s*=\s*\[[^\]]*(?:[\"']none[\"']|[\"']RS256[\"'][^\]]*[\"']HS256[\"']|[\"']HS256[\"'][^\]]*[\"']RS256[\"'])|"
            r"[\"']verify_(?:signature|exp|aud|iss)[\"']\s*:\s*False|"
            r"[(,]\s*verify_(?:signature|exp|aud|iss)\s*=\s*False\b|"
            r"\bjwt\.get_unverified_(?:claims|header)\s*\()",
            re.I,
        ),
        "message": "JWT verification permits 'none' algorithm, mixes RS256+HS256 (key confusion), skips signature verification, or disables exp/aud/iss claim validation.",
        "harness_template": "Inspect JWT decode call; verify strict single algorithm and signature/exp/aud/iss enforcement against {TARGET_BASE_URL}.",
    },
    {
        "kind": "oauth_redirect_uri_prefix_bypass",
        "cwe": "CWE-601",
        "wstg": "WSTG-ATHN-05",
        "attack": "T1528",
        "cvss_base": 7.6,
        "exts": _BACKEND_EXTS,
        "pattern": re.compile(r"redirect_uri\s*\.\s*(?:startswith|includes|indexOf)\s*\(|(?:startswith|includes)\s*\(\s*redirect_uri", re.I),
        "message": "OAuth redirect_uri validated via prefix/substring match instead of exact URI allowlist (authorization code theft risk).",
        "harness_template": "curl -sSI '{TARGET_BASE_URL}/oauth/authorize?client_id=test&redirect_uri=https://allowed.example.attacker.invalid/cb'",
    },
    {
        "kind": "rate_limit_ip_header_spoofing",
        "cwe": "CWE-290",
        "wstg": "WSTG-BUSL-05",
        "attack": "T1190",
        "cvss_base": 6.8,
        "exts": _BACKEND_EXTS,
        "pattern": re.compile(
            r"(?:headers\.get\s*\(\s*[\"'](?:x-forwarded-for|x-real-ip|x-client-ip)[\"']|req\.headers\[[\"'](?:x-forwarded-for|x-real-ip)[\"']\])",
            re.I,
        ),
        "message": "Direct trust in spoofable client IP headers (X-Forwarded-For/X-Real-IP); verify trusted-proxy enforcement for rate limits and ACLs.",
        "harness_template": "curl -sSI '{TARGET_BASE_URL}/api/login' -H 'X-Forwarded-For: 203.0.113.42'",
    },
    {
        "kind": "cors_credentialed_wildcard_or_reflection",
        "cwe": "CWE-942",
        "wstg": "WSTG-CLNT-07",
        "attack": "T1189",
        "cvss_base": 7.5,
        "exts": _BACKEND_EXTS,
        "pattern": re.compile(
            r"(?:allow_credentials\s*=\s*True[\s\S]{0,120}allow_origins\s*=\s*\[\s*[\"']\*[\"']\s*\]|"
            r"allow_origins\s*=\s*\[\s*[\"']\*[\"']\s*\][\s\S]{0,120}allow_credentials\s*=\s*True|"
            r"Access-Control-Allow-Origin[\"']\s*[:=]\s*request\.headers\.get\s*\(\s*[\"']Origin[\"'])",
            re.I,
        ),
        "message": "CORS reflects arbitrary Origin header or combines allow_credentials=True with wildcard origin.",
        "harness_template": "curl -sSI '{TARGET_BASE_URL}/api/me' -H 'Origin: https://adversary-probe.invalid'",
    },
    {
        "kind": "server_side_template_injection",
        "cwe": "CWE-1336",
        "wstg": "WSTG-INPV-18",
        "attack": "T1190",
        "cvss_base": 9.1,
        "exts": frozenset({".py"}),
        "pattern": re.compile(r"\b(?:render_template_string|jinja2\.Template)\s*\(|\bTemplate\s*\(\s*f[\"']"),
        "message": "Dynamic template rendering from string/f-string; verify user input cannot reach template source (SSTI).",
        "harness_template": "Verify template source is static; test harmless math probe '{{7*7}}' on authorized staging only.",
    },
    {
        "kind": "xxe_entity_resolution_enabled",
        "cwe": "CWE-611",
        "wstg": "WSTG-INPV-07",
        "attack": "T1190",
        "cvss_base": 8.2,
        "exts": frozenset({".py"}),
        "pattern": re.compile(r"XMLParser\s*\([^)]*resolve_entities\s*=\s*True"),
        "message": "XML parser explicitly enables external entity resolution (resolve_entities=True, XXE risk).",
        "harness_template": "Set resolve_entities=False and no_network=True on XMLParser.",
    },
    {
        "kind": "nosql_operator_injection",
        "cwe": "CWE-943",
        "wstg": "WSTG-INPV-05",
        "attack": "T1190",
        "cvss_base": 8.6,
        "exts": _BACKEND_EXTS,
        "pattern": re.compile(
            r"\.(?:find|findOne|find_one|updateOne|update_one|deleteMany|delete_many)\s*\(\s*(?:req\.(?:body|query)|request\.(?:json|args|form))\b"
        ),
        "message": "Raw request body/query passed directly to NoSQL filter without schema sanitization (operator injection such as $gt/$ne).",
        "harness_template": "Validate query filters with strict typed schemas rejecting keys starting with '$' on {TARGET_BASE_URL}.",
    },
    {
        "kind": "graphql_introspection_or_ide_enabled",
        "cwe": "CWE-200",
        "wstg": "WSTG-CONF-05",
        "attack": "T1592",
        "cvss_base": 5.8,
        "exts": _BACKEND_EXTS,
        "pattern": re.compile(r"\b(?:graphiql|playground|introspection)\s*[:=]\s*(?:True|true)\b"),
        "message": "GraphQL IDE (GraphiQL/Playground) or schema introspection is explicitly enabled in code; disable in production.",
        "harness_template": "curl -sS -X POST '{TARGET_BASE_URL}/graphql' -H 'Content-Type: application/json' -d '{\"query\":\"{ __schema { queryType { name } } }\"}'",
    },
]


def _strip_python_comments_and_docstrings(text: str) -> str:
    """Blank out Python # comments and standalone module/class/function docstrings while preserving exact 1-based line numbers."""
    chars_by_line: list[list[str]] = [list(ln) for ln in text.splitlines()]
    try:
        for tok in tokenize.generate_tokens(io.StringIO(text).readline):
            if tok.type != tokenize.COMMENT:
                continue
            s_line, s_col = tok.start
            e_line, e_col = tok.end
            for ln_no in range(s_line, e_line + 1):
                if 1 <= ln_no <= len(chars_by_line):
                    row = chars_by_line[ln_no - 1]
                    sc = s_col if ln_no == s_line else 0
                    ec = e_col if ln_no == e_line else len(row)
                    for c in range(max(0, sc), min(len(row), ec)):
                        row[c] = " "
    except (tokenize.TokenError, IndentationError):
        pass

    try:
        tree = ast.parse(text)
        for node in ast.walk(tree):
            if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body:
                first = node.body[0]
                if (
                    isinstance(first, ast.Expr)
                    and isinstance(first.value, ast.Constant)
                    and isinstance(first.value.value, str)
                ):
                    s_line = first.lineno
                    e_line = first.end_lineno or s_line
                    for ln_no in range(s_line, e_line + 1):
                        if 1 <= ln_no <= len(chars_by_line):
                            chars_by_line[ln_no - 1] = [" "] * len(chars_by_line[ln_no - 1])
    except SyntaxError:
        pass

    return "\n".join("".join(row) for row in chars_by_line)


def _scan_python_websocket_origin_auth(
    text: str,
    rel: str,
    lines: list[str],
    exposure: str,
    asset_criticality: str,
) -> list[dict[str, Any]]:
    """Detect FastAPI/Starlette @*.websocket handlers that call .accept() without checking Origin or auth."""
    hits: list[dict[str, Any]] = []
    try:
        tree = ast.parse(text, filename=rel)
    except SyntaxError:
        return hits

    guard_tokens = ("origin", "headers", "cookies", "query_params", "token", "auth", "depends", "verify_jwt", "get_current_user")
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        is_ws = False
        for dec in node.decorator_list:
            if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute) and dec.func.attr == "websocket":
                is_ws = True
                break
        if not is_ws:
            continue
        fn_src = ast.get_source_segment(text, node) or ""
        fn_low = fn_src.lower()
        if ".accept(" not in fn_low:
            continue
        if any(tok in fn_low for tok in guard_tokens):
            continue
        cwe = lookup_cwe("CWE-1385")
        wstg = lookup_wstg("WSTG-CLNT-10")
        att = lookup_attack("T1189")
        cvss = compute_adjusted_cvss(7.1, exposure=exposure, asset_criticality=asset_criticality)
        hits.append(
            {
                "kind": "websocket_missing_origin_or_auth",
                "file": rel,
                "line": node.lineno,
                "excerpt": lines[node.lineno - 1].strip()[:140] if node.lineno <= len(lines) else "",
                "message": f"WebSocket handler '{node.name}' accepts connections without Origin validation or authentication guard (CSWH risk).",
                "cwe_id": "CWE-1385",
                "cwe_name": cwe["name"] if cwe else "",
                "wstg_id": "WSTG-CLNT-10",
                "wstg_name": wstg["name"] if wstg else "",
                "attack_id": att["id"] if att else "T1189",
                "attack_name": att["name"] if att else "",
                "harness": "Validate Origin allowlist and session/JWT authentication before websocket.accept() on {TARGET_BASE_URL}.",
                **cvss,
            }
        )
    return hits

_STACK_LEAK_SIGNATURES = (
    "Traceback (most recent call last):",
    "SQLSTATE[",
    "psycopg2.",
    "sqlite3.OperationalError",
    "at Object.<anonymous>",
    "SyntaxError:",
)


def _check_redteam_scope_gate(
    target_base_url: str,
    authorized_hosts: tuple[str, ...],
    allow_private_target: bool,
) -> tuple[dict[str, Any], list[str]]:
    """Enforce explicit authorized-host scope and OWASP SSRF/metadata blocking before any live HTTP probe."""
    try:
        parsed = urlparse(target_base_url)
        _ = parsed.port
    except ValueError:
        return (
            {
                "allowed": False,
                "reason": "INVALID_TARGET_URL",
                "host": "",
                "message": "Malformed target_base_url.",
            },
            [],
        )
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return (
            {
                "allowed": False,
                "reason": "INVALID_TARGET_URL",
                "host": "",
                "message": "target_base_url must be a valid http(s):// URL with a hostname.",
            },
            [],
        )
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    auth_set = {h.strip().lower().rstrip(".") for h in authorized_hosts if h.strip()}
    is_loopback = host in _LOOPBACK_HOSTS

    if is_loopback and not allow_private_target:
        return (
            {
                "allowed": False,
                "reason": "LOOPBACK_REQUIRES_ALLOW_PRIVATE_TARGET",
                "host": host,
                "message": "Loopback targets require allow_private_target=True explicitly to prevent unintended local SSRF.",
            },
            [],
        )

    if not is_loopback and host not in auth_set:
        return (
            {
                "allowed": False,
                "reason": "OUT_OF_AUTHORIZED_SCOPE",
                "host": host,
                "message": (
                    f"Target host '{host}' is not in authorized_hosts and is not loopback. "
                    "Pass authorized_hosts=['<host>'] explicitly to authorize live probes."
                ),
            },
            [],
        )

    ssrf_err, pinned_ips = _validate_target_url_ssrf(target_base_url, allow_private_target=bool(allow_private_target))
    if ssrf_err is not None:
        return (
            {
                "allowed": False,
                "reason": ssrf_err,
                "host": host,
                "message": f"Target blocked by SSRF/scope guard: {ssrf_err}",
            },
            [],
        )
    return (
        {
            "allowed": True,
            "host": host,
            "pinned_ip": pinned_ips[0] if pinned_ips else "",
            "is_loopback": is_loopback,
        },
        pinned_ips,
    )


def _run_live_redteam_probes(
    target_base_url: str,
    pinned_ips: list[str],
    audit_dir: Path,
    probe_paths: tuple[str, ...],
    low_privilege_headers: dict[str, str] | None,
    high_privilege_headers: dict[str, str] | None,
    max_requests: int,
) -> tuple[dict[str, Any], str]:
    """Run bounded, non-destructive, IP-pinned HTTP probes and persist SHA-256 traffic receipts."""
    parsed = urlparse(target_base_url)
    pinned_ip = pinned_ips[0] if pinned_ips else (parsed.hostname or "127.0.0.1")
    ip_host = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
    port_part = f":{parsed.port}" if parsed.port else ""
    pinned_base = f"{parsed.scheme}://{ip_host}{port_part}"
    base_headers = {"Host": parsed.netloc} if parsed.netloc else {}
    req_ext = {"sni_hostname": parsed.hostname} if parsed.scheme == "https" and parsed.hostname else {}

    budget = max(1, min(25, int(max_requests)))
    sent = 0
    receipts: list[dict[str, Any]] = []
    confirmed_exposures: list[dict[str, Any]] = []
    cors_findings: list[dict[str, Any]] = []
    method_findings: list[dict[str, Any]] = []
    graphql_findings: list[dict[str, Any]] = []
    auth_diff_findings: list[dict[str, Any]] = []
    error_oracle_findings: list[dict[str, Any]] = []

    def do_req(
        client: httpx.Client,
        method: str,
        path: str,
        role: str,
        extra_headers: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> tuple[httpx.Response | None, dict[str, Any] | None]:
        nonlocal sent
        if sent >= budget:
            return None, None
        sent += 1
        norm_path = path if path.startswith("/") else f"/{path}"
        hdrs = {**base_headers, **(extra_headers or {})}
        try:
            resp = client.request(method, pinned_base + norm_path, headers=hdrs, json=json_body, extensions=req_ext)
        except Exception as exc:
            rec = {
                "evidence_id": f"RT-EV-{sent:03d}",
                "role": role,
                "method": method,
                "path": norm_path,
                "error": str(exc),
                "timestamp": utc_now_iso(),
            }
            receipts.append(rec)
            return None, rec
        body_bytes = resp.content[:65536]
        body_sha = hashlib.sha256(body_bytes).hexdigest()
        redacted_body = redact_secrets_in_text(strip_ansi_and_truncate(resp.text, max_chars=400))
        rec = {
            "evidence_id": f"RT-EV-{sent:03d}",
            "role": role,
            "method": method,
            "path": norm_path,
            "status_code": resp.status_code,
            "content_type": resp.headers.get("content-type", ""),
            "response_sha256": body_sha,
            "response_length": len(resp.content),
            "response_excerpt": redacted_body,
            "timestamp": utc_now_iso(),
        }
        receipts.append(rec)
        return resp, rec

    with httpx.Client(follow_redirects=False, trust_env=False, timeout=8.0) as client:
        # 1. Baseline root request to detect SPA 200 OK HTML fallback shells
        root_resp, _ = do_req(client, "GET", "/", role="baseline")
        root_is_html = bool(root_resp is not None and "text/html" in root_resp.headers.get("content-type", "").lower())
        root_sha = hashlib.sha256(root_resp.content[:65536]).hexdigest() if root_resp is not None else ""

        # 2. Sensitive exposure & spec probes (immune to SPA HTML 200 fallbacks)
        for ep_path, kind in (
            ("/.git/HEAD", "exposed_git_metadata"),
            ("/.env", "exposed_dotenv"),
            ("/openapi.json", "exposed_openapi_spec"),
            ("/swagger.json", "exposed_swagger_spec"),
            ("/graphql", "graphql_endpoint"),
        ):
            r, rec = do_req(client, "GET", ep_path, role="exposure_probe")
            if r is None or rec is None or r.status_code != 200:
                continue
            body_low = r.text.lower()
            is_spa_fallback = root_is_html and (
                rec["response_sha256"] == root_sha
                or ("<!doctype html" in body_low or "<html" in body_low)
            )
            if is_spa_fallback and kind != "graphql_endpoint":
                continue
            if kind == "exposed_git_metadata" and "ref: refs/" in r.text:
                confirmed_exposures.append({"kind": kind, "path": ep_path, "evidence_id": rec["evidence_id"], "cwe_id": "CWE-538", "attack_id": "T1552.001"})
            elif kind == "exposed_dotenv" and re.search(r"^[A-Z][A-Z0-9_]{2,}\s*=", r.text, re.M):
                confirmed_exposures.append({"kind": kind, "path": ep_path, "evidence_id": rec["evidence_id"], "cwe_id": "CWE-200", "attack_id": "T1552.001"})
            elif kind in {"exposed_openapi_spec", "exposed_swagger_spec"} and ('"openapi"' in r.text or '"swagger"' in r.text or '"paths"' in r.text):
                confirmed_exposures.append({"kind": kind, "path": ep_path, "evidence_id": rec["evidence_id"], "cwe_id": "CWE-200", "attack_id": "T1592"})

        # 3. CORS origin reflection probe
        evil_origin = "https://adversary-probe.invalid"
        cors_resp, cors_rec = do_req(client, "GET", "/", role="cors_probe", extra_headers={"Origin": evil_origin})
        if cors_resp is not None and cors_rec is not None:
            acao = cors_resp.headers.get("access-control-allow-origin", "").strip()
            acac = cors_resp.headers.get("access-control-allow-credentials", "").strip().lower()
            if acao == evil_origin or (acao == "*" and acac == "true"):
                cors_findings.append(
                    {
                        "kind": "cors_origin_reflection_or_cred_wildcard",
                        "acao": acao,
                        "acac": acac,
                        "evidence_id": cors_rec["evidence_id"],
                        "cwe_id": "CWE-942",
                        "attack_id": "T1189",
                    }
                )

        # 4. TRACE method (XST) probe
        tr_resp, tr_rec = do_req(client, "TRACE", "/", role="method_probe")
        if tr_resp is not None and tr_rec is not None and tr_resp.status_code == 200 and "TRACE /" in tr_resp.text:
            method_findings.append(
                {
                    "kind": "http_trace_enabled",
                    "path": "/",
                    "evidence_id": tr_rec["evidence_id"],
                    "cwe_id": "CWE-693",
                    "attack_id": "T1189",
                }
            )

        # 5. Minimal GraphQL introspection probe
        gql_resp, gql_rec = do_req(
            client,
            "POST",
            "/graphql",
            role="graphql_introspection_probe",
            json_body={"query": "{ __schema { queryType { name } } }"},
        )
        if gql_resp is not None and gql_rec is not None and gql_resp.status_code == 200 and '"__schema"' in gql_resp.text:
            graphql_findings.append(
                {
                    "kind": "graphql_introspection_enabled",
                    "path": "/graphql",
                    "evidence_id": gql_rec["evidence_id"],
                    "cwe_id": "CWE-200",
                    "attack_id": "T1592",
                }
            )

        # 6. Two-identity differential authorization (BOLA / BFLA) + error-oracle check on probe_paths
        for pth in probe_paths[:5]:
            norm_p = pth if pth.startswith("/") else f"/{pth}"
            hi_resp, hi_rec = do_req(client, "GET", norm_p, role="auth_high_priv", extra_headers=high_privilege_headers)
            lo_resp, lo_rec = do_req(client, "GET", norm_p, role="auth_low_priv", extra_headers=low_privilege_headers)
            if (
                hi_resp is not None
                and lo_resp is not None
                and hi_rec is not None
                and lo_rec is not None
                and hi_resp.status_code == 200
                and lo_resp.status_code == 200
                and (high_privilege_headers or low_privilege_headers)
                and hi_rec["response_sha256"] == lo_rec["response_sha256"]
                and hi_rec["response_length"] > 2
            ):
                auth_diff_findings.append(
                    {
                        "kind": "potential_bola_or_bfla_identical_privileged_response",
                        "path": norm_p,
                        "high_priv_evidence_id": hi_rec["evidence_id"],
                        "low_priv_evidence_id": lo_rec["evidence_id"],
                        "response_sha256": lo_rec["response_sha256"],
                        "cwe_id": "CWE-639",
                        "wstg_id": "WSTG-ATHZ-02",
                        "attack_id": "T1078",
                    }
                )
            for resp_obj, rec_obj in ((hi_resp, hi_rec), (lo_resp, lo_rec)):
                if resp_obj is not None and rec_obj is not None and resp_obj.status_code >= 500:
                    if any(sig in resp_obj.text for sig in _STACK_LEAK_SIGNATURES):
                        error_oracle_findings.append(
                            {
                                "kind": "stack_trace_leak_on_5xx",
                                "path": norm_p,
                                "status_code": resp_obj.status_code,
                                "evidence_id": rec_obj["evidence_id"],
                                "cwe_id": "CWE-209",
                                "attack_id": "T1592",
                            }
                        )

    audit_dir.mkdir(parents=True, exist_ok=True)
    ev_file = audit_dir / "redteam-traffic-evidence.json"
    ev_file.write_text(
        json.dumps(
            {
                "generated_at": utc_now_iso(),
                "target_base_url": target_base_url,
                "pinned_ip": pinned_ip,
                "requests_sent": sent,
                "receipts": receipts,
            },
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    return (
        {
            "executed": True,
            "target_base_url": target_base_url,
            "requests_sent": sent,
            "confirmed_exposures": confirmed_exposures,
            "cors_findings": cors_findings,
            "method_findings": method_findings,
            "graphql_findings": graphql_findings,
            "auth_differential_findings": auth_diff_findings,
            "error_oracle_findings": error_oracle_findings,
            "receipts_count": len(receipts),
        },
        str(ev_file),
    )


def analyze_security_redteam(
    repo_root: Path,
    audit_dir: Path,
    scope: Sequence[str] | str | None = None,
    exposure: str = "internet",
    asset_criticality: str = "high",
    target_base_url: str = "",
    authorized_hosts: Sequence[str] | str | None = None,
    allow_private_target: bool = False,
    probe_paths: Sequence[str] | str | None = None,
    low_privilege_headers: Mapping[str, str] | str | None = None,
    high_privilege_headers: Mapping[str, str] | str | None = None,
    max_requests: int = 12,
) -> dict[str, Any]:
    """Run Red Team adversarial assessment: attack surface, client-only auth gates, API abuse vectors, MITRE ATT&CK chains & optional authorized live HTTP probing."""
    root = repo_root.resolve()
    exposure = str(normalize_exposure(exposure))
    asset_criticality = str(normalize_asset_criticality(asset_criticality))
    low_hdrs = normalize_headers_dict(low_privilege_headers)
    high_hdrs = normalize_headers_dict(high_privilege_headers)
    if not isinstance(low_hdrs, dict):
        low_hdrs = {}
    if not isinstance(high_hdrs, dict):
        high_hdrs = {}
    files, _ = iter_repo_files(root, scope=scope, include_tests=False)

    backend_routes: list[dict[str, Any]] = []
    unauthed_backend_paths: dict[str, dict[str, Any]] = {}
    frontend_gated_calls: list[dict[str, Any]] = []
    upload_endpoints: list[dict[str, Any]] = []
    auth_endpoints: list[dict[str, Any]] = []
    graphql_files: list[str] = []
    adversarial_vectors: list[dict[str, Any]] = []

    for fpath in files:
        rel = fpath.relative_to(root).as_posix()
        ext = fpath.suffix.lower()
        try:
            text = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        lines = text.splitlines()

        # Attack surface harvesting
        if ext in _BACKEND_EXTS:
            router_prefixes = {m.group(1): m.group(2).rstrip("/") for m in _ROUTER_PREFIX_RE.finditer(text)}
            if "graphql" in text.lower() and ("Schema(" in text or "GraphQL" in text or "/graphql" in text):
                graphql_files.append(rel)
            for idx, line in enumerate(lines, 1):
                if _UPLOAD_MARKER_RE.search(line):
                    upload_endpoints.append({"file": rel, "line": idx, "excerpt": line.strip()[:120]})
                rm = _ROUTE_RE.search(line)
                if rm:
                    method = (rm.group("py_m") or rm.group("js_m") or "GET").upper()
                    raw_p = rm.group("py_p") or rm.group("js_p") or "/"
                    obj_name = rm.group("py_obj") or rm.group("js_obj") or ""
                    prefix = router_prefixes.get(obj_name, "")
                    full_p = f"{prefix}{raw_p}" if prefix and not raw_p.startswith(prefix) else raw_p
                    window = "\n".join(lines[max(0, idx - 2) : min(len(lines), idx + 20)])
                    has_auth = bool(_AUTH_GUARD_RE.search(window))
                    entry = {"method": method, "path": full_p, "file": rel, "line": idx, "has_auth": has_auth}
                    backend_routes.append(entry)
                    if any(tok in full_p.lower() for tok in ("/login", "/auth", "/token", "/oauth", "/reset", "/register")):
                        auth_endpoints.append(entry)
                    if not has_auth:
                        unauthed_backend_paths[full_p.rstrip("/") or "/"] = entry

        if ext in _FRONTEND_EXTS and _CLIENT_AUTH_GATE_RE.search(text):
            for idx, line in enumerate(lines, 1):
                for fm in _FRONTEND_API_CALL_RE.finditer(line):
                    frontend_gated_calls.append(
                        {"file": rel, "line": idx, "called_path": fm.group(1).rstrip("/") or "/", "excerpt": line.strip()[:120]}
                    )

        # Adversarial vector scan (strip Python # comments & standalone docstrings while preserving line numbers)
        scan_text = _strip_python_comments_and_docstrings(text) if ext == ".py" else text
        for rule in _ADVERSARIAL_RULES:
            if ext not in rule["exts"]:
                continue
            for m in rule["pattern"].finditer(scan_text):
                lineno = scan_text[: m.start()].count("\n") + 1
                cwe = lookup_cwe(rule["cwe"])
                wstg = lookup_wstg(rule["wstg"])
                att = lookup_attack(rule["attack"])
                cvss = compute_adjusted_cvss(rule["cvss_base"], exposure=exposure, asset_criticality=asset_criticality)
                adversarial_vectors.append(
                    {
                        "kind": rule["kind"],
                        "file": rel,
                        "line": lineno,
                        "excerpt": lines[lineno - 1].strip()[:140] if lineno <= len(lines) else "",
                        "message": rule["message"],
                        "cwe_id": rule["cwe"],
                        "cwe_name": cwe["name"] if cwe else "",
                        "wstg_id": rule["wstg"],
                        "wstg_name": wstg["name"] if wstg else "",
                        "attack_id": att["id"] if att else rule["attack"],
                        "attack_name": att["name"] if att else "",
                        "harness": rule["harness_template"],
                        **cvss,
                    }
                )
        if ext == ".py":
            adversarial_vectors.extend(_scan_python_websocket_origin_auth(text, rel, lines, exposure, asset_criticality))

    # Client-side-only auth gates calling unauthenticated backend routes
    client_auth_bypasses: list[dict[str, Any]] = []
    for call in frontend_gated_calls:
        norm_p = call["called_path"]
        if norm_p in unauthed_backend_paths:
            be = unauthed_backend_paths[norm_p]
            att = lookup_attack("T1078")
            client_auth_bypasses.append(
                {
                    "frontend_file": call["file"],
                    "frontend_line": call["line"],
                    "backend_file": be["file"],
                    "backend_line": be["line"],
                    "route": f"{be['method']} {be['path']}",
                    "cwe_id": "CWE-602",
                    "wstg_id": "WSTG-ATHZ-02",
                    "attack_id": att["id"] if att else "T1078",
                    "attack_name": att["name"] if att else "",
                    "message": "Frontend enforces client-side auth/role gate before calling an API route that lacks a server-side auth guard.",
                }
            )

    # Optional authorized live HTTP/API adversarial probing
    scope_gate: dict[str, Any] = {"allowed": False, "reason": "NO_TARGET_URL"}
    live_probes: dict[str, Any] = {"executed": False, "reason": "No target_base_url supplied (grey-box static mode)."}
    traffic_file = ""
    mode = "greybox_static"

    if (target_base_url or "").strip():
        mode = "redteam_live_authorized"
        auth_hosts_tuple = normalize_str_tuple(authorized_hosts)
        probe_paths_tuple = normalize_str_tuple(probe_paths)
        scope_gate, pinned_ips = _check_redteam_scope_gate(
            target_base_url.strip(),
            authorized_hosts=auth_hosts_tuple,
            allow_private_target=allow_private_target,
        )
        if scope_gate.get("allowed"):
            live_probes, traffic_file = _run_live_redteam_probes(
                target_base_url.strip(),
                pinned_ips=pinned_ips,
                audit_dir=audit_dir,
                probe_paths=probe_paths_tuple,
                low_privilege_headers=low_hdrs or None,
                high_privilege_headers=high_hdrs or None,
                max_requests=max_requests,
            )
        else:
            live_probes = {"executed": False, "blocked_by_scope_gate": True, **scope_gate}

    # Build multi-step kill-chains & safe reproduction harnesses
    attack_chains: list[dict[str, Any]] = []
    reproduction_harnesses: list[dict[str, Any]] = []
    seen_harnesses: set[str] = set()

    for vec in adversarial_vectors[:25]:
        h_cmd = vec.get("harness", "")
        if h_cmd and vec["kind"] not in seen_harnesses:
            seen_harnesses.add(vec["kind"])
            reproduction_harnesses.append(
                {
                    "vector": vec["kind"],
                    "location": f"{vec['file']}:{vec['line']}",
                    "attack_id": vec["attack_id"],
                    "wstg_id": vec["wstg_id"],
                    "safe_command_template": h_cmd,
                }
            )

    if client_auth_bypasses:
        attack_chains.append(
            {
                "chain_id": "RT-CHAIN-CLIENT-GATE-BYPASS",
                "tactics": ["Initial Access (T1190)", "Privilege Escalation / Valid Accounts (T1078)"],
                "summary": f"{len(client_auth_bypasses)} frontend-gated route(s) map to unauthenticated backend handlers; direct API replay bypasses UI auth.",
                "routes": [b["route"] for b in client_auth_bypasses[:10]],
            }
        )
    if any(v["kind"] == "mass_assignment_over_posting" for v in adversarial_vectors):
        attack_chains.append(
            {
                "chain_id": "RT-CHAIN-MASS-ASSIGNMENT-PRIVESC",
                "tactics": ["Initial Access (T1190)", "Privilege Escalation (T1078)"],
                "summary": "Unfiltered payload binding allows injecting privileged fields (role/is_admin/tenant_id) to escalate privileges.",
                "locations": [f"{v['file']}:{v['line']}" for v in adversarial_vectors if v["kind"] == "mass_assignment_over_posting"][:10],
            }
        )
    if any(v["kind"] == "jwt_algorithm_confusion_or_none" for v in adversarial_vectors):
        attack_chains.append(
            {
                "chain_id": "RT-CHAIN-JWT-FORGERY",
                "tactics": ["Defense Evasion / Use Alternate Authentication Material (T1550.001)"],
                "summary": "Weak JWT verification allows forging arbitrary session claims to impersonate higher-privilege accounts.",
                "locations": [f"{v['file']}:{v['line']}" for v in adversarial_vectors if v["kind"] == "jwt_algorithm_confusion_or_none"][:10],
            }
        )

    return {
        "files_analyzed": len(files),
        "mode": mode,
        "attack_surface": {
            "backend_routes_count": len(backend_routes),
            "unauthenticated_routes_count": len(unauthed_backend_paths),
            "auth_endpoints_count": len(auth_endpoints),
            "upload_endpoints_count": len(upload_endpoints),
            "graphql_files": sorted(set(graphql_files))[:20],
            "sample_routes": backend_routes[:25],
        },
        "client_side_auth_gate_bypasses": client_auth_bypasses[:30],
        "adversarial_vectors_count": len(adversarial_vectors),
        "adversarial_vectors": adversarial_vectors[:60],
        "attack_chains": attack_chains,
        "reproduction_harnesses": reproduction_harnesses[:25],
        "live_http_probes": live_probes,
        "traffic_evidence_file": traffic_file,
        "scope_gate": scope_gate,
    }
