"""Pillar 7: Expand-Contract Migrations, Env/Infra Parity, Read-Only VPS Inspector & SHA-256 Manifest."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import ssl
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

from .models import utc_now_iso
from .safe_exec import (
    clean_rel_posix,
    is_confined_regular_file,
    iter_repo_files,
    resolve_confined_path,
    sha256_file,
)

_DESTRUCTIVE_SQL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("drop_table", re.compile(r"\bDROP\s+TABLE\b", re.I)),
    ("drop_column", re.compile(r"\bDROP\s+COLUMN\b|op\.drop_column\s*\(", re.I)),
    ("truncate_table", re.compile(r"\bTRUNCATE\s+(?:TABLE\s+)?\w+", re.I)),
    ("not_null_without_default", re.compile(r"\bADD\s+COLUMN\b[^\n;]*\bNOT\s+NULL\b(?![^\n;]*\bDEFAULT\b)", re.I)),
    ("blocking_create_index", re.compile(r"\bCREATE\s+(?:UNIQUE\s+)?INDEX\s+(?!CONCURRENTLY\b)", re.I)),
]

_ENV_READ_RE = re.compile(
    r"os\.(?:getenv|environ\.get)\s*\(\s*[\"']([A-Z][A-Z0-9_]{2,})[\"']|"
    r"os\.environ\[\s*[\"']([A-Z][A-Z0-9_]{2,})[\"']\s*\]|"
    r"process\.env\.([A-Z][A-Z0-9_]{2,})\b|"
    r"import\.meta\.env\.([A-Z][A-Z0-9_]{2,})\b"
)

_SECURITY_HEADERS = (
    "content-security-policy",
    "strict-transport-security",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
)


def audit_deploy_and_migrations(repo_root: Path) -> dict[str, Any]:
    """Audit DB migrations (Expand-Contract), env var parity vs .env.example, and Docker/Nginx/systemd configs."""
    root = repo_root.resolve()
    files, _ = iter_repo_files(root, include_tests=False)

    migration_risks: list[dict[str, Any]] = []
    env_vars_in_code: dict[str, str] = {}
    env_vars_in_example: set[str] = set()
    infra_issues: list[dict[str, Any]] = []
    nginx_headers: dict[str, int] = {}
    app_headers: dict[str, int] = {}

    # Parse .env.example / .env.sample
    for env_ex in (".env.example", ".env.sample", ".env.template"):
        ep = root / env_ex
        if ep.is_file():
            for line in ep.read_text(encoding="utf-8", errors="replace").splitlines():
                m = re.match(r"^(?:#\s*)?([A-Z][A-Z0-9_]{2,})\s*=", line.strip())
                if m:
                    env_vars_in_example.add(m.group(1))

    for fpath in files:
        rel = fpath.relative_to(root).as_posix()
        low_rel = rel.lower()
        name = fpath.name
        try:
            text = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        lines = text.splitlines()

        # 1. Expand-Contract migrations
        is_migration = (
            fpath.suffix.lower() == ".sql"
            or "migration" in low_rel
            or "alembic/versions" in low_rel
            or "prisma/migrations" in low_rel
        )
        if is_migration:
            sql_no_block = re.sub(r"/\*[\s\S]*?\*/", lambda m: "\n" * m.group(0).count("\n"), text)
            for idx, line in enumerate(sql_no_block.splitlines(), 1):
                if line.lstrip().startswith("--"):
                    continue
                for kind, rx in _DESTRUCTIVE_SQL_PATTERNS:
                    if rx.search(line):
                        migration_risks.append({"file": rel, "line": idx, "kind": kind, "excerpt": line.strip()[:140]})

        # 2. Env var collection & debug/localhost checks
        if fpath.suffix.lower() in {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}:
            for idx, line in enumerate(lines, 1):
                for em in _ENV_READ_RE.finditer(line):
                    var = next((g for g in em.groups() if g), "")
                    if var and var not in {"PATH", "HOME", "USER", "PWD", "TERM", "LANG", "NODE_ENV"}:
                        env_vars_in_code.setdefault(var, f"{rel}:{idx}")
                if re.search(r"\bDEBUG\s*=\s*True\b", line):
                    infra_issues.append({"file": rel, "line": idx, "issue": "debug_mode_enabled_in_code", "excerpt": line.strip()[:120]})
                if fpath.suffix.lower() in {".js", ".jsx", ".ts", ".tsx"} and re.search(r"http://(?:127\.0\.0\.1|localhost):\d+", line):
                    infra_issues.append({"file": rel, "line": idx, "issue": "hardcoded_localhost_fallback_in_frontend", "excerpt": line.strip()[:120]})
                for hdr in _SECURITY_HEADERS:
                    if hdr in line.lower():
                        app_headers[hdr] = app_headers.get(hdr, 0) + 1

        # 3. Dockerfile hardening
        if name.startswith("Dockerfile"):
            if re.search(r"^FROM\s+\S+:latest\b", text, re.M):
                infra_issues.append({"file": rel, "line": 1, "issue": "dockerfile_unpinned_latest_tag"})
            if not re.search(r"^USER\s+(?!root\b)\S+", text, re.M):
                infra_issues.append({"file": rel, "line": 1, "issue": "dockerfile_runs_as_root_no_nonroot_user"})

        # 4. docker-compose.yml hardening (0.0.0.0 UFW/DOCKER-USER bypass)
        if name.startswith("docker-compose") and fpath.suffix.lower() in {".yml", ".yaml"}:
            for idx, line in enumerate(lines, 1):
                if re.search(r"^\s*-\s*[\"']?\d+:\d+", line):
                    infra_issues.append(
                        {
                            "file": rel,
                            "line": idx,
                            "issue": "compose_port_bound_all_interfaces_ufw_bypass_risk",
                            "excerpt": line.strip()[:120],
                        }
                    )

        # 5. Nginx / Caddy / systemd hardening (actual proxy config files only)
        is_nginx_conf = (
            fpath.suffix.lower() in {".conf", ".nginx"}
            or name in {"nginx.conf", "default.conf"}
            or ("nginx" in low_rel and fpath.suffix.lower() not in {".py", ".js", ".ts", ".tsx", ".jsx", ".json", ".md", ".yml", ".yaml", ".toml", ".lock"})
        )
        if is_nginx_conf:
            for hdr in _SECURITY_HEADERS:
                if hdr in text.lower():
                    nginx_headers[hdr] = nginx_headers.get(hdr, 0) + 1
            if "server_tokens" in text and "server_tokens off" not in text:
                infra_issues.append({"file": rel, "line": 1, "issue": "nginx_server_tokens_not_off"})
            if "location" in text and ".git" not in text:
                infra_issues.append({"file": rel, "line": 1, "issue": "nginx_missing_dotgit_deny_rule"})

        if fpath.suffix.lower() == ".service":
            if "NoNewPrivileges=true" not in text:
                infra_issues.append({"file": rel, "line": 1, "issue": "systemd_missing_NoNewPrivileges"})
            if "ProtectSystem=" not in text:
                infra_issues.append({"file": rel, "line": 1, "issue": "systemd_missing_ProtectSystem"})

    # Duplicate header warning across Nginx & app code
    duplicate_header_risks = sorted(set(nginx_headers) & set(app_headers))

    undocumented_env = [
        {"var": v, "first_seen": loc}
        for v, loc in sorted(env_vars_in_code.items())
        if env_vars_in_example and v not in env_vars_in_example
    ]
    unused_in_example = sorted(env_vars_in_example - set(env_vars_in_code)) if env_vars_in_code else []

    return {
        "migration_expand_contract_risks": migration_risks[:50],
        "env_parity": {
            "has_env_example": bool(env_vars_in_example),
            "vars_in_code_count": len(env_vars_in_code),
            "vars_in_example_count": len(env_vars_in_example),
            "undocumented_in_example": undocumented_env[:50],
            "unused_in_code": unused_in_example[:50],
        },
        "infra_hardening_issues": infra_issues[:60],
        "duplicate_security_header_risks_proxy_vs_app": duplicate_header_risks,
    }


_NAT64_NET = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL_NET = ipaddress.ip_network("64:ff9b:1::/48")
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_AWS_IMDS_V6 = ipaddress.ip_address("fd00:ec2::254")
_BLOCKED_METADATA_HOSTS = frozenset(
    {"metadata.google.internal", "metadata", "instance-data", "metadata.azure.com"}
)
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_SHA256SUM_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})\s+\*?(.+)$")


def _is_non_public_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        not addr.is_global
        or addr.is_private
        or addr.is_loopback
        or addr.is_reserved
        or (isinstance(addr, ipaddress.IPv4Address) and addr in _CGNAT_NET)
    )


def _validate_target_url_ssrf(target_url: str, allow_private_target: bool) -> tuple[str | None, list[str]]:
    """Validate target_url against OWASP SSRF rules (IPv4/IPv6/NAT64/6to4/Teredo/metadata/private) before any network I/O."""
    try:
        parsed = urlparse(target_url)
        port = parsed.port
    except ValueError:
        return ("INVALID_TARGET_URL", [])

    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
        return ("INVALID_TARGET_URL", [])

    host = parsed.hostname.strip().lower().rstrip(".").split("%")[0]
    if not host:
        return ("INVALID_TARGET_URL", [])
    if host in _BLOCKED_METADATA_HOSTS:
        return ("SSRF_BLOCKED_METADATA_OR_LINK_LOCAL", [])

    try:
        resolved_ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [ipaddress.ip_address(host)]
    except ValueError:
        eff_port = port or (443 if parsed.scheme == "https" else 80)
        try:
            infos = socket.getaddrinfo(host, eff_port, type=socket.SOCK_STREAM)
        except (socket.gaierror, OSError) as exc:
            return (f"DNS_RESOLUTION_FAILED: {exc}", [])
        resolved_ips = []
        seen_ips: set[str] = set()
        for info in infos:
            sockaddr = info[4]
            raw_addr = str(sockaddr[0]).split("%")[0]
            try:
                ip_obj = ipaddress.ip_address(raw_addr)
            except ValueError:
                continue
            ip_s = str(ip_obj)
            if ip_s not in seen_ips:
                seen_ips.add(ip_s)
                resolved_ips.append(ip_obj)
        if not resolved_ips:
            return ("DNS_RESOLUTION_FAILED: no addresses returned", [])

    for raw_ip in resolved_ips:
        embedded_v4: list[ipaddress.IPv4Address] = []
        if isinstance(raw_ip, ipaddress.IPv6Address):
            if raw_ip.ipv4_mapped is not None:
                embedded_v4.append(raw_ip.ipv4_mapped)
            if raw_ip in _NAT64_NET or raw_ip in _NAT64_LOCAL_NET:
                embedded_v4.append(ipaddress.IPv4Address(raw_ip.packed[12:16]))
            if raw_ip.sixtofour is not None:
                embedded_v4.append(raw_ip.sixtofour)
            if raw_ip.teredo is not None:
                embedded_v4.extend(raw_ip.teredo)

        all_addrs: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [raw_ip, *embedded_v4]
        for addr in all_addrs:
            if (
                addr.is_link_local
                or addr.is_multicast
                or addr.is_unspecified
                or str(addr) == "100.100.100.200"
                or addr == _AWS_IMDS_V6
            ):
                return ("SSRF_BLOCKED_METADATA_OR_LINK_LOCAL", [])

        if not allow_private_target and any(_is_non_public_ip(addr) for addr in all_addrs):
            return ("SSRF_BLOCKED_PRIVATE_TARGET", [])

    return (None, [str(x) for x in resolved_ips])


def _parse_manifest_entries(raw_text: str, root: Path) -> dict[str, str] | None:
    """Parse either JSON {'files': {rel: sha256}} or sha256sum text format; return None on any invalid format."""
    raw_text = raw_text.lstrip("\ufeff")
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError:
        saved: dict[str, str] = {}
        for raw_line in raw_text.splitlines():
            s = raw_line.strip()
            if not s or s.startswith("#"):
                continue
            m = _SHA256SUM_LINE_RE.match(s)
            if not m:
                return None
            digest = m.group(1).lower()
            norm_rel = clean_rel_posix(m.group(2).strip())
            if not norm_rel:
                return None
            try:
                resolve_confined_path(root, norm_rel)
            except ValueError:
                return None
            saved[norm_rel] = digest
        return saved if saved else None

    if not isinstance(data, dict) or not isinstance(data.get("files"), dict):
        return None
    saved_json: dict[str, str] = {}
    for k, v in data["files"].items():
        if not isinstance(k, str) or not isinstance(v, str):
            return None
        norm_k = clean_rel_posix(k)
        digest = v.strip().lower()
        if not norm_k or not _HEX64_RE.match(digest):
            return None
        try:
            resolve_confined_path(root, norm_k)
        except ValueError:
            return None
        saved_json[norm_k] = digest
    return saved_json


def inspect_vps_and_manifest(
    repo_root: Path,
    audit_dir: Path,
    manifest_action: str = "skip",
    target_url: str = "",
    log_file: str = "",
    allow_private_target: bool = False,
) -> dict[str, Any]:
    """Non-aggressive read-only VPS/HTTP TLS & exposure check + SHA-256 cryptographic manifest (skip by default)."""
    root = repo_root.resolve()
    result: dict[str, Any] = {"timestamp": utc_now_iso()}

    # 1. Cryptographic SHA-256 Manifest (skip by default; never overwrite existing manifests unless explicitly 'generate')
    mpath = audit_dir / "sha256-manifest.json"
    norm_action = (manifest_action or "skip").strip().lower()
    if norm_action == "skip":
        result["manifest"] = {
            "action": "skipped",
            "note": "Manifest skipped by default; pass manifest_action='verify' or 'generate' explicitly.",
        }
    elif norm_action == "generate":
        audit_dir.mkdir(parents=True, exist_ok=True)
        files, _ = iter_repo_files(root, include_tests=True)
        current_hashes = {f.relative_to(root).as_posix(): sha256_file(f) for f in files}
        manifest = {
            "generated_at": utc_now_iso(),
            "repo_root": str(root),
            "file_count": len(current_hashes),
            "files": current_hashes,
        }
        mpath.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
        result["manifest"] = {"action": "generated", "path": str(mpath), "file_count": len(current_hashes)}
    elif norm_action == "verify":
        candidate_path: Path | None = None
        if not mpath.is_symlink() and mpath.is_file():
            candidate_path = mpath
        else:
            audit_alt = audit_dir / ".manifest-integridad.sha256"
            root_alt = root / ".manifest-integridad.sha256"
            if not audit_alt.is_symlink() and audit_alt.is_file():
                candidate_path = audit_alt
            elif is_confined_regular_file(root, root_alt):
                candidate_path = root_alt
        if candidate_path is None:
            result["manifest"] = {
                "action": "verify",
                "ok": False,
                "integrity_ok": False,
                "error": "sha256-manifest.json not found; generate first.",
            }
        else:
            raw_text = candidate_path.read_text(encoding="utf-8", errors="replace")
            saved = _parse_manifest_entries(raw_text, root)
            if saved is None:
                result["manifest"] = {
                    "action": "verify",
                    "integrity_ok": False,
                    "error": "Invalid manifest format.",
                }
            else:
                files, _ = iter_repo_files(root, include_tests=True)
                current_hashes = {f.relative_to(root).as_posix(): sha256_file(f) for f in files}
                modified = sorted(k for k in (set(saved) & set(current_hashes)) if saved[k] != current_hashes[k])
                added = sorted(set(current_hashes) - set(saved))
                removed = sorted(set(saved) - set(current_hashes))
                result["manifest"] = {
                    "action": "verify",
                    "integrity_ok": not (modified or added or removed),
                    "modified": modified[:50],
                    "added": added[:50],
                    "removed": removed[:50],
                }
    else:
        result["manifest"] = {
            "action": manifest_action,
            "ok": False,
            "integrity_ok": False,
            "error": f"Invalid manifest_action '{manifest_action}'. Use 'skip', 'verify', or 'generate'.",
        }

    # 2. Local sensitive file permissions check (.env, keys)
    perm_issues: list[dict[str, Any]] = []
    if os.name != "nt":
        for candidate in (".env", "keys/secret.key", "keys/jwt.key"):
            p = root / candidate
            if is_confined_regular_file(root, p):
                mode = p.stat().st_mode & 0o777
                if mode & 0o077:
                    perm_issues.append({"file": candidate, "mode": oct(mode), "recommended": "0o600"})
    result["file_permission_issues"] = perm_issues

    # 3. Optional local log 5xx check (strictly confined inside repo_root)
    if log_file:
        try:
            lp = resolve_confined_path(root, log_file)
        except ValueError as exc:
            result["log_5xx_summary"] = {"error": str(exc)}
        else:
            if not is_confined_regular_file(root, lp):
                result["log_5xx_summary"] = {"file": str(lp), "error": f"Log file not found: {log_file}"}
            else:
                lines = lp.read_text(encoding="utf-8", errors="replace").splitlines()[-500:]
                err_5xx = [ln[:160] for ln in lines if re.search(r"\b50[0-4]\b", ln)]
                result["log_5xx_summary"] = {
                    "file": str(lp),
                    "scanned_lines": len(lines),
                    "count_5xx": len(err_5xx),
                    "samples": err_5xx[:15],
                }

    # 4. Optional non-aggressive read-only HTTPS/TLS & exposure inspection with SSRF guard
    if target_url:
        ssrf_err, pinned_ips = _validate_target_url_ssrf(target_url, allow_private_target)
        if ssrf_err is not None:
            result["vps_http_check"] = {"url": target_url, "error": ssrf_err}
        else:
            parsed = urlparse(target_url)
            vps_info: dict[str, Any] = {"url": target_url}
            # TLS certificate expiry check pinned to validated IP while preserving SNI server_hostname
            if parsed.scheme == "https" and pinned_ips and parsed.hostname:
                try:
                    ctx = ssl.create_default_context()
                    with socket.create_connection((pinned_ips[0], parsed.port or 443), timeout=8) as sock:
                        with ctx.wrap_socket(sock, server_hostname=parsed.hostname) as ssock:
                            cert = ssock.getpeercert()
                            not_after = cert.get("notAfter", "")
                            exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=UTC)
                            days_left = (exp_dt - datetime.now(UTC)).days
                            vps_info["tls"] = {"protocol": ssock.version(), "not_after": not_after, "days_until_expiry": days_left}
                except Exception as exc:
                    vps_info["tls"] = {"error": str(exc)}

            # Security headers + duplicate header count + safe read-only exposure probes (IP-pinned to prevent DNS rebinding)
            try:
                pinned_ip = pinned_ips[0] if pinned_ips else (parsed.hostname or "")
                ip_host = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
                port_part = f":{parsed.port}" if parsed.port else ""
                path_part = parsed.path or "/"
                query_part = f"?{parsed.query}" if parsed.query else ""
                pinned_base = f"{parsed.scheme}://{ip_host}{port_part}"
                pinned_url = f"{pinned_base}{path_part}{query_part}"
                req_headers = {"Host": parsed.netloc} if parsed.netloc else {}
                req_ext = {"sni_hostname": parsed.hostname} if parsed.scheme == "https" and parsed.hostname else {}
                with httpx.Client(follow_redirects=False, trust_env=False, timeout=10.0) as client:
                    r = client.get(pinned_url, headers=req_headers, extensions=req_ext)
                    hdr_counts: dict[str, int] = {}
                    for k, _v in r.headers.multi_items():
                        lk = k.lower()
                        if lk in _SECURITY_HEADERS:
                            hdr_counts[lk] = hdr_counts.get(lk, 0) + 1
                    missing_hdrs = [h for h in _SECURITY_HEADERS if h not in hdr_counts]
                    dup_hdrs = [h for h, c in hdr_counts.items() if c > 1]
                    vps_info["status_code"] = r.status_code
                    vps_info["security_headers_present"] = hdr_counts
                    vps_info["security_headers_missing"] = missing_hdrs
                    vps_info["duplicate_security_headers"] = dup_hdrs

                    # Safe read-only accidental exposure checks
                    exposures = []
                    for probe in ("/.git/HEAD", "/.env"):
                        pr = client.get(pinned_base + probe, headers=req_headers, extensions=req_ext)
                        if pr.status_code == 200 and (
                            ("ref: refs/" in pr.text and probe == "/.git/HEAD")
                            or ("=" in pr.text and "<html" not in pr.text.lower() and probe == "/.env")
                        ):
                            exposures.append({"path": probe, "status": pr.status_code, "exposed": True})
                    vps_info["accidental_exposures"] = exposures
            except Exception as exc:
                vps_info["http_error"] = str(exc)

            result["vps_http_check"] = vps_info

    return result
