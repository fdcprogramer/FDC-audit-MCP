"""Pillar 2: Automatic Stack & Entry-Point Recon + CycloneDX v1.5 SBOM with Graceful Degradation."""

from __future__ import annotations

import ast
import json
import re
import tomllib
import uuid
from collections import Counter
from pathlib import Path
from typing import Any

from . import __version__
from .models import logger, utc_now_iso
from .safe_exec import (
    SKIP_DIRS,
    check_optional_tool_availability,
    is_confined_regular_file,
    is_test_file,
    iter_repo_files,
    parse_gomod_requires,
)

_EXT_TO_LANG = {
    ".py": "Python",
    ".js": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".jsx": "JavaScript/React",
    ".ts": "TypeScript",
    ".tsx": "TypeScript/React",
    ".go": "Go",
    ".rs": "Rust",
    ".php": "PHP",
    ".dart": "Dart/Flutter",
    ".java": "Java",
    ".kt": "Kotlin",
    ".cs": "C#",
    ".rb": "Ruby",
    ".sql": "SQL",
    ".html": "HTML",
    ".css": "CSS",
    ".scss": "SCSS",
    ".sh": "Shell",
    ".c": "C",
    ".cpp": "C++",
}

_ENTRYPOINT_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("http_route_python", re.compile(r"@\w+\.(get|post|put|patch|delete|route|api_route)\s*\(\s*[\"']([^\"']+)[\"']")),
    ("websocket_python", re.compile(r"@\w+\.websocket\s*\(\s*[\"']([^\"']+)[\"']")),
    ("http_route_js", re.compile(r"\b(?:app|router)\.(get|post|put|patch|delete|all)\s*\(\s*[\"']([^\"']+)[\"']")),
    ("http_route_php_wp", re.compile(r"register_rest_route\s*\(\s*[\"']([^\"']+)[\"']\s*,\s*[\"']([^\"']+)[\"']")),
    ("queue_worker", re.compile(r"@\w+\.task\b|Celery\(|Queue\(|BullMQ|Worker\(|pika\.BlockingConnection")),
    ("cron_scheduler", re.compile(r"BackgroundScheduler|AsyncIOScheduler|cron\.schedule|OnCalendar=|@scheduled")),
    ("cli_command", re.compile(r"argparse\.ArgumentParser|click\.command|typer\.Typer|cobra\.Command|commander\.Command")),
]


def scan_architecture_and_entrypoints(repo_root: Path) -> dict[str, Any]:
    """Identify languages, frameworks, manifests, and all exposed entry points."""
    root = repo_root.resolve()
    files, symlinks = iter_repo_files(root, include_tests=True)

    lang_counts: Counter[str] = Counter()
    manifests: list[str] = []
    frameworks: set[str] = set()
    entrypoints: dict[str, list[dict[str, Any]]] = {
        "http_routes": [],
        "websockets": [],
        "queues_workers": [],
        "scheduled_tasks": [],
        "cli_commands": [],
    }

    manifest_names = {
        "pyproject.toml",
        "requirements.txt",
        "package.json",
        "go.mod",
        "Cargo.toml",
        "pubspec.yaml",
        "composer.json",
        "Dockerfile",
        "docker-compose.yml",
        "docker-compose.yaml",
    }

    for fpath in files:
        rel = fpath.relative_to(root).as_posix()
        lang = _EXT_TO_LANG.get(fpath.suffix.lower())
        if lang:
            lang_counts[lang] += 1
        if fpath.name in manifest_names or fpath.name.startswith(("Dockerfile", "docker-compose", "requirements")):
            manifests.append(rel)

        try:
            text = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        # Framework detection
        if fpath.name == "pyproject.toml" or fpath.name.startswith("requirements"):
            low = text.lower()
            for fw in (
                "fastapi",
                "django",
                "flask",
                "sqlalchemy",
                "pydantic",
                "celery",
                "uvicorn",
                "pytest",
                "mcp",
                "pyside6",
                "pyqt6",
                "cryptography",
            ):
                if fw in low:
                    frameworks.add(fw)
        elif fpath.name == "package.json":
            low = text.lower()
            for fw in (
                "next",
                "react",
                "vue",
                "svelte",
                "express",
                "fastify",
                "nestjs",
                "tailwindcss",
                "prisma",
                "electron",
                "tauri",
                "vitest",
                "jest",
            ):
                if f'"{fw}"' in low:
                    frameworks.add(fw)
        elif fpath.name == "composer.json":
            if "phpunit" in text.lower():
                frameworks.add("phpunit")
        elif fpath.name == "pubspec.yaml" and "flutter:" in text:
            frameworks.add("flutter")
        elif fpath.suffix.lower() == ".py":
            try:
                ptree = ast.parse(text, filename=rel)
                for pnode in ast.walk(ptree):
                    if isinstance(pnode, ast.Import):
                        for alias in pnode.names:
                            top = alias.name.split(".")[0].lower()
                            if top == "sqlite3":
                                frameworks.add("sqlite")
                            elif top == "tkinter":
                                frameworks.add("tkinter")
                            elif top in {"pyside6", "pyqt6"}:
                                frameworks.add(top)
                    elif isinstance(pnode, ast.ImportFrom) and pnode.module:
                        top = pnode.module.split(".")[0].lower()
                        if top == "sqlite3":
                            frameworks.add("sqlite")
                        elif top == "tkinter":
                            frameworks.add("tkinter")
                        elif top in {"pyside6", "pyqt6"}:
                            frameworks.add(top)
            except SyntaxError:
                pass
        elif fpath.suffix.lower() == ".php" and ("wp-content" in rel or "add_action(" in text or "register_rest_route" in text):
            frameworks.add("wordpress")

        # Entrypoint scan (skip tests)
        if is_test_file(rel, fpath.name):
            continue
        for idx, line in enumerate(text.splitlines(), 1):
            for kind, rx in _ENTRYPOINT_PATTERNS:
                m = rx.search(line)
                if not m:
                    continue
                item = {"file": rel, "line": idx, "excerpt": line.strip()[:140]}
                if kind in {"http_route_python", "http_route_js"}:
                    item["method"] = m.group(1).upper()
                    item["path"] = m.group(2)
                    entrypoints["http_routes"].append(item)
                elif kind == "http_route_php_wp":
                    item["method"] = "REST"
                    item["path"] = f"/wp-json/{m.group(1).strip('/')}/{m.group(2).lstrip('/')}"
                    entrypoints["http_routes"].append(item)
                elif kind == "websocket_python":
                    item["path"] = m.group(1)
                    entrypoints["websockets"].append(item)
                elif kind == "queue_worker":
                    entrypoints["queues_workers"].append(item)
                elif kind == "cron_scheduler":
                    entrypoints["scheduled_tasks"].append(item)
                elif kind == "cli_command":
                    entrypoints["cli_commands"].append(item)

    return {
        "repo_root": str(root),
        "languages": dict(lang_counts.most_common()),
        "frameworks": sorted(frameworks),
        "manifests": sorted(set(manifests)),
        "entrypoints": {k: v[:150] for k, v in entrypoints.items()},
        "entrypoint_counts": {k: len(v) for k, v in entrypoints.items()},
        "symlinks_skipped": symlinks,
    }


def generate_cyclonedx_sbom(repo_root: Path, audit_dir: Path) -> dict[str, Any]:
    """Generate a CycloneDX v1.5 JSON SBOM natively with graceful fallback if syft is absent."""
    root = repo_root.resolve()
    audit_dir.mkdir(parents=True, exist_ok=True)
    components: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    tool_notes: list[dict[str, Any]] = []

    def add_comp(ecosystem: str, name: str, version: str, scope: str = "required", source_file: str = "") -> None:
        clean_name = name.strip()
        if not clean_name:
            return
        if ecosystem == "pypi":
            purl_name = re.sub(r"[-_.]+", "-", clean_name.lower())
            dedup_name = purl_name
        elif ecosystem == "golang":
            purl_name = clean_name.lower()
            dedup_name = purl_name
        elif ecosystem == "npm" and clean_name.startswith("@"):
            purl_name = "%40" + clean_name[1:]
            dedup_name = clean_name.lower()
        else:
            purl_name = clean_name
            dedup_name = clean_name.lower()
        key = (ecosystem, dedup_name, version)
        if key in seen:
            return
        seen.add(key)
        purl_ver = version.lstrip("v") if (ecosystem == "golang" and version and version != "unspecified") else version
        purl = f"pkg:{ecosystem}/{purl_name}@{purl_ver}" if purl_ver and purl_ver != "unspecified" else f"pkg:{ecosystem}/{purl_name}"
        components.append(
            {
                "type": "library",
                "name": clean_name,
                "version": version or "unspecified",
                "purl": purl,
                "scope": scope,
                "properties": [{"name": "fdc:source_manifest", "value": source_file}],
            }
        )

    # 1. Python: pyproject.toml, requirements*.txt, uv.lock
    pep508_rx = re.compile(
        r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:(?:===|==|~=|!=|<=|>=|<|>)\s*([A-Za-z0-9_.*+-]+))?"
    )
    pyproj = root / "pyproject.toml"
    if is_confined_regular_file(root, pyproj):
        try:
            data = tomllib.loads(pyproj.read_text(encoding="utf-8"))
            for dep in data.get("project", {}).get("dependencies", []):
                clean_dep = str(dep).split("#", 1)[0].split(";", 1)[0].strip()
                m = pep508_rx.match(clean_dep)
                if m:
                    add_comp("pypi", m.group(1), m.group(2) or "unspecified", "required", "pyproject.toml")
        except Exception as exc:
            logger.debug("Failed to parse pyproject.toml for SBOM: %s", exc)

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
            s = line.split("#", 1)[0].split(";", 1)[0].strip()
            if not s or s.startswith("-"):
                continue
            m = pep508_rx.match(s)
            if m:
                add_comp("pypi", m.group(1), m.group(2) or "unspecified", "required", req.name)

    uv_lock = root / "uv.lock"
    if is_confined_regular_file(root, uv_lock):
        try:
            data = tomllib.loads(uv_lock.read_text(encoding="utf-8"))
            for pkg in data.get("package", []):
                src_info = pkg.get("source")
                if isinstance(src_info, dict) and any(k in src_info for k in ("editable", "virtual", "directory", "path")):
                    continue
                add_comp("pypi", str(pkg.get("name", "")), str(pkg.get("version", "")), "required", "uv.lock")
        except Exception as exc:
            logger.debug("Failed to parse uv.lock for SBOM: %s", exc)

    # 2. Node: package.json & package-lock.json
    for pkg_path in sorted(root.rglob("package.json")):
        if any(part in SKIP_DIRS for part in pkg_path.parts) or not is_confined_regular_file(root, pkg_path):
            continue
        rel = pkg_path.relative_to(root).as_posix()
        try:
            pkg = json.loads(pkg_path.read_text(encoding="utf-8"))
            for sec, scope in (("dependencies", "required"), ("devDependencies", "optional")):
                for name, ver in (pkg.get(sec) or {}).items():
                    add_comp("npm", name, str(ver).lstrip("^~"), scope, rel)
        except Exception as exc:
            logger.debug("Failed to parse %s for SBOM: %s", rel, exc)

    for lock_path in sorted(root.rglob("package-lock.json")):
        if any(part in SKIP_DIRS for part in lock_path.parts) or not is_confined_regular_file(root, lock_path):
            continue
        rel = lock_path.relative_to(root).as_posix()
        try:
            lock = json.loads(lock_path.read_text(encoding="utf-8"))
            for k, meta in (lock.get("packages") or {}).items():
                if not k or not isinstance(meta, dict) or meta.get("link") is True:
                    continue
                name = k.split("node_modules/")[-1]
                ver = str(meta.get("version", ""))
                if name and ver:
                    add_comp("npm", name, ver, "optional" if meta.get("dev") else "required", rel)
        except Exception as exc:
            logger.debug("Failed to parse %s for SBOM: %s", rel, exc)

    # 3. Go: go.mod (block-aware require parser; ignores exclude/replace/retract)
    go_mod = root / "go.mod"
    if is_confined_regular_file(root, go_mod):
        for mod_name, mod_ver in parse_gomod_requires(go_mod.read_text(encoding="utf-8", errors="replace")):
            add_comp("golang", mod_name, mod_ver, "required", "go.mod")

    # 4. Dart/Flutter: pubspec.yaml
    pubspec = root / "pubspec.yaml"
    if is_confined_regular_file(root, pubspec):
        in_deps = False
        for line in pubspec.read_text(encoding="utf-8", errors="replace").splitlines():
            if re.match(r"^(dependencies|dev_dependencies):\s*$", line):
                in_deps = True
                continue
            if re.match(r"^\S", line):
                in_deps = False
            if in_deps:
                m = re.match(r"^\s{2}([a-zA-Z0-9_]+):\s*[\^~]?([0-9][^\s#]*)", line)
                if m:
                    add_comp("pub", m.group(1), m.group(2), "required", "pubspec.yaml")

    # Optional syft availability check (no unnecessary subprocess)
    syft_note = check_optional_tool_availability("syft")
    tool_notes.append(syft_note.to_dict())

    sbom = {
        "$schema": "http://cyclonedx.org/schema/bom-1.5.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": utc_now_iso(),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "author": "FDC",
                        "name": "fdc-audit",
                        "version": __version__,
                    }
                ]
            },
            "component": {"type": "application", "name": root.name},
        },
        "components": components,
    }
    sbom_path = audit_dir / "sbom.cdx.json"
    sbom_path.write_text(json.dumps(sbom, indent=2, ensure_ascii=False), encoding="utf-8")

    return {
        "sbom_path": str(sbom_path),
        "bom_format": "CycloneDX 1.5",
        "component_count": len(components),
        "tool_notes": tool_notes,
        "sample_components": components[:20],
    }
