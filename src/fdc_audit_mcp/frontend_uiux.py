"""Pillar 6: Frontend & Desktop UI/UX Quality, WCAG 2.2 AA Contrast/A11y, QSS Stylesheets, Design Tokens & GPU Perf."""

from __future__ import annotations

import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from .safe_exec import iter_repo_files

_HEX_COLOR_RE = re.compile(r"#(?:[0-9a-fA-F]{8}|[0-9a-fA-F]{6}|[0-9a-fA-F]{4}|[0-9a-fA-F]{3})\b")
_CSS_VAR_RE = re.compile(r"--[a-zA-Z0-9_-]+\s*:")
_OUTLINE_NONE_RE = re.compile(r"outline\s*:\s*(?:none|0)\b|\boutline-none\b")
_DIV_ONCLICK_RE = re.compile(r"<(?:div|span)\b[^>]*\bonClick\s*=", re.I)
_IMG_NO_ALT_RE = re.compile(r"<img\b(?![^>]*\balt=)[^>]*>", re.I)
_IMG_NO_DIM_RE = re.compile(r"<img\b(?![^>]*\b(?:width|height)=)[^>]*>", re.I)
_NON_GPU_ANIM_RE = re.compile(r"transition\s*:\s*all\b|@keyframes[\s\S]{0,200}\b(?:top|left|right|bottom|width|height|margin)\s*:")
_QSS_MARKER_RE = re.compile(r"(setStyleSheet\s*\(|QWidget\s*\{|QPushButton\s*\{|QMainWindow\s*\{|QPalette)")


def _hex_to_rgb(hex_color: str) -> tuple[float, float, float]:
    h = hex_color.strip().lstrip("#")
    if len(h) in (3, 4):
        rgb = "".join(c * 2 for c in h[:3])
    elif len(h) in (6, 8):
        rgb = h[:6]
    else:
        raise ValueError(f"Unsupported hex color format: {hex_color}")
    return (
        int(rgb[0:2], 16) / 255.0,
        int(rgb[2:4], 16) / 255.0,
        int(rgb[4:6], 16) / 255.0,
    )


def _hex_alpha(hex_color: str) -> float:
    h = hex_color.strip().lstrip("#")
    if len(h) in (3, 6):
        return 1.0
    if len(h) == 4:
        return int(h[3] * 2, 16) / 255.0
    if len(h) == 8:
        return int(h[6:8], 16) / 255.0
    raise ValueError(f"Unsupported hex color format: {hex_color}")


def _relative_luminance(rgb: tuple[float, float, float]) -> float:
    def lin(c: float) -> float:
        return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4

    r, g, b = (lin(x) for x in rgb)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def wcag_contrast_ratio(fg_hex: str, bg_hex: str) -> float:
    """Compute exact WCAG 2.2 contrast ratio (L1 + 0.05) / (L2 + 0.05)."""
    l1 = _relative_luminance(_hex_to_rgb(fg_hex))
    l2 = _relative_luminance(_hex_to_rgb(bg_hex))
    hi, lo = max(l1, l2), min(l1, l2)
    return round((hi + 0.05) / (lo + 0.05), 2)


def _strip_css_comments_preserve_lines(text: str) -> str:
    return re.sub(r"/\*[\s\S]*?\*/", lambda m: "\n" * m.group(0).count("\n"), text)


def _check_style_block_contrast(
    text: str,
    rel: str,
    contrast_failures: list[dict[str, Any]],
) -> None:
    cleaned = _strip_css_comments_preserve_lines(text)
    for bm in re.finditer(r"\{([^{}]+)\}", cleaned):
        block = bm.group(1)
        fg_m = re.search(
            r"(?<![a-z-])color\s*:\s*(#(?:[0-9a-fA-F]{8}|[0-9a-fA-F]{6}|[0-9a-fA-F]{4}|[0-9a-fA-F]{3}))\b",
            block,
        )
        bg_m = re.search(
            r"background(?:-color)?\s*:\s*(#(?:[0-9a-fA-F]{8}|[0-9a-fA-F]{6}|[0-9a-fA-F]{4}|[0-9a-fA-F]{3}))\b",
            block,
        )
        if fg_m and bg_m:
            fg_hex = fg_m.group(1)
            bg_hex = bg_m.group(1)
            if _hex_alpha(fg_hex) < 0.99 or _hex_alpha(bg_hex) < 0.99:
                continue
            ratio = wcag_contrast_ratio(fg_hex, bg_hex)
            if ratio < 4.5:
                lineno = cleaned[: bm.start()].count("\n") + 1
                end_lineno = cleaned[: bm.end()].count("\n") + 1
                contrast_failures.append(
                    {
                        "file": rel,
                        "line": lineno,
                        "end_line": end_lineno,
                        "fg": fg_hex,
                        "bg": bg_hex,
                        "ratio": ratio,
                        "wcag_aa_required": 4.5,
                    }
                )


def analyze_frontend_uiux(
    repo_root: Path,
    scope: Sequence[str] | str | None = None,
) -> dict[str, Any]:
    """Audit web & desktop Qt/QSS UI files for WCAG 2.2 AA contrast/keyboard/ARIA, design tokens, tabular-nums, states & GPU perf."""
    root = repo_root.resolve()
    files, _ = iter_repo_files(root, scope=scope, include_tests=False)
    ui_exts = {".html", ".htm", ".css", ".scss", ".jsx", ".tsx", ".vue", ".svelte"}
    ui_files = [f for f in files if f.suffix.lower() in ui_exts]
    qss_files: list[Path] = []

    for f in files:
        if f.suffix.lower() == ".qss":
            qss_files.append(f)
        elif f.suffix.lower() == ".py":
            try:
                head = f.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if _QSS_MARKER_RE.search(head):
                qss_files.append(f)

    contrast_failures: list[dict[str, Any]] = []
    a11y_keyboard_aria: list[dict[str, Any]] = []
    focus_ring_removals: list[dict[str, Any]] = []
    stray_hex_tokens: list[dict[str, Any]] = []
    card_nesting_issues: list[dict[str, Any]] = []
    missing_tabular_nums: list[dict[str, Any]] = []
    missing_ui_states: list[dict[str, Any]] = []
    cls_and_gpu_issues: list[dict[str, Any]] = []

    has_design_tokens_repo = any(
        _CSS_VAR_RE.search(f.read_text(encoding="utf-8", errors="replace"))
        for f in ui_files
        if f.suffix.lower() in {".css", ".scss"}
    )

    for fpath in ui_files:
        rel = fpath.relative_to(root).as_posix()
        ext = fpath.suffix.lower()
        try:
            text = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        lines = text.splitlines()

        if ext in {".css", ".scss", ".html"}:
            _check_style_block_contrast(text, rel, contrast_failures)

        if has_design_tokens_repo and ext in {".css", ".scss", ".tsx", ".jsx"}:
            hex_hits = _HEX_COLOR_RE.findall(text)
            if len(hex_hits) >= 4 and not _CSS_VAR_RE.search(text):
                stray_hex_tokens.append(
                    {"file": rel, "raw_hex_count": len(hex_hits), "sample": sorted(set(hex_hits))[:6]}
                )

        for idx, line in enumerate(lines, 1):
            if _OUTLINE_NONE_RE.search(line) and "focus-visible" not in text:
                focus_ring_removals.append({"file": rel, "line": idx, "excerpt": line.strip()[:120]})
            if _DIV_ONCLICK_RE.search(line) and not re.search(r"\b(role=|tabIndex|onKeyDown|onKeyUp)\b", line):
                a11y_keyboard_aria.append(
                    {"file": rel, "line": idx, "issue": "clickable_div_or_span_without_keyboard_or_role", "excerpt": line.strip()[:120]}
                )
            if _IMG_NO_ALT_RE.search(line):
                a11y_keyboard_aria.append(
                    {"file": rel, "line": idx, "issue": "img_missing_alt_attribute", "excerpt": line.strip()[:120]}
                )
            if _IMG_NO_DIM_RE.search(line) and "fill" not in line:
                cls_and_gpu_issues.append(
                    {"file": rel, "line": idx, "issue": "img_missing_dimensions_cls_risk", "excerpt": line.strip()[:120]}
                )

        for am in _NON_GPU_ANIM_RE.finditer(text):
            lineno = text[: am.start()].count("\n") + 1
            cls_and_gpu_issues.append(
                {"file": rel, "line": lineno, "issue": "non_gpu_animation_or_transition_all", "excerpt": lines[lineno - 1].strip()[:120]}
            )

        if ext in {".html", ".jsx", ".tsx", ".vue", ".svelte"}:
            card_depth = 0
            max_depth = 0
            div_stack: list[bool] = []
            for tm in re.finditer(r"<(/?)(Card|div)\b([^>]*)>", text):
                is_close = tm.group(1) == "/"
                tag_name = tm.group(2)
                attrs = tm.group(3) or ""
                is_self_close = attrs.rstrip().endswith("/")
                if tag_name == "Card":
                    if is_close:
                        card_depth = max(0, card_depth - 1)
                    elif not is_self_close:
                        card_depth += 1
                        max_depth = max(max_depth, card_depth)
                else:
                    if is_close:
                        if div_stack:
                            was_card = div_stack.pop()
                            if was_card:
                                card_depth = max(0, card_depth - 1)
                    elif not is_self_close:
                        is_card_div = bool(re.search(r"""class(?:Name)?\s*=\s*["'][^"']*\bcard\b""", attrs))
                        div_stack.append(is_card_div)
                        if is_card_div:
                            card_depth += 1
                            max_depth = max(max_depth, card_depth)
            if max_depth > 2:
                card_nesting_issues.append({"file": rel, "max_card_depth": max_depth})

            if "<table" in text.lower() and "tabular-nums" not in text:
                missing_tabular_nums.append({"file": rel, "issue": "table_missing_tabular_nums"})

            if re.search(r"\b(useQuery|fetch\(|axios\.|useEffect)\b", text):
                missing = [st for st in ("loading", "error", "empty") if st not in text.lower()]
                if missing:
                    missing_ui_states.append({"file": rel, "missing_states": missing})

    # Desktop Qt / QSS stylesheet & palette WCAG 2.2 AA analysis
    for qpath in qss_files:
        rel = qpath.relative_to(root).as_posix()
        try:
            text = qpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        _check_style_block_contrast(text, rel, contrast_failures)
        for idx, line in enumerate(text.splitlines(), 1):
            if _OUTLINE_NONE_RE.search(line) and ":focus" not in text:
                focus_ring_removals.append({"file": rel, "line": idx, "excerpt": line.strip()[:120]})

    return {
        "ui_files_analyzed": len(ui_files),
        "qss_files_analyzed": len(qss_files),
        "design_tokens_detected": has_design_tokens_repo,
        "wcag_contrast_failures": contrast_failures[:40],
        "a11y_keyboard_aria_issues": a11y_keyboard_aria[:50],
        "focus_ring_removals": focus_ring_removals[:30],
        "stray_hex_instead_of_tokens": stray_hex_tokens[:30],
        "excessive_card_nesting": card_nesting_issues[:20],
        "missing_tabular_nums": missing_tabular_nums[:20],
        "missing_ui_states": missing_ui_states[:30],
        "cls_and_gpu_perf_issues": cls_and_gpu_issues[:40],
    }
