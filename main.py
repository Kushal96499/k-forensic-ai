#!/usr/bin/env python3
"""
K-FORENSIC AI — AI-Assisted Digital Forensic Analyzer (Practical No. 14).

Author      : Kushal Kumawat
Program     : M.Sc. Digital Forensics and Information Security
Institution : National Forensic Sciences University (NFSU), Jaipur Campus
Version     : 1.0.0

A lightweight, cross-platform (Windows 11 & Kali Linux) terminal utility that:
1. Verifies evidence integrity using SHA-256 in strict read-only mode.
2. Parses CSV and plain-text (TXT/LOG) forensic log files.
3. Extracts timestamps, usernames, IPv4 addresses, and event categories.
4. Applies Scikit-learn's Isolation Forest to detect statistical outliers.
5. Uses Google's Gemini API (google-genai SDK) for AI-assisted interpretation.
6. Exports annotated CSV findings and complete TXT forensic reports.
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

try:
    import colorama
    COLORAMA_AVAILABLE = True
except ImportError:
    colorama = None
    COLORAMA_AVAILABLE = False

try:
    from PIL import Image, ImageEnhance, ImageFilter, ImageOps
    PILLOW_AVAILABLE = True
except ImportError:
    Image = None
    ImageEnhance = None
    ImageFilter = None
    ImageOps = None
    PILLOW_AVAILABLE = False

try:
    import pandas as pd
    from sklearn.ensemble import IsolationForest
except ImportError as exc:
    print(
        f"[ERROR] Missing required dependency: {exc.name}\n"
        "Please install dependencies first using:\n"
        "  pip install -r requirements.txt",
        file=sys.stderr,
    )
    sys.exit(1)

try:
    from google import genai
    from google.genai import errors as genai_errors
    from google.genai import types as genai_types
    GENAI_AVAILABLE = True
except ImportError:
    GENAI_AVAILABLE = False


# ---------------------------------------------------------------------------
# Project Metadata & Cross-Platform Paths
# ---------------------------------------------------------------------------

APP_NAME = "K-FORENSIC AI"
APP_SUBTITLE = "AI-Assisted Digital Forensic Log Analyzer"
APP_AUTHOR = "Kushal Kumawat"
APP_PROGRAM = "M.Sc. Digital Forensics and Information Security"
APP_INSTITUTION = "National Forensic Sciences University, Jaipur"
APP_PRACTICAL = "Practical No. 14"
TOOL_VERSION = "1.0.0"

DEFAULT_GEMINI_MODEL = "gemini-3.6-flash"
WORKING_GEMINI_MODELS = ("gemini-3.6-flash", "gemini-3.5-flash-lite", "gemini-4-hydrogen")
GEMINI_REQUEST_TIMEOUT_MS = 18_000
GEMINI_TEST_TIMEOUT_MS = 15_000
DEFAULT_OUTPUT_TOKENS = 8192
RETRY_OUTPUT_TOKENS = 16384
WINDOWS_RESERVED_NAMES = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}

BASE_DIR = Path(__file__).resolve().parent
ASSETS_DIR = BASE_DIR / "assets"
SUPPORTED_ASSET_EXTS = (".webp", ".png", ".jpg", ".jpeg")
DEFAULT_DATASET_DIR = BASE_DIR / "dataset"
DEFAULT_OUTPUT_DIR = BASE_DIR / "output"
ENV_FILE = BASE_DIR / ".env"
CONFIG_FILE = BASE_DIR / "config.json"
SUPPORTED_EXTENSIONS = {".csv", ".txt", ".log"}

FAILED_EVENT_TYPES = {"FAILED_LOGIN", "INVALID_USER", "BREAKIN_ATTEMPT", "SYSTEM_ERROR"}

# Capture whether GEMINI_API_KEY was already present in the OS environment before .env is loaded.
INITIAL_SYSTEM_GEMINI_KEY = os.environ.get("GEMINI_API_KEY", "").strip()

FORENSIC_DISCLAIMER = (
    "IMPORTANT FORENSIC NOTE: An 'Anomaly' label from Isolation Forest indicates\n"
    "a statistical outlier compared to the rest of the analyzed dataset. It is\n"
    "NOT automatically proof of malicious activity, intrusion, or compromise.\n"
    "Legitimate events (such as off-hours maintenance, rare admin tasks, or\n"
    "automated jobs) can also appear as anomalies. Always corroborate flagged\n"
    "records and AI-assisted observations with primary forensic artifacts."
)

AI_ML_SCOPE_NOTE = (
    "AI/ML Implementation Scope:\n"
    "  1. Local ML: Scikit-learn IsolationForest performs unsupervised outlier\n"
    "     detection over 6 numerical log features.\n"
    "  2. Generative AI: Google Gemini API (google-genai SDK) reviews the\n"
    "     aggregated summary and top flagged anomalies to assist forensic\n"
    "     interpretation and suggest next investigative steps."
)


# ---------------------------------------------------------------------------
# Terminal Colors, Layout Helpers & Pillow Dot-Art Banner
# ---------------------------------------------------------------------------

class Theme:
    """Manage dark-terminal-friendly ANSI colors with safe cross-platform fallback."""

    def __init__(self) -> None:
        self.enabled = self._init_color_support()
        if self.enabled:
            self.CYAN = "\033[96m"
            self.BLUE = "\033[94m"
            self.GREEN = "\033[92m"
            self.PURPLE = "\033[95m"
            self.YELLOW = "\033[93m"
            self.RED = "\033[91m"
            self.WHITE = "\033[97m"
            self.GREY = "\033[37m"
            self.BOLD = "\033[1m"
            self.DIM = "\033[2m"
            self.RESET = "\033[0m"
        else:
            self.CYAN = ""
            self.BLUE = ""
            self.GREEN = ""
            self.PURPLE = ""
            self.YELLOW = ""
            self.RED = ""
            self.WHITE = ""
            self.GREY = ""
            self.BOLD = ""
            self.DIM = ""
            self.RESET = ""

    @staticmethod
    def _init_color_support() -> bool:
        if os.environ.get("NO_COLOR"):
            return False
        if not sys.stdout.isatty():
            return False

        if COLORAMA_AVAILABLE and colorama is not None:
            if hasattr(colorama, "just_fix_windows_console"):
                colorama.just_fix_windows_console()
            else:
                colorama.init(autoreset=True)
            return True

        if os.name != "nt":
            return True
        return bool(
            os.environ.get("WT_SESSION")
            or os.environ.get("TERM_PROGRAM")
            or os.environ.get("ANSICON")
        )


UI = Theme()
ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def get_terminal_width(default: int = 92) -> int:
    """Return current terminal column width safely."""
    try:
        cols = shutil.get_terminal_size((default, 24)).columns
        return max(48, cols)
    except OSError:
        return default


def dashboard_width(max_w: int = 92) -> int:
    """Return a clean, readable dashboard width that never overflows the terminal."""
    return max(48, min(max_w, get_terminal_width() - 2))


def supports_unicode_chars(sample: str = "\u2580\u2584") -> bool:
    """Check whether stdout encoding can safely encode the given Unicode characters."""
    encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
    try:
        sample.encode(encoding)
        return True
    except (UnicodeEncodeError, LookupError):
        return False


def supports_truecolor() -> bool:
    """Detect whether the current terminal supports 24-bit ANSI true-color output."""
    if not UI.enabled:
        return False
    if not supports_unicode_chars("\u2580\u2584"):
        return False

    colorterm = os.environ.get("COLORTERM", "").lower()
    if colorterm in ("truecolor", "24bit"):
        return True

    if os.name == "nt":
        # Windows 10/11 PowerShell, Windows Terminal, and VS Code support 24-bit ANSI
        return True

    term = os.environ.get("TERM", "").lower()
    return term not in ("", "dumb") and any(
        hint in term for hint in ("256color", "xterm", "screen", "tmux", "rxvt", "kitty", "alacritty", "linux")
    )


def get_box_chars() -> dict[str, str]:
    """Return crisp UTF-8 box-drawing characters with safe ASCII fallback."""
    if supports_unicode_chars("\u256d\u2500\u256e\u2502\u2570\u256f\u251c\u2524\u252c\u2534\u253c\u2588\u2591\u2022"):
        return {
            "tl": "\u256d",
            "tr": "\u256e",
            "bl": "\u2570",
            "br": "\u256f",
            "h": "\u2500",
            "v": "\u2502",
            "ml": "\u251c",
            "mr": "\u2524",
            "mt": "\u252c",
            "mb": "\u2534",
            "cross": "\u253c",
            "dh": "\u2550",
            "fill": "\u2588",
            "empty": "\u2591",
            "bullet": "\u2022",
            "arrow": "\u2192",
        }
    return {
        "tl": "+",
        "tr": "+",
        "bl": "+",
        "br": "+",
        "h": "-",
        "v": "|",
        "ml": "+",
        "mr": "+",
        "mt": "+",
        "mb": "+",
        "cross": "+",
        "dh": "=",
        "fill": "#",
        "empty": "-",
        "bullet": "*",
        "arrow": "->",
    }


def strip_ansi(text: str) -> str:
    """Remove ANSI escape sequences from text."""
    return ANSI_ESCAPE_RE.sub("", text)


def visible_len(text: str) -> int:
    """Return the visible character count excluding ANSI escape codes."""
    return len(strip_ansi(text))


def truncate_plain(text: str, max_len: int) -> str:
    """Truncate plain text cleanly to at most max_len characters."""
    if max_len <= 0:
        return ""
    if len(text) <= max_len:
        return text
    if max_len <= 3:
        return text[:max_len]
    return text[: max_len - 3] + "..."


def truncate_visible(text: str, max_len: int) -> str:
    """Truncate ANSI-styled text safely without breaking escape sequences."""
    if visible_len(text) <= max_len:
        return text
    if max_len <= 3:
        return truncate_plain(strip_ansi(text), max_len)

    target = max_len - 3
    out: list[str] = []
    vis = 0
    idx = 0
    has_ansi = False
    while idx < len(text) and vis < target:
        match = ANSI_ESCAPE_RE.match(text, idx)
        if match:
            out.append(match.group(0))
            has_ansi = True
            idx = match.end()
            continue
        out.append(text[idx])
        vis += 1
        idx += 1
    out.append("...")
    if has_ansi and UI.RESET:
        out.append(UI.RESET)
    return "".join(out)


def pad_visible(text: str, width: int, align: str = "left") -> str:
    """Clip and pad ANSI-styled text to an exact visible width."""
    clipped = truncate_visible(text, width)
    pad = max(0, width - visible_len(clipped))
    if align == "right":
        return (" " * pad) + clipped
    if align == "center":
        left_pad = pad // 2
        right_pad = pad - left_pad
        return (" " * left_pad) + clipped + (" " * right_pad)
    return clipped + (" " * pad)


def wrap_plain_lines(text: str, width: int) -> list[str]:
    """Wrap plain text cleanly to width without dropping empty lines."""
    if width <= 4:
        return [truncate_plain(text, max(1, width))]
    lines: list[str] = []
    for raw in text.splitlines() or [""]:
        if not raw.strip():
            lines.append("")
            continue
        wrapped = textwrap.wrap(
            raw,
            width=width,
            break_long_words=True,
            break_on_hyphens=False,
        )
        lines.extend(wrapped or [""])
    return lines


def print_status(level: str, message: str) -> None:
    """Print a consistent cybersecurity-style status line."""
    prefixes = {
        "info": (UI.CYAN, "[*]"),
        "ok": (UI.GREEN, "[+]"),
        "warn": (UI.YELLOW, "[!]"),
        "err": (UI.RED, "[-]"),
        "ai": (UI.PURPLE, "[AI]"),
    }
    color, symbol = prefixes.get(level, (UI.CYAN, "[*]"))
    stream = sys.stderr if level == "err" else sys.stdout
    print(f"{color}{UI.BOLD}{symbol}{UI.RESET} {message}", file=stream)


def print_section(title: str, subtitle: str | None = None, step_progress: tuple[int, int] | None = None) -> None:
    """Print a clean, boxed cybersecurity section header."""
    box = get_box_chars()
    width = dashboard_width()
    inner_w = width - 2

    if step_progress is not None:
        cur, tot = step_progress
        bar_w = 9
        filled = max(0, min(bar_w, int(round((cur / max(1, tot)) * bar_w))))
        pips = f"{UI.CYAN}{box['fill'] * filled}{UI.GREY}{box['empty'] * (bar_w - filled)}{UI.RESET}"
        right_badge = f"[{pips}] {UI.WHITE}{cur}/{tot}{UI.RESET}"
        title_styled = f"{UI.CYAN}{UI.BOLD}{title}{UI.RESET}"
        avail = max(12, inner_w - 2 - visible_len(right_badge) - 2)
        left_part = pad_visible(title_styled, avail)
        gap = " " * max(1, inner_w - 2 - visible_len(left_part) - visible_len(right_badge))
        header_line = f"{left_part}{gap}{right_badge}"
    else:
        header_line = pad_visible(f"{UI.CYAN}{UI.BOLD}{title}{UI.RESET}", inner_w - 2)

    print(f"\n{UI.BLUE}{box['tl']}{box['h'] * inner_w}{box['tr']}{UI.RESET}")
    print(f"{UI.BLUE}{box['v']}{UI.RESET} {header_line} {UI.BLUE}{box['v']}{UI.RESET}")
    if subtitle:
        sub_line = pad_visible(f"{UI.GREY}{subtitle}{UI.RESET}", inner_w - 2)
        print(f"{UI.BLUE}{box['v']}{UI.RESET} {sub_line} {UI.BLUE}{box['v']}{UI.RESET}")
    print(f"{UI.BLUE}{box['bl']}{box['h'] * inner_w}{box['br']}{UI.RESET}")


def print_panel(
    title: str,
    lines: list[str],
    border_color: str | None = None,
    title_color: str | None = None,
    width: int | None = None,
) -> None:
    """Render a bordered panel with exact padding and ANSI-safe alignment."""
    box = get_box_chars()
    b_col = border_color if border_color is not None else UI.BLUE
    t_col = title_color if title_color is not None else UI.CYAN
    total_w = width if width is not None else dashboard_width()
    inner_w = max(20, total_w - 2)
    content_w = inner_w - 2

    if title:
        title_str = f" {t_col}{UI.BOLD}{truncate_plain(title, max(8, inner_w - 6))}{UI.RESET}{b_col} "
        rem = max(0, inner_w - 2 - visible_len(title_str))
        top_border = f"{b_col}{box['tl']}{box['h'] * 2}{title_str}{box['h'] * rem}{box['tr']}{UI.RESET}"
    else:
        top_border = f"{b_col}{box['tl']}{box['h'] * inner_w}{box['tr']}{UI.RESET}"

    print(top_border)
    for line in lines:
        if line == "---":
            print(f"{b_col}{box['ml']}{box['h'] * inner_w}{box['mr']}{UI.RESET}")
        else:
            padded = pad_visible(line, content_w)
            print(f"{b_col}{box['v']}{UI.RESET} {padded} {b_col}{box['v']}{UI.RESET}")
    print(f"{b_col}{box['bl']}{box['h'] * inner_w}{box['br']}{UI.RESET}")


def print_kv_panel(
    title: str,
    items: list[tuple[str, str]],
    border_color: str | None = None,
    title_color: str | None = None,
    label_width: int | None = None,
    width: int | None = None,
) -> None:
    """Render aligned key-value pairs inside a bordered panel with safe wrapping."""
    total_w = width if width is not None else dashboard_width()
    content_w = max(24, total_w - 4)
    max_lbl = max((len(k) for k, _ in items if k != "---"), default=12)
    lbl_w = label_width if label_width is not None else min(22, max(12, max_lbl))
    val_w = max(12, content_w - lbl_w - 3)

    lines: list[str] = []
    for key, val in items:
        if key == "---":
            lines.append("---")
            continue
        plain_val = strip_ansi(val)
        if visible_len(val) <= val_w:
            lines.append(f"{UI.CYAN}{key:<{lbl_w}}{UI.RESET} {UI.GREY}:{UI.RESET} {val}")
        else:
            # Preserve color of single-colored value if wrapping is needed
            color_prefix = ""
            m_ansi = ANSI_ESCAPE_RE.match(val)
            if m_ansi:
                color_prefix = m_ansi.group(0)
            wrapped = wrap_plain_lines(plain_val, val_w)
            for idx, chunk in enumerate(wrapped):
                styled_chunk = f"{color_prefix}{chunk}{UI.RESET}" if color_prefix else chunk
                if idx == 0:
                    lines.append(f"{UI.CYAN}{key:<{lbl_w}}{UI.RESET} {UI.GREY}:{UI.RESET} {styled_chunk}")
                else:
                    lines.append(f"{' ' * lbl_w}   {styled_chunk}")

    print_panel(title, lines, border_color=border_color, title_color=title_color, width=total_w)


def print_table(
    title: str,
    headers: list[str],
    rows: list[list[str]],
    alignments: list[str] | None = None,
    border_color: str | None = None,
    title_color: str | None = None,
    max_width: int | None = None,
) -> None:
    """Render a bordered, terminal-width-safe table with aligned columns."""
    if not headers:
        return
    box = get_box_chars()
    b_col = border_color if border_color is not None else UI.BLUE
    t_col = title_color if title_color is not None else UI.CYAN
    total_w = max_width if max_width is not None else dashboard_width()
    ncols = len(headers)
    aligns = alignments or ["left"] * ncols

    # Compute natural column widths
    widths = [visible_len(h) for h in headers]
    for row in rows:
        for i in range(ncols):
            cell = row[i] if i < len(row) else ""
            widths[i] = max(widths[i], visible_len(cell))

    # Each column occupies col_w + 2 spaces padding + 1 separator; outer borders add 1
    overhead = (3 * ncols) + 1
    avail_for_cols = max(ncols * 4, total_w - overhead)
    if sum(widths) > avail_for_cols:
        # Proportionally shrink widest columns while keeping at least 4 chars per column
        min_w = [min(w, max(4, visible_len(headers[i]))) for i, w in enumerate(widths)]
        while sum(widths) > avail_for_cols:
            widest_idx = max(range(ncols), key=lambda idx: widths[idx] - min_w[idx])
            if widths[widest_idx] <= min_w[widest_idx]:
                widest_idx = max(range(ncols), key=lambda idx: widths[idx])
                if widths[widest_idx] <= 3:
                    break
            widths[widest_idx] -= 1

    table_inner_w = sum(w + 2 for w in widths) + (ncols - 1)
    if title:
        title_str = f" {t_col}{UI.BOLD}{truncate_plain(title, max(8, table_inner_w - 6))}{UI.RESET}{b_col} "
        rem = max(0, table_inner_w - 2 - visible_len(title_str))
        print(f"{b_col}{box['tl']}{box['h'] * 2}{title_str}{box['h'] * rem}{box['tr']}{UI.RESET}")
    else:
        seg = [box["h"] * (w + 2) for w in widths]
        print(f"{b_col}{box['tl']}{box['mt'].join(seg)}{box['tr']}{UI.RESET}")

    header_cells = [
        f" {pad_visible(f'{UI.CYAN}{UI.BOLD}{headers[i]}{UI.RESET}', widths[i], aligns[i])} "
        for i in range(ncols)
    ]
    print(f"{b_col}{box['v']}{UI.RESET}" + f"{b_col}{box['v']}{UI.RESET}".join(header_cells) + f"{b_col}{box['v']}{UI.RESET}")

    sep_seg = [box["h"] * (w + 2) for w in widths]
    print(f"{b_col}{box['ml']}{box['cross'].join(sep_seg)}{box['mr']}{UI.RESET}")

    for row in rows:
        row_cells = [
            f" {pad_visible(row[i] if i < len(row) else '', widths[i], aligns[i])} "
            for i in range(ncols)
        ]
        print(f"{b_col}{box['v']}{UI.RESET}" + f"{b_col}{box['v']}{UI.RESET}".join(row_cells) + f"{b_col}{box['v']}{UI.RESET}")

    bot_seg = [box["h"] * (w + 2) for w in widths]
    print(f"{b_col}{box['bl']}{box['mb'].join(bot_seg)}{box['br']}{UI.RESET}")


def print_two_column_panel(
    panel_title: str,
    left_title: str,
    left_lines: list[str],
    right_title: str,
    right_lines: list[str],
    border_color: str | None = None,
    width: int | None = None,
) -> None:
    """Render a responsive two-column boxed panel (stacks vertically on narrow screens)."""
    total_w = width if width is not None else dashboard_width()
    if total_w < 74:
        combined = [f"{UI.CYAN}{UI.BOLD}{left_title}{UI.RESET}", *left_lines, "---", f"{UI.CYAN}{UI.BOLD}{right_title}{UI.RESET}", *right_lines]
        print_panel(panel_title, combined, border_color=border_color, width=total_w)
        return

    box = get_box_chars()
    b_col = border_color if border_color is not None else UI.BLUE
    inner_w = total_w - 2
    col_inner = (inner_w - 1) // 2
    right_inner = inner_w - 1 - col_inner
    left_content_w = col_inner - 2
    right_content_w = right_inner - 2

    if panel_title:
        t_str = f" {UI.CYAN}{UI.BOLD}{panel_title}{UI.RESET}{b_col} "
        rem = max(0, inner_w - 2 - visible_len(t_str))
        print(f"{b_col}{box['tl']}{box['h'] * 2}{t_str}{box['h'] * rem}{box['tr']}{UI.RESET}")
    else:
        print(f"{b_col}{box['tl']}{box['h'] * col_inner}{box['mt']}{box['h'] * right_inner}{box['tr']}{UI.RESET}")

    l_hdr = pad_visible(f"{UI.PURPLE}{UI.BOLD}{left_title}{UI.RESET}", left_content_w)
    r_hdr = pad_visible(f"{UI.CYAN}{UI.BOLD}{right_title}{UI.RESET}", right_content_w)
    print(f"{b_col}{box['v']}{UI.RESET} {l_hdr} {b_col}{box['v']}{UI.RESET} {r_hdr} {b_col}{box['v']}{UI.RESET}")
    print(f"{b_col}{box['ml']}{box['h'] * col_inner}{box['cross']}{box['h'] * right_inner}{box['mr']}{UI.RESET}")

    row_count = max(len(left_lines), len(right_lines))
    for i in range(row_count):
        l_raw = left_lines[i] if i < len(left_lines) else ""
        r_raw = right_lines[i] if i < len(right_lines) else ""
        l_cell = pad_visible(l_raw, left_content_w)
        r_cell = pad_visible(r_raw, right_content_w)
        print(f"{b_col}{box['v']}{UI.RESET} {l_cell} {b_col}{box['v']}{UI.RESET} {r_cell} {b_col}{box['v']}{UI.RESET}")

    print(f"{b_col}{box['bl']}{box['h'] * col_inner}{box['mb']}{box['h'] * right_inner}{box['br']}{UI.RESET}")


def find_asset_path(stem: str) -> Path | None:
    """Locate an image asset in ./assets/ by stem (.webp, .png, .jpg, .jpeg)."""
    for ext in SUPPORTED_ASSET_EXTS:
        candidate = ASSETS_DIR / f"{stem}{ext}"
        if candidate.exists() and candidate.is_file():
            return candidate
    return None


def prepare_banner_rgba(image_path: Path, target_w: int, target_h: int) -> Any:
    """Load, crop transparent borders, resize, and enhance the NFSU logo for dark terminals."""
    with Image.open(image_path) as src:
        rgba = src.convert("RGBA")
        bbox = rgba.getchannel("A").getbbox()
        if bbox:
            rgba = rgba.crop(bbox)

        orig_w, orig_h = rgba.size
        if orig_w <= 0 or orig_h <= 0:
            return None

        # Preserve exact visual aspect ratio (1 half-block pixel ~= square)
        pix_h = max(4, target_h)
        pix_w = max(2, int(round(pix_h * (orig_w / orig_h))))
        if pix_w > target_w:
            pix_w = max(2, target_w)
            pix_h = max(4, int(round(pix_w * (orig_h / orig_w))))
        if pix_h % 2 != 0:
            pix_h += 1

        resized = rgba.resize((pix_w, pix_h), Image.Resampling.LANCZOS)
        r_ch, g_ch, b_ch, a_ch = resized.split()
        rgb = Image.merge("RGB", (r_ch, g_ch, b_ch))
        rgb = ImageEnhance.Sharpness(rgb).enhance(1.50)
        rgb = ImageEnhance.Color(rgb).enhance(1.22)
        rgb = ImageEnhance.Brightness(rgb).enhance(1.12)
        rgb = ImageEnhance.Contrast(rgb).enhance(1.12)

        r_out, g_out, b_out = rgb.split()
        return Image.merge("RGBA", (r_out, g_out, b_out, a_ch))


def render_image_halfblock_truecolor(
    image_path: Path | None,
    target_rows: int,
    max_cols: int,
) -> tuple[list[str], int]:
    """
    Render the NFSU emblem into crisp 24-bit ANSI true-color half-block characters (▀ / ▄)
    with full alpha transparency and aspect-ratio preservation.
    Returns (ansi_lines, visible_col_width).
    """
    if not PILLOW_AVAILABLE or Image is None or ImageEnhance is None:
        return [], 0
    if image_path is None or not image_path.exists() or not image_path.is_file():
        return [], 0
    if not supports_truecolor():
        return [], 0

    try:
        rgba = prepare_banner_rgba(image_path, target_w=max_cols, target_h=target_rows * 2)
        if rgba is None:
            return [], 0

        pix_w, pix_h = rgba.size
        pixels = rgba.load()

        def style_logo_pixel(r: int, g: int, b: int, a: int) -> tuple[int, int, int]:
            # Lift deep navy tones slightly so quadrants and motto stay clear on dark terminals
            if b > r + 25 and b > g + 25 and r < 85:
                r = min(255, max(r, 65))
                g = min(255, max(g, 72))
                b = min(255, int(b * 1.40))
            if a < 235:
                factor = a / 255.0
                r = int(r * factor + 18 * (1.0 - factor))
                g = int(g * factor + 22 * (1.0 - factor))
                b = int(b * factor + 28 * (1.0 - factor))
            return r, g, b

        lines: list[str] = []
        alpha_cutoff = 90
        for y in range(0, pix_h, 2):
            row_parts: list[str] = []
            for x in range(pix_w):
                rt, gt, bt, at = pixels[x, y]
                rb, gb, bb, ab = pixels[x, y + 1] if (y + 1 < pix_h) else (0, 0, 0, 0)

                top_on = at >= alpha_cutoff
                bot_on = ab >= alpha_cutoff

                if not top_on and not bot_on:
                    row_parts.append(" ")
                elif top_on and not bot_on:
                    rt, gt, bt = style_logo_pixel(rt, gt, bt, at)
                    row_parts.append(f"\033[38;2;{rt};{gt};{bt}m\u2580\033[0m")
                elif not top_on and bot_on:
                    rb, gb, bb = style_logo_pixel(rb, gb, bb, ab)
                    row_parts.append(f"\033[38;2;{rb};{gb};{bb}m\u2584\033[0m")
                else:
                    rt, gt, bt = style_logo_pixel(rt, gt, bt, at)
                    rb, gb, bb = style_logo_pixel(rb, gb, bb, ab)
                    row_parts.append(
                        f"\033[38;2;{rt};{gt};{bt};48;2;{rb};{gb};{bb}m\u2580\033[0m"
                    )
            lines.append("".join(row_parts))
        return lines, pix_w
    except Exception:
        return [], 0


def render_image_contour_braille(
    image_path: Path | None,
    target_rows: int,
    max_cols: int,
) -> tuple[list[str], int]:
    """
    Fallback monochrome contour Braille renderer when 24-bit color is unavailable
    but UTF-8 Braille glyphs are supported.
    """
    if not PILLOW_AVAILABLE or Image is None or ImageFilter is None or ImageOps is None:
        return [], 0
    if image_path is None or not image_path.exists() or not image_path.is_file():
        return [], 0
    if not supports_unicode_chars("\u2800\u28ff"):
        return [], 0

    try:
        rgba = prepare_banner_rgba(image_path, target_w=max_cols * 2, target_h=target_rows * 4)
        if rgba is None:
            return [], 0

        dot_w, dot_h = rgba.size
        if dot_w % 2 != 0:
            dot_w -= 1
        dot_h = (dot_h // 4) * 4
        if dot_w < 2 or dot_h < 4:
            return [], 0

        rgba = rgba.resize((dot_w, dot_h), Image.Resampling.LANCZOS)
        alpha_px = rgba.getchannel("A").load()
        white_bg = Image.new("RGBA", (dot_w, dot_h), (255, 255, 255, 255))
        gray = Image.alpha_composite(white_bg, rgba).convert("L")
        edges = ImageOps.autocontrast(gray.filter(ImageFilter.FIND_EDGES))
        edge_px = edges.load()
        lum_px = gray.load()

        dot_map = (
            (0, 0, 0x01), (0, 1, 0x02), (0, 2, 0x04), (0, 3, 0x40),
            (1, 0, 0x08), (1, 1, 0x10), (1, 2, 0x20), (1, 3, 0x80),
        )

        lines: list[str] = []
        for cy in range(0, dot_h, 4):
            row_chars: list[str] = []
            for cx in range(0, dot_w, 2):
                mask = 0
                for dx, dy, bit in dot_map:
                    px, py = cx + dx, cy + dy
                    if alpha_px[px, py] < 90:
                        continue
                    lit = (edge_px[px, py] > 95) or (lum_px[px, py] < 85)
                    if lit:
                        mask |= bit
                row_chars.append(chr(0x2800 + mask))
            lines.append("".join(row_chars))
        return lines, dot_w // 2
    except Exception:
        return [], 0


def render_ascii_shield_emblem() -> tuple[list[str], int]:
    """Render a clean 17-column ASCII shield emblem when no image asset is present."""
    shield = [
        f"  {UI.YELLOW}.-----------.{UI.RESET}  ",
        f" {UI.YELLOW}/{UI.RESET}  {UI.CYAN}{UI.BOLD}K-FORENSIC{UI.RESET} {UI.YELLOW}\\{UI.RESET} ",
        f"{UI.BLUE}|{UI.RESET}   +---+---+   {UI.BLUE}|{UI.RESET}",
        f"{UI.BLUE}|{UI.RESET}   | {UI.CYAN}N{UI.RESET} | {UI.PURPLE}F{UI.RESET} |   {UI.BLUE}|{UI.RESET}",
        f"{UI.BLUE}|{UI.RESET}   +---+---+   {UI.BLUE}|{UI.RESET}",
        f"{UI.BLUE}|{UI.RESET}   | {UI.PURPLE}S{UI.RESET} | {UI.GREEN}U{UI.RESET} |   {UI.BLUE}|{UI.RESET}",
        f" {UI.BLUE}\\{UI.RESET}  +---+---+  {UI.BLUE}/{UI.RESET} ",
        f"  {UI.BLUE}'.{UI.RESET}   {UI.CYAN}{UI.BOLD}AI{UI.RESET}    {UI.BLUE}.'{UI.RESET}  ",
        f"    {UI.BLUE}'-------'{UI.RESET}    ",
    ]
    return shield, 17


def print_banner() -> None:
    """
    Display the K-FORENSIC AI startup banner with the shield emblem on the left
    and prominent title + clean academic metadata on the right, with exact alignment.
    """
    box = get_box_chars()
    term_width = get_terminal_width()
    total_w = dashboard_width(92)
    inner_w = total_w - 2

    logo_path = find_asset_path("nfsu_logo")
    logo_lines: list[str] = []
    logo_w = 0

    if term_width >= 82 and logo_path is not None:
        max_cols = 20 if term_width < 96 else 22
        rows = 12 if term_width < 96 else 13
        if supports_truecolor():
            logo_lines, logo_w = render_image_halfblock_truecolor(
                logo_path, target_rows=rows, max_cols=max_cols
            )
        else:
            logo_lines, logo_w = render_image_contour_braille(
                logo_path, target_rows=10, max_cols=18
            )
            if logo_lines:
                logo_lines = [f"{UI.CYAN}{line}{UI.RESET}" for line in logo_lines]

    if not logo_lines and term_width >= 84:
        logo_lines, logo_w = render_ascii_shield_emblem()

    right_max = (inner_w - logo_w - 6) if logo_lines else (inner_w - 2)
    title_badge = f"{UI.CYAN}{UI.BOLD}>>>  {APP_NAME}  <<<{UI.RESET}   {UI.PURPLE}{UI.BOLD}[v{TOOL_VERSION}]{UI.RESET}"
    subtitle_line = f"{UI.WHITE}{UI.BOLD}{APP_SUBTITLE}{UI.RESET}"
    sep_len = max(24, min(right_max, visible_len(f"Programme   : {APP_PROGRAM}")))

    center_lines = [
        title_badge,
        subtitle_line,
        f"{UI.BLUE}{box['h'] * sep_len}{UI.RESET}",
        f"{UI.CYAN}Developer   :{UI.RESET} {UI.WHITE}{APP_AUTHOR}{UI.RESET}",
        f"{UI.CYAN}Programme   :{UI.RESET} {UI.WHITE}{APP_PROGRAM}{UI.RESET}",
        f"{UI.CYAN}Institution :{UI.RESET} {UI.WHITE}{APP_INSTITUTION}{UI.RESET}",
        f"{UI.CYAN}Practical   :{UI.RESET} {UI.GREEN}{APP_PRACTICAL}{UI.RESET}  {UI.GREY}|{UI.RESET}  {UI.PURPLE}AI + ML Forensics{UI.RESET}",
    ]

    needed_2col = logo_w + max(visible_len(x) for x in center_lines) + 8
    if logo_lines and needed_2col <= term_width:
        content_w = max(total_w, needed_2col) - 2
        right_w = content_w - logo_w - 6
        total_rows = max(len(logo_lines), len(center_lines))
        logo_pad_top = (total_rows - len(logo_lines)) // 2
        center_pad_top = (total_rows - len(center_lines)) // 2

        top_tag = f" {UI.CYAN}{UI.BOLD}DIGITAL FORENSICS WORKBENCH{UI.RESET}{UI.BLUE} "
        rem_top = max(0, content_w - 2 - visible_len(top_tag))
        print(f"\n{UI.BLUE}{box['tl']}{box['h'] * 2}{top_tag}{box['h'] * rem_top}{box['tr']}{UI.RESET}")

        for idx in range(total_rows):
            l_idx = idx - logo_pad_top
            c_idx = idx - center_pad_top
            l_str = pad_visible(logo_lines[l_idx], logo_w) if 0 <= l_idx < len(logo_lines) else (" " * logo_w)
            c_str = pad_visible(center_lines[c_idx], right_w) if 0 <= c_idx < len(center_lines) else (" " * right_w)
            print(f"{UI.BLUE}{box['v']}{UI.RESET} {l_str}  {UI.BLUE}{box['v']}{UI.RESET} {c_str} {UI.BLUE}{box['v']}{UI.RESET}")

        print(f"{UI.BLUE}{box['bl']}{box['h'] * (logo_w + 3)}{box['mb']}{box['h'] * (right_w + 2)}{box['br']}{UI.RESET}")
        return

    # Clean single-column boxed header for narrow terminals
    print()
    print_panel(
        "DIGITAL FORENSICS WORKBENCH",
        center_lines,
        border_color=UI.BLUE,
        title_color=UI.CYAN,
        width=total_w,
    )


def print_system_status_panel(
    gemini_status: str,
    active_model: str,
    analysis_mode: str,
    contamination: float = 0.05,
    has_key: bool = False,
) -> None:
    """Display the boxed SYSTEM STATUS panel reflecting real runtime subsystem states."""
    status_map = {
        "ACTIVE": f"{UI.GREEN}CONNECTED / ACTIVE{UI.RESET}",
        "QUOTA": f"{UI.YELLOW}KEY RECOGNIZED (QUOTA EXCEEDED){UI.RESET}",
        "BUSY": f"{UI.YELLOW}KEY RECOGNIZED (SERVICE BUSY){UI.RESET}",
        "OFFLINE": f"{UI.YELLOW}OFFLINE / UNREACHABLE{UI.RESET}",
        "INVALID": f"{UI.RED}INVALID / REJECTED KEY{UI.RESET}",
        "NO_SDK": f"{UI.RED}SDK MISSING (google-genai){UI.RESET}",
        "NOT_CONFIGURED": f"{UI.YELLOW}NOT CONFIGURED (Offline Mode){UI.RESET}",
    }
    gemini_disp = status_map.get(gemini_status, f"{UI.YELLOW}{gemini_status}{UI.RESET}")

    if not GENAI_AVAILABLE:
        model_disp = f"{UI.RED}Unavailable (google-genai not installed){UI.RESET}"
    elif has_key and analysis_mode == "ai_ml":
        model_disp = f"{UI.PURPLE}{active_model}{UI.RESET} {UI.GREY}(Failover pool: {len(WORKING_GEMINI_MODELS)} models){UI.RESET}"
    elif has_key:
        model_disp = f"{UI.PURPLE}{active_model}{UI.RESET} {UI.GREY}(Standby — Local ML mode active){UI.RESET}"
    else:
        model_disp = f"{UI.GREY}{active_model} (Standby — No API key){UI.RESET}"

    ml_disp = f"{UI.GREEN}READY{UI.RESET} {UI.GREY}(Scikit-learn IsolationForest | contamination={contamination}){UI.RESET}"
    engine_disp = f"{UI.GREEN}READY{UI.RESET} {UI.GREY}(Read-Only SHA-256 + Multi-Format Parser: .csv/.txt/.log){UI.RESET}"

    items = [
        ("Application Version", f"{UI.CYAN}{APP_NAME} v{TOOL_VERSION}{UI.RESET}"),
        ("Gemini Connection", gemini_disp),
        ("Active Gemini Model", model_disp),
        ("Local ML Model", ml_disp),
        ("Evidence Engine", engine_disp),
    ]
    print_kv_panel(
        "SYSTEM STATUS",
        items,
        border_color=UI.CYAN,
        title_color=UI.CYAN,
        label_width=21,
    )


# ---------------------------------------------------------------------------
# Compiled Regular Expressions for Log Parsing
# ---------------------------------------------------------------------------

ISO_TS_RE = re.compile(
    r"(\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
)
SYSLOG_TS_RE = re.compile(
    r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\b"
)
IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")

USER_PATTERNS = [
    re.compile(r"for\s+invalid\s+user\s+([A-Za-z0-9_.-]+)", re.IGNORECASE),
    re.compile(r"invalid\s+user\s+([A-Za-z0-9_.-]+)", re.IGNORECASE),
    re.compile(r"(?:accepted|failed)\s+\S+\s+for\s+([A-Za-z0-9_.-]+)\s+from\b", re.IGNORECASE),
    re.compile(r"session\s+(?:opened|closed)\s+for\s+user\s+([A-Za-z0-9_.-]+)", re.IGNORECASE),
    re.compile(r"\buser(?:name)?\s*[:=]\s*([A-Za-z0-9_.-]+)", re.IGNORECASE),
    re.compile(r"\bfor\s+user\s+([A-Za-z0-9_.-]+)", re.IGNORECASE),
]

NON_USER_TOKENS = {
    "from", "port", "ssh2", "unknown", "none", "null", "n/a",
    "authentication", "auth", "method", "methods",
}


# ---------------------------------------------------------------------------
# Persistent Configuration (.env atomic single-entry + config.json)
# ---------------------------------------------------------------------------

def parse_env_line(raw_line: str) -> tuple[str | None, str | None]:
    """
    Parse a single .env line gracefully.
    Supports UTF-8 BOM, optional 'export ' prefix, and spaces around '='.
    Returns (key, unquoted_value) or (None, None) for comments/blank/malformed lines.
    """
    line = raw_line.lstrip("\ufeff").strip()
    if not line or line.startswith("#"):
        return None, None
    if line.startswith("export "):
        line = line[7:].strip()
    if "=" not in line:
        return None, None

    key, value = line.split("=", 1)
    key = key.strip()
    if not key or not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", key):
        return None, None

    val = value.strip()
    if len(val) >= 2 and ((val[0] == '"' and val[-1] == '"') or (val[0] == "'" and val[-1] == "'")):
        val = val[1:-1]
    return key, val


def count_env_key_entries(key_name: str, env_path: Path = ENV_FILE) -> int:
    """Count how many active assignments exist for key_name inside .env."""
    if not env_path.exists() or not env_path.is_file():
        return 0
    count = 0
    try:
        for raw_line in env_path.read_text(encoding="utf-8", errors="replace").splitlines():
            key, _ = parse_env_line(raw_line)
            if key == key_name:
                count += 1
    except OSError:
        return 0
    return count


def read_env_key_value(key_name: str, env_path: Path = ENV_FILE) -> str | None:
    """Read the active value for key_name directly from .env (last assignment wins)."""
    if not env_path.exists() or not env_path.is_file():
        return None
    found: str | None = None
    try:
        for raw_line in env_path.read_text(encoding="utf-8", errors="replace").splitlines():
            key, val = parse_env_line(raw_line)
            if key == key_name and val:
                found = val
    except OSError:
        return None
    return found


def atomic_write_env_lines(lines: list[str], env_path: Path = ENV_FILE) -> None:
    """Atomically write .env content using a temporary file and os.replace."""
    env_path.parent.mkdir(parents=True, exist_ok=True)
    content = "\n".join(lines) + ("\n" if lines else "")
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(env_path.parent),
            prefix=".env_tmp_",
            delete=False,
        ) as tmp_fh:
            tmp_path = Path(tmp_fh.name)
            tmp_fh.write(content)
            tmp_fh.flush()
            os.fsync(tmp_fh.fileno())

        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass

        os.replace(tmp_path, env_path)
        tmp_path = None
    finally:
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def load_local_env(env_path: Path = ENV_FILE) -> None:
    """Load key=value pairs from .env without overwriting existing OS environment vars."""
    if not env_path.exists() or not env_path.is_file():
        return

    try:
        for raw_line in env_path.read_text(encoding="utf-8", errors="replace").splitlines():
            key, value = parse_env_line(raw_line)
            if key and value and key not in os.environ:
                os.environ[key] = value
    except OSError:
        pass


def load_config(config_path: Path = CONFIG_FILE) -> dict[str, Any]:
    """Load user preferences and setup status from config.json (never stores API keys)."""
    default_cfg: dict[str, Any] = {
        "setup_completed": False,
        "ai_mode": "ml_only",
        "updated_at": None,
    }
    if not config_path.exists() or not config_path.is_file():
        return default_cfg

    try:
        data = json.loads(config_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return default_cfg
        return {
            "setup_completed": bool(data.get("setup_completed", False)),
            "ai_mode": data.get("ai_mode", "ml_only")
            if data.get("ai_mode") in ("ai_ml", "ml_only")
            else "ml_only",
            "updated_at": data.get("updated_at"),
        }
    except (OSError, json.JSONDecodeError):
        return default_cfg


def save_config(
    setup_completed: bool,
    ai_mode: str,
    config_path: Path = CONFIG_FILE,
) -> None:
    """Persist non-secret user preferences to config.json."""
    config_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "setup_completed": bool(setup_completed),
        "ai_mode": ai_mode if ai_mode in ("ai_ml", "ml_only") else "ml_only",
        "updated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }
    config_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def mask_api_key(api_key: str) -> str:
    """Return a compact, safely masked representation of an API key."""
    cleaned = api_key.strip()
    if len(cleaned) <= 8:
        return "****"
    return f"{cleaned[:4]}****{cleaned[-4:]}"


def get_configured_api_key(cli_key: str | None = None) -> tuple[str | None, str]:
    """
    Determine the active GEMINI_API_KEY and explain clearly which source is active.
    Returns (api_key, source_description).
    """
    if cli_key and cli_key.strip():
        return cli_key.strip(), "CLI argument (--api-key)"

    active_env_val = os.environ.get("GEMINI_API_KEY", "").strip()
    file_val = read_env_key_value("GEMINI_API_KEY")

    if INITIAL_SYSTEM_GEMINI_KEY and active_env_val == INITIAL_SYSTEM_GEMINI_KEY:
        if file_val and file_val != INITIAL_SYSTEM_GEMINI_KEY:
            return (
                active_env_val,
                "System environment variable (overrides local .env)",
            )
        return active_env_val, "System environment variable (GEMINI_API_KEY)"

    if active_env_val:
        if file_val:
            return active_env_val, "Local .env file"
        return active_env_val, "Session environment variable"

    if file_val:
        os.environ["GEMINI_API_KEY"] = file_val
        return file_val, "Local .env file"

    return None, "Not configured"


def save_gemini_api_key(api_key: str, env_path: Path = ENV_FILE) -> int:
    """
    Atomically save exactly ONE GEMINI_API_KEY entry to .env, removing any duplicates
    and preserving all unrelated environment variables and valid comments.
    Returns the verified count of GEMINI_API_KEY entries in .env (expected: 1).
    """
    cleaned = api_key.strip()
    if not cleaned:
        raise ValueError("API key cannot be empty.")
    if any(ch.isspace() for ch in cleaned):
        raise ValueError("API key must not contain spaces or newline characters.")

    preserved_lines: list[str] = []
    if env_path.exists() and env_path.is_file():
        for raw_line in env_path.read_text(encoding="utf-8", errors="replace").splitlines():
            stripped = raw_line.lstrip("\ufeff").strip()
            if not stripped:
                continue
            if stripped.startswith("#"):
                preserved_lines.append(stripped)
                continue
            key, val = parse_env_line(raw_line)
            if key is None:
                # Drop malformed lines gracefully while replacing GEMINI_API_KEY
                continue
            if key == "GEMINI_API_KEY":
                # Remove all existing/duplicate GEMINI_API_KEY entries
                continue
            preserved_lines.append(f'{key}="{val}"')

    preserved_lines.append(f'GEMINI_API_KEY="{cleaned}"')
    atomic_write_env_lines(preserved_lines, env_path=env_path)
    os.environ["GEMINI_API_KEY"] = cleaned

    entry_count = count_env_key_entries("GEMINI_API_KEY", env_path=env_path)
    return entry_count


def remove_gemini_api_key(env_path: Path = ENV_FILE) -> bool:
    """
    Atomically remove all GEMINI_API_KEY entries from .env while preserving unrelated
    variables, and clear GEMINI_API_KEY from the current process environment.
    """
    removed = False
    if "GEMINI_API_KEY" in os.environ:
        del os.environ["GEMINI_API_KEY"]
        removed = True

    if env_path.exists() and env_path.is_file():
        kept_lines: list[str] = []
        for raw_line in env_path.read_text(encoding="utf-8", errors="replace").splitlines():
            stripped = raw_line.lstrip("\ufeff").strip()
            if not stripped:
                continue
            if stripped.startswith("#"):
                kept_lines.append(stripped)
                continue
            key, val = parse_env_line(raw_line)
            if key == "GEMINI_API_KEY":
                removed = True
                continue
            if key is not None:
                kept_lines.append(f'{key}="{val}"')

        if kept_lines:
            atomic_write_env_lines(kept_lines, env_path=env_path)
        else:
            env_path.unlink()
            removed = True

    return removed


def test_gemini_connection(
    api_key: str, model_name: str = DEFAULT_GEMINI_MODEL
) -> tuple[str, str]:
    """
    Perform a single lightweight connection test against Google's official Gemini API
    using the configured model. Handles HTTP 401, 403, 429, and 503 separately.
    Never retries invalid keys.
    Returns (status_code, detail_message) where status_code is one of:
      'ACTIVE', 'INVALID', 'QUOTA', 'BUSY', 'OFFLINE', 'NO_SDK'.
    """
    if not GENAI_AVAILABLE:
        return "NO_SDK", "google-genai package is not installed. Run: pip install -r requirements.txt"

    try:
        with genai.Client(
            api_key=api_key,
            http_options=genai_types.HttpOptions(timeout=GEMINI_TEST_TIMEOUT_MS),
        ) as client:
            client.models.get(model=model_name)
        return "ACTIVE", f"GEMINI CONNECTION: ACTIVE ({model_name})"
    except genai_errors.APIError as exc:
        if exc.code == 401:
            return (
                "INVALID",
                f"HTTP 401 (Unauthorized): API key is invalid or expired ({exc.message}). "
                "Generate a valid key at https://aistudio.google.com/apikey.",
            )
        if exc.code == 403:
            return (
                "INVALID",
                f"HTTP 403 (Forbidden): Key lacks permission for the Gemini API ({exc.message}). "
                "Ensure the Generative Language API is enabled and key restrictions allow it.",
            )
        if exc.code == 429:
            return (
                "QUOTA",
                f"HTTP 429 (Rate Limit / Quota Exceeded): Key is recognized, but quota is exhausted "
                f"right now ({exc.message}).",
            )
        if exc.code == 503:
            return (
                "BUSY",
                f"HTTP 503 (Service Unavailable): {model_name} is temporarily experiencing high demand "
                f"({exc.message}). Try again shortly.",
            )
        if exc.code == 400:
            return (
                "INVALID",
                f"HTTP 400 (Bad Request / Invalid Key): {exc.message}",
            )
        return (
            "BUSY",
            f"HTTP {exc.code}: {exc.message}",
        )
    except Exception as exc:
        return (
            "OFFLINE",
            f"Network/connection error ({type(exc).__name__}: {exc}).",
        )


def prompt_and_save_api_key() -> bool:
    """Prompt user with hidden input, validate live, atomically save single .env entry."""
    try:
        entered = getpass.getpass(
            f"\n{UI.WHITE}{UI.BOLD}Paste your Google Gemini API key (hidden input, Enter to cancel): {UI.RESET}"
        )
    except (EOFError, KeyboardInterrupt):
        print()
        return False

    cleaned = "".join(ch for ch in entered if ch.isprintable()).strip().strip('"').strip("'")
    if not cleaned:
        print_status("warn", "No API key entered. Configuration unchanged.")
        return False

    if len(cleaned) > 120:
        print_status(
            "warn",
            f"Input length is {len(cleaned)} chars—ensure you did not paste twice or copy an OAuth token.",
        )

    print_status("ai", f"Testing connection to Google Gemini API ({DEFAULT_GEMINI_MODEL})...")
    conn_state, conn_msg = test_gemini_connection(cleaned, model_name=DEFAULT_GEMINI_MODEL)

    if conn_state == "INVALID":
        print_status("err", conn_msg)
        print_status("warn", "Key was NOT saved because it was rejected by Google Gemini API.")
        return False

    try:
        entry_count = save_gemini_api_key(cleaned)
        save_config(setup_completed=True, ai_mode="ai_ml")
    except (ValueError, OSError) as exc:
        print_status("err", f"Failed to save API key: {exc}")
        return False

    if conn_state == "ACTIVE":
        print_status("ok", conn_msg)
    else:
        print_status("warn", f"Connection test note: {conn_msg}")
        print_status("ai", "Key saved to .env; Gemini availability depends on quota/network.")

    if entry_count == 1:
        print_status("ok", f"Verified: exactly 1 GEMINI_API_KEY entry exists in {ENV_FILE.name}.")
    else:
        print_status("warn", f"Unexpected GEMINI_API_KEY entry count in {ENV_FILE.name}: {entry_count}")

    if INITIAL_SYSTEM_GEMINI_KEY and INITIAL_SYSTEM_GEMINI_KEY != cleaned:
        print_status(
            "warn",
            "Note: GEMINI_API_KEY was also set in your OS environment before launch; "
            "the new key is active in this session and saved to .env.",
        )

    print_status("ai", "AI preference saved to config.json (AI + ML Analysis).")
    return True


# ---------------------------------------------------------------------------
# Integrity & Path Helpers
# ---------------------------------------------------------------------------

def format_file_size(size_bytes: int) -> str:
    """Convert a byte count into a human-readable string."""
    size = float(size_bytes)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024.0 or unit == "GB":
            return f"{int(size)} B" if unit == "B" else f"{size:.2f} {unit}"
        size /= 1024.0
    return f"{size_bytes} B"


def compute_sha256(file_path: Path) -> str:
    """Calculate the SHA-256 hash of a file in strict read-only binary mode."""
    sha256_hash = hashlib.sha256()
    with file_path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            sha256_hash.update(chunk)
    return sha256_hash.hexdigest()


def get_file_integrity(file_path: Path) -> dict[str, Any]:
    """Gather file metadata and SHA-256 hash without modifying the evidence."""
    size_bytes = file_path.stat().st_size
    return {
        "file_name": file_path.name,
        "file_path": str(file_path.resolve()),
        "file_size_bytes": size_bytes,
        "file_size_human": format_file_size(size_bytes),
        "sha256": compute_sha256(file_path),
    }


def classify_dataset_source(file_path: Path, source_type: str) -> str:
    """Clearly distinguish sample test data from genuine/external datasets."""
    if source_type == "sample":
        return "SAMPLE TEST DATA (Synthetic)"
    if source_type == "real":
        return "GENUINE / EXTERNAL DATASET"

    if file_path.name.lower().startswith("sample_"):
        return "SAMPLE TEST DATA (Synthetic)"
    return "GENUINE / EXTERNAL DATASET"


def resolve_input_path(raw_path: str) -> Path:
    """Resolve a user-provided path relative to CWD or the project root."""
    cleaned = raw_path.strip().strip('"').strip("'")
    if not cleaned:
        raise ValueError("No file path was provided.")

    candidate = Path(cleaned)
    if candidate.exists():
        return candidate

    if not candidate.is_absolute():
        project_candidate = BASE_DIR / candidate
        if project_candidate.exists():
            return project_candidate

    return candidate


def validate_existing_file(file_path: Path) -> None:
    """Verify that a path exists, is a regular file, and is readable."""
    if not file_path.exists():
        raise FileNotFoundError(f"File not found: {file_path}")
    if not file_path.is_file():
        raise ValueError(f"Path is not a regular file: {file_path}")
    if not os.access(file_path, os.R_OK):
        raise PermissionError(f"Read permission denied for file: {file_path}")


def validate_log_dataset_file(file_path: Path) -> None:
    """Validate that the target evidence file exists, is supported, and is non-empty."""
    validate_existing_file(file_path)

    suffix = file_path.suffix.lower()
    if suffix not in SUPPORTED_EXTENSIONS:
        supported = ", ".join(sorted(SUPPORTED_EXTENSIONS))
        raise ValueError(
            f"Unsupported file format '{suffix or '(none)'}'. Supported formats: {supported}"
        )

    if file_path.stat().st_size == 0:
        raise ValueError(f"Input dataset is empty (0 bytes): {file_path.name}")

    with file_path.open("rb") as fh:
        sample_bytes = fh.read(2048)
    if b"\x00" in sample_bytes:
        raise ValueError(
            f"File appears to be binary rather than a text/CSV log file: {file_path.name}"
        )


# ---------------------------------------------------------------------------
# Log Field Extraction & Parsing
# ---------------------------------------------------------------------------

def extract_timestamp_and_hour(
    text: str, allow_raw_fallback: bool = False
) -> tuple[str, int]:
    """Extract a timestamp string and hour-of-day (0-23, or -1 if unavailable)."""
    if not text or text == "N/A":
        return "N/A", -1

    iso_match = ISO_TS_RE.search(text)
    if iso_match:
        ts_str = iso_match.group(1)
        try:
            hour = int(ts_str[11:13])
            if 0 <= hour <= 23:
                return ts_str, hour
        except ValueError:
            pass
        return ts_str, -1

    syslog_match = SYSLOG_TS_RE.search(text)
    if syslog_match:
        ts_str = syslog_match.group(1)
        time_part = ts_str.split()[-1]
        try:
            hour = int(time_part.split(":")[0])
            if 0 <= hour <= 23:
                return ts_str, hour
        except (ValueError, IndexError):
            pass
        return ts_str, -1

    time_only = re.search(r"\b(\d{2}):\d{2}:\d{2}\b", text)
    if time_only:
        try:
            hour = int(time_only.group(1))
            if 0 <= hour <= 23:
                return (text.strip() if allow_raw_fallback else time_only.group(0)), hour
        except ValueError:
            pass

    if allow_raw_fallback and len(text.strip()) <= 32:
        return text.strip(), -1
    return "N/A", -1


def extract_ip_address(text: str) -> str:
    """Extract the first valid IPv4 address from text, or return 'N/A'."""
    for match in IPV4_RE.findall(text):
        try:
            ip_obj = ipaddress.IPv4Address(match)
            return str(ip_obj)
        except ipaddress.AddressValueError:
            continue
    return "N/A"


def extract_username(text: str) -> str:
    """Extract an authentication/session username from a log message."""
    for pattern in USER_PATTERNS:
        match = pattern.search(text)
        if match:
            candidate = match.group(1).strip(".,:;()[]")
            if candidate and candidate.lower() not in NON_USER_TOKENS:
                return candidate
    return "N/A"


def classify_event(text: str, explicit_event: str = "") -> str:
    """Normalize or classify a log entry into a clear forensic event category."""
    combined = f"{explicit_event} {text}".lower()

    if any(k in combined for k in ("invalid user", "invalid_user", "unknown user", "illegal user")):
        return "INVALID_USER"
    if any(k in combined for k in ("possible break-in", "breakin_attempt", "break-in attempt", "reverse mapping checking")):
        return "BREAKIN_ATTEMPT"
    if any(k in combined for k in (
        "failed password", "failed_login", "failed login", "authentication failure",
        "auth fail", "access denied", "permission denied", "unauthorized", "failed"
    )):
        return "FAILED_LOGIN"
    if any(k in combined for k in (
        "accepted password", "accepted publickey", "successful_login", "login success",
        "session opened", "accepted"
    )):
        return "SUCCESSFUL_LOGIN"
    if any(k in combined for k in (
        "connection closed", "connection_closed", "received disconnect",
        "disconnected", "session closed", "connection reset", "bye bye"
    )):
        return "CONNECTION_CLOSED"
    if any(k in combined for k in ("sudo", "su:")):
        return "SUDO_PRIVILEGE"
    if any(k in combined for k in ("error", "critical", "fatal", "panic", "segfault")):
        return "SYSTEM_ERROR"

    if explicit_event and explicit_event.strip() and explicit_event.strip().upper() != "N/A":
        return explicit_event.strip().upper().replace(" ", "_")[:32]
    return "SYSTEM_EVENT"


def parse_text_logs(file_path: Path) -> pd.DataFrame:
    """Read and parse plain-text (.txt or .log) log entries line by line."""
    records: list[dict[str, Any]] = []

    with file_path.open("r", encoding="utf-8", errors="replace") as fh:
        for line_num, raw_line in enumerate(fh, start=1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue

            ts_str, hour = extract_timestamp_and_hour(line)
            username = extract_username(line)
            ip_addr = extract_ip_address(line)
            event_type = classify_event(line)

            records.append(
                {
                    "record_id": line_num,
                    "timestamp": ts_str,
                    "hour_of_day": hour,
                    "username": username,
                    "ip_address": ip_addr,
                    "event_type": event_type,
                    "raw_message": line,
                }
            )

    if not records:
        raise ValueError(
            f"No parseable log entries found in '{file_path.name}' "
            "(file contains only blank lines or comments)."
        )

    return pd.DataFrame(records)


def find_matching_column(columns: list[str], aliases: tuple[str, ...]) -> str | None:
    """Find the first column matching any expected alias (case-insensitive)."""
    lower_map = {col.strip().lower(): col for col in columns}
    for alias in aliases:
        if alias in lower_map:
            return lower_map[alias]
    return None


def parse_csv_logs(file_path: Path) -> pd.DataFrame:
    """Read and parse structured or semi-structured CSV forensic logs."""
    try:
        raw_df = pd.read_csv(
            file_path,
            dtype=str,
            keep_default_na=False,
            encoding="utf-8",
            encoding_errors="replace",
        )
    except pd.errors.EmptyDataError as exc:
        raise ValueError(f"CSV file has no readable columns or rows: {file_path.name}") from exc
    except pd.errors.ParserError as exc:
        raise ValueError(f"Invalid CSV format in '{file_path.name}': {exc}") from exc

    if raw_df.empty or len(raw_df.columns) == 0:
        raise ValueError(f"CSV dataset contains headers only and no log records: {file_path.name}")

    cols = list(raw_df.columns)
    ts_col = find_matching_column(cols, ("timestamp", "time", "datetime", "date", "event_time", "log_time"))
    month_col = find_matching_column(cols, ("month",))
    day_col = find_matching_column(cols, ("day",))
    user_col = find_matching_column(cols, ("username", "user", "account", "user_name", "uid"))
    ip_col = find_matching_column(cols, ("ip_address", "ip", "src_ip", "source_ip", "client_ip", "remote_ip"))
    event_col = find_matching_column(cols, ("event_type", "event", "action", "status", "eventid", "level"))
    msg_col = find_matching_column(cols, ("message", "content", "msg", "description", "details", "raw", "log"))

    records: list[dict[str, Any]] = []
    for idx, row in raw_df.iterrows():
        if msg_col:
            message = str(row[msg_col]).strip()
        else:
            message = " | ".join(f"{c}={str(row[c]).strip()}" for c in cols if str(row[c]).strip())

        if not message:
            continue

        raw_ts = str(row[ts_col]).strip() if ts_col else ""
        if month_col and day_col and ts_col and ts_col.lower() == "time":
            raw_ts = f"{str(row[month_col]).strip()} {str(row[day_col]).strip()} {raw_ts}".strip()

        ts_str, hour = extract_timestamp_and_hour(
            raw_ts if raw_ts else message, allow_raw_fallback=bool(raw_ts)
        )

        raw_user = str(row[user_col]).strip() if user_col else ""
        username = raw_user if raw_user and raw_user.upper() != "N/A" else extract_username(message)

        raw_ip = str(row[ip_col]).strip() if ip_col else ""
        ip_addr = extract_ip_address(raw_ip) if raw_ip else "N/A"
        if ip_addr == "N/A":
            ip_addr = extract_ip_address(message)

        raw_event = str(row[event_col]).strip() if event_col else ""
        event_type = classify_event(message, raw_event)

        records.append(
            {
                "record_id": int(idx) + 1,
                "timestamp": ts_str,
                "hour_of_day": hour,
                "username": username or "N/A",
                "ip_address": ip_addr,
                "event_type": event_type,
                "raw_message": message,
            }
        )

    if not records:
        raise ValueError(f"No valid log records could be extracted from '{file_path.name}'.")

    return pd.DataFrame(records)


def load_and_parse_logs(file_path: Path) -> pd.DataFrame:
    """Dispatch log parsing based on file extension."""
    if file_path.suffix.lower() == ".csv":
        return parse_csv_logs(file_path)
    return parse_text_logs(file_path)


# ---------------------------------------------------------------------------
# Statistical Summary & Machine Learning (Isolation Forest)
# ---------------------------------------------------------------------------

def build_ml_features(df: pd.DataFrame) -> pd.DataFrame:
    """
    Engineer 6 numerical features for Isolation Forest:
    - hour_of_day: Hour extracted from timestamp (0-23, or -1 if missing)
    - is_failed_or_invalid: 1 for failed/invalid/break-in/error events, else 0
    - ip_frequency: Number of times the source IP appears in the dataset
    - user_frequency: Number of times the username appears in the dataset
    - ip_failed_count: Total failed/invalid events associated with that IP
    - message_length: Character length of the raw log message
    """
    enriched = df.copy()
    enriched["is_failed_or_invalid"] = enriched["event_type"].isin(FAILED_EVENT_TYPES).astype(int)

    ip_counts = enriched.loc[enriched["ip_address"] != "N/A", "ip_address"].value_counts()
    user_counts = enriched.loc[enriched["username"] != "N/A", "username"].value_counts()
    ip_failed_counts = (
        enriched.loc[enriched["ip_address"] != "N/A"]
        .groupby("ip_address")["is_failed_or_invalid"]
        .sum()
    )

    enriched["ip_frequency"] = enriched["ip_address"].map(ip_counts).fillna(0).astype(int)
    enriched["user_frequency"] = enriched["username"].map(user_counts).fillna(0).astype(int)
    enriched["ip_failed_count"] = enriched["ip_address"].map(ip_failed_counts).fillna(0).astype(int)
    enriched["message_length"] = enriched["raw_message"].str.len().fillna(0).astype(int)

    return enriched


def run_isolation_forest(
    df: pd.DataFrame, contamination: float
) -> tuple[pd.DataFrame, list[str], str | None]:
    """
    Run Scikit-learn's IsolationForest on numerical features and label Normal/Anomaly.
    Returns (annotated_df, feature_columns, optional_warning_message).
    """
    feature_cols = [
        "hour_of_day",
        "is_failed_or_invalid",
        "ip_frequency",
        "user_frequency",
        "ip_failed_count",
        "message_length",
    ]
    result = build_ml_features(df)

    if len(result) < 2:
        result["anomaly_score"] = 0.0
        result["ml_label"] = "Normal"
        warning = (
            "Dataset contains fewer than 2 records; Isolation Forest cannot compute "
            "a statistical baseline on a single entry."
        )
        return result, feature_cols, warning

    warning = None
    if len(result) < 10:
        warning = (
            f"Small dataset ({len(result)} records): statistical anomaly detection "
            "results are less reliable on very small sample sizes."
        )

    features = result[feature_cols]
    model = IsolationForest(
        n_estimators=100,
        contamination=contamination,
        random_state=42,
    )
    predictions = model.fit_predict(features)
    scores = model.decision_function(features)

    result["anomaly_score"] = scores.round(4)
    result["ml_label"] = ["Anomaly" if pred == -1 else "Normal" for pred in predictions]
    return result, feature_cols, warning


def generate_summary_stats(df: pd.DataFrame) -> dict[str, Any]:
    """Compute basic forensic statistical summaries from parsed log records."""
    valid_timestamps = df.loc[df["timestamp"] != "N/A", "timestamp"]
    valid_users = df.loc[df["username"] != "N/A", "username"]
    valid_ips = df.loc[df["ip_address"] != "N/A", "ip_address"]

    return {
        "total_records": len(df),
        "timestamps_found": len(valid_timestamps),
        "first_timestamp": valid_timestamps.iloc[0] if not valid_timestamps.empty else "N/A",
        "last_timestamp": valid_timestamps.iloc[-1] if not valid_timestamps.empty else "N/A",
        "unique_users": int(valid_users.nunique()),
        "top_users": valid_users.value_counts().head(5).to_dict(),
        "unique_ips": int(valid_ips.nunique()),
        "top_ips": valid_ips.value_counts().head(5).to_dict(),
        "event_counts": df["event_type"].value_counts().to_dict(),
        "failed_events": int(df["is_failed_or_invalid"].sum()),
        "normal_count": int((df["ml_label"] == "Normal").sum()),
        "anomaly_count": int((df["ml_label"] == "Anomaly").sum()),
    }


# ---------------------------------------------------------------------------
# Google Gemini AI Forensic Interpretation (google-genai SDK)
# ---------------------------------------------------------------------------

def build_gemini_prompt(
    integrity: dict[str, Any],
    dataset_category: str,
    stats: dict[str, Any],
    anomalies_df: pd.DataFrame,
) -> str:
    """Create a compact, bullet-oriented prompt for fast, beginner-friendly replies."""
    anomaly_lines = []
    for _, row in anomalies_df.head(8).iterrows():
        anomaly_lines.append(
            f"- #{row['record_id']} | Score={row['anomaly_score']:.4f} | "
            f"{row['timestamp']} | User={row['username']} | "
            f"IP={row['ip_address']} | {row['event_type']} | "
            f"{row['raw_message'][:80]}"
        )

    anomalies_block = "\n".join(anomaly_lines) if anomaly_lines else "None flagged."
    top_users_compact = dict(list(stats["top_users"].items())[:5])
    top_ips_compact = dict(list(stats["top_ips"].items())[:5])

    return (
        f"Dataset: {integrity['file_name']} ({dataset_category}, {integrity['file_size_human']})\n"
        f"Records: {stats['total_records']} | Window: {stats['first_timestamp']} to {stats['last_timestamp']}\n"
        f"Users ({stats['unique_users']}): {top_users_compact}\n"
        f"IPs ({stats['unique_ips']}): {top_ips_compact}\n"
        f"Events: {stats['event_counts']} | Failed/Invalid: {stats['failed_events']}\n"
        f"Isolation Forest: Normal={stats['normal_count']}, Anomaly={stats['anomaly_count']}\n"
        f"Top Outliers:\n{anomalies_block}\n\n"
        "Explain in simple, beginner-friendly plain text (140-220 words total, NO markdown ** or tables).\n"
        "Use ONLY these 4 numbered headings with 2-3 short '-' bullet points under each:\n"
        "1. EXECUTIVE SUMMARY\n"
        "2. ANOMALY & THREAT PATTERN INTERPRETATION\n"
        "3. RECOMMENDED NEXT FORENSIC STEPS\n"
        "4. EVIDENCE & LIMITATIONS NOTE"
    )


def extract_gemini_response(response: Any) -> tuple[str, str]:
    """
    Safely extract non-thought answer text and finish_reason from GenerateContentResponse.
    Returns (extracted_text, finish_reason_str).
    """
    candidates = getattr(response, "candidates", None) or []
    if not candidates:
        feedback = getattr(response, "prompt_feedback", None)
        block_reason = getattr(feedback, "block_reason", None)
        return "", f"NO_CANDIDATES ({block_reason or 'unknown'})"

    candidate = candidates[0]
    raw_finish = getattr(candidate, "finish_reason", None)
    finish_reason = (
        str(raw_finish).split(".")[-1].upper() if raw_finish is not None else "UNKNOWN"
    )

    parts_text: list[str] = []
    content = getattr(candidate, "content", None)
    parts = getattr(content, "parts", None) or []
    for part in parts:
        if getattr(part, "thought", False):
            continue
        text_chunk = getattr(part, "text", None)
        if text_chunk:
            parts_text.append(text_chunk)

    combined = "".join(parts_text).strip()
    if not combined:
        fallback_text = getattr(response, "text", None)
        combined = (fallback_text or "").strip()

    return combined, finish_reason


def _build_generate_config(
    system_instruction: str, max_output_tokens: int
) -> Any:
    """Build GenerateContentConfig with low thinking latency when supported by the SDK."""
    config_kwargs: dict[str, Any] = {
        "system_instruction": system_instruction,
        "max_output_tokens": max_output_tokens,
    }
    if hasattr(genai_types, "ThinkingConfig"):
        try:
            config_kwargs["thinking_config"] = genai_types.ThinkingConfig(
                thinking_level="low"
            )
        except Exception:
            pass
    return genai_types.GenerateContentConfig(**config_kwargs)


def run_gemini_analysis(
    api_key: str | None,
    model_name: str,
    integrity: dict[str, Any],
    dataset_category: str,
    stats: dict[str, Any],
    anomalies_df: pd.DataFrame,
    skip_reason: str | None = None,
) -> tuple[str, str]:
    """
    Send summarized forensic findings to Google Gemini via the official google-genai SDK.
    Uses fast, available free-tier models (default: gemini-4-hydrogen) with a bounded HTTP
    timeout and immediate failover across working models if one is busy or times out.
    Never retries invalid API keys or fabricates missing findings.
    Returns (status_label, analysis_text).
    """
    if not api_key:
        reason = skip_reason or "No Gemini API key is configured."
        return (
            "SKIPPED (Local ML Only)",
            f"Gemini AI analysis was not run ({reason})\n"
            "Local SHA-256 verification and Isolation Forest analysis completed normally.\n"
            "Configure a key in Step 1 (AI Configuration) of the wizard or set GEMINI_API_KEY.",
        )

    if not GENAI_AVAILABLE:
        return (
            "UNAVAILABLE (google-genai package not installed)",
            "The 'google-genai' package is not installed. Run:\n"
            "  pip install -r requirements.txt",
        )

    prompt = build_gemini_prompt(integrity, dataset_category, stats, anomalies_df)
    system_instruction = (
        "You are a beginner-friendly digital forensics tutor and analyst. "
        "Keep explanations clear, structured with short '-' bullet points under each numbered heading, "
        "and avoid dense paragraphs or markdown ** formatting. "
        "Always emphasize that statistical anomalies are investigative leads and NOT proof of compromise."
    )

    requested_model = (model_name or "").strip() or DEFAULT_GEMINI_MODEL
    candidate_models = [requested_model] + [
        m for m in WORKING_GEMINI_MODELS if m != requested_model
    ]
    transient_codes = {429, 500, 503, 504}
    last_error: Exception | None = None

    try:
        with genai.Client(
            api_key=api_key,
            http_options=genai_types.HttpOptions(timeout=GEMINI_REQUEST_TIMEOUT_MS),
        ) as client:
            for idx, active_model in enumerate(candidate_models):
                try:
                    response = client.models.generate_content(
                        model=active_model,
                        contents=prompt,
                        config=_build_generate_config(
                            system_instruction, DEFAULT_OUTPUT_TOKENS
                        ),
                    )
                    ai_text, finish_reason = extract_gemini_response(response)

                    if finish_reason == "MAX_TOKENS":
                        print_status(
                            "warn",
                            f"{active_model} reached MAX_TOKENS ({DEFAULT_OUTPUT_TOKENS}); "
                            f"retrying with {RETRY_OUTPUT_TOKENS} tokens...",
                        )
                        response = client.models.generate_content(
                            model=active_model,
                            contents=prompt,
                            config=_build_generate_config(
                                system_instruction, RETRY_OUTPUT_TOKENS
                            ),
                        )
                        ai_text, finish_reason = extract_gemini_response(response)

                    if not ai_text:
                        return (
                            f"EMPTY / BLOCKED ({active_model}, {finish_reason})",
                            f"Gemini API returned no usable text (finish_reason={finish_reason}).\n"
                            "No AI findings were fabricated. All local SHA-256 and Isolation Forest sections remain intact.",
                        )

                    if finish_reason not in ("STOP", "FINISH_REASON_UNSPECIFIED", "UNKNOWN"):
                        warning_note = (
                            f"\n\n[INCOMPLETE RESPONSE NOTICE: Gemini generation ended early with "
                            f"finish_reason={finish_reason}. Missing sections were NOT fabricated.]"
                        )
                        return (
                            f"INCOMPLETE ({active_model}, {finish_reason})",
                            ai_text + warning_note,
                        )

                    return (f"COMPLETED ({active_model})", ai_text)

                except genai_errors.APIError as exc:
                    last_error = exc
                    # Do not retry auth or bad-request errors
                    if exc.code in (400, 401, 403):
                        raise
                    if exc.code in transient_codes and idx + 1 < len(candidate_models):
                        next_model = candidate_models[idx + 1]
                        print_status(
                            "warn",
                            f"{active_model} busy/unavailable (HTTP {exc.code}); "
                            f"switching to {next_model}...",
                        )
                        continue
                    raise
                except Exception as exc:
                    last_error = exc
                    if idx + 1 < len(candidate_models):
                        next_model = candidate_models[idx + 1]
                        print_status(
                            "warn",
                            f"{active_model} timed out or failed ({type(exc).__name__}); "
                            f"switching to {next_model}...",
                        )
                        continue
                    raise

        if last_error is not None:
            raise last_error
        return (
            "UNAVAILABLE",
            "No Gemini model returned a response. Local SHA-256 and Isolation Forest outputs remain intact.",
        )

    except genai_errors.APIError as exc:
        hint = ""
        if exc.code in (400, 401, 403):
            hint = (
                "\nTip: Update the saved key in Step 1 (AI Configuration) -> [2] "
                "using a valid Gemini API key from https://aistudio.google.com/apikey."
            )
        return (
            f"API ERROR (HTTP {exc.code})",
            f"Gemini API request failed (code {exc.code}): {exc.message}{hint}\n"
            "All local SHA-256 verification and Isolation Forest sections were still completed.",
        )
    except Exception as exc:
        return (
            "CONNECTION / RUNTIME ERROR",
            f"Could not reach Gemini API ({type(exc).__name__}: {exc}).\n"
            "All local SHA-256 verification and Isolation Forest sections were still completed.",
        )


# ---------------------------------------------------------------------------
# Case-Based Output Management & Reporting
# ---------------------------------------------------------------------------

def sanitize_case_name(raw_name: str, fallback: str = "forensic_case") -> str:
    """Sanitize a case or dataset name into a safe cross-platform folder prefix."""
    cleaned = re.sub(r"\s+", "_", (raw_name or "").strip())
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", cleaned)
    cleaned = re.sub(r"_+", "_", cleaned).strip("._-")
    if not cleaned:
        cleaned = fallback
    if cleaned.upper() in WINDOWS_RESERVED_NAMES:
        cleaned = f"case_{cleaned}"
    if len(cleaned) > 80:
        cleaned = cleaned[:80].rstrip("._-") or fallback
    return cleaned


def create_unique_case_directory(
    base_output_dir: Path,
    case_name: str,
    created_dt: datetime | None = None,
) -> tuple[Path, str, str]:
    """
    Create a unique investigation folder inside output/ without overwriting any
    existing case. Returns (case_dir, folder_name, created_iso_timestamp).
    """
    base_output_dir.mkdir(parents=True, exist_ok=True)
    now = created_dt or datetime.now()
    stamp = now.strftime("%Y%m%d_%H%M%S")
    safe_prefix = sanitize_case_name(case_name)
    base_folder_name = f"{safe_prefix}_{stamp}"

    candidate_name = base_folder_name
    case_dir = base_output_dir / candidate_name
    suffix = 2
    while case_dir.exists():
        candidate_name = f"{base_folder_name}_{suffix}"
        case_dir = base_output_dir / candidate_name
        suffix += 1

    (case_dir / "evidence").mkdir(parents=True, exist_ok=False)
    (case_dir / "analysis").mkdir(parents=True, exist_ok=False)
    (case_dir / "reports").mkdir(parents=True, exist_ok=False)
    return case_dir, candidate_name, now.isoformat(timespec="seconds")


def build_evidence_hash_text(
    case_name: str,
    case_dir: Path,
    integrity: dict[str, Any],
    dataset_category: str,
    post_sha256: str | None = None,
) -> str:
    """Format evidence integrity details for evidence/evidence_hash.txt."""
    verified_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines = [
        "=" * 72,
        f"{APP_NAME} v{TOOL_VERSION} — EVIDENCE INTEGRITY RECORD",
        "=" * 72,
        f"Case Name            : {case_name}",
        f"Case Directory       : {case_dir.resolve()}",
        f"Verified At          : {verified_at}",
        f"Data Classification  : {dataset_category}",
        f"Original File Name   : {integrity['file_name']}",
        f"Original File Path   : {integrity['file_path']}",
        f"File Size            : {integrity['file_size_human']} ({integrity['file_size_bytes']} bytes)",
        f"Pre-Analysis SHA-256 : {integrity['sha256']}",
    ]
    if post_sha256 is not None:
        matched = integrity["sha256"] == post_sha256
        lines.extend(
            [
                f"Post-Analysis SHA-256: {post_sha256}",
                f"Integrity Status     : {'VERIFIED (Hashes match — evidence untouched)' if matched else 'WARNING (Hash mismatch!)'}",
            ]
        )
    else:
        lines.append("Post-Analysis SHA-256: Pending (recorded prior to analysis)")

    lines.extend(
        [
            "-" * 72,
            "Forensic Note: Original evidence was opened strictly read-only and was NOT",
            "copied into the case folder to preserve disk space and avoid evidence duplication.",
            "=" * 72,
        ]
    )
    return "\n".join(lines) + "\n"


def extract_gemini_model_used(
    ai_status: str, requested_model: str, skip_ai: bool
) -> str | None:
    """Extract the active Gemini model ID from ai_status without exposing any secrets."""
    if skip_ai or ai_status.startswith("SKIPPED"):
        return None
    if "(" in ai_status and ")" in ai_status:
        inner = ai_status.split("(", 1)[1].split(")", 1)[0]
        candidate = inner.split(",", 1)[0].strip()
        if candidate and candidate.startswith("gemini-"):
            return candidate
    if ai_status.startswith(("UNAVAILABLE", "CONNECTION", "API ERROR")):
        return requested_model or DEFAULT_GEMINI_MODEL
    return requested_model or DEFAULT_GEMINI_MODEL


def build_case_summary_payload(
    case_name: str,
    case_folder_name: str,
    case_created_at: str,
    integrity: dict[str, Any],
    post_sha256: str,
    dataset_category: str,
    stats: dict[str, Any],
    analysis_mode_label: str,
    contamination: float,
    gemini_model: str | None,
    ai_status: str,
) -> dict[str, Any]:
    """Build JSON-safe case metadata summary (strictly free of API keys or secrets)."""
    return {
        "tool": f"{APP_NAME} v{TOOL_VERSION}",
        "case_name": case_name,
        "case_folder": case_folder_name,
        "case_created_at": case_created_at,
        "evidence_filename": integrity["file_name"],
        "evidence_path": integrity["file_path"],
        "evidence_size_bytes": integrity["file_size_bytes"],
        "evidence_size_human": integrity["file_size_human"],
        "sha256_hash": integrity["sha256"],
        "sha256_post_analysis": post_sha256,
        "integrity_verified": integrity["sha256"] == post_sha256,
        "dataset_classification": dataset_category,
        "total_parsed_records": stats["total_records"],
        "analysis_mode": analysis_mode_label,
        "isolation_forest_contamination": contamination,
        "normal_record_count": stats["normal_count"],
        "anomaly_record_count": stats["anomaly_count"],
        "gemini_model": gemini_model,
        "gemini_ai_status": ai_status,
        "generated_reports": {
            "evidence_hash": "evidence/evidence_hash.txt",
            "anomaly_csv": "analysis/anomaly_results.csv",
            "forensic_report": "reports/forensic_report.txt",
            "case_summary": "case_summary.json",
        },
    }


def write_case_summary_json(payload: dict[str, Any], summary_path: Path) -> None:
    """Write case_summary.json cleanly in UTF-8."""
    summary_path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def _format_case_timestamp(raw_iso: str | None, fallback_path: Path) -> str:
    """Format an ISO timestamp or folder modification time cleanly for display."""
    if raw_iso:
        try:
            return datetime.fromisoformat(raw_iso).strftime("%Y-%m-%d %H:%M:%S")
        except ValueError:
            pass
    try:
        return datetime.fromtimestamp(fallback_path.stat().st_mtime).strftime("%Y-%m-%d %H:%M:%S")
    except OSError:
        return "Unknown"


def discover_previous_cases(output_dir: Path) -> list[dict[str, Any]]:
    """Scan output/ for case folders and collect report availability metadata."""
    if not output_dir.exists() or not output_dir.is_dir():
        return []

    cases: list[dict[str, Any]] = []
    for entry in output_dir.iterdir():
        if not entry.is_dir():
            continue

        summary_path = entry / "case_summary.json"
        hash_path = entry / "evidence" / "evidence_hash.txt"
        csv_path = entry / "analysis" / "anomaly_results.csv"
        report_path = entry / "reports" / "forensic_report.txt"

        if not any(p.exists() for p in (summary_path, hash_path, csv_path, report_path)):
            continue

        summary: dict[str, Any] = {}
        if summary_path.exists() and summary_path.is_file():
            try:
                loaded = json.loads(summary_path.read_text(encoding="utf-8", errors="replace"))
                if isinstance(loaded, dict):
                    summary = loaded
            except (json.JSONDecodeError, OSError):
                summary = {}

        availability = []
        if report_path.is_file():
            availability.append("TXT")
        if csv_path.is_file():
            availability.append("CSV")
        if summary_path.is_file():
            availability.append("JSON")
        if hash_path.is_file():
            availability.append("HASH")

        created_display = _format_case_timestamp(summary.get("case_created_at"), entry)
        try:
            sort_mtime = entry.stat().st_mtime
        except OSError:
            sort_mtime = 0.0

        cases.append(
            {
                "case_dir": entry,
                "folder_name": entry.name,
                "case_name": str(summary.get("case_name") or entry.name),
                "created_at": created_display,
                "evidence_filename": str(summary.get("evidence_filename") or "Unknown"),
                "analysis_mode": str(summary.get("analysis_mode") or "Partial / Interrupted"),
                "availability": ", ".join(availability) if availability else "None",
                "summary": summary,
                "summary_path": summary_path,
                "hash_path": hash_path,
                "csv_path": csv_path,
                "report_path": report_path,
                "sort_key": (str(summary.get("case_created_at") or ""), sort_mtime),
            }
        )

    cases.sort(key=lambda item: item["sort_key"], reverse=True)
    return cases


def _display_text_artifact(path: Path, title: str) -> None:
    """Print a text artifact file cleanly inside a framed terminal view."""
    if not path.exists() or not path.is_file():
        print_status("warn", f"Artifact not found: {path}")
        return
    print_section(title, subtitle=f"Source: {path}")
    try:
        content = path.read_text(encoding="utf-8", errors="replace").splitlines()
        box = get_box_chars()
        width = dashboard_width()
        print(f"{UI.BLUE}{box['h'] * width}{UI.RESET}")
        for line in content:
            print(f"  {line}")
        print(f"{UI.BLUE}{box['h'] * width}{UI.RESET}")
    except OSError as exc:
        print_status("err", f"Could not read {path.name}: {exc}")


def _preview_csv_anomalies(csv_path: Path) -> None:
    """Display top flagged anomalies (or top rows) from anomaly_results.csv in a table."""
    if not csv_path.exists() or not csv_path.is_file():
        print_status("warn", f"CSV findings not found: {csv_path}")
        return
    try:
        df = pd.read_csv(csv_path)
    except Exception as exc:
        print_status("err", f"Could not read CSV file: {exc}")
        return

    print_section(f"CSV ANOMALY PREVIEW — {csv_path.parent.parent.name}")
    anomalies = df[df["ml_label"] == "Anomaly"] if "ml_label" in df.columns else df.head(0)
    print_status("info", f"Total Rows: {len(df)} | Flagged Anomalies: {len(anomalies)}")
    preview_df = anomalies.sort_values(by="anomaly_score", ascending=True).head(15) if not anomalies.empty else df.head(10)

    table_rows: list[list[str]] = []
    for _, row in preview_df.iterrows():
        lbl = str(row.get("ml_label", "-"))
        lbl_styled = f"{UI.YELLOW}{lbl}{UI.RESET}" if lbl == "Anomaly" else f"{UI.GREEN}{lbl}{UI.RESET}"
        score_val = float(row.get("anomaly_score", 0.0))
        score_styled = f"{UI.YELLOW}{score_val:>7.4f}{UI.RESET}" if score_val < 0 else f"{score_val:>7.4f}"
        table_rows.append(
            [
                f"#{row.get('record_id', '-')}",
                lbl_styled,
                score_styled,
                str(row.get("ip_address", "-")),
                str(row.get("username", "-")),
                str(row.get("event_type", "-")),
            ]
        )

    print_table(
        "ANOMALY RESULTS PREVIEW",
        ["ID", "Label", "Score", "IP Address", "Username", "Event Type"],
        table_rows,
        alignments=["right", "left", "right", "left", "left", "left"],
        border_color=UI.BLUE,
    )


def _inspect_case_menu(case_info: dict[str, Any]) -> None:
    """Interactive viewer for a selected historical investigation case."""
    summary = case_info["summary"]
    while True:
        print_section(f"CASE DETAILS — {case_info['case_name']}")
        items: list[tuple[str, str]] = [
            ("Folder Name", case_info["folder_name"]),
            ("Created At", case_info["created_at"]),
            ("Evidence File", case_info["evidence_filename"]),
            ("Analysis Mode", case_info["analysis_mode"]),
            ("Available Files", f"{UI.GREEN}{case_info['availability']}{UI.RESET}"),
        ]
        if summary:
            items.extend(
                [
                    (
                        "Records / Anom.",
                        f"{summary.get('total_parsed_records', '-')} total | "
                        f"{UI.GREEN}Normal={summary.get('normal_record_count', '-')}{UI.RESET} | "
                        f"{UI.YELLOW}Anomaly={summary.get('anomaly_record_count', '-')}{UI.RESET}",
                    ),
                    ("SHA-256 Hash", f"{UI.GREEN}{summary.get('sha256_hash', 'Unknown')}{UI.RESET}"),
                    (
                        "Gemini AI",
                        f"{UI.PURPLE}{summary.get('gemini_ai_status', 'Unknown')}{UI.RESET} "
                        f"{UI.GREY}(model: {summary.get('gemini_model') or 'None'}){UI.RESET}",
                    ),
                ]
            )
        print_kv_panel("CASE METADATA", items, border_color=UI.BLUE, label_width=18)

        menu_lines = [
            f"  {UI.CYAN}{UI.BOLD}[1]{UI.RESET} View Forensic Report {UI.GREY}(reports/forensic_report.txt){UI.RESET}",
            f"  {UI.CYAN}{UI.BOLD}[2]{UI.RESET} View Case Summary & Evidence Hash {UI.GREY}(JSON + SHA-256){UI.RESET}",
            f"  {UI.CYAN}{UI.BOLD}[3]{UI.RESET} Preview Anomaly Results {UI.GREY}(analysis/anomaly_results.csv){UI.RESET}",
            f"  {UI.GREEN}{UI.BOLD}[4]{UI.RESET} Open Case Folder in File Manager",
            f"  {UI.YELLOW}{UI.BOLD}[B]{UI.RESET} Back to Previous Cases List",
        ]
        print_panel("CASE ACTIONS", menu_lines, border_color=UI.BLUE)

        choice = input(f"\n{UI.GREEN}{UI.BOLD}k-forensic [case] > {UI.RESET}").strip().lower()
        if choice == "1":
            _display_text_artifact(case_info["report_path"], f"FORENSIC REPORT — {case_info['case_name']}")
        elif choice == "2":
            _display_text_artifact(case_info["summary_path"], f"CASE SUMMARY JSON — {case_info['case_name']}")
            _display_text_artifact(case_info["hash_path"], f"EVIDENCE HASH — {case_info['case_name']}")
        elif choice == "3":
            _preview_csv_anomalies(case_info["csv_path"])
        elif choice == "4":
            open_output_folder(case_info["case_dir"])
        elif choice in ("b", "0", ""):
            return
        else:
            print_status("warn", f"Invalid choice '{choice}'. Enter 1, 2, 3, 4, or B.")


def browse_previous_cases(output_dir: Path = DEFAULT_OUTPUT_DIR) -> None:
    """Scan output/ for case folders, list metadata, and let the user inspect reports."""
    while True:
        print_section("PREVIOUS INVESTIGATION CASES & REPORTS", subtitle=f"Output Root: {output_dir.resolve()}")
        cases = discover_previous_cases(output_dir)
        if not cases:
            print_status("warn", f"No case folders found in {output_dir.resolve()}.")
            print_status("info", "Run a forensic analysis first to create an organized case folder.")
            return

        rows: list[list[str]] = []
        for idx, item in enumerate(cases, start=1):
            mode_short = item["analysis_mode"]
            mode_styled = (
                f"{UI.PURPLE}{mode_short}{UI.RESET}"
                if "AI" in mode_short
                else f"{UI.CYAN}{mode_short}{UI.RESET}"
            )
            rows.append(
                [
                    f"{UI.GREEN}{idx}{UI.RESET}",
                    f"{UI.WHITE}{item['case_name']}{UI.RESET}",
                    item["created_at"],
                    item["evidence_filename"],
                    mode_styled,
                    f"{UI.GREEN}{item['availability']}{UI.RESET}",
                ]
            )

        print_table(
            f"SAVED CASE ARCHIVE ({len(cases)} CASES)",
            ["#", "Case Name", "Created", "Evidence", "Mode", "Artifacts"],
            rows,
            alignments=["right", "left", "left", "left", "left", "left"],
            border_color=UI.BLUE,
        )

        print(f"  {UI.YELLOW}{UI.BOLD}[B]{UI.RESET} Back / Return")
        raw = input(
            f"\n{UI.GREEN}{UI.BOLD}Select case number (1-{len(cases)}) or B to return: {UI.RESET}"
        ).strip()
        if raw.lower() in ("b", "0", ""):
            return
        if not raw.isdigit() or not (1 <= int(raw) <= len(cases)):
            print_status("warn", f"Invalid selection '{raw}'. Enter 1-{len(cases)} or B.")
            continue
        _inspect_case_menu(cases[int(raw) - 1])


def export_csv_results(
    df: pd.DataFrame, dataset_category: str, output_path: Path
) -> None:
    """Export parsed fields, ML features, anomaly scores, and labels to CSV."""
    export_df = df.copy()
    export_df.insert(1, "dataset_category", dataset_category)

    ordered_columns = [
        "record_id",
        "dataset_category",
        "timestamp",
        "username",
        "ip_address",
        "event_type",
        "hour_of_day",
        "is_failed_or_invalid",
        "ip_frequency",
        "user_frequency",
        "ip_failed_count",
        "message_length",
        "anomaly_score",
        "ml_label",
        "raw_message",
    ]
    export_df[ordered_columns].to_csv(output_path, index=False, encoding="utf-8")


def format_report_text(
    case_name: str,
    case_dir: Path,
    integrity: dict[str, Any],
    post_sha256: str,
    dataset_category: str,
    stats: dict[str, Any],
    feature_cols: list[str],
    contamination: float,
    ml_warning: str | None,
    anomalies_df: pd.DataFrame,
    ai_status: str,
    ai_analysis: str,
    evidence_hash_path: Path,
    csv_output_path: Path,
    report_output_path: Path,
    case_summary_path: Path,
) -> str:
    """Build the human-readable forensic analysis report text (never includes API keys)."""
    analysis_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    integrity_preserved = integrity["sha256"] == post_sha256

    lines = [
        "=" * 78,
        f"{APP_NAME} — {APP_SUBTITLE} (v{TOOL_VERSION})",
        f"Developed by: {APP_AUTHOR} | {APP_PROGRAM} | {APP_INSTITUTION}",
        f"DIGITAL FORENSICS {APP_PRACTICAL.upper()} - CASE ANALYSIS REPORT",
        "=" * 78,
        f"Case Name          : {case_name}",
        f"Case Directory     : {case_dir.resolve()}",
        f"Analysis Date/Time : {analysis_time}",
        f"Data Classification: {dataset_category}",
        "",
        "-" * 78,
        "1. EVIDENCE FILE INTEGRITY (READ-ONLY VERIFICATION)",
        "-" * 78,
        f"File Name          : {integrity['file_name']}",
        f"Resolved Path      : {integrity['file_path']}",
        f"File Size          : {integrity['file_size_human']} ({integrity['file_size_bytes']} bytes)",
        f"Pre-Analysis SHA256: {integrity['sha256']}",
        f"Post-Analysis SHA256: {post_sha256}",
        f"Evidence Unmodified: {'YES (Hashes match)' if integrity_preserved else 'WARNING (Hash mismatch)'}",
        "",
        "-" * 78,
        "2. LOG PARSING & STATISTICAL SUMMARY",
        "-" * 78,
        f"Total Records Parsed : {stats['total_records']}",
        f"Records w/ Timestamp : {stats['timestamps_found']}",
        f"Observed Time Window : {stats['first_timestamp']}  -->  {stats['last_timestamp']}",
        f"Unique Usernames     : {stats['unique_users']}",
        f"Unique IP Addresses  : {stats['unique_ips']}",
        f"Failed/Invalid Events: {stats['failed_events']}",
        "",
        "Event Type Breakdown:",
    ]

    for event_name, count in stats["event_counts"].items():
        pct = (count / stats["total_records"]) * 100
        lines.append(f"  - {event_name:<22}: {count} ({pct:.1f}%)")

    lines.append("")
    lines.append("Top Observed Usernames:")
    if stats["top_users"]:
        for user, count in stats["top_users"].items():
            lines.append(f"  - {user:<22}: {count}")
    else:
        lines.append("  - None extracted")

    lines.append("")
    lines.append("Top Observed Source IPs:")
    if stats["top_ips"]:
        for ip_addr, count in stats["top_ips"].items():
            lines.append(f"  - {ip_addr:<22}: {count}")
    else:
        lines.append("  - None extracted")

    anomaly_pct = (stats["anomaly_count"] / stats["total_records"]) * 100
    lines.extend(
        [
            "",
            "-" * 78,
            "3. MACHINE LEARNING ANALYSIS (SCIKIT-LEARN ISOLATION FOREST)",
            "-" * 78,
            "Algorithm          : IsolationForest (random_state=42, n_estimators=100)",
            f"Contamination      : {contamination}",
            f"Features Used      : {', '.join(feature_cols)}",
            f"Normal Records     : {stats['normal_count']}",
            f"Anomaly Records    : {stats['anomaly_count']} ({anomaly_pct:.1f}%)",
        ]
    )

    if ml_warning:
        lines.append(f"ML Warning         : {ml_warning}")

    lines.extend(
        [
            "",
            AI_ML_SCOPE_NOTE,
            "",
            FORENSIC_DISCLAIMER,
            "",
            "-" * 78,
            "4. TOP FLAGGED STATISTICAL ANOMALIES (SORTED BY ANOMALY SCORE)",
            "-" * 78,
        ]
    )

    if anomalies_df.empty:
        lines.append("No statistical anomalies were flagged under the current parameters.")
    else:
        for _, row in anomalies_df.head(15).iterrows():
            lines.append(
                f"[Record #{row['record_id']}] Score={row['anomaly_score']:.4f} | "
                f"Time={row['timestamp']} | User={row['username']} | "
                f"IP={row['ip_address']} | Event={row['event_type']}"
            )
            lines.append(f"   Message: {row['raw_message'][:160]}")

    lines.extend(
        [
            "",
            "-" * 78,
            "5. GOOGLE GEMINI AI FORENSIC INTERPRETATION",
            "-" * 78,
            f"AI Status          : {ai_status}",
            "",
            ai_analysis,
            "",
            "-" * 78,
            "6. GENERATED CASE ARTIFACTS",
            "-" * 78,
            f"Case Directory   : {case_dir.resolve()}",
            f"Evidence Hash    : {evidence_hash_path.resolve()}",
            f"CSV Results File : {csv_output_path.resolve()}",
            f"TXT Report File  : {report_output_path.resolve()}",
            f"Case Summary JSON: {case_summary_path.resolve()}",
            "=" * 78,
        ]
    )

    return "\n".join(lines) + "\n"


def _format_ai_analysis_for_terminal(ai_text: str, wrap_width: int) -> list[str]:
    """Format AI text with clean purple headings, wrapped bullets, and readable spacing."""
    box = get_box_chars()
    safe_width = max(40, wrap_width)
    formatted: list[str] = []

    for raw_line in ai_text.splitlines():
        cleaned = raw_line.strip()
        if not cleaned:
            continue
        cleaned = cleaned.replace("**", "").replace("__", "").replace("`", "")

        if re.match(r"^[1-4]\.\s+\S+", cleaned):
            if formatted:
                formatted.append("")
            formatted.append(f"{UI.PURPLE}{UI.BOLD}{cleaned}{UI.RESET}")
            continue

        if cleaned.startswith(("- ", "* ", "• ")):
            bullet_body = cleaned[2:].strip()
            wrapped = textwrap.fill(
                bullet_body,
                width=safe_width,
                initial_indent=f"  {box['bullet']} ",
                subsequent_indent="    ",
            )
            formatted.extend(wrapped.splitlines())
            continue

        wrapped = textwrap.fill(
            cleaned,
            width=safe_width,
            initial_indent="",
            subsequent_indent="",
        )
        formatted.extend(wrapped.splitlines())

    return formatted


def print_terminal_summary(
    case_name: str,
    case_dir: Path,
    integrity: dict[str, Any],
    post_sha256: str,
    dataset_category: str,
    stats: dict[str, Any],
    contamination: float,
    ml_warning: str | None,
    anomalies_df: pd.DataFrame,
    ai_status: str,
    ai_analysis: str,
    evidence_hash_path: Path,
    csv_output_path: Path,
    report_output_path: Path,
    case_summary_path: Path,
) -> None:
    """Display a polished, multi-panel forensic analysis dashboard in the terminal."""
    box = get_box_chars()
    total_w = dashboard_width()
    print_section(
        f"FORENSIC ANALYSIS DASHBOARD — {case_name}",
        subtitle=f"Classification: {dataset_category}",
    )

    # [1] Evidence File Integrity
    preserved_ok = integrity["sha256"] == post_sha256
    preserved_badge = (
        f"{UI.GREEN}{UI.BOLD}VERIFIED UNMODIFIED (Hashes Match){UI.RESET}"
        if preserved_ok
        else f"{UI.RED}{UI.BOLD}WARNING: HASH MISMATCH!{UI.RESET}"
    )
    print_kv_panel(
        "[1] EVIDENCE FILE INTEGRITY (SHA-256 READ-ONLY)",
        [
            ("File Name", f"{UI.WHITE}{integrity['file_name']}{UI.RESET}"),
            ("File Size", f"{integrity['file_size_human']} ({integrity['file_size_bytes']} bytes)"),
            ("Pre-Run SHA-256", f"{UI.GREEN}{integrity['sha256']}{UI.RESET}"),
            ("Post-Run SHA-256", f"{UI.GREEN if preserved_ok else UI.RED}{post_sha256}{UI.RESET}"),
            ("Integrity Status", preserved_badge),
        ],
        border_color=UI.GREEN if preserved_ok else UI.RED,
        title_color=UI.CYAN,
        label_width=19,
    )
    print()

    # [2] Log Analysis & Extracted Strings Summary
    print_kv_panel(
        "[2] LOG PARSING & EXTRACTED ENTITIES SUMMARY",
        [
            ("Records Parsed", f"{UI.WHITE}{stats['total_records']}{UI.RESET} (Timestamps: {stats['timestamps_found']})"),
            ("Time Window", f"{stats['first_timestamp']}  {box['arrow']}  {stats['last_timestamp']}"),
            ("Unique Entities", f"Usernames: {UI.CYAN}{stats['unique_users']}{UI.RESET}  |  Source IPs: {UI.CYAN}{stats['unique_ips']}{UI.RESET}"),
            ("Failed / Invalid", f"{UI.YELLOW}{stats['failed_events']}{UI.RESET}"),
        ],
        border_color=UI.BLUE,
        title_color=UI.CYAN,
        label_width=19,
    )

    total_recs = max(1, stats["total_records"])
    event_rows: list[list[str]] = []
    for event_name, count in stats["event_counts"].items():
        pct = (count / total_recs) * 100
        bar_len = 14
        filled = max(1 if count > 0 else 0, min(bar_len, int(round((pct / 100.0) * bar_len))))
        bar_color = UI.YELLOW if event_name in FAILED_EVENT_TYPES else UI.CYAN
        bar_str = f"{bar_color}{box['fill'] * filled}{UI.GREY}{box['empty'] * (bar_len - filled)}{UI.RESET}"
        evt_styled = f"{UI.YELLOW}{event_name}{UI.RESET}" if event_name in FAILED_EVENT_TYPES else event_name
        event_rows.append([evt_styled, str(count), f"{pct:.1f}%", bar_str])

    if event_rows:
        print()
        print_table(
            "EVENT CATEGORY BREAKDOWN",
            ["Event Category", "Count", "Share", "Distribution"],
            event_rows,
            alignments=["left", "right", "right", "left"],
            border_color=UI.BLUE,
        )

    top_users = list(stats.get("top_users", {}).items())[:5]
    top_ips = list(stats.get("top_ips", {}).items())[:5]
    if top_users or top_ips:
        entity_rows: list[list[str]] = []
        for idx in range(max(len(top_users), len(top_ips))):
            u_name, u_cnt = top_users[idx] if idx < len(top_users) else ("-", 0)
            i_addr, i_cnt = top_ips[idx] if idx < len(top_ips) else ("-", 0)
            entity_rows.append(
                [
                    str(idx + 1),
                    f"{UI.WHITE}{u_name}{UI.RESET}" if u_name != "-" else "-",
                    str(u_cnt) if u_name != "-" else "-",
                    f"{UI.CYAN}{i_addr}{UI.RESET}" if i_addr != "-" else "-",
                    str(i_cnt) if i_addr != "-" else "-",
                ]
            )
        print()
        print_table(
            "EXTRACTED STRINGS: TOP USERNAMES & SOURCE IPs",
            ["#", "Extracted Username", "Hits", "Extracted IPv4", "Hits"],
            entity_rows,
            alignments=["right", "left", "right", "left", "right"],
            border_color=UI.BLUE,
        )

    # [3] Machine Learning Evaluation
    print()
    ml_items = [
        ("Algorithm", "Scikit-learn IsolationForest (n_estimators=100, random_state=42)"),
        ("Contamination", f"{contamination} (flags ~{contamination * 100:.0f}% rarest patterns)"),
        ("Normal Records", f"{UI.GREEN}{stats['normal_count']}{UI.RESET} (match baseline activity)"),
        ("Anomaly Records", f"{UI.YELLOW}{stats['anomaly_count']}{UI.RESET} (statistical outliers to review)"),
    ]
    if ml_warning:
        ml_items.append(("ML Warning", f"{UI.YELLOW}{ml_warning}{UI.RESET}"))
    print_kv_panel(
        "[3] ML EVALUATION (SCIKIT-LEARN ISOLATION FOREST)",
        ml_items,
        border_color=UI.BLUE,
        title_color=UI.CYAN,
        label_width=19,
    )

    note_clean = " ".join(line.strip() for line in FORENSIC_DISCLAIMER.splitlines() if line.strip())
    note_lines = [f"{UI.YELLOW}{line}{UI.RESET}" for line in wrap_plain_lines(note_clean, total_w - 4)]
    print()
    print_panel("FORENSIC CAUTION NOTE", note_lines, border_color=UI.YELLOW, title_color=UI.YELLOW)

    # [4] Suspicious Findings — Top Flagged Anomalies
    print()
    if anomalies_df.empty:
        print_panel(
            "[4] SUSPICIOUS FINDINGS — TOP FLAGGED ANOMALIES",
            [f"{UI.GREEN}No statistical anomalies were flagged under current settings.{UI.RESET}"],
            border_color=UI.BLUE,
            title_color=UI.CYAN,
        )
    else:
        anom_rows: list[list[str]] = []
        for _, row in anomalies_df.head(10).iterrows():
            evt = str(row["event_type"])
            evt_col = UI.RED if evt in ("INVALID_USER", "BREAKIN_ATTEMPT") else (UI.YELLOW if evt in FAILED_EVENT_TYPES else UI.WHITE)
            anom_rows.append(
                [
                    f"#{row['record_id']}",
                    f"{UI.YELLOW}{row['anomaly_score']:>7.4f}{UI.RESET}",
                    f"{UI.CYAN}{row['ip_address']}{UI.RESET}",
                    str(row["username"]),
                    f"{evt_col}{evt}{UI.RESET}",
                    truncate_plain(str(row["raw_message"]), 28),
                ]
            )
        print_table(
            "[4] SUSPICIOUS FINDINGS — TOP FLAGGED ANOMALIES (LOWEST SCORE FIRST)",
            ["ID", "Score", "IP Address", "Username", "Event Type", "Excerpt"],
            anom_rows,
            alignments=["right", "right", "left", "left", "left", "left"],
            border_color=UI.YELLOW,
            title_color=UI.CYAN,
        )

    # [5] Google Gemini AI Forensic Interpretation
    print()
    if ai_status.startswith("COMPLETED"):
        badge_col = UI.GREEN
    elif ai_status.startswith("SKIPPED"):
        badge_col = UI.YELLOW
    else:
        badge_col = UI.RED
    ai_lines = [
        f"{UI.PURPLE}AI Engine Status :{UI.RESET} {badge_col}{UI.BOLD}{ai_status}{UI.RESET}",
        "---",
        *_format_ai_analysis_for_terminal(ai_analysis, total_w - 6),
    ]
    print_panel(
        "[5] GOOGLE GEMINI AI FORENSIC INTERPRETATION",
        ai_lines,
        border_color=UI.PURPLE,
        title_color=UI.PURPLE,
    )

    # [6] Case Output Files Written
    print()
    print_kv_panel(
        "[6] GENERATED FORENSIC REPORT & CASE ARTIFACTS",
        [
            ("Case Directory", f"{UI.CYAN}{case_dir}{UI.RESET}"),
            ("Evidence Hash", f"{UI.GREEN}{evidence_hash_path}{UI.RESET}"),
            ("CSV Findings", f"{UI.GREEN}{csv_output_path}{UI.RESET}"),
            ("TXT Report", f"{UI.GREEN}{report_output_path}{UI.RESET}"),
            ("Case Summary", f"{UI.GREEN}{case_summary_path}{UI.RESET}"),
        ],
        border_color=UI.GREEN,
        title_color=UI.GREEN,
        label_width=17,
    )
    print()


# ---------------------------------------------------------------------------
# Core Analysis Pipeline (Shared by CLI & Interactive Menu)
# ---------------------------------------------------------------------------

def print_progress_bar(percent: int, label: str, stage_color: str | None = None) -> None:
    """Display a cross-platform progress bar for forensic analysis stages."""
    box = get_box_chars()
    width = 22
    filled = max(0, min(width, int(round((percent / 100.0) * width))))
    if stage_color is None:
        if percent >= 100:
            stage_color = UI.GREEN
        elif percent >= 80 and "Gemini" in label:
            stage_color = UI.PURPLE
        elif percent >= 60:
            stage_color = UI.BLUE
        else:
            stage_color = UI.CYAN
    bar = f"{stage_color}{box['fill'] * filled}{UI.GREY}{box['empty'] * (width - filled)}{UI.RESET}"
    print(f"  {stage_color}{UI.BOLD}[{percent:>3}%]{UI.RESET} [{bar}] {label}")


def open_output_folder(output_dir: Path) -> None:
    """Open the output directory in the OS file manager when supported."""
    resolved = output_dir.resolve()
    resolved.mkdir(parents=True, exist_ok=True)
    print_status("info", f"Output folder path: {resolved}")

    try:
        if os.name == "nt":
            os.startfile(str(resolved))  # type: ignore[attr-defined]
            print_status("ok", "Opened output folder in Windows File Explorer.")
        elif sys.platform == "darwin":
            subprocess.Popen(["open", str(resolved)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            print_status("ok", "Opened output folder in Finder.")
        elif shutil.which("xdg-open"):
            subprocess.Popen(["xdg-open", str(resolved)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            print_status("ok", "Opened output folder in file manager.")
        else:
            print_status("warn", "No GUI file manager detected; access reports via the path above.")
    except Exception as exc:
        print_status("warn", f"Could not open folder automatically ({exc}); open path manually above.")


def execute_forensic_pipeline(
    raw_input_path: str,
    output_dir: Path,
    contamination: float = 0.05,
    source_type: str = "auto",
    cli_api_key: str | None = None,
    model_name: str = DEFAULT_GEMINI_MODEL,
    skip_ai: bool = False,
    precomputed_integrity: dict[str, Any] | None = None,
    case_name: str | None = None,
    show_summary: bool = True,
) -> dict[str, Any]:
    """
    Run the complete read-only forensic workflow on a dataset file inside its own
    unique case directory. Returns a dictionary with paths and summary stats.
    """
    input_path = resolve_input_path(raw_input_path)
    validate_log_dataset_file(input_path)

    dataset_category = classify_dataset_source(input_path, source_type)
    resolved_case_name = (case_name or "").strip() or input_path.stem

    print_progress_bar(20, f"Verifying SHA-256 integrity of '{input_path.name}' (read-only)...")
    integrity = precomputed_integrity if precomputed_integrity else get_file_integrity(input_path)

    effective_key: str | None = None
    key_source = ""
    if not skip_ai:
        effective_key, key_source = get_configured_api_key(cli_api_key)

    analysis_mode_label = (
        "AI + ML Analysis" if (not skip_ai and effective_key) else "Local ML Only"
    )
    case_dir, case_folder_name, case_created_at = create_unique_case_directory(
        output_dir, resolved_case_name
    )
    evidence_hash_path = case_dir / "evidence" / "evidence_hash.txt"
    csv_output_path = case_dir / "analysis" / "anomaly_results.csv"
    report_output_path = case_dir / "reports" / "forensic_report.txt"
    case_summary_path = case_dir / "case_summary.json"

    # Record pre-analysis evidence fingerprint immediately inside the new case folder.
    evidence_hash_path.write_text(
        build_evidence_hash_text(
            case_name=resolved_case_name,
            case_dir=case_dir,
            integrity=integrity,
            dataset_category=dataset_category,
            post_sha256=None,
        ),
        encoding="utf-8",
    )

    print()
    print_kv_panel(
        "CASE CREATED SUCCESSFULLY",
        [
            ("Case Name", f"{UI.CYAN}{UI.BOLD}{resolved_case_name}{UI.RESET}"),
            ("Evidence", f"{integrity['file_name']} ({integrity['file_size_human']})"),
            ("Output Directory", f"{UI.GREEN}{case_dir}{UI.RESET}"),
            (
                "Analysis Mode",
                f"{UI.PURPLE}{analysis_mode_label}{UI.RESET}"
                if "AI" in analysis_mode_label
                else f"{UI.CYAN}{analysis_mode_label}{UI.RESET}",
            ),
        ],
        border_color=UI.GREEN,
        title_color=UI.GREEN,
        label_width=18,
    )
    print()

    print_progress_bar(40, "Parsing log entries and extracting timestamps, users, IPs, events...")
    parsed_df = load_and_parse_logs(input_path)

    print_progress_bar(60, f"Running Scikit-learn Isolation Forest ({len(parsed_df)} records)...")
    analyzed_df, feature_cols, ml_warning = run_isolation_forest(
        parsed_df, contamination=contamination
    )

    stats = generate_summary_stats(analyzed_df)
    anomalies_df = (
        analyzed_df.loc[analyzed_df["ml_label"] == "Anomaly"]
        .sort_values(by="anomaly_score", ascending=True)
    )

    skip_reason: str | None = None
    if skip_ai:
        api_key = None
        skip_reason = "Local ML Only mode selected."
        print_progress_bar(80, "Local ML Only mode: skipping Gemini AI...")
    else:
        api_key = effective_key
        if api_key:
            print_progress_bar(
                80,
                f"Requesting Gemini AI interpretation ({model_name}, via {key_source})...",
            )
        else:
            skip_reason = "No Gemini API key configured."
            print_progress_bar(80, "No Gemini API key configured; continuing Local ML Only...")

    ai_status, ai_analysis = run_gemini_analysis(
        api_key=api_key,
        model_name=model_name,
        integrity=integrity,
        dataset_category=dataset_category,
        stats=stats,
        anomalies_df=anomalies_df,
        skip_reason=skip_reason,
    )

    print_progress_bar(100, "Re-verifying evidence hash and exporting case artifacts...")
    post_sha256 = compute_sha256(input_path)

    evidence_hash_path.write_text(
        build_evidence_hash_text(
            case_name=resolved_case_name,
            case_dir=case_dir,
            integrity=integrity,
            dataset_category=dataset_category,
            post_sha256=post_sha256,
        ),
        encoding="utf-8",
    )

    export_csv_results(analyzed_df, dataset_category, csv_output_path)

    report_text = format_report_text(
        case_name=resolved_case_name,
        case_dir=case_dir,
        integrity=integrity,
        post_sha256=post_sha256,
        dataset_category=dataset_category,
        stats=stats,
        feature_cols=feature_cols,
        contamination=contamination,
        ml_warning=ml_warning,
        anomalies_df=anomalies_df,
        ai_status=ai_status,
        ai_analysis=ai_analysis,
        evidence_hash_path=evidence_hash_path,
        csv_output_path=csv_output_path,
        report_output_path=report_output_path,
        case_summary_path=case_summary_path,
    )
    report_output_path.write_text(report_text, encoding="utf-8")

    used_gemini_model = extract_gemini_model_used(
        ai_status=ai_status,
        requested_model=model_name,
        skip_ai=skip_ai,
    )
    case_payload = build_case_summary_payload(
        case_name=resolved_case_name,
        case_folder_name=case_folder_name,
        case_created_at=case_created_at,
        integrity=integrity,
        post_sha256=post_sha256,
        dataset_category=dataset_category,
        stats=stats,
        analysis_mode_label=analysis_mode_label,
        contamination=contamination,
        gemini_model=used_gemini_model,
        ai_status=ai_status,
    )
    write_case_summary_json(case_payload, case_summary_path)

    summary_kwargs = {
        "case_name": resolved_case_name,
        "case_dir": case_dir,
        "integrity": integrity,
        "post_sha256": post_sha256,
        "dataset_category": dataset_category,
        "stats": stats,
        "contamination": contamination,
        "ml_warning": ml_warning,
        "anomalies_df": anomalies_df,
        "ai_status": ai_status,
        "ai_analysis": ai_analysis,
        "evidence_hash_path": evidence_hash_path,
        "csv_output_path": csv_output_path,
        "report_output_path": report_output_path,
        "case_summary_path": case_summary_path,
    }
    if show_summary:
        print_terminal_summary(**summary_kwargs)
    return {
        "exit_code": 0,
        "case_name": resolved_case_name,
        "case_dir": case_dir,
        "evidence_hash_path": evidence_hash_path,
        "csv_path": csv_output_path,
        "report_path": report_output_path,
        "case_summary_path": case_summary_path,
        "ai_status": ai_status,
        "stats": stats,
        "summary_kwargs": summary_kwargs,
    }


# ---------------------------------------------------------------------------
# Guided 8-Step Interactive Forensic Wizard
# ---------------------------------------------------------------------------

@dataclass
class WizardState:
    """Persist user selections across wizard steps so Back never loses settings."""

    api_key: str | None = None
    key_source: str = "Not configured"
    gemini_status: str = "NOT_CONFIGURED"
    gemini_detail: str = "No Gemini API key configured."
    analysis_mode: str = "ml_only"  # "ai_ml" or "ml_only"
    input_path: Path | None = None
    source_type: str = "auto"
    dataset_category: str = ""
    integrity: dict[str, Any] | None = None
    contamination: float = 0.05
    case_mode: str = "auto"  # "auto" or "custom"
    case_name: str = ""
    last_result: dict[str, Any] | None = None


def list_available_datasets() -> list[Path]:
    """Return sorted dataset files inside ./dataset/."""
    if not DEFAULT_DATASET_DIR.exists():
        return []
    files = [
        p for p in DEFAULT_DATASET_DIR.iterdir()
        if p.is_file() and p.suffix.lower() in SUPPORTED_EXTENSIONS
    ]
    return sorted(files, key=lambda p: p.name.lower())


def print_exit_screen() -> None:
    """Display a clean boxed exit screen."""
    print()
    print_panel(
        f"SESSION CLOSED — {APP_NAME} v{TOOL_VERSION}",
        [
            f"{UI.GREEN}Original evidence files remained strictly read-only and unmodified.{UI.RESET}",
            f"{UI.CYAN}Saved investigation cases are stored in:{UI.RESET} ./output/",
        ],
        border_color=UI.BLUE,
        title_color=UI.CYAN,
    )
    print()


def refresh_state_api_status(state: WizardState, run_check: bool = True) -> None:
    """Synchronize WizardState with the current API key and connection status."""
    key, source = get_configured_api_key()
    state.api_key = key
    state.key_source = source
    if not key:
        state.gemini_status = "NOT_CONFIGURED"
        state.gemini_detail = "No Gemini API key configured."
        return

    if run_check:
        print_status("ai", f"Checking Gemini API key ({mask_api_key(key)}) via {source}...")
        conn_state, conn_msg = test_gemini_connection(key, model_name=DEFAULT_GEMINI_MODEL)
        state.gemini_status = conn_state
        state.gemini_detail = conn_msg


def show_help_guide() -> None:
    """Display a polished Help & Beginner Guide inside the interactive CLI."""
    print_section(f"HELP & BEGINNER GUIDE — {APP_NAME} v{TOOL_VERSION}")

    print_panel(
        "1. CORE CAPABILITIES",
        [
            f"  {UI.GREEN}•{UI.RESET} Verifies evidence integrity with SHA-256 without modifying source files.",
            f"  {UI.GREEN}•{UI.RESET} Parses CSV, TXT, and LOG files (timestamps, usernames, IPs, events).",
            f"  {UI.CYAN}•{UI.RESET} Uses Scikit-learn Isolation Forest to flag unusual statistical outliers.",
            f"  {UI.PURPLE}•{UI.RESET} Optionally uses Google Gemini AI to explain findings in plain English.",
        ],
        border_color=UI.BLUE,
    )
    print()
    print_kv_panel(
        "2. KEY FORENSIC CONCEPTS",
        [
            ("SHA-256", "Unique cryptographic fingerprint proving evidence stayed untouched."),
            ("Isolation Forest", "ML model spotting rare statistical outliers (lead, NOT proof of compromise)."),
            ("Contamination", "Expected outlier share (default 0.05 flags ~5% rarest entries)."),
        ],
        border_color=UI.BLUE,
        label_width=18,
    )
    print()
    print_panel(
        "3. CASE-BASED OUTPUT STRUCTURE (./output/)",
        [
            f"  {UI.CYAN}output/<CaseName>_YYYYMMDD_HHMMSS/{UI.RESET}",
            f"    {UI.GREEN}├── evidence/evidence_hash.txt{UI.RESET}     (Pre & post SHA-256 proof)",
            f"    {UI.GREEN}├── analysis/anomaly_results.csv{UI.RESET}   (All rows + score + Normal/Anomaly)",
            f"    {UI.GREEN}├── reports/forensic_report.txt{UI.RESET}    (Complete printable forensic report)",
            f"    {UI.GREEN}└── case_summary.json{UI.RESET}              (Structured case metadata)",
        ],
        border_color=UI.BLUE,
    )
    print()
    print_table(
        "4. QUICK CLI REFERENCE & CONTROLS",
        ["Action / Mode", "Command or Shortcut"],
        [
            ["Guided 9-step wizard", "python main.py"],
            ["Analyze sample CSV", "python main.py -i dataset/sample_auth_logs.csv"],
            ["Real dataset + case", "python main.py -i dataset/OpenSSH_2k.log --case-name \"SSH Audit\""],
            ["Offline Local ML only", "python main.py -i dataset/OpenSSH_2k.log --skip-ai"],
            ["Previous cases browser", "python main.py --previous-reports"],
            ["SHA-256 check only", "python main.py --hash dataset/OpenSSH_2k.log"],
            ["Wizard navigation", "[1..9] Select | [B] Back | [H] Help | [0] Cancel/Exit"],
        ],
        border_color=UI.CYAN,
    )
    input(f"\n{UI.GREY}Press Enter to return...{UI.RESET}")


def wizard_step_1_ai_config(state: WizardState) -> int:
    """
    STEP 1 OF 9: AI CONFIGURATION & MAIN COMMAND CENTER.
    Returns next step number (2) or 0 to cancel/exit.
    """
    cfg = load_config()
    refresh_state_api_status(state, run_check=(state.gemini_status == "NOT_CONFIGURED" or state.api_key is None))

    while True:
        key, source = get_configured_api_key()
        state.api_key = key
        state.key_source = source
        if key and (state.gemini_status == "ACTIVE" or cfg.get("ai_mode") == "ai_ml"):
            active_mode = "ai_ml"
        else:
            active_mode = state.analysis_mode

        print()
        print_system_status_panel(
            gemini_status=state.gemini_status if key else "NOT_CONFIGURED",
            active_model=DEFAULT_GEMINI_MODEL,
            analysis_mode=active_mode,
            contamination=state.contamination,
            has_key=bool(key),
        )
        print_section(
            "STEP 1 OF 9: AI CONFIGURATION & COMMAND CENTER",
            subtitle="Configure AI mode or jump to saved cases and documentation",
            step_progress=(1, 9),
        )

        if key:
            print_status("ai", f"Gemini API Key : Configured ({mask_api_key(key)})  |  Source: {source}")
            if state.gemini_status == "ACTIVE":
                print_status("ok", state.gemini_detail)
            elif state.gemini_status == "INVALID":
                print_status("err", state.gemini_detail)
            else:
                print_status("warn", state.gemini_detail)

            print()
            left_col = [
                f"{UI.GREEN}{UI.BOLD}[1]{UI.RESET} {UI.WHITE}Continue Investigation{UI.RESET}",
                f"    {UI.GREY}Start workflow with current config{UI.RESET}",
                f"{UI.PURPLE}{UI.BOLD}[2]{UI.RESET} {UI.WHITE}Update / Replace Gemini Key{UI.RESET}",
                f"    {UI.GREY}Validate & save new key to .env{UI.RESET}",
                f"{UI.YELLOW}{UI.BOLD}[3]{UI.RESET} {UI.WHITE}Remove Key (Local ML Only){UI.RESET}",
                f"    {UI.GREY}Clear saved key & work offline{UI.RESET}",
            ]
            right_col = [
                f"{UI.CYAN}{UI.BOLD}[4]{UI.RESET} {UI.WHITE}View Previous Cases & Reports{UI.RESET}",
                f"    {UI.GREY}Inspect saved ./output/ archive{UI.RESET}",
                f"{UI.CYAN}{UI.BOLD}[H]{UI.RESET} {UI.WHITE}Help & Beginner Guide{UI.RESET}",
                f"    {UI.GREY}Forensic terms, CLI & shortcuts{UI.RESET}",
                f"{UI.RED}{UI.BOLD}[0]{UI.RESET} {UI.WHITE}Cancel / Exit Session{UI.RESET}",
                f"    {UI.GREY}Close K-FORENSIC AI safely{UI.RESET}",
            ]
            print_two_column_panel(
                "MAIN MENU",
                "WORKFLOW & AI ACTIONS",
                left_col,
                "CASES, HELP & SESSION",
                right_col,
                border_color=UI.BLUE,
            )

            choice = input(f"\n{UI.GREEN}{UI.BOLD}k-forensic [step 1] > {UI.RESET}").strip()

            if choice in ("", "1"):
                if state.gemini_status == "ACTIVE" or cfg.get("ai_mode") == "ai_ml":
                    state.analysis_mode = "ai_ml"
                return 2
            if choice == "2":
                if prompt_and_save_api_key():
                    state.gemini_status = "ACTIVE"
                    state.gemini_detail = f"GEMINI CONNECTION: ACTIVE ({DEFAULT_GEMINI_MODEL})"
                    state.analysis_mode = "ai_ml"
                continue
            if choice == "3":
                confirm = input(
                    f"{UI.YELLOW}Remove saved Gemini API key from .env? (y/N): {UI.RESET}"
                ).strip().lower()
                if confirm == "y":
                    remove_gemini_api_key()
                    save_config(setup_completed=True, ai_mode="ml_only")
                    state.api_key = None
                    state.key_source = "Not configured"
                    state.gemini_status = "NOT_CONFIGURED"
                    state.gemini_detail = "No Gemini API key configured."
                    state.analysis_mode = "ml_only"
                    print_status("ok", "Saved Gemini API key removed. Using Local ML Only.")
                    return 2
                print_status("info", "Key removal cancelled.")
                continue
            if choice == "4":
                browse_previous_cases(DEFAULT_OUTPUT_DIR)
                continue
            if choice.lower() in ("h", "?"):
                show_help_guide()
                continue
            if choice == "0":
                return 0
            print_status("warn", f"Invalid choice '{choice}'. Enter 1, 2, 3, 4, H, or 0.")
            continue

        # No key configured
        if cfg.get("setup_completed", False):
            print_status("info", "AI Preference : Local ML Only (saved in config.json).")
        else:
            print_status("warn", "No Gemini API key is configured yet.")

        print()
        left_col = [
            f"{UI.PURPLE}{UI.BOLD}[1]{UI.RESET} {UI.WHITE}Enter Gemini API Key{UI.RESET}",
            f"    {UI.GREY}Enable AI-assisted interpretation{UI.RESET}",
            f"{UI.GREEN}{UI.BOLD}[2]{UI.RESET} {UI.WHITE}Continue Without AI{UI.RESET}",
            f"    {UI.GREY}Run offline Local ML Only mode{UI.RESET}",
        ]
        right_col = [
            f"{UI.CYAN}{UI.BOLD}[3]{UI.RESET} {UI.WHITE}View Previous Cases & Reports{UI.RESET}",
            f"    {UI.GREY}Inspect saved ./output/ archive{UI.RESET}",
            f"{UI.CYAN}{UI.BOLD}[H]{UI.RESET} {UI.WHITE}Help & Beginner Guide{UI.RESET}",
            f"    {UI.GREY}Forensic terms, CLI & shortcuts{UI.RESET}",
            f"{UI.RED}{UI.BOLD}[0]{UI.RESET} {UI.WHITE}Cancel / Exit Session{UI.RESET}",
            f"    {UI.GREY}Close K-FORENSIC AI safely{UI.RESET}",
        ]
        print_two_column_panel(
            "MAIN MENU",
            "WORKFLOW & AI ACTIONS",
            left_col,
            "CASES, HELP & SESSION",
            right_col,
            border_color=UI.BLUE,
        )

        choice = input(f"\n{UI.GREEN}{UI.BOLD}k-forensic [step 1] > {UI.RESET}").strip()
        if choice == "1":
            if prompt_and_save_api_key():
                refresh_state_api_status(state, run_check=False)
                state.gemini_status = "ACTIVE"
                state.gemini_detail = f"GEMINI CONNECTION: ACTIVE ({DEFAULT_GEMINI_MODEL})"
                state.analysis_mode = "ai_ml"
                return 2
            continue
        if choice == "2" or (choice == "" and cfg.get("setup_completed", False)):
            save_config(setup_completed=True, ai_mode="ml_only")
            state.analysis_mode = "ml_only"
            print_status("ok", "Local ML Only preference saved. Gemini AI will not be called.")
            return 2
        if choice == "3":
            browse_previous_cases(DEFAULT_OUTPUT_DIR)
            continue
        if choice.lower() in ("h", "?"):
            show_help_guide()
            continue
        if choice == "0":
            return 0
        print_status("warn", f"Invalid choice '{choice}'. Enter 1, 2, 3, H, or 0.")


def wizard_step_2_analysis_mode(state: WizardState) -> int:
    """
    STEP 2 OF 9: SELECT ANALYSIS MODE.
    Returns next step (3), previous step (1), or 0 to cancel.
    """
    print_section(
        "STEP 2 OF 9: SELECT ANALYSIS MODE",
        subtitle="Choose between AI-assisted triage or 100% offline local ML",
        step_progress=(2, 9),
    )
    current_label = "AI + ML Analysis" if state.analysis_mode == "ai_ml" else "Local ML Only"
    print_status("ai" if state.analysis_mode == "ai_ml" else "info", f"Current selection: {current_label}")
    print()

    print_table(
        "ANALYSIS MODES",
        ["Option", "Mode", "Pipeline Components", "Network"],
        [
            [
                f"{UI.PURPLE}{UI.BOLD}[1]{UI.RESET}",
                f"{UI.PURPLE}AI + ML Analysis{UI.RESET}",
                "SHA-256 + Parser + Isolation Forest + Gemini AI",
                "Online (API)",
            ],
            [
                f"{UI.GREEN}{UI.BOLD}[2]{UI.RESET}",
                f"{UI.CYAN}Local ML Only{UI.RESET}",
                "SHA-256 + Parser + Scikit-learn Isolation Forest",
                "100% Offline",
            ],
        ],
        border_color=UI.BLUE,
    )
    print(f"  {UI.YELLOW}[B]{UI.RESET} Back to Step 1   |   {UI.RED}[0]{UI.RESET} Cancel")

    while True:
        choice = input(f"\n{UI.GREEN}{UI.BOLD}k-forensic [step 2] > {UI.RESET}").strip()
        if choice == "1":
            if not state.api_key or state.gemini_status == "INVALID":
                print_status(
                    "warn",
                    "AI + ML Analysis requires a valid Gemini API key "
                    f"(current status: {state.gemini_status}).",
                )
                print_panel(
                    "GEMINI API KEY REQUIRED",
                    [
                        f"  {UI.PURPLE}[1]{UI.RESET} Enter / Update Gemini API Key now",
                        f"  {UI.GREEN}[2]{UI.RESET} Continue with Local ML Only instead",
                        f"  {UI.YELLOW}[B]{UI.RESET} Back",
                    ],
                    border_color=UI.PURPLE,
                    title_color=UI.PURPLE,
                )
                sub = input(f"{UI.GREEN}{UI.BOLD}choose > {UI.RESET}").strip()
                if sub == "1":
                    if prompt_and_save_api_key():
                        refresh_state_api_status(state, run_check=False)
                        state.gemini_status = "ACTIVE"
                        state.gemini_detail = f"GEMINI CONNECTION: ACTIVE ({DEFAULT_GEMINI_MODEL})"
                        state.analysis_mode = "ai_ml"
                        return 3
                    continue
                if sub == "2":
                    state.analysis_mode = "ml_only"
                    print_status("ok", "Switched to Local ML Only mode.")
                    return 3
                continue

            state.analysis_mode = "ai_ml"
            print_status("ok", "Selected: AI + ML Analysis.")
            return 3
        if choice == "2":
            state.analysis_mode = "ml_only"
            print_status("ok", "Selected: Local ML Only.")
            return 3
        if choice.lower() == "b":
            return 1
        if choice == "0":
            return 0
        print_status("warn", f"Invalid choice '{choice}'. Enter 1, 2, B, or 0.")


def wizard_step_3_evidence_source(state: WizardState) -> int:
    """
    STEP 3 OF 9: SELECT EVIDENCE SOURCE.
    Returns next step (4), previous step (2), or 0 to cancel.
    """
    print_section(
        "STEP 3 OF 9: SELECT EVIDENCE SOURCE",
        subtitle="Original files are opened strictly read-only and never modified",
        step_progress=(3, 9),
    )

    datasets = list_available_datasets()
    if datasets:
        ds_rows: list[list[str]] = []
        for idx, path in enumerate(datasets, start=1):
            size_str = format_file_size(path.stat().st_size)
            category = classify_dataset_source(path, "auto")
            cat_styled = (
                f"{UI.YELLOW}{category}{UI.RESET}"
                if "SAMPLE" in category
                else f"{UI.GREEN}{category}{UI.RESET}"
            )
            ds_rows.append([f"{UI.GREEN}[{idx}]{UI.RESET}", f"{UI.WHITE}{path.name}{UI.RESET}", size_str, cat_styled])
        print_table(
            "AVAILABLE DATASETS IN ./dataset/",
            ["#", "Dataset File", "Size", "Classification"],
            ds_rows,
            alignments=["right", "left", "right", "left"],
            border_color=UI.BLUE,
        )
    else:
        print_panel(
            "AVAILABLE DATASETS IN ./dataset/",
            [f"{UI.YELLOW}No .csv/.txt/.log files currently found in ./dataset/{UI.RESET}"],
            border_color=UI.YELLOW,
            title_color=UI.YELLOW,
        )

    if state.input_path is not None:
        print_status("info", f"Previously selected: {state.input_path.name} (press Enter to keep)")

    print(f"  {UI.CYAN}Tip:{UI.RESET} Enter a dataset number above or any custom .csv/.txt/.log path.")
    print(f"  {UI.YELLOW}[B]{UI.RESET} Back to Step 2   |   {UI.RED}[0]{UI.RESET} Cancel")

    while True:
        raw = input(
            f"\n{UI.WHITE}{UI.BOLD}Enter dataset number, custom file path, B, or 0: {UI.RESET}"
        ).strip()

        if raw.lower() == "b":
            return 2
        if raw == "0":
            return 0
        if raw == "":
            if state.input_path is not None and state.input_path.exists():
                return 4
            print_status("warn", "Please select a dataset number or enter a valid file path.")
            continue

        chosen_raw = raw
        if raw.isdigit():
            idx = int(raw)
            if 1 <= idx <= len(datasets):
                chosen_raw = str(datasets[idx - 1])
            else:
                print_status("err", f"Invalid dataset number '{raw}'.")
                continue

        try:
            resolved = resolve_input_path(chosen_raw)
            validate_log_dataset_file(resolved)
            if state.input_path != resolved:
                state.integrity = None
                if state.case_mode == "auto":
                    state.case_name = resolved.stem
            state.input_path = resolved
            state.source_type = "sample" if resolved.name.lower().startswith("sample_") else "real"
            state.dataset_category = classify_dataset_source(resolved, state.source_type)
            print_status("ok", f"Selected '{resolved.name}' ({state.dataset_category}).")
            return 4
        except (FileNotFoundError, PermissionError, ValueError, OSError) as exc:
            print_status("err", str(exc))


def wizard_step_4_evidence_integrity(state: WizardState) -> int:
    """
    STEP 4 OF 9: EVIDENCE INTEGRITY (SHA-256).
    Returns next step (5), previous step (3), or 0 to cancel.
    """
    print_section(
        "STEP 4 OF 9: EVIDENCE INTEGRITY VERIFICATION",
        subtitle="Cryptographic SHA-256 fingerprint prior to parsing",
        step_progress=(4, 9),
    )
    if state.input_path is None:
        return 3

    print_status("info", "Computing SHA-256 digital fingerprint in strict read-only mode...")
    try:
        if state.integrity is None:
            state.integrity = get_file_integrity(state.input_path)
    except (FileNotFoundError, ValueError, OSError) as exc:
        print_status("err", f"Could not hash evidence file: {exc}")
        return 3

    info = state.integrity
    print()
    print_kv_panel(
        "EVIDENCE FINGERPRINT (PRE-ANALYSIS)",
        [
            ("File Name", f"{UI.WHITE}{info['file_name']}{UI.RESET}"),
            ("Resolved Path", info["file_path"]),
            ("File Size", f"{info['file_size_human']} ({info['file_size_bytes']} bytes)"),
            ("SHA-256 Digest", f"{UI.GREEN}{UI.BOLD}{info['sha256']}{UI.RESET}"),
            ("Evidence Access", f"{UI.GREEN}STRICT READ-ONLY (Re-verified after analysis){UI.RESET}"),
        ],
        border_color=UI.GREEN,
        title_color=UI.CYAN,
        label_width=17,
    )
    print(f"\n  {UI.GREEN}[1]{UI.RESET} Continue (or press Enter)   |   {UI.YELLOW}[B]{UI.RESET} Back to Step 3   |   {UI.RED}[0]{UI.RESET} Cancel")

    while True:
        choice = input(f"\n{UI.GREEN}{UI.BOLD}k-forensic [step 4] > {UI.RESET}").strip()
        if choice in ("", "1"):
            return 5
        if choice.lower() == "b":
            return 3
        if choice == "0":
            return 0
        print_status("warn", f"Invalid choice '{choice}'. Press Enter, 1, B, or 0.")


def wizard_step_5_analysis_settings(state: WizardState) -> int:
    """
    STEP 5 OF 9: ANALYSIS SETTINGS (Isolation Forest contamination).
    Returns next step (6), previous step (4), or 0 to cancel.
    """
    print_section(
        "STEP 5 OF 9: ML EVALUATION SETTINGS",
        subtitle="Configure Scikit-learn Isolation Forest outlier sensitivity",
        step_progress=(5, 9),
    )
    print_kv_panel(
        "ISOLATION FOREST PARAMETERS",
        [
            ("Current Setting", f"{UI.CYAN}{UI.BOLD}{state.contamination}{UI.RESET} (~{state.contamination * 100:.1f}% rarest rows)"),
            ("Allowed Range", "0.0 < contamination <= 0.5  (Recommended default: 0.05)"),
            ("Estimators", "100 trees (random_state=42, 6 engineered log features)"),
        ],
        border_color=UI.BLUE,
        label_width=17,
    )
    print(f"\n  {UI.GREEN}[Enter]{UI.RESET} Keep {state.contamination}   |   {UI.YELLOW}[B]{UI.RESET} Back to Step 4   |   {UI.RED}[0]{UI.RESET} Cancel")

    while True:
        raw = input(
            f"\n{UI.WHITE}{UI.BOLD}Enter contamination (e.g. 0.05) or press Enter to keep {state.contamination}: {UI.RESET}"
        ).strip()

        if raw == "":
            return 6
        if raw.lower() == "b":
            return 4
        if raw == "0":
            return 0

        try:
            val = float(raw)
            if not (0.0 < val <= 0.5):
                print_status("err", "Contamination must be greater than 0.0 and at most 0.5 (e.g. 0.05).")
                continue
            state.contamination = val
            print_status("ok", f"Contamination updated to {state.contamination}.")
            return 6
        except ValueError:
            print_status("err", f"Invalid number '{raw}'. Enter a decimal like 0.05.")


def wizard_step_6_case_configuration(state: WizardState) -> int:
    """
    STEP 6 OF 9: CASE CONFIGURATION (Automatic or Custom Case Name).
    Returns next step (7), previous step (5), or 0 to cancel.
    """
    print_section(
        "STEP 6 OF 9: CASE CONFIGURATION",
        subtitle="Creates an isolated timestamped case directory inside ./output/",
        step_progress=(6, 9),
    )
    if state.input_path is None:
        return 3

    auto_name = state.input_path.stem
    auto_preview = f"./output/{sanitize_case_name(auto_name)}_YYYYMMDD_HHMMSS/"
    print_panel(
        "CASE NAMING OPTIONS",
        [
            f"  {UI.GREEN}{UI.BOLD}[1]{UI.RESET} Automatic Case Name  {UI.GREY}({auto_preview}){UI.RESET}",
            f"  {UI.CYAN}{UI.BOLD}[2]{UI.RESET} Enter Custom Case Name",
            "---",
            f"  {UI.YELLOW}[B]{UI.RESET} Back to Step 5   |   {UI.RED}[0]{UI.RESET} Cancel",
        ],
        border_color=UI.BLUE,
    )

    while True:
        choice = input(f"\n{UI.GREEN}{UI.BOLD}k-forensic [step 6] > {UI.RESET}").strip()
        if choice in ("", "1"):
            state.case_mode = "auto"
            state.case_name = auto_name
            preview = sanitize_case_name(auto_name)
            print_status("ok", f"Automatic case name selected: {auto_name} (folder: {preview}_YYYYMMDD_HHMMSS)")
            return 7
        if choice == "2":
            custom = input(
                f"{UI.WHITE}{UI.BOLD}Enter case/investigation name (press Enter for automatic '{auto_name}'): {UI.RESET}"
            ).strip()
            if not custom:
                state.case_mode = "auto"
                state.case_name = auto_name
                print_status("info", f"No custom name entered; using automatic name '{auto_name}'.")
            else:
                state.case_mode = "custom"
                state.case_name = custom
                preview = sanitize_case_name(custom)
                print_status("ok", f"Custom case name set: {custom} (folder prefix: {preview}_YYYYMMDD_HHMMSS)")
            return 7
        if choice.lower() == "b":
            return 5
        if choice == "0":
            return 0
        print_status("warn", f"Invalid choice '{choice}'. Enter 1, 2, B, or 0.")


def wizard_step_7_review_selections(state: WizardState) -> int:
    """
    STEP 7 OF 9: REVIEW SELECTIONS.
    Returns next step (8), previous step (6), or 0 to cancel.
    """
    print_section(
        "STEP 7 OF 9: PRE-EXECUTION REVIEW",
        subtitle="Verify investigation parameters before launching the forensic pipeline",
        step_progress=(7, 9),
    )
    assert state.input_path is not None and state.integrity is not None
    resolved_case = state.case_name.strip() or state.input_path.stem
    folder_preview = f"./output/{sanitize_case_name(resolved_case)}_YYYYMMDD_HHMMSS/"
    mode_label = (
        f"{UI.PURPLE}AI + ML Analysis (Gemini + Isolation Forest){UI.RESET}"
        if state.analysis_mode == "ai_ml"
        else f"{UI.CYAN}Local ML Only (Isolation Forest){UI.RESET}"
    )
    gemini_label = (
        f"{UI.PURPLE}{state.gemini_status}{UI.RESET} ({state.key_source})"
        if state.analysis_mode == "ai_ml"
        else f"{UI.GREY}Disabled (Local ML Only){UI.RESET}"
    )

    print_kv_panel(
        "INVESTIGATION SUMMARY",
        [
            ("Case Name", f"{UI.CYAN}{UI.BOLD}{resolved_case}{UI.RESET}"),
            ("Case Folder Format", folder_preview),
            ("Dataset", f"{state.integrity['file_name']} ({state.input_path})"),
            ("File Size", f"{state.integrity['file_size_human']} ({state.integrity['file_size_bytes']} bytes)"),
            ("Source Type", state.dataset_category),
            ("Analysis Mode", mode_label),
            ("Gemini Status", gemini_label),
            ("Contamination", str(state.contamination)),
            ("SHA-256 (Pre-Run)", f"{UI.GREEN}{state.integrity['sha256']}{UI.RESET}"),
        ],
        border_color=UI.BLUE,
        label_width=20,
    )

    print()
    print_panel(
        "CONFIRMATION",
        [
            f"  {UI.GREEN}{UI.BOLD}[1]{UI.RESET} Confirm and Start Analysis",
            f"  {UI.YELLOW}{UI.BOLD}[2]{UI.RESET} Go Back and Change Settings",
            f"  {UI.RED}{UI.BOLD}[0]{UI.RESET} Cancel",
        ],
        border_color=UI.CYAN,
    )

    while True:
        choice = input(f"\n{UI.GREEN}{UI.BOLD}k-forensic [step 7] > {UI.RESET}").strip()
        if choice == "1":
            return 8
        if choice == "2":
            return 6
        if choice == "0":
            return 0
        print_status("warn", f"Invalid choice '{choice}'. Enter 1, 2, or 0.")


def wizard_step_8_execute(state: WizardState) -> int:
    """
    STEP 8 OF 9: AUTOMATIC EXECUTION (in-process pipeline call, no subprocess).
    Returns next step (9) on success, or step (3) on dataset error.
    """
    print_section(
        "STEP 8 OF 9: FORENSIC PIPELINE EXECUTION",
        subtitle="Running read-only hashing, log parsing, Isolation Forest ML & reporting",
        step_progress=(8, 9),
    )
    assert state.input_path is not None

    skip_ai = state.analysis_mode != "ai_ml"
    resolved_case = state.case_name.strip() or state.input_path.stem
    cli_preview = (
        f'python main.py -i "{state.input_path}" '
        f"--source-type {state.source_type} -c {state.contamination}"
        + (f' --case-name "{resolved_case}"' if state.case_mode == "custom" else "")
        + (" --skip-ai" if skip_ai else "")
    )
    print_status("info", f"Executing internal pipeline (equivalent CLI: {cli_preview})")
    print()

    try:
        state.last_result = execute_forensic_pipeline(
            raw_input_path=str(state.input_path),
            output_dir=DEFAULT_OUTPUT_DIR,
            contamination=state.contamination,
            source_type=state.source_type,
            skip_ai=skip_ai,
            precomputed_integrity=state.integrity,
            case_name=resolved_case,
            show_summary=False,
        )
        return 9
    except (FileNotFoundError, PermissionError, ValueError, OSError) as exc:
        print_status("err", f"Analysis failed: {exc}")
        return 3
    except Exception as exc:
        print_status("err", f"Unexpected error during analysis: {exc}")
        return 7


def wizard_step_9_results(state: WizardState) -> int:
    """
    STEP 9 OF 9: RESULTS & POST-ANALYSIS ACTIONS.
    Returns step (2) to analyze another dataset, or 0 to exit.
    """
    print_section(
        "STEP 9 OF 9: RESULTS & POST-ANALYSIS ACTIONS",
        subtitle="Review dashboard findings and generated case artifacts",
        step_progress=(9, 9),
    )
    if state.last_result and "summary_kwargs" in state.last_result:
        print_terminal_summary(**state.last_result["summary_kwargs"])

    def _print_post_actions() -> None:
        print_two_column_panel(
            "POST-ANALYSIS ACTIONS",
            "NEXT INVESTIGATION",
            [
                f"{UI.GREEN}{UI.BOLD}[1]{UI.RESET} Analyze Another Dataset",
                f"{UI.CYAN}{UI.BOLD}[2]{UI.RESET} Open Current Case Folder",
                f"{UI.CYAN}{UI.BOLD}[3]{UI.RESET} View Previous Cases & Reports",
            ],
            "GUIDE & SESSION",
            [
                f"{UI.CYAN}{UI.BOLD}[H]{UI.RESET} Help & Beginner Guide",
                f"{UI.RED}{UI.BOLD}[4]{UI.RESET} Exit",
            ],
            border_color=UI.BLUE,
        )

    _print_post_actions()

    while True:
        choice = input(f"\n{UI.GREEN}{UI.BOLD}k-forensic [step 9] > {UI.RESET}").strip()
        if choice == "1":
            return 2
        if choice == "2":
            target_dir = (
                Path(state.last_result["case_dir"])
                if state.last_result and "case_dir" in state.last_result
                else DEFAULT_OUTPUT_DIR
            )
            open_output_folder(target_dir)
            _print_post_actions()
            continue
        if choice == "3":
            browse_previous_cases(DEFAULT_OUTPUT_DIR)
            _print_post_actions()
            continue
        if choice.lower() in ("h", "?"):
            show_help_guide()
            _print_post_actions()
            continue
        if choice in ("4", "0"):
            return 0
        print_status("warn", f"Invalid choice '{choice}'. Enter 1, 2, 3, 4, or H.")


def run_guided_wizard() -> int:
    """Run the 9-step guided interactive forensic analysis wizard."""
    state = WizardState()
    step = 1

    try:
        while step != 0:
            if step == 1:
                step = wizard_step_1_ai_config(state)
            elif step == 2:
                step = wizard_step_2_analysis_mode(state)
            elif step == 3:
                step = wizard_step_3_evidence_source(state)
            elif step == 4:
                step = wizard_step_4_evidence_integrity(state)
            elif step == 5:
                step = wizard_step_5_analysis_settings(state)
            elif step == 6:
                step = wizard_step_6_case_configuration(state)
            elif step == 7:
                step = wizard_step_7_review_selections(state)
            elif step == 8:
                step = wizard_step_8_execute(state)
            elif step == 9:
                step = wizard_step_9_results(state)
            else:
                step = 0
    except (EOFError, KeyboardInterrupt):
        print()
        print_exit_screen()
        return 0

    print_exit_screen()
    return 0


def action_calculate_sha256(file_path_arg: str) -> int:
    """CLI --hash helper: Read-only SHA-256 file integrity check."""
    print_section("EVIDENCE INTEGRITY CHECK (SHA-256)")
    try:
        target = resolve_input_path(file_path_arg)
        validate_existing_file(target)
        info = get_file_integrity(target)

        print_status("ok", "SHA-256 hash computed in strict read-only mode:")
        print()
        print_kv_panel(
            "CRYPTOGRAPHIC FILE FINGERPRINT",
            [
                ("File Name", f"{UI.WHITE}{info['file_name']}{UI.RESET}"),
                ("Full Path", info["file_path"]),
                ("File Size", f"{info['file_size_human']} ({info['file_size_bytes']} bytes)"),
                ("SHA-256", f"{UI.GREEN}{UI.BOLD}{info['sha256']}{UI.RESET}"),
            ],
            border_color=UI.GREEN,
            title_color=UI.CYAN,
            label_width=13,
        )
        return 0
    except (FileNotFoundError, PermissionError, ValueError, OSError) as exc:
        print_status("err", str(exc))
        return 1


# ---------------------------------------------------------------------------
# CLI Argument Parsing & Entry Point
# ---------------------------------------------------------------------------

def parse_arguments() -> argparse.Namespace:
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        prog="main.py",
        description=(
            f"{APP_NAME} v{TOOL_VERSION} ({APP_SUBTITLE}) — Cross-platform CLI forensic tool "
            "with SHA-256 verification, Isolation Forest ML, and Google Gemini AI."
        ),
        epilog=(
            "Examples:\n"
            "  python main.py\n"
            "  python main.py -i dataset/sample_auth_logs.csv\n"
            "  python main.py -i dataset/OpenSSH_2k.log --source-type real\n"
            "  python main.py -i dataset/OpenSSH_2k.log --skip-ai\n"
            "  python main.py --hash dataset/OpenSSH_2k.log"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "-i",
        "--input",
        help="Path to input CSV, TXT, or LOG forensic dataset (relative or absolute).",
    )
    parser.add_argument(
        "-o",
        "--output-dir",
        default=None,
        help="Directory for exported CSV and TXT report files (default: ./output).",
    )
    parser.add_argument(
        "-c",
        "--contamination",
        type=float,
        default=0.05,
        help="Expected proportion of anomalies for Isolation Forest (0.0 < c <= 0.5, default: 0.05).",
    )
    parser.add_argument(
        "--source-type",
        choices=("auto", "sample", "real"),
        default="auto",
        help="Label dataset as sample test data or genuine external dataset (default: auto).",
    )
    parser.add_argument(
        "--case-name",
        default=None,
        help="Optional custom investigation/case name for the unique case folder (default: dataset filename).",
    )
    parser.add_argument(
        "--previous-reports",
        action="store_true",
        help="Browse previous investigation case folders and open saved reports in ./output/.",
    )
    parser.add_argument(
        "--api-key",
        default=None,
        help="Google Gemini API key (recommended: configure in Step 1 or GEMINI_API_KEY).",
    )
    parser.add_argument(
        "--model",
        default=DEFAULT_GEMINI_MODEL,
        help=f"Gemini model ID to use (default: {DEFAULT_GEMINI_MODEL}).",
    )
    parser.add_argument(
        "--skip-ai",
        action="store_true",
        help="Skip Gemini API analysis and run local ML analysis only.",
    )
    parser.add_argument(
        "--hash",
        dest="hash_file",
        nargs="?",
        const="__MISSING__",
        default=None,
        metavar="FILE",
        help="Calculate and display the SHA-256 hash of any file.",
    )
    parser.add_argument(
        "-v",
        "--version",
        action="version",
        version=f"{APP_NAME} v{TOOL_VERSION} ({APP_PRACTICAL} - {APP_AUTHOR}, {APP_INSTITUTION})",
    )
    return parser.parse_args()


def main() -> int:
    """Program entry point for CLI and interactive terminal modes."""
    load_local_env()
    args = parse_arguments()

    if not (0.0 < args.contamination <= 0.5):
        print_status(
            "err",
            "--contamination must be greater than 0.0 and at most 0.5 (e.g., 0.05).",
        )
        return 1

    print_banner()

    if args.hash_file is not None:
        if args.hash_file == "__MISSING__":
            print_status("warn", "Missing file path for --hash.")
            print(
                "\nUsage:\n"
                "  python main.py --hash <file_path>\n"
                "Examples:\n"
                "  python main.py --hash dataset/sample_auth_logs.csv\n"
                "  python main.py --hash dataset/OpenSSH_2k.log"
            )
            return 1
        try:
            return action_calculate_sha256(args.hash_file)
        except KeyboardInterrupt:
            print()
            print_status("info", "Integrity check cancelled by user.")
            return 130

    if args.previous_reports:
        output_dir = Path(args.output_dir) if args.output_dir else DEFAULT_OUTPUT_DIR
        try:
            browse_previous_cases(output_dir)
        except (EOFError, KeyboardInterrupt):
            print()
            print_status("info", "Exited Previous Cases browser.")
            return 130
        return 0

    if args.input:
        cfg = load_config()
        effective_skip_ai = args.skip_ai or (
            cfg.get("setup_completed") and cfg.get("ai_mode") == "ml_only" and not args.api_key
        )
        output_dir = Path(args.output_dir) if args.output_dir else DEFAULT_OUTPUT_DIR
        try:
            result = execute_forensic_pipeline(
                raw_input_path=args.input,
                output_dir=output_dir,
                contamination=args.contamination,
                source_type=args.source_type,
                cli_api_key=args.api_key,
                model_name=args.model,
                skip_ai=effective_skip_ai,
                case_name=args.case_name,
            )
            return int(result["exit_code"])
        except (FileNotFoundError, PermissionError, ValueError, OSError) as exc:
            print_status("err", str(exc))
            return 1
        except KeyboardInterrupt:
            print()
            print_status("info", "Analysis cancelled by user.")
            return 130
        except Exception as exc:
            print_status("err", f"Unexpected failure during forensic analysis: {exc}")
            return 1

    return run_guided_wizard()


if __name__ == "__main__":
    sys.exit(main())
