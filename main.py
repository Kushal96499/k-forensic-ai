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


def get_terminal_width(default: int = 80) -> int:
    """Return current terminal column width safely."""
    try:
        cols = shutil.get_terminal_size((default, 24)).columns
        return max(40, cols)
    except OSError:
        return default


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


def print_status(level: str, message: str) -> None:
    """Print a consistent cybersecurity-style status line."""
    prefixes = {
        "info": (UI.CYAN, "[*]"),
        "ok": (UI.GREEN, "[+]"),
        "warn": (UI.YELLOW, "[!]"),
        "err": (UI.RED, "[-]"),
    }
    color, symbol = prefixes.get(level, (UI.WHITE, "[*]"))
    stream = sys.stderr if level == "err" else sys.stdout
    print(f"{color}{UI.BOLD}{symbol}{UI.RESET} {message}", file=stream)


def print_section(title: str) -> None:
    """Print a clean, width-aware section divider."""
    width = min(76, get_terminal_width())
    line = "-" * width
    print(f"\n{UI.BLUE}{UI.BOLD}{line}")
    print(f"  {title}")
    print(f"{line}{UI.RESET}")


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


def print_banner() -> None:
    """
    Display the K-FORENSIC AI startup banner with the NFSU emblem on the left
    and clean tool/academic metadata on the right, with ASCII fallback for narrow terminals.
    """
    term_width = get_terminal_width()
    divider_len = len(f"Program      : {APP_PROGRAM}")
    center_lines = [
        f"{UI.CYAN}{UI.BOLD}{APP_NAME}{UI.RESET}",
        f"{UI.WHITE}{UI.BOLD}{APP_SUBTITLE}{UI.RESET}",
        f"{UI.BLUE}{'-' * divider_len}{UI.RESET}",
        f"{UI.GREY}Developed by : {UI.WHITE}{APP_AUTHOR}{UI.RESET}",
        f"{UI.GREY}Program      : {APP_PROGRAM}{UI.RESET}",
        f"{UI.GREY}Institution  : {APP_INSTITUTION}{UI.RESET}",
        f"{UI.GREY}Practical    : {UI.CYAN}{APP_PRACTICAL}{UI.RESET}  {UI.GREY}|  Version {UI.WHITE}v{TOOL_VERSION}{UI.RESET}",
    ]
    plain_center_widths = [
        len(APP_NAME),
        len(APP_SUBTITLE),
        divider_len,
        len(f"Developed by : {APP_AUTHOR}"),
        len(f"Program      : {APP_PROGRAM}"),
        len(f"Institution  : {APP_INSTITUTION}"),
        len(f"Practical    : {APP_PRACTICAL}  |  Version v{TOOL_VERSION}"),
    ]
    center_width = max(plain_center_widths)

    logo_path = find_asset_path("nfsu_logo")
    logo_lines: list[str] = []
    logo_w = 0

    if term_width >= 82 and logo_path is not None:
        if supports_truecolor():
            logo_lines, logo_w = render_image_halfblock_truecolor(
                logo_path, target_rows=14, max_cols=24
            )
        else:
            logo_lines, logo_w = render_image_contour_braille(
                logo_path, target_rows=10, max_cols=18
            )

    needed_2col = logo_w + center_width + 7
    if logo_lines and needed_2col <= term_width:
        total_rows = max(len(logo_lines), len(center_lines))
        inner_w = logo_w + 3 + center_width + 2
        border = "+" + "=" * inner_w + "+"

        print(f"\n{UI.BLUE}{UI.BOLD}{border}{UI.RESET}")
        logo_pad_top = (total_rows - len(logo_lines)) // 2
        center_pad_top = (total_rows - len(center_lines)) // 2

        for idx in range(total_rows):
            l_idx = idx - logo_pad_top
            c_idx = idx - center_pad_top

            l_str = logo_lines[l_idx] if 0 <= l_idx < len(logo_lines) else (" " * logo_w)
            if not supports_truecolor() and 0 <= l_idx < len(logo_lines):
                l_str = f"{UI.CYAN}{l_str}{UI.RESET}"

            if 0 <= c_idx < len(center_lines):
                c_colored = center_lines[c_idx]
                c_pad = " " * (center_width - plain_center_widths[c_idx])
                c_str = c_colored + c_pad
            else:
                c_str = " " * center_width

            print(f"{UI.BLUE}|{UI.RESET} {l_str}   {c_str} {UI.BLUE}|{UI.RESET}")

        print(f"{UI.BLUE}{UI.BOLD}{border}{UI.RESET}")
        return

    # Clean ASCII fallback banner (supports narrow, piped, or non-Unicode terminals)
    box_width = max(40, min(term_width - 2, max(center_width + 4, 62)))
    top = "+" + "=" * box_width + "+"
    sep = "+" + "-" * box_width + "+"

    def clip_pad(plain: str, styled: str) -> str:
        if len(plain) <= box_width - 2:
            return styled + (" " * (box_width - 2 - len(plain)))
        return plain[: box_width - 5] + "..."

    print(f"\n{UI.BLUE}{UI.BOLD}{top}{UI.RESET}")
    print(f"{UI.BLUE}|{UI.RESET} {clip_pad(APP_NAME, f'{UI.CYAN}{UI.BOLD}{APP_NAME}{UI.RESET}')} {UI.BLUE}|{UI.RESET}")
    print(f"{UI.BLUE}|{UI.RESET} {clip_pad(APP_SUBTITLE, f'{UI.WHITE}{UI.BOLD}{APP_SUBTITLE}{UI.RESET}')} {UI.BLUE}|{UI.RESET}")
    print(f"{UI.BLUE}{sep}{UI.RESET}")
    print(f"{UI.BLUE}|{UI.RESET} {clip_pad(f'Developed by : {APP_AUTHOR}', f'{UI.GREY}Developed by : {UI.WHITE}{APP_AUTHOR}{UI.RESET}')} {UI.BLUE}|{UI.RESET}")
    print(f"{UI.BLUE}|{UI.RESET} {clip_pad(f'Program      : {APP_PROGRAM}', f'{UI.GREY}Program      : {APP_PROGRAM}{UI.RESET}')} {UI.BLUE}|{UI.RESET}")
    print(f"{UI.BLUE}|{UI.RESET} {clip_pad(f'Institution  : {APP_INSTITUTION}', f'{UI.GREY}Institution  : {APP_INSTITUTION}{UI.RESET}')} {UI.BLUE}|{UI.RESET}")
    ver_plain = f"Practical    : {APP_PRACTICAL}  |  Version v{TOOL_VERSION}"
    ver_styled = f"{UI.GREY}Practical    : {UI.CYAN}{APP_PRACTICAL}{UI.RESET}  {UI.GREY}|  Version {UI.WHITE}v{TOOL_VERSION}{UI.RESET}"
    print(f"{UI.BLUE}|{UI.RESET} {clip_pad(ver_plain, ver_styled)} {UI.BLUE}|{UI.RESET}")
    print(f"{UI.BLUE}{UI.BOLD}{top}{UI.RESET}")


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

    print_status("info", f"Testing connection to Google Gemini API ({DEFAULT_GEMINI_MODEL})...")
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
        print_status("info", "Key saved to .env; Gemini availability depends on quota/network.")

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

    print_status("info", "AI preference saved to config.json (AI + ML Analysis).")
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
    """Print a text artifact file cleanly in the terminal."""
    if not path.exists() or not path.is_file():
        print_status("warn", f"Artifact not found: {path}")
        return
    print_section(title)
    try:
        print(path.read_text(encoding="utf-8", errors="replace"))
    except OSError as exc:
        print_status("err", f"Could not read {path.name}: {exc}")


def _preview_csv_anomalies(csv_path: Path) -> None:
    """Display top flagged anomalies (or top rows) from anomaly_results.csv."""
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
    print(f"  Total Rows: {len(df)} | Flagged Anomalies: {len(anomalies)}")
    preview_df = anomalies.sort_values(by="anomaly_score", ascending=True).head(15) if not anomalies.empty else df.head(10)
    for _, row in preview_df.iterrows():
        print(
            f"  - #{str(row.get('record_id', '-')):<4} | "
            f"Label: {str(row.get('ml_label', '-')):<7} | "
            f"Score: {float(row.get('anomaly_score', 0.0)):>7.4f} | "
            f"IP: {str(row.get('ip_address', '-')):<15} | "
            f"User: {str(row.get('username', '-')):<12} | "
            f"Event: {str(row.get('event_type', '-'))}"
        )


def _inspect_case_menu(case_info: dict[str, Any]) -> None:
    """Interactive viewer for a selected historical investigation case."""
    summary = case_info["summary"]
    while True:
        print_section(f"CASE DETAILS — {case_info['case_name']}")
        print(f"  Folder Name      : {case_info['folder_name']}")
        print(f"  Created At       : {case_info['created_at']}")
        print(f"  Evidence File    : {case_info['evidence_filename']}")
        print(f"  Analysis Mode    : {case_info['analysis_mode']}")
        print(f"  Available Files  : {case_info['availability']}")
        if summary:
            print(
                f"  Records / Anom.  : {summary.get('total_parsed_records', '-')} total | "
                f"Normal={summary.get('normal_record_count', '-')} | "
                f"Anomaly={summary.get('anomaly_record_count', '-')}"
            )
            print(f"  SHA-256 Hash     : {summary.get('sha256_hash', 'Unknown')}")
            print(
                f"  Gemini AI        : {summary.get('gemini_ai_status', 'Unknown')} "
                f"(model: {summary.get('gemini_model') or 'None'})"
            )

        print(
            "\n  [1] View Forensic Report (reports/forensic_report.txt)\n"
            "  [2] View Case Summary & Evidence Hash (JSON + SHA-256 record)\n"
            "  [3] Preview Anomaly Results (analysis/anomaly_results.csv)\n"
            "  [4] Open Case Folder in File Manager\n"
            "  [B] Back to Previous Cases List"
        )
        choice = input(f"\n{UI.GREEN}{UI.BOLD}case > {UI.RESET}").strip().lower()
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
        print_section("PREVIOUS INVESTIGATION CASES & REPORTS")
        cases = discover_previous_cases(output_dir)
        if not cases:
            print_status("warn", f"No case folders found in {output_dir.resolve()}.")
            print_status("info", "Run a forensic analysis first to create an organized case folder.")
            return

        print(f"  Output Root: {output_dir.resolve()}\n")
        for idx, item in enumerate(cases, start=1):
            print(
                f"  [{idx}] {item['case_name']}\n"
                f"      Folder   : {item['folder_name']}\n"
                f"      Created  : {item['created_at']} | Evidence: {item['evidence_filename']}\n"
                f"      Mode     : {item['analysis_mode']} | Reports: {item['availability']}"
            )

        print("\n  [B] Back / Return")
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


def _format_ai_analysis_for_terminal(ai_text: str, term_width: int) -> list[str]:
    """Format AI text with clean headings, wrapped bullet points, and readable spacing."""
    wrap_width = max(48, min(84, term_width - 4))
    formatted: list[str] = []

    for raw_line in ai_text.splitlines():
        cleaned = raw_line.strip()
        if not cleaned:
            continue
        cleaned = cleaned.replace("**", "").replace("__", "").replace("`", "")

        if re.match(r"^[1-4]\.\s+\S+", cleaned):
            if formatted:
                formatted.append("")
            formatted.append(f"  {UI.CYAN}{UI.BOLD}{cleaned}{UI.RESET}")
            continue

        if cleaned.startswith(("- ", "* ", "• ")):
            bullet_body = cleaned[2:].strip()
            wrapped = textwrap.fill(
                bullet_body,
                width=wrap_width,
                initial_indent="    - ",
                subsequent_indent="      ",
            )
            formatted.extend(wrapped.splitlines())
            continue

        wrapped = textwrap.fill(
            cleaned,
            width=wrap_width,
            initial_indent="  ",
            subsequent_indent="  ",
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
    """Display concise, beginner-friendly forensic analysis findings in the terminal."""
    term_width = get_terminal_width()
    wrap_width = max(48, min(84, term_width - 4))
    print_section(f"FORENSIC ANALYSIS SUMMARY — {case_name} ({dataset_category})")

    print(f"\n{UI.CYAN}{UI.BOLD}[1] Evidence File Integrity (SHA-256 Read-Only Check){UI.RESET}")
    print(f"  - File Name   : {integrity['file_name']}")
    print(f"  - File Size   : {integrity['file_size_human']} ({integrity['file_size_bytes']} bytes)")
    print(f"  - SHA-256     : {UI.GREEN}{integrity['sha256']}{UI.RESET}")
    preserved_ok = integrity["sha256"] == post_sha256
    preserved_color = UI.GREEN if preserved_ok else UI.RED
    preserved_msg = "YES (original file untouched)" if preserved_ok else "NO (hash changed!)"
    print(f"  - Preserved   : {preserved_color}{preserved_msg}{UI.RESET}")

    print(f"\n{UI.CYAN}{UI.BOLD}[2] Log Analysis Summary{UI.RESET}")
    print(f"  - Records Parsed : {stats['total_records']}")
    print(f"  - Time Window    : {stats['first_timestamp']}  -->  {stats['last_timestamp']}")
    print(f"  - Unique Users   : {stats['unique_users']} | Unique IPs: {stats['unique_ips']}")
    print("  - Event Breakdown:")
    total_recs = max(1, stats["total_records"])
    for event_name, count in stats["event_counts"].items():
        pct = (count / total_recs) * 100
        print(f"      * {event_name:<20}: {count:<5} ({pct:.1f}%)")

    print(f"\n{UI.CYAN}{UI.BOLD}[3] AI/ML Anomaly Detection (Scikit-learn Isolation Forest){UI.RESET}")
    print(f"  - Contamination  : {contamination} (flags ~{contamination * 100:.0f}% rarest patterns)")
    print(f"  - Normal Records : {UI.GREEN}{stats['normal_count']}{UI.RESET} (match baseline activity)")
    print(f"  - Anomaly Records: {UI.YELLOW}{stats['anomaly_count']}{UI.RESET} (statistical outliers to review)")
    if ml_warning:
        print_status("warn", ml_warning)

    print(f"\n  {UI.YELLOW}{UI.BOLD}[Beginner Forensic Note]{UI.RESET}")
    note_clean = " ".join(line.strip() for line in FORENSIC_DISCLAIMER.splitlines() if line.strip())
    for wrapped_line in textwrap.fill(
        note_clean,
        width=wrap_width,
        initial_indent="    ",
        subsequent_indent="    ",
    ).splitlines():
        print(f"{UI.GREY}{wrapped_line}{UI.RESET}")

    print(f"\n{UI.CYAN}{UI.BOLD}[4] Top Flagged Anomalies (Lowest Score = Strongest Outlier){UI.RESET}")
    if anomalies_df.empty:
        print("  - No anomalies flagged under current settings.")
    else:
        for _, row in anomalies_df.head(10).iterrows():
            print(
                f"  - #{row['record_id']:<4} | Score: {row['anomaly_score']:>7.4f} | "
                f"IP: {row['ip_address']:<15} | User: {row['username']:<12} | "
                f"Event: {row['event_type']}"
            )

    status_color = UI.GREEN if ai_status.startswith("COMPLETED") else UI.YELLOW
    print(f"\n{UI.CYAN}{UI.BOLD}[5] Google Gemini AI Forensic Interpretation {status_color}[{ai_status}]{UI.RESET}")
    for line in _format_ai_analysis_for_terminal(ai_analysis, term_width):
        print(line)

    print(f"\n{UI.CYAN}{UI.BOLD}[6] Case Output Files Written{UI.RESET}")
    print(f"  - Case Directory : {UI.CYAN}{case_dir}{UI.RESET}")
    print(f"  - Evidence Hash  : {UI.GREEN}{evidence_hash_path}{UI.RESET}")
    print(f"  - CSV Findings   : {UI.GREEN}{csv_output_path}{UI.RESET}")
    print(f"  - TXT Report     : {UI.GREEN}{report_output_path}{UI.RESET}")
    print(f"  - Case Summary   : {UI.GREEN}{case_summary_path}{UI.RESET}")
    print(f"{UI.BLUE}{'-' * min(76, term_width)}{UI.RESET}\n")


# ---------------------------------------------------------------------------
# Core Analysis Pipeline (Shared by CLI & Interactive Menu)
# ---------------------------------------------------------------------------

def print_progress_bar(percent: int, label: str) -> None:
    """Display a cross-platform ASCII progress bar for analysis stages."""
    width = 20
    filled = max(0, min(width, int(round((percent / 100.0) * width))))
    bar = "#" * filled + "-" * (width - filled)
    print(f"{UI.CYAN}[{bar}] {percent:>3}%{UI.RESET}  {label}")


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

    print_section("CASE CREATED SUCCESSFULLY")
    print(f"  Case Name        : {UI.CYAN}{UI.BOLD}{resolved_case_name}{UI.RESET}")
    print(f"  Evidence         : {integrity['file_name']} ({integrity['file_size_human']})")
    print(f"  Output Directory : {UI.GREEN}{case_dir}{UI.RESET}")
    print(f"  Analysis Mode    : {analysis_mode_label}\n")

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
    """Display a clean exit screen."""
    width = min(64, get_terminal_width() - 2)
    line = "-" * width
    print(f"\n{UI.BLUE}{line}{UI.RESET}")
    print(f"{UI.CYAN}{UI.BOLD}  Session Closed — {APP_NAME} v{TOOL_VERSION}{UI.RESET}")
    print(f"{UI.GREY}  Original evidence files remained read-only and unmodified.{UI.RESET}")
    print(f"{UI.GREY}  Saved reports are stored in: ./output/{UI.RESET}")
    print(f"{UI.BLUE}{line}{UI.RESET}\n")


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
        print_status("info", f"Checking Gemini API key ({mask_api_key(key)}) via {source}...")
        conn_state, conn_msg = test_gemini_connection(key, model_name=DEFAULT_GEMINI_MODEL)
        state.gemini_status = conn_state
        state.gemini_detail = conn_msg


def show_help_guide() -> None:
    """Display a beginner-friendly Help & Usage screen inside the interactive CLI."""
    print_section(f"HELP & BEGINNER GUIDE — {APP_NAME} v{TOOL_VERSION}")

    print(f"\n{UI.CYAN}{UI.BOLD}1. What Does K-FORENSIC AI Do?{UI.RESET}")
    print("  - Verifies evidence integrity with SHA-256 without changing original files.")
    print("  - Parses CSV, TXT, and LOG files (timestamps, usernames, IPs, events).")
    print("  - Uses Scikit-learn Isolation Forest to flag unusual statistical outliers.")
    print("  - Optionally uses Google Gemini AI to explain findings in plain English.")

    print(f"\n{UI.CYAN}{UI.BOLD}2. Key Forensic Terms (Beginner Friendly){UI.RESET}")
    print("  - SHA-256          : A unique digital fingerprint proving evidence stayed untouched.")
    print("  - Isolation Forest : ML algorithm that spots rare records (anomalies).")
    print("                       Note: An anomaly is a lead to check, NOT proof of hacking.")
    print("  - Contamination    : Expected outlier share (default 0.05 = ~5% rarest rows).")

    print(f"\n{UI.CYAN}{UI.BOLD}3. Case-Based Output Structure (./output/){UI.RESET}")
    print("  Each run creates its own unique folder so old reports are never overwritten:")
    print("    output/<CaseName>_YYYYMMDD_HHMMSS/")
    print("      |-- evidence/evidence_hash.txt     (Pre & post SHA-256 proof)")
    print("      |-- analysis/anomaly_results.csv   (Every row + score + Normal/Anomaly)")
    print("      |-- reports/forensic_report.txt    (Complete printable report)")
    print("      `-- case_summary.json              (Structured case metadata)")

    print(f"\n{UI.CYAN}{UI.BOLD}4. Guided 9-Step Wizard Controls{UI.RESET}")
    print("  - [1..9] Pick numbered options   | [B] Go Back one step   | [0] Cancel/Exit")
    print("  - [H]    Open this Help guide    | Previous Cases lets you inspect past runs.")

    print(f"\n{UI.CYAN}{UI.BOLD}5. Quick Direct CLI Commands{UI.RESET}")
    print("  - Interactive wizard   : python main.py")
    print("  - Analyze sample CSV   : python main.py -i dataset/sample_auth_logs.csv")
    print("  - Real dataset + case  : python main.py -i dataset/OpenSSH_2k.log --case-name \"SSH Audit\"")
    print("  - Offline Local ML     : python main.py -i dataset/OpenSSH_2k.log --skip-ai")
    print("  - Previous cases list  : python main.py --previous-reports")
    print("  - SHA-256 check only   : python main.py --hash dataset/OpenSSH_2k.log")

    print(f"\n{UI.CYAN}{UI.BOLD}6. Quick Troubleshooting{UI.RESET}")
    print("  - Gemini slow/busy     : Press Ctrl+C if stuck; app auto-switches working models.")
    print("  - API key setup        : Stored safely in local .env (never printed in reports).")
    print("  - Windows venv blocked : Run 'Set-ExecutionPolicy -Scope Process Bypass' first.")
    input(f"\n{UI.GREY}Press Enter to return...{UI.RESET}")


def wizard_step_1_ai_config(state: WizardState) -> int:
    """
    STEP 1 OF 9: AI CONFIGURATION.
    Returns next step number (2) or 0 to cancel/exit.
    """
    print_section("STEP 1 OF 9: AI CONFIGURATION")
    cfg = load_config()
    refresh_state_api_status(state, run_check=(state.gemini_status == "NOT_CONFIGURED" or state.api_key is None))

    while True:
        key, source = get_configured_api_key()
        state.api_key = key
        state.key_source = source

        if key:
            print_status("ok", f"Gemini API Key : Configured ({mask_api_key(key)})")
            print_status("info", f"Key Source     : {source}")
            if state.gemini_status == "ACTIVE":
                print_status("ok", state.gemini_detail)
            elif state.gemini_status == "INVALID":
                print_status("err", state.gemini_detail)
            else:
                print_status("warn", state.gemini_detail)

            print(
                "\n  [1] Continue with current configuration\n"
                "  [2] Update / Replace Gemini API Key\n"
                "  [3] Remove Saved Key and Use Local ML Only\n"
                "  [4] View Previous Cases & Reports\n"
                "  [H] Help and Beginner Guide\n"
                "  [0] Cancel / Exit"
            )
            choice = input(f"\n{UI.GREEN}{UI.BOLD}step 1 > {UI.RESET}").strip()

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

        print(
            "\n  [1] Enter Gemini API Key\n"
            "  [2] Continue Without AI\n"
            "  [3] View Previous Cases & Reports\n"
            "  [H] Help and Beginner Guide\n"
            "  [0] Cancel / Exit"
        )
        choice = input(f"\n{UI.GREEN}{UI.BOLD}step 1 > {UI.RESET}").strip()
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
    print_section("STEP 2 OF 9: SELECT ANALYSIS MODE")
    current_label = "AI + ML Analysis" if state.analysis_mode == "ai_ml" else "Local ML Only"
    print_status("info", f"Current selection: {current_label}")
    print(
        "\n  [1] AI + ML Analysis (Isolation Forest + Google Gemini interpretation)\n"
        "  [2] Local ML Only    (Offline Scikit-learn Isolation Forest only)\n"
        "  [B] Back to Step 1\n"
        "  [0] Cancel"
    )

    while True:
        choice = input(f"\n{UI.GREEN}{UI.BOLD}step 2 > {UI.RESET}").strip()
        if choice == "1":
            if not state.api_key or state.gemini_status == "INVALID":
                print_status(
                    "warn",
                    "AI + ML Analysis requires a valid Gemini API key "
                    f"(current status: {state.gemini_status}).",
                )
                print("  [1] Enter / Update Gemini API Key now")
                print("  [2] Continue with Local ML Only instead")
                print("  [B] Back")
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
    print_section("STEP 3 OF 9: SELECT EVIDENCE SOURCE")
    print_status("info", "Select a dataset from ./dataset/ or enter any custom CSV/TXT/LOG path.")
    print_status("info", "Original evidence files are opened strictly read-only and never modified.")

    datasets = list_available_datasets()
    print(f"\n{UI.CYAN}Available datasets in ./dataset/:{UI.RESET}")
    if datasets:
        for idx, path in enumerate(datasets, start=1):
            size_str = format_file_size(path.stat().st_size)
            category = classify_dataset_source(path, "auto")
            print(f"  [{idx}] {path.name:<26} | {size_str:>10} | {category}")
    else:
        print("  (No .csv/.txt/.log files currently found in ./dataset/)")

    if state.input_path is not None:
        print_status("info", f"Previously selected: {state.input_path.name} (press Enter to keep)")

    print("  [B] Back to Step 2  |  [0] Cancel")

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
    print_section("STEP 4 OF 9: EVIDENCE INTEGRITY")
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
    print(f"\n  File Name     : {info['file_name']}")
    print(f"  Resolved Path : {info['file_path']}")
    print(f"  File Size     : {info['file_size_human']} ({info['file_size_bytes']} bytes)")
    print(f"  SHA-256       : {UI.GREEN}{UI.BOLD}{info['sha256']}{UI.RESET}")
    print(f"\n  {UI.GREY}This hash is recorded in your report and re-verified after analysis{UI.RESET}")
    print(f"  {UI.GREY}to prove original evidence remained unmodified.{UI.RESET}")
    print("\n  [1] Continue (or press Enter)  |  [B] Back to Step 3  |  [0] Cancel")

    while True:
        choice = input(f"\n{UI.GREEN}{UI.BOLD}step 4 > {UI.RESET}").strip()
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
    print_section("STEP 5 OF 9: ANALYSIS SETTINGS")
    print_status(
        "info",
        "Isolation Forest 'contamination' estimates the proportion of unusual entries "
        "(0.0 < value <= 0.5). Default 0.05 flags roughly the top 5% strongest outliers.",
    )
    print(f"\n  Current Contamination Setting: {UI.CYAN}{UI.BOLD}{state.contamination}{UI.RESET}")
    print("  [Enter] Keep current value  |  [B] Back to Step 4  |  [0] Cancel")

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
    print_section("STEP 6 OF 9: CASE CONFIGURATION")
    if state.input_path is None:
        return 3

    auto_name = state.input_path.stem
    print_status(
        "info",
        "Each analysis creates a unique, isolated case folder inside ./output/ "
        "so previous investigations are never overwritten.",
    )
    print("\n  CASE CONFIGURATION")
    print(f"    [1] Automatic Case Name (uses dataset filename: {auto_name})")
    print("    [2] Enter Custom Case Name")
    print("    [B] Back to Step 5  |  [0] Cancel")

    while True:
        choice = input(f"\n{UI.GREEN}{UI.BOLD}step 6 > {UI.RESET}").strip()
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
    print_section("STEP 7 OF 9: REVIEW SELECTIONS")
    assert state.input_path is not None and state.integrity is not None
    resolved_case = state.case_name.strip() or state.input_path.stem
    folder_preview = f"./output/{sanitize_case_name(resolved_case)}_YYYYMMDD_HHMMSS/"
    mode_label = "AI + ML Analysis (Gemini + Isolation Forest)" if state.analysis_mode == "ai_ml" else "Local ML Only (Isolation Forest)"
    gemini_label = (
        f"{state.gemini_status} ({state.key_source})"
        if state.analysis_mode == "ai_ml"
        else "Disabled (Local ML Only)"
    )

    print(f"  Case Name          : {UI.CYAN}{resolved_case}{UI.RESET}")
    print(f"  Case Folder Format : {folder_preview}")
    print(f"  Dataset            : {state.integrity['file_name']} ({state.input_path})")
    print(f"  File Size          : {state.integrity['file_size_human']} ({state.integrity['file_size_bytes']} bytes)")
    print(f"  Source Type        : {state.dataset_category}")
    print(f"  Analysis Mode      : {UI.CYAN}{mode_label}{UI.RESET}")
    print(f"  Gemini Status      : {gemini_label}")
    print(f"  Contamination      : {state.contamination}")
    print(f"  SHA-256 (Pre-Run)  : {UI.GREEN}{state.integrity['sha256']}{UI.RESET}")

    print(
        "\n  [1] Confirm and Start Analysis\n"
        "  [2] Go Back and Change Settings\n"
        "  [0] Cancel"
    )

    while True:
        choice = input(f"\n{UI.GREEN}{UI.BOLD}step 7 > {UI.RESET}").strip()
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
    print_section("STEP 8 OF 9: AUTOMATIC EXECUTION")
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
    print_section("STEP 9 OF 9: RESULTS")
    if state.last_result and "summary_kwargs" in state.last_result:
        print_terminal_summary(**state.last_result["summary_kwargs"])

    print(
        "\n  [1] Analyze Another Dataset\n"
        "  [2] Open Current Case Folder\n"
        "  [3] View Previous Cases & Reports\n"
        "  [H] Help and Beginner Guide\n"
        "  [4] Exit"
    )

    while True:
        choice = input(f"\n{UI.GREEN}{UI.BOLD}step 9 > {UI.RESET}").strip()
        if choice == "1":
            return 2
        if choice == "2":
            target_dir = (
                Path(state.last_result["case_dir"])
                if state.last_result and "case_dir" in state.last_result
                else DEFAULT_OUTPUT_DIR
            )
            open_output_folder(target_dir)
            print(
                "\n  [1] Analyze Another Dataset\n"
                "  [2] Open Current Case Folder\n"
                "  [3] View Previous Cases & Reports\n"
                "  [H] Help and Beginner Guide\n"
                "  [4] Exit"
            )
            continue
        if choice == "3":
            browse_previous_cases(DEFAULT_OUTPUT_DIR)
            print(
                "\n  [1] Analyze Another Dataset\n"
                "  [2] Open Current Case Folder\n"
                "  [3] View Previous Cases & Reports\n"
                "  [H] Help and Beginner Guide\n"
                "  [4] Exit"
            )
            continue
        if choice.lower() in ("h", "?"):
            show_help_guide()
            print(
                "\n  [1] Analyze Another Dataset\n"
                "  [2] Open Current Case Folder\n"
                "  [3] View Previous Cases & Reports\n"
                "  [H] Help and Beginner Guide\n"
                "  [4] Exit"
            )
            continue
        if choice in ("4", "0"):
            return 0
        print_status("warn", f"Invalid choice '{choice}'. Enter 1, 2, 3, 4, or H.")


def run_guided_wizard() -> int:
    """Run the 9-step guided interactive forensic analysis wizard."""
    print(f"\n{UI.CYAN}{UI.BOLD}WELCOME TO {APP_NAME}{UI.RESET}")
    print(f"{UI.WHITE}Guided Digital Forensic Analysis{UI.RESET}")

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

        print_status("ok", "SHA-256 hash computed in read-only mode:")
        print(f"  File Name : {info['file_name']}")
        print(f"  Full Path : {info['file_path']}")
        print(f"  File Size : {info['file_size_human']} ({info['file_size_bytes']} bytes)")
        print(f"  SHA-256   : {UI.GREEN}{UI.BOLD}{info['sha256']}{UI.RESET}")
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
