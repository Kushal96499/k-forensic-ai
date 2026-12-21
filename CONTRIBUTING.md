# Contributing to K-FORENSIC AI

Thank you for your interest in contributing to **K-FORENSIC AI**.

## Development Setup

1. Fork and clone the repository.
2. Create a Python 3 virtual environment and install dependencies:
   - Windows PowerShell: `python -m venv .venv; .\.venv\Scripts\Activate.ps1; pip install -r requirements.txt`
   - Linux / Kali: `python3 -m venv .venv && source .venv/bin/activate && pip install -r requirements.txt`
3. Copy `.env.example` to `.env` only if testing Gemini integration.

## Guidelines

- Keep the tool lightweight, terminal-only, and beginner-friendly.
- Use `pathlib.Path` for all filesystem operations and avoid OS-specific assumptions.
- Preserve read-only evidence handling (never modify input evidence files).
- Do not hardcode API keys or commit `.env`, `config.json`, `.venv/`, or `output/` case folders.
- Verify syntax (`python -m py_compile main.py`), `--help`, `--version`, `--hash`, and `--skip-ai` analysis before submitting changes.
