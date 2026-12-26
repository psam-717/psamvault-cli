"""Output that is captured, piped or redirected must not depend on the locale's encoding.

PYTHONIOENCODING gives the child the cp1252 streams that Windows gives it (issue 136).
"""
import os
import pathlib
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent


def run(tmp_path, *args, code=None):
    env = {
        **os.environ,
        "HOME": str(tmp_path),
        "USERPROFILE": str(tmp_path),
        "PYTHONIOENCODING": "cp1252",
        "PYTHONUTF8": "0",
    }
    command = [sys.executable, "-c", code] if code else [sys.executable, "main.py", *args]
    return subprocess.run(command, cwd=ROOT, env=env, capture_output=True, stdin=subprocess.DEVNULL, timeout=60)


@pytest.mark.parametrize("args", [
    ("policy",),
    ("policy", "mcp-use"),
    ("policy", "tools"),
    ("policy", "hosts"),
    ("policy", "paths"),
    ("policy", "allow-shell"),
    ("changelog",),
])
def test_a_captured_command_prints_its_symbols(tmp_path, args):
    result = run(tmp_path, *args)
    assert result.returncode == 0, result.stderr.decode("utf-8", "replace")
    assert "─" in result.stdout.decode("utf-8")


def test_an_error_is_readable_when_captured(tmp_path):
    result = run(tmp_path, "policy", "mode", "enforce", "pypi")
    assert result.returncode == 1
    assert b"UnicodeEncodeError" not in result.stderr
    assert "✗" in (result.stdout + result.stderr).decode("utf-8")


def test_text_outside_cp1252_arrives_unchanged(tmp_path):
    result = run(tmp_path, code="import main; print('pässwörd-密码-✓')")
    assert result.stdout.decode("utf-8").strip() == "pässwörd-密码-✓"


def test_a_terminal_keeps_its_own_encoding(monkeypatch):
    import output_encoding

    class Terminal:
        encoding = "cp1252"

        def isatty(self):
            return True

        def reconfigure(self, **_):
            raise AssertionError("a terminal was changed")

    monkeypatch.setattr(sys, "stdout", Terminal())
    monkeypatch.setattr(sys, "stderr", None)
    output_encoding.use_utf8_when_captured()
