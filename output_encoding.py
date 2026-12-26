"""Write UTF-8 when the output goes to a pipe or a file.

Python picks the locale's encoding for output that is not a terminal. On
Windows that is usually cp1252, which has no ``→``, ``─`` or ``✓``, so a
command read by an agent or redirected to a file stopped with a
UnicodeEncodeError. Python 3.15 makes UTF-8 the default for the same reason.

A substitute character is not an option here: the same streams carry secrets
and notes, and a silent ``?`` in one of those is worse than an error.
"""
from __future__ import annotations

import codecs
import sys


def use_utf8_when_captured() -> None:
    """Switch stdout and stderr to UTF-8, unless they are a terminal."""
    for stream in (sys.stdout, sys.stderr):
        try:
            if stream.isatty() or codecs.lookup(stream.encoding).name == "utf-8":
                continue
            stream.reconfigure(encoding="utf-8")
        except (AttributeError, LookupError, TypeError, ValueError, OSError):
            # No stream (pythonw), a replaced one, or a closed one: leave it as it is.
            continue
