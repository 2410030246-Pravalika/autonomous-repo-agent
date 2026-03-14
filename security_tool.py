#!/usr/bin/env python3
"""
Compatibility launcher.

Allows running:
    python security_tool.py ...
from the project root, while the implementation lives in:
    backend-tools/security_tool.py
"""

from __future__ import annotations

import runpy
from pathlib import Path


if __name__ == "__main__":
    target = Path(__file__).parent / "backend-tools" / "security_tool.py"
    runpy.run_path(str(target), run_name="__main__")
