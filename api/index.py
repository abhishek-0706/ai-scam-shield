"""Vercel serverless entry point.

Vercel's Python runtime looks for an ASGI application called `app` in this file.
`vercel.json` rewrites every /api/* path here, and FastAPI routes from the
original path, so one function serves the whole API with one cold start.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from shield.api import app  # noqa: E402

__all__ = ["app"]
