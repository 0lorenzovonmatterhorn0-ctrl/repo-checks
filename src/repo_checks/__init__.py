"""Local repository checks. No implicit network access."""

from .runtime import require_supported_python

if not require_supported_python():
    raise SystemExit(2)
