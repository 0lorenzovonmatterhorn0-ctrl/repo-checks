"""Python runtime support floor for the repo-checks engine."""

import sys

MINIMUM_SUPPORTED_PYTHON = (3, 11)


def version_text(version_info):
    return ".".join(str(part) for part in version_info[:3])


def minimum_error(version_info):
    if tuple(version_info[:2]) < MINIMUM_SUPPORTED_PYTHON:
        required = ".".join(str(part) for part in MINIMUM_SUPPORTED_PYTHON)
        return (f"repo-checks: Python {required} or newer is required; "
                f"found {version_text(version_info)}.")
    return None


def require_supported_python(version_info=None, stderr=None):
    """Print a stable error and return False when the runtime is below the floor."""
    actual = sys.version_info if version_info is None else version_info
    error = minimum_error(actual)
    if error:
        print(error, file=sys.stderr if stderr is None else stderr)
        return False
    return True
