"""Tests for the Python 3.11 engine/action runtime floor."""
import importlib.util
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
RUNTIME_PATH = SRC / "repo_checks" / "runtime.py"
PREFLIGHT = ROOT / "tools" / "require_python.sh"

_spec = importlib.util.spec_from_file_location("repo_checks_runtime_test", RUNTIME_PATH)
runtime = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(runtime)


class PythonRuntimeTests(unittest.TestCase):
    def test_supported_versions_include_floor_and_current_runner(self):
        for version in ((3, 11, 0), (3, 12, 3)):
            with self.subTest(version=version):
                stderr = io.StringIO()
                self.assertTrue(runtime.require_supported_python(version, stderr))
                self.assertEqual("", stderr.getvalue())

    def test_old_version_rejected_with_clear_error(self):
        stderr = io.StringIO()
        self.assertFalse(runtime.require_supported_python((3, 10, 12), stderr))
        self.assertEqual(
            "repo-checks: Python 3.11 or newer is required; found 3.10.12.\n",
            stderr.getvalue(),
        )

    def test_shell_preflight_reports_missing_python3_before_running_checks(self):
        with tempfile.TemporaryDirectory() as path:
            env = dict(os.environ, PATH=path)
            result = subprocess.run(
                ["/bin/bash", str(PREFLIGHT)], env=env,
                capture_output=True, text=True,
            )
        self.assertEqual(2, result.returncode)
        self.assertIn("python3 was not found", result.stderr)

    def test_shell_preflight_propagates_old_version_error(self):
        with tempfile.TemporaryDirectory() as temp:
            bindir = Path(temp)
            fake = bindir / "python3"
            fake.write_text(
                "#!/bin/sh\n"
                "case \"${FAKE_PYTHON_VERSION:-3.10.12}\" in\n"
                "  3.10.*) printf '%s\\n' 'repo-checks: Python 3.11 or newer is required; found 3.10.12.' >&2; exit 2 ;;\n"
                "  *) printf 'repo-checks: using Python %s\\n' \"$FAKE_PYTHON_VERSION\" ;;\n"
                "esac\n"
            )
            fake.chmod(0o755)
            env = dict(os.environ, PATH=temp, FAKE_PYTHON_VERSION="3.10.12")
            result = subprocess.run(
                ["/bin/bash", str(PREFLIGHT)], env=env,
                capture_output=True, text=True,
            )
        self.assertEqual(2, result.returncode)
        self.assertIn("Python 3.11 or newer is required", result.stderr)

    def test_shell_preflight_accepts_311_and_runner_version(self):
        with tempfile.TemporaryDirectory() as temp:
            bindir = Path(temp)
            fake = bindir / "python3"
            fake.write_text(
                "#!/bin/sh\n"
                "printf 'repo-checks: using Python %s\\n' \"$FAKE_PYTHON_VERSION\"\n"
            )
            fake.chmod(0o755)
            for version in ("3.11.0", "3.12.3"):
                env = dict(os.environ, PATH=temp, FAKE_PYTHON_VERSION=version)
                result = subprocess.run(
                    ["/bin/bash", str(PREFLIGHT)], env=env,
                    capture_output=True, text=True,
                )
                with self.subTest(version=version):
                    self.assertEqual(0, result.returncode, result.stderr)
                    self.assertIn(version, result.stdout)

    def test_package_import_gate_matches_the_running_interpreter(self):
        code = "import sys; sys.path.insert(0, %r); import repo_checks" % str(SRC)
        result = subprocess.run(
            [sys.executable, "-I", "-c", code],
            capture_output=True, text=True,
        )
        if sys.version_info < (3, 11):
            self.assertEqual(2, result.returncode)
            self.assertIn("Python 3.11 or newer is required", result.stderr)
        else:
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertEqual("", result.stderr)

    def test_python_actions_preflight_before_running_engine(self):
        actions = sorted((ROOT / "actions").glob("*/action.yml"))
        python_actions = [p for p in actions if "python3 -I" in p.read_text()]
        self.assertGreaterEqual(len(python_actions), 5)
        for path in python_actions:
            text = path.read_text()
            with self.subTest(action=str(path.relative_to(ROOT))):
                preflight = text.find("require_python.sh")
                engine = text.find("python3 -I")
                self.assertGreaterEqual(preflight, 0)
                self.assertLess(preflight, engine)

    def test_ci_tests_floor_and_live_runner_system_python(self):
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        self.assertIn("matrix:", workflow)
        self.assertIn('python: ["3.11", "runner"]', workflow)
        self.assertIn("python3 -I -c", (ROOT / "tools/require_python.sh").read_text())
        self.assertIn("actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0", workflow)
        self.assertIn("bash tools/require_python.sh", workflow)
        self.assertIn("id: python_runtime_preflight", workflow)
        self.assertIn("if: always() && steps.python_runtime_preflight.outcome == 'success'", workflow)
        self.assertIn("  engine_matrix:", workflow)
        self.assertIn("  engine:\n    name: engine\n    if: always()\n    needs: engine_matrix", workflow)
        self.assertIn("needs.engine_matrix.result", workflow)


if __name__ == "__main__":
    unittest.main()
