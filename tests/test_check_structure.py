"""Synthetic tests for structure counts and the real CLI contract."""
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / 'tools' / 'check_structure.py'
SPEC = importlib.util.spec_from_file_location('structure_checker', CLI)
checker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(checker)

MANIFEST = 'docs/repo-structure.json'
POLICY = {
    'root_files': ['README.md', 'LICENSE'],
    'required_root_files': ['README.md'],
    'directories': {'src': ['.py'], 'docs': ['.json', '.md']},
    'required_by_directory': {'docs': ['repo-structure.json'], 'src': ['example.py']},
    'forbidden_paths': [],
}
CLEAN = frozenset({'README.md', MANIFEST, 'src/example.py'})
FIXTURE_TEXT = 'ZZ synthetic structure fixture'


class StructureCountsTests(unittest.TestCase):
    def test_clean_layout_has_no_violations(self):
        paths = CLEAN | {'LICENSE', 'docs/optional.md', 'src/optional.py'}
        self.assertEqual(checker.violations(paths, POLICY), 0)

    def test_missing_entries_and_disallowed_extension_have_exact_counts(self):
        cases = (
            ('root', CLEAN - {'README.md'}, 1),
            ('per-directory', CLEAN - {'src/example.py'}, 1),
            ('extension', CLEAN | {'src/zz-disallowed.txt'}, 1),
            ('combined', (CLEAN - {'README.md', 'src/example.py'}) | {'src/zz-disallowed.txt'}, 3),
        )
        for case, paths, expected in cases:
            with self.subTest(case=case):
                self.assertEqual(checker.violations(paths, POLICY), expected)


class StructureCliTests(unittest.TestCase):
    def run_fixture(self, paths, manifest):
        with tempfile.TemporaryDirectory(prefix='zz-structure-') as directory:
            root = Path(directory)
            subprocess.run(['git', 'init', '-q'], cwd=root, check=True, timeout=10)
            for name in sorted(paths):
                target = root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(manifest if name == MANIFEST else FIXTURE_TEXT, encoding='utf-8')
            subprocess.run(['git', 'add', '--', '.'], cwd=root, check=True, timeout=10)
            return subprocess.run(
                [sys.executable, '-I', str(CLI)], cwd=root,
                capture_output=True, text=True, check=False, timeout=15,
            )

    def test_success_violations_and_error_are_counts_only(self):
        manifest = json.dumps(POLICY)
        cases = (
            ('pass', CLEAN, manifest, 0, {'structure_violations': 0}),
            ('violations', (CLEAN - {'README.md', 'src/example.py'}) | {'src/zz-disallowed.txt'},
             manifest, 1, {'structure_violations': 3}),
            ('missing manifest', CLEAN - {MANIFEST}, manifest, 2, {'status': 'error'}),
            ('invalid manifest', CLEAN, 'not JSON: ' + FIXTURE_TEXT, 2, {'status': 'error'}),
        )
        for case, paths, rules, code, payload in cases:
            with self.subTest(case=case):
                result = self.run_fixture(paths, rules)
                self.assertEqual(result.returncode, code)
                self.assertEqual(result.stderr, '')
                self.assertEqual(len(result.stdout.splitlines()), 1)
                self.assertEqual(json.loads(result.stdout), payload)
                for forbidden in (FIXTURE_TEXT, 'zz-structure-', 'zz-disallowed.txt', MANIFEST):
                    self.assertNotIn(forbidden, result.stdout + result.stderr)


if __name__ == '__main__':
    unittest.main()
