"""Boundary regressions for the isolated action's fixed tracked-file budget."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
MIB = 1024 * 1024


class PrivacyActionBudgetTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.workspace = Path(temp.name)
        self.root = self.workspace / 'caller'
        self.root.mkdir()
        subprocess.run(['git', 'init', '-q', self.root], check=True)

    def track(self, name, data):
        (self.root / name).write_bytes(data)
        subprocess.run(['git', '-C', self.root, 'add', '--', name], check=True)

    def run_scan(self, action):
        env = dict(os.environ, GITHUB_WORKSPACE=str(self.workspace), CHECK_ROOT=str(self.root))
        env.pop('GITHUB_OUTPUT', None)
        command = ['actions/privacy/bootstrap.py'] if action else ['tools/privacy_scan.py', '--root', str(self.root)]
        result = subprocess.run([sys.executable, '-I', ROOT / command[0], *command[1:]],
                                capture_output=True, text=True, env=env, timeout=35)
        return result, json.loads(result.stdout)

    def test_cli_keeps_exact_two_mib_limit_action_accepts_one_byte_more(self):
        for size, expected_cli in ((2 * MIB, 0), (2 * MIB + 1, 2)):
            with self.subTest(size=size):
                self.track('data.txt', b' ' * size)
                cli, _ = self.run_scan(action=False)
                self.assertEqual(expected_cli, cli.returncode)
        action, report = self.run_scan(action=True)
        self.assertEqual(0, action.returncode)
        self.assertEqual(('pass', 1), (report['status'], report['text_files']))

    def test_action_scans_to_exact_eight_mib_and_finding_returns_one(self):
        sample = b'fixture' + b'@' + b'privacy-sentinel.test'
        self.track('large.txt', b' ' * (8 * MIB - len(sample)) + sample)
        action, report = self.run_scan(action=True)
        self.assertEqual(1, action.returncode)
        self.assertEqual(('findings', 1, 1), (report['status'], report['text_files'], report['counts']['email']))
        self.assertNotIn(sample.decode(), action.stdout + action.stderr)

    def test_action_rejects_one_byte_over_eight_mib_even_if_opaque(self):
        self.track('opaque.bin', b'\0' * (8 * MIB + 1))
        action, report = self.run_scan(action=True)
        self.assertEqual(2, action.returncode)
        self.assertEqual({'schema_version': 1, 'status': 'error'}, report)

    def test_action_keeps_exact_aggregate_cap_including_opaque_input(self):
        for i in range(4):
            self.track(f'opaque-{i}.bin', b'\0' * (8 * MIB))
        action, report = self.run_scan(action=True)
        self.assertEqual(0, action.returncode)
        self.assertEqual(('pass', 0, 4), (report['status'], report['text_files'], report['binary_files_unscanned']))
        self.track('extra.txt', b' ')
        action, report = self.run_scan(action=True)
        self.assertEqual(2, action.returncode)
        self.assertEqual({'schema_version': 1, 'status': 'error'}, report)
