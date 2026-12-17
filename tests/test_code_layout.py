"""Tests for the in-file code-layout engine and result schema."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parents[1] / 'src'))
from repo_checks import code_layout  # noqa: E402


def make_repo(files: dict) -> tempfile.TemporaryDirectory:
    tmp = tempfile.TemporaryDirectory()
    root = Path(tmp.name)
    subprocess.run(['git', 'init', '-q'], cwd=root, check=True)
    for name, text in files.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding='utf-8')
    subprocess.run(['git', 'add', '-A'], cwd=root, check=True)
    return tmp


def body(lines: int) -> str:
    return '\n'.join('x = %d' % i for i in range(lines)) + '\n'


class ScanTests(unittest.TestCase):
    def test_clean_small_file_passes(self):
        with make_repo({'a.py': 'print(1)\n'}) as tmp:
            result = code_layout.scan(Path(tmp))
        self.assertEqual(result['status'], 'pass')
        self.assertEqual(result['files_scanned'], 1)

    def test_too_long_flagged_with_path_and_lines(self):
        with make_repo({'big.py': body(450)}) as tmp:
            result = code_layout.scan(Path(tmp), max_lines=400, header_threshold=250)
        self.assertEqual(result['status'], 'findings')
        rules = {f['rule'] for f in result['findings']}
        self.assertEqual(rules, {'file_too_long', 'missing_section_headers'})
        item = result['findings'][0]
        self.assertEqual(item['path'], 'big.py')
        self.assertEqual(item['lines'], 450)
        self.assertEqual(result['counts'], {'file_too_long': 1, 'missing_section_headers': 1})

    def test_long_file_with_header_only_missing_size(self):
        text = '# Section: Things\n' + body(300)
        with make_repo({'mid.py': text}) as tmp:
            result = code_layout.scan(Path(tmp), max_lines=400, header_threshold=250)
        self.assertEqual(result['counts'], {'file_too_long': 0, 'missing_section_headers': 0})
        self.assertEqual(result['status'], 'pass')

    def test_header_styles_recognized(self):
        for header in ('# Section: A', '#Section: A', '    // Section: B', '// section: c'):
            text = header + '\n' + body(260)
            with make_repo({'mid.py': text}) as tmp:
                result = code_layout.scan(Path(tmp), max_lines=400, header_threshold=250)
            self.assertEqual(result['status'], 'pass', header)

    def test_section_header_name_must_be_on_the_same_line(self):
        for header, missing in (('# Section:', 1), ('# Section: \t', 1),
                                ('# Section: Example', 0)):
            with self.subTest(header=header):
                with make_repo({'src/example.py': header + '\n' + body(250)}) as tmp:
                    result = code_layout.scan(Path(tmp))
                self.assertEqual(result['status'], 'findings' if missing else 'pass')
                self.assertEqual(result['findings'], [
                    {'path': 'src/example.py', 'rule': 'missing_section_headers', 'lines': 251},
                ] if missing else [])
                self.assertEqual(result['counts'], {
                    'file_too_long': 0, 'missing_section_headers': missing,
                })

    def test_non_source_and_excluded_ignored(self):
        files = {'README.md': body(900), 'data.json': body(900),
                 'vendor/lib.py': body(900), 'gen.min.js': body(900)}
        with make_repo(files) as tmp:
            result = code_layout.scan(Path(tmp))
        self.assertEqual(result['status'], 'pass')
        self.assertEqual(result['files_scanned'], 0)
        self.assertEqual(result['files_excluded'], 2)

    def test_extra_excludes(self):
        with make_repo({'tools/gen.py': body(900)}) as tmp:
            result = code_layout.scan(Path(tmp), extra_excludes=('tools/gen.py',))
        self.assertEqual(result['status'], 'pass')
        self.assertEqual(result['files_excluded'], 1)

    def test_bad_limits_raise(self):
        with make_repo({'a.py': 'x\n'}) as tmp:
            with self.assertRaises(code_layout.ScanError):
                code_layout.scan(Path(tmp), max_lines=100, header_threshold=250)

    def test_main_error_path_is_value_free(self):
        code = code_layout.main(['--root=/nonexistent-xyz'])
        self.assertEqual(code, 2)

    def test_main_findings_exit_1(self):
        with make_repo({'big.py': body(450)}) as tmp:
            code = code_layout.main(['--root=' + tmp])
        self.assertEqual(code, 1)


class SchemaTests(unittest.TestCase):
    def test_result_shape(self):
        with make_repo({'big.py': body(450), 'ok.py': 'y\n'}) as tmp:
            result = code_layout.scan(Path(tmp))
        self.assertEqual(set(result), {'schema_version', 'status', 'max_lines',
                                       'max_lines_test', 'header_threshold',
                                       'files_scanned', 'files_excluded',
                                       'counts', 'findings'})
        self.assertEqual(result['schema_version'], 1)
        json.dumps(result)


class BoundaryTests(unittest.TestCase):
    def test_default_source_and_test_caps_pass_at_limit_and_report_one_over(self):
        # Pin documented defaults independently of production constants.
        cases = (('src/example.py', 400), ('tests/test_example.py', 600))
        for name, limit in cases:
            for extra in (0, 1):
                with self.subTest(path=name, extra=extra):
                    lines = limit + extra
                    text = '# Section: Synthetic fixture\n' + body(lines - 1)
                    with make_repo({name: text}) as tmp:
                        result = code_layout.scan(Path(tmp))
                    findings = [{'path': name, 'rule': 'file_too_long', 'lines': lines}] if extra else []
                    self.assertEqual(result['status'], 'findings' if extra else 'pass')
                    self.assertEqual(result['findings'], findings)
                    self.assertEqual(result['counts'], {
                        'file_too_long': extra, 'missing_section_headers': 0,
                    })

    def test_section_header_required_only_above_default_threshold(self):
        for lines in (250, 251):
            with self.subTest(lines=lines):
                with make_repo({'src/example.py': body(lines)}) as tmp:
                    result = code_layout.scan(Path(tmp))
                over = lines == 251
                self.assertEqual(result['status'], 'findings' if over else 'pass')
                self.assertEqual(result['findings'], [
                    {'path': 'src/example.py', 'rule': 'missing_section_headers', 'lines': 251},
                ] if over else [])
                self.assertEqual(result['counts'], {
                    'file_too_long': 0, 'missing_section_headers': int(over),
                })

    def test_findings_follow_path_then_rule_order_and_stop_at_fixed_cap(self):
        files = {f'item-{n:03}.py': body(401) for n in range(103, 0, -1)}
        # One initial finding makes the 200-item limit cut between two rules
        # for the same file rather than at a file boundary.
        files['first.py'] = body(251)
        expected = [{'path': 'first.py', 'rule': 'missing_section_headers', 'lines': 251}]
        for n in range(1, 100):
            for rule in ('file_too_long', 'missing_section_headers'):
                expected.append({'path': f'item-{n:03}.py', 'rule': rule, 'lines': 401})
        expected.append({'path': 'item-100.py', 'rule': 'file_too_long', 'lines': 401})

        class ReverseInventory(code_layout.Inputs):
            def __enter__(self):
                super().__enter__()
                self.paths = tuple(sorted(self.paths, reverse=True))
                return self

        with make_repo(files) as tmp:
            regular = code_layout.scan(Path(tmp))
            # Change inventory order, not file content or the real tracked reader.
            with patch.object(code_layout, 'Inputs', ReverseInventory):
                reversed_inventory = code_layout.scan(Path(tmp))
        self.assertEqual(regular, reversed_inventory)
        self.assertEqual(regular['status'], 'findings')
        self.assertEqual(regular['files_scanned'], 104)
        self.assertEqual(len(regular['findings']), 200)
        self.assertEqual(regular['findings'], expected)
        self.assertEqual(regular['counts'], {'file_too_long': 100, 'missing_section_headers': 100})


if __name__ == '__main__':
    unittest.main()

class RegressionAndPolicyTests(unittest.TestCase):
    def test_header_below_first_line_counts(self):
        # Regression: a section header after docstring/imports must be found.
        text = '"""Module docstring."""\nimport os\n\n# Section: API\n' + body(260)
        with make_repo({'mod.py': text}) as tmp:
            result = code_layout.scan(Path(tmp), max_lines=400, header_threshold=250)
        self.assertEqual(result['counts']['missing_section_headers'], 0)

    def test_test_files_use_higher_cap(self):
        with make_repo({'tests/test_big.py': body(500)}) as tmp:
            result = code_layout.scan(Path(tmp), max_lines=400, max_lines_test=600)
        self.assertEqual(result['counts']['file_too_long'], 0)
        # but headers still required above the threshold
        self.assertEqual(result['counts']['missing_section_headers'], 1)

    def test_test_cap_still_enforced(self):
        with make_repo({'tests/test_big.py': body(650)}) as tmp:
            result = code_layout.scan(Path(tmp), max_lines=400, max_lines_test=600)
        self.assertEqual(result['counts']['file_too_long'], 1)

    def test_source_cap_unchanged_by_test_cap(self):
        with make_repo({'src/big.py': body(450)}) as tmp:
            result = code_layout.scan(Path(tmp), max_lines=400, max_lines_test=600)
        self.assertEqual(result['counts']['file_too_long'], 1)
