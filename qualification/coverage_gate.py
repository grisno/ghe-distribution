"""Require exact statement and branch coverage, not a rounded percentage."""
import json
from pathlib import Path


def check(report, *, full=False):
    expected = {'qualification/build_report.py', 'qualification/coverage_gate.py'}
    expected.update('qualification/evidence/' + p.name for p in
                    (Path(__file__).parent / 'evidence').glob('*.py'))
    if full:
        expected.update('qualification/comparison/' + p.name for p in
                        (Path(__file__).parent / 'comparison').glob('*.py'))
    files = report['files']
    if set(files) != expected or report['meta']['branch_coverage'] is not True:
        raise ValueError('Coverage scope or branch measurement mismatch')
    for name, result in files.items():
        summary = result['summary']
        if any(summary[k] != 0 for k in ('missing_lines', 'missing_branches', 'excluded_lines')):
            raise ValueError('Incomplete coverage: ' + name)
    print('Exact coverage gate PASS: all scoped statements and branches, no exclusions')


if __name__ == '__main__':
    import sys
    check(json.loads(Path(sys.argv[1]).read_text(encoding='utf-8')), full='--full' in sys.argv[2:])
