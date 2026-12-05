#!/usr/bin/env python3
"""Compile audit-derived examples and check the boundary of guard evidence.

The outer-only case deliberately receives a guard hint despite its NULL member.
This prevents interpreting a tested global or static pointer initializer as a
complete safety classification. Both-level dominance remains Stage 3 work.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import netdep


def main():
    with tempfile.TemporaryDirectory() as tmp:
        obj = os.path.join(tmp, 'audit_guard_cases.o')
        subprocess.check_call(['gcc', '-O1', '-g', '-mcmodel=kernel', '-fno-pic', '-fno-pie',
                               '-c', str(HERE / 'audit_guard_cases.c'), '-o', obj])
        symbols, sizes = netdep.parse_object_symbols(obj)
        resolver = netdep.SymbolRanges(symbols, sizes)
        rows, unknown, _ = netdep.parse_text_refs(obj, 'audit_guard_cases.o', resolver)
        data, _ = netdep.parse_data_refs(obj, 'audit_guard_cases.o', resolver)
        assert not unknown, unknown
        cases = [('audit_guarded', 'audit_hook', True),
                 ('audit_unguarded', 'audit_hook', False),
                 ('audit_outer_only', 'audit_ops_ptr', True),
                 ('audit_both_levels', 'audit_ops_ptr', True)]
        for func, sym, guarded in cases:
            refs = [r for r in rows if r['func'] == func and r['sym'] == sym]
            assert refs, (func, sym)
            hint = any(r['guard'] or r['access'] == 'LOAD_GUARD' for r in refs)
            assert hint == guarded, (func, refs)
            print('{}: global guard hint={} (expected {})'.format(func, hint, guarded))
        assert any(r['sym'] == 'audit_empty_ops' and r['access'] == 'DATAREF' for r in data)
        print('PASS: initialized outer pointer and a guard hint do not establish member safety')


if __name__ == '__main__':
    main()
