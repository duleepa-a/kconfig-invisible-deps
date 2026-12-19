#!/usr/bin/env python3
"""Search Kconfig combinations and validate witnesses with kernel olddefconfig.

UNSAT is scoped to the relaxed model, supplied build gates and architecture.
Recorded-site queries cover one reader location, not every site in a merged
function pair. None of these results establishes linking or runtime reachability.
"""
import argparse
from collections import Counter
import csv
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

import kconfiglib as kl
import z3
from kconfig_model import Model, Unsupported, source_presence

MODES = ('object_absent', 'object_module', 'site_absent', 'site_module')


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def write_table(path, rows, fields):
    with Path(path).open('w', newline='') as f:
        w = csv.DictWriter(f, fieldnames=fields, delimiter='\t', lineterminator='\n')
        w.writeheader()
        w.writerows(rows)


def query_for(model, row, mode, presence):
    writer, reader, definition = [model.gate(row.get(k, '')) for k in
                                 ('writer_cond', 'reader_cond', 'def_cond')]
    if mode.endswith('absent'):
        query = z3.And(writer == 0, reader > 0, definition > 0)
    else:
        query = z3.And(writer == 1, reader == 2, definition == 2)
    return z3.And(query, model.presence(presence)) if mode.startswith('site') else query


class Search:
    def __init__(self, model, root, base, output, attempts=4):
        self.model, self.root, self.base = model, root, base
        self.output, self.attempts = output, attempts
        self.base_hash = digest(base)
        self.kernel_config_hash = digest(root / '.config')

    def pins_hold(self):
        values = self.model.values()
        return all(values[n[7:]] == v for n, v in self.model.pins.items())

    def run(self, query, name):
        m, k = self.model, self.model.kconf
        result = {'status': 'unknown', 'reason': '', 'witness': '', 'attempts': 0}
        m.solver.push()
        try:
            m.solver.add(query)
            for attempt in range(self.attempts):
                answer = m.solver.check()
                result['attempts'] = attempt + 1
                if answer == z3.unsat:
                    result.update(status='unsat' if attempt == 0 else 'unknown',
                                  reason='no model under supplied gates/pins' if attempt == 0 else 'relaxed models failed concrete validation')
                    return result
                if answer != z3.sat:
                    result['reason'] = 'solver: ' + m.solver.reason_unknown()
                    return result
                sm = m.solver.model()
                values = {s.name: sm.eval(v, model_completion=True).as_long() for s, v in m.variables.items()}
                k.load_config(str(self.base))
                # Set y last to preserve the proposed choice selection.
                for s in sorted(m.symbols, key=lambda s: values[s.name]):
                    s.set_value(values[s.name])
                valid = m.holds(query, m.values()) and self.pins_hold()
                if valid:
                    directory = self.output / name
                    directory.mkdir(exist_ok=True)
                    config = directory / 'witness.config'
                    k.write_config(str(config))
                    command = ['make', '--no-print-directory', 'olddefconfig', 'KCONFIG_CONFIG=' + str(config)]
                    with (directory / 'olddefconfig.log').open('w') as log:
                        try:
                            proc = subprocess.run(command, cwd=str(self.root), stdout=log,
                                                  stderr=subprocess.STDOUT, timeout=120)
                            valid = proc.returncode == 0
                        except subprocess.TimeoutExpired:
                            valid = False
                    k.load_config(str(config))
                    valid = valid and m.holds(query, m.values()) and self.pins_hold()
                    record = {'command': command, 'cwd': str(self.root), 'validated': valid,
                              'sha256': digest(config), 'base_sha256': self.base_hash,
                              'pins': m.pins, 'values': {n: 'nmy'[v] for n, v in m.values().items()}}
                    (directory / 'validation.json').write_text(json.dumps(record, indent=2) + '\n')
                    if digest(self.root / '.config') != self.kernel_config_hash:
                        raise RuntimeError('reference .config changed during validation')
                    if valid:
                        result.update(status='sat', reason='Kconfiglib and kernel olddefconfig validated',
                                      witness=name + '/witness.config')
                        return result
                # Exhausting a bounded search for concrete witnesses is not UNSAT.
                m.solver.add(z3.Or(*[v != values[s.name] for s, v in m.variables.items()]))
            result['reason'] = 'no concrete witness within attempt budget'
            return result
        finally:
            m.solver.pop()
            k.load_config(str(self.base))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--root', required=True)
    ap.add_argument('--candidates', required=True, action='append')
    ap.add_argument('--config', default='.config')
    ap.add_argument('--out', required=True, help='new verdict TSV; evidence saved beside it')
    ap.add_argument('--arch', default='x86')
    ap.add_argument('--pin', action='append', default=[], help='CONFIG_NAME=n/m/y; 64BIT pinned to baseline automatically')
    ap.add_argument('--timeout-ms', type=int, default=30000)
    ap.add_argument('--attempts', type=int, default=4)
    args = ap.parse_args()
    root, out = Path(args.root).resolve(), Path(args.out).resolve()
    base = (root / args.config).resolve()
    inputs = [Path(p).resolve() for p in args.candidates]
    evidence = out.with_suffix('.evidence')
    if out.exists() or evidence.exists():
        ap.error('refusing to overwrite existing verdicts/evidence')
    if args.attempts < 1 or args.timeout_ms < 1:
        ap.error('attempt and timeout budgets must be positive')
    rows, fields = [], []
    for path in inputs:
        with path.open(newline='') as f:
            reader = csv.DictReader(f, delimiter='\t')
            for field in reader.fieldnames or []:
                if field not in fields:
                    fields.append(field)
            rows.extend(dict(r, source_table=str(path)) for r in reader)
    fields += ['source_table', 'reader_presence', 'presence_error']
    for mode in MODES:
        fields += [mode + '_' + key for key in ('status', 'reason', 'witness')]
    fields += ['separable']
    out.parent.mkdir(parents=True, exist_ok=True)
    evidence.mkdir()
    os.environ.update(srctree=str(root), ARCH=args.arch, SRCARCH=args.arch)
    for name, value in {'CC': 'gcc', 'HOSTCC': 'gcc', 'HOSTCXX': 'g++',
                        'KERNELVERSION': '4.18.0', 'CC_VERSION_TEXT': 'gcc'}.items():
        os.environ.setdefault(name, value)
    os.chdir(str(root))
    k = kl.Kconfig(str(root / 'Kconfig'), warn=False)
    k.load_config(str(base))
    pins = {'CONFIG_64BIT': k.syms['64BIT'].tri_value} if '64BIT' in k.syms else {}
    for pin in args.pin:
        name, value = pin.split('=', 1)
        pins[name] = {'n': 0, 'm': 1, 'y': 2}[value]
    print('Building solver model for {} rows'.format(len(rows)), flush=True)
    model = Model(k, args.timeout_ms, pins)
    model.verify_baseline()
    search = Search(model, root, base, evidence, args.attempts)
    cache = {}
    for index, row in enumerate(rows):
        try:
            presence = source_presence(root, row.get('reader_src', ''))
            model.presence(presence)
            error = ''
        except (Unsupported, ValueError, OSError, SyntaxError) as exc:
            presence, error = '', str(exc)
        row.update(reader_presence=presence, presence_error=error)
        for mode in MODES:
            site = mode.startswith('site')
            key = tuple(row.get(c, '') for c in ('writer_cond', 'reader_cond', 'def_cond')) + (mode, presence if site else '', error if site else '')
            if key not in cache:
                name = 'q' + hashlib.sha256(repr(key).encode()).hexdigest()[:16]
                try:
                    if site and error:
                        raise Unsupported(error)
                    result = search.run(query_for(model, row, mode, presence), name)
                except (Unsupported, SyntaxError) as exc:
                    result = {'status': 'unknown', 'reason': str(exc), 'witness': '', 'attempts': 0}
                cache[key] = dict(result, id=name, gates=list(key[:3]), mode=mode, presence=presence)
                print('{} {} {}: {}'.format(index + 1, mode, result['status'], result['reason']), flush=True)
            for field in ('status', 'reason', 'witness'):
                row[mode + '_' + field] = cache[key][field]
        statuses = [row[m + '_status'] for m in ('site_absent', 'site_module')]
        row['separable'] = 'yes' if 'sat' in statuses else ('no' if statuses == ['unsat', 'unsat'] else 'unknown')
    write_table(out, rows, fields)
    write_table(out.with_name(out.stem + '_separable.tsv'), [r for r in rows if r['separable'] == 'yes'], fields)
    write_table(out.with_name(out.stem + '_unknown.tsv'), [r for r in rows if r['separable'] == 'unknown'], fields)
    summary = {m: dict(Counter(r[m + '_status'] for r in rows)) for m in MODES}
    metadata = {'summary': summary, 'rows': len(rows), 'unique_queries': len(cache),
                'queries': list(cache.values()), 'pins': pins, 'arch': args.arch,
                'base_sha256': digest(base), 'inputs': {str(p): digest(p) for p in inputs},
                'versions': {'kconfiglib': kl.VERSION, 'z3': z3.get_version_string()},
                'argv': sys.argv, 'scope': 'supplied Kbuild gates; recorded reader site; no link/runtime validation'}
    (evidence / 'summary.json').write_text(json.dumps(metadata, indent=2) + '\n')
    print(json.dumps(summary, indent=2), flush=True)


if __name__ == '__main__':
    main()
