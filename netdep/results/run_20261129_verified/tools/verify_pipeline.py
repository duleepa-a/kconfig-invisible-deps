#!/usr/bin/env python3
"""Re-extract the reference build and compare current/legacy matching.

Run inside the existing Linux container. Requires the already-built reference
kernel; never cleans, reconfigures, or rebuilds it. Refuses an existing output
directory. Results include frozen tools, inputs, commands, tests and comparisons.
"""
import argparse
from collections import Counter
import csv
import datetime
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time


HERE = Path(__file__).resolve().parent
SCOPES = [('boot', 'net', 'boot', 'net/'),
          ('lazy', 'net', 'lazy', 'net/'),
          ('fs', 'fs', 'boot', 'fs/')]


def digest(path):
    h = hashlib.sha256()
    with open(str(path), 'rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def table(path):
    with open(str(path), newline='') as f:
        return list(csv.DictReader(f, delimiter='\t'))


def funnel(path):
    with open(str(path)) as f:
        return {k: int(v) for k, v in (line.rstrip().split('\t') for line in f)}


def extraction_stats(path):
    with open(str(path / 'globals.tsv')) as f:
        defs = sum(1 for _ in f) - 1
    with open(str(path / 'xref.tsv'), newline='') as f:
        classes = Counter(r['access'] for r in csv.DictReader(f, delimiter='\t'))
    return {'definitions': defs, 'references': sum(classes.values()),
            'access_classes': dict(sorted(classes.items()))}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--root', default='/work/cz')
    ap.add_argument('--out', required=True)
    ap.add_argument('--baseline', default=str(HERE / 'results/run_20260925_004337'))
    args = ap.parse_args()
    root, out, baseline = [Path(p).resolve() for p in (args.root, args.out, args.baseline)]
    if out.exists():
        ap.error('output directory already exists: ' + str(out))
    if not (root / '.config').is_file() or not baseline.is_dir():
        ap.error('built kernel or archived baseline is missing')
    out.mkdir(parents=True)
    for sub in ('tools', 'inputs', 'logs', 'raw', 'archived_raw', 'current',
                'legacy_fresh', 'legacy_archived', 'comparison'):
        (out / sub).mkdir()
    for p in HERE.iterdir():
        if p.is_file() and p.suffix in ('.py', '.sh'):
            shutil.copy2(str(p), str(out / 'tools' / p.name))
    shutil.copytree(str(HERE / 'tests'), str(out / 'tools/tests'),
                    ignore=shutil.ignore_patterns('__pycache__'))
    tools_dir = out / 'tools'
    manifest = {'started': datetime.datetime.now(datetime.timezone(
        datetime.timedelta(hours=5, minutes=30))).isoformat(), 'root': str(root),
        'baseline': str(baseline), 'status': 'running', 'commands': [],
        'scope': 'existing reference build; default extraction flags; three reader/writer scopes'}

    def save():
        (out / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')

    def run(label, cmd, cwd=None, required=True):
        print('RUN ' + label, flush=True)
        started = time.time()
        log = out / 'logs' / (label + '.log')
        with log.open('w') as f:
            ret = subprocess.call([str(c) for c in cmd], cwd=str(cwd) if cwd else None,
                                  stdout=f, stderr=subprocess.STDOUT,
                                  env=dict(os.environ, PYTHONDONTWRITEBYTECODE='1'))
        manifest['commands'].append({'label': label, 'argv': [str(c) for c in cmd],
            'cwd': str(cwd) if cwd else None, 'exit_code': ret,
            'elapsed_seconds': round(time.time() - started, 2), 'log': str(log.relative_to(out))})
        save()
        if ret and required:
            raise RuntimeError('{} failed ({}); see {}'.format(label, ret, log))
        return ret

    py = [sys.executable, '-B']
    try:
        for dest, src in [('build.config', root / '.config'),
                          ('filename.db', Path('/work/filename.db')),
                          ('composed_nginx.txt', Path('/work/composed_nginx.txt')),
                          ('composite_net.txt', Path('/work/cz_composite_net.txt')),
                          ('composite_fs.txt', Path('/work/cz_composite_all.txt')),
                          ('build.log', Path('/work/cz_build.log')),
                          ('manual_verdicts.csv', HERE / 'results/manual_verdicts.csv')]:
            shutil.copy2(str(src), str(out / 'inputs' / dest))
        manifest['kernel_commit'] = subprocess.check_output(
            ['git', '-C', str(root), 'rev-parse', 'HEAD'], universal_newlines=True).strip()
        manifest['input_hashes'] = {p.name: digest(p) for p in (out / 'inputs').iterdir()}
        manifest['tool_hashes'] = {str(p.relative_to(tools_dir)): digest(p)
                                  for p in tools_dir.rglob('*') if p.is_file()}
        if manifest['kernel_commit'] != '66e4c0b796962bc81764f5b7d1425866117dd2f7':
            raise RuntimeError('kernel commit differs from the reference build')
        if manifest['input_hashes']['build.config'] != 'dbbaf4cff8ee83fa24c84c969c78841c392573eb5f3d24405629de61a1e368f0':
            raise RuntimeError('configuration differs from the reference build')
        run('kernel_diff', ['git', '-C', root, 'diff', '--stat'])
        run('kernel_source_diff', ['git', '-C', root, 'diff', '--', '*.c', '*.h'])
        if (out / 'logs/kernel_source_diff.log').stat().st_size:
            raise RuntimeError('kernel C/header source differs from the reference commit')
        run('versions', ['bash', '-c', 'python3 --version; gcc --version; readelf --version; objdump --version; python3 -m pip show kconfiglib'])
        run('self_test', py + [tools_dir / 'netdep.py', '--self-test'])
        run('match_tests', py + [tools_dir / 'tests/test_match.py'])
        run('compiler_tests', ['sh', tools_dir / 'tests/run_classify_cases.sh'])

        object_counts = {}
        with (out / 'inputs/object_hashes.tsv').open('w') as f:
            f.write('sha256\tobject\n')
            for sub in ('net', 'kernel', 'mm', 'lib', 'fs'):
                objs = sorted((root / sub).rglob('*.o'))
                object_counts[sub] = len(objs)
                for p in objs:
                    f.write('{}\t{}\n'.format(digest(p), p.relative_to(root)))
        manifest['object_counts_before_exclusion'] = object_counts
        if object_counts != {'net': 1423, 'kernel': 259, 'mm': 88, 'lib': 197, 'fs': 1218}:
            raise RuntimeError('object counts differ from reference build: ' + repr(object_counts))
        manifest['object_inventory_sha256'] = digest(out / 'inputs/object_hashes.tsv')
        save()

        for scope in ('net', 'fs'):
            raw = out / 'raw' / scope
            subdirs = ['net', 'kernel', 'mm', 'lib'] + (['fs'] if scope == 'fs' else [])
            run('extract_' + scope, py + [tools_dir / 'netdep.py', '--root', root,
                '--subdirs'] + subdirs + ['--out', raw, '--exclude-file',
                out / 'inputs' / ('composite_' + scope + '.txt')])
            old = out / 'archived_raw' / scope
            old.mkdir()
            for name in ('globals.tsv', 'xref.tsv'):
                with gzip.open(str(baseline / 'raw_extraction' / (scope + '_' + name + '.gz')), 'rb') as src:
                    with (old / name).open('wb') as dest:
                        shutil.copyfileobj(src, dest)

        for variant in ('current', 'legacy_fresh', 'legacy_archived'):
            for label, scope, mode, reader in SCOPES:
                dest = out / variant / label
                dest.mkdir()
                raw = out / ('archived_raw' if variant == 'legacy_archived' else 'raw') / scope
                for name in ('globals.tsv', 'xref.tsv'):
                    (dest / name).symlink_to(os.path.relpath(str(raw / name), str(dest)))
                cmd = py + [tools_dir / 'match.py', '--out', dest,
                    '--filename-db', out / 'inputs/filename.db', '--composed-config',
                    out / 'inputs/composed_nginx.txt', '--root-prefix', str(root) + '/',
                    '--root', root, '--use-transitive', '--writer-mode', mode, '--reader-scope', reader]
                if variant != 'current':
                    cmd.append('--legacy')
                run('match_' + variant + '_' + label, cmd)

        inputs = []
        for label, _, _, _ in SCOPES:
            inputs += ['--input', label + '=' + str(out / 'current' / label / 'candidates.tsv')]
        run('readable', py + [tools_dir / 'readable_csv.py'] + inputs + ['--out', out / 'readable.csv'])
        run('annotate', py + [tools_dir / 'annotate.py'] + inputs +
            ['--verdicts', out / 'inputs/manual_verdicts.csv', '--out-annotated', out / 'annotated.csv',
             '--out-summary', out / 'by_symbol.csv'])
        run('distinct', py + [tools_dir / 'distinct_variables.py'] + inputs + ['--out', out / 'distinct_variables.csv'])
        run('score_validation', py + [tools_dir / 'score_validation.py'] + inputs +
            ['--verdicts', out / 'inputs/manual_verdicts.csv'])
        for label, _, _, _ in SCOPES:
            dest = out / 'current' / label
            # These are assignment attempts, NOT exhaustive SAT/UNSAT verdicts.
            run('kconfig_attempt_' + label, py + [tools_dir / 'kconfig_sep.py',
                '--root', root, '--config', out / 'inputs/build.config',
                '--candidates', dest / 'candidates.tsv', '--out', dest / 'kconfig_attempts.tsv'], required=False)

        comparison = {'extraction': {}, 'runs': {}, 'legacy_archived_checks': {}}
        for scope in ('net', 'fs'):
            comparison['extraction'][scope] = {
                'archived': extraction_stats(out / 'archived_raw' / scope),
                'current': extraction_stats(out / 'raw' / scope)}
        for label, _, _, _ in SCOPES:
            archived = table(baseline / 'tool_output' / ('candidates_' + label + '.tsv'))
            cols = list(archived[0])
            def canonical(rows):
                def value(r, k):
                    v = r.get(k, '')
                    if k.endswith('_src'):
                        v = v.replace('/work/cz/./', '').replace('/work/cz/', '').replace('/work/linux-cosmic/./', '').replace('/work/linux-cosmic/', '')
                    return v
                return Counter(tuple(value(r, k) for k in cols) for r in rows)
            a = canonical(archived)
            b = canonical(table(out / 'legacy_archived' / label / 'candidates.tsv'))
            comparison['legacy_archived_checks'][label] = {
                'equal_on_original_columns_ignoring_order_and_source_root': a == b,
                'removed_rows': sum((a - b).values()), 'added_rows': sum((b - a).values())}
            entries = {'archived': {'rows': len(archived), 'symbols': len({r['sym'] for r in archived}),
                       'funnel': funnel(baseline / 'tool_output' / ('funnel_' + label + '.txt'))}}
            for variant in ('current', 'legacy_fresh', 'legacy_archived'):
                rows = table(out / variant / label / 'candidates.tsv')
                entries[variant] = {'rows': len(rows), 'symbols': len({r['sym'] for r in rows}),
                    'funnel': funnel(out / variant / label / 'funnel.txt'),
                    'added_symbols': sorted({r['sym'] for r in rows} - {r['sym'] for r in archived}),
                    'removed_symbols': sorted({r['sym'] for r in archived} - {r['sym'] for r in rows})}
            comparison['runs'][label] = entries
        (out / 'comparison/summary.json').write_text(json.dumps(comparison, indent=2) + '\n')
        with (out / 'comparison/counts.csv').open('w', newline='') as f:
            w = csv.writer(f)
            w.writerow(['scope', 'variant', 'candidate_rows', 'distinct_symbols', 'F5_site_pairs', 'F9_exposed_site_pairs'])
            for label, variants in comparison['runs'].items():
                for variant, entry in variants.items():
                    w.writerow([label, variant, entry['rows'], entry['symbols'],
                                entry['funnel']['F5_kconfig_separable_pairs'],
                                entry['funnel']['F9_cozart_exposed_pairs']])
        manifest['status'] = 'complete'
        manifest['completed'] = datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=5, minutes=30))).isoformat()
        manifest['limitations'] = [
            'Existing reference objects reused; kernel build and QEMU witnesses were not rerun.',
            'Current rows are function pairs; archived and legacy rows are site pairs.',
            'F9 uses the historical composed option list, not a newly resolved debloated .config.',
            'Kconfig outputs are heuristic assignment attempts. A no result is not a proof of inseparability.',
            'Historical manual annotations are carried forward, not a new audit of new access sites.',
            'Default extractor options: no full-kernel DWARF-field pass or opt-in indirect/ifdef matching.']
        save()
        with (out / 'hashes.sha256').open('w') as f:
            for p in sorted(out.rglob('*')):
                if p.is_file() and not p.is_symlink() and p.name != 'hashes.sha256':
                    f.write('{}  {}\n'.format(digest(p), p.relative_to(out)))
        print(json.dumps(comparison['legacy_archived_checks'], indent=2), flush=True)
        print('COMPLETE ' + str(out), flush=True)
    except Exception as exc:
        manifest['status'] = 'failed'
        manifest['error'] = str(exc)
        save()
        raise


if __name__ == '__main__':
    main()
