#!/usr/bin/env python3
"""Add one compiled VXLAN object to the frozen November network extraction.

This checks detector coverage and a Kconfig assignment; it does not replay a VM.
The existing base .config is preserved. Output directories must be new.
"""
import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--root', default='/work/cz')
    ap.add_argument('--out', required=True)
    ap.add_argument('--baseline', default=str(HERE / 'results/run_20261129_verified'))
    args = ap.parse_args()
    root, out, baseline = map(Path, (args.root, args.out, args.baseline))
    out.mkdir(parents=True, exist_ok=False)
    manifest = {'kernel_commit': subprocess.check_output(['git', '-C', str(root), 'rev-parse', 'HEAD']).decode().strip(),
                'root': str(root), 'baseline': str(baseline), 'commands': [], 'status': 'running'}
    config_before = sha(root / '.config')

    def run(label, cmd):
        print(label, flush=True)
        cmd = [str(v) for v in cmd]
        with (out / (label + '.log')).open('w') as f:
            result = subprocess.call(cmd, cwd=str(root), stdout=f, stderr=subprocess.STDOUT,
                                     env=dict(os.environ, PYTHONDONTWRITEBYTECODE='1'))
        manifest['commands'].append({'label': label, 'argv': cmd, 'exit_code': result})
        if result:
            raise RuntimeError(label + ' failed; see log')

    try:
        run('build_vxlan', ['make', '-j2', 'drivers/net/vxlan.o'])
        obj = root / 'drivers/net/vxlan.o'
        isolated = out / 'one_object/drivers/net'
        isolated.mkdir(parents=True)
        shutil.copy2(str(obj), str(isolated / obj.name))
        manifest['object_sha256'] = sha(obj)
        manifest['source_sha256'] = sha(root / 'drivers/net/vxlan.c')
        manifest['tool_sha256'] = {name: sha(HERE / name) for name in
            ('netdep.py', 'match.py', 'makefile_cond.py', 'verify_vxlan_control.py')}
        run('extract_vxlan', [sys.executable, '-B', HERE / 'netdep.py', '--root', out / 'one_object',
                             '--subdirs', 'drivers/net', '--out', out / 'driver_raw'])
        dest = out / 'match'
        dest.mkdir()
        for name in ('globals.tsv', 'xref.tsv'):
            with (dest / name).open('wb') as f:
                with (baseline / 'raw/net' / name).open('rb') as old:
                    header = old.readline()
                    f.write(header)
                    shutil.copyfileobj(old, f)
                with (out / 'driver_raw' / name).open('rb') as extra:
                    assert extra.readline() == header
                    shutil.copyfileobj(extra, f)
        run('match_vxlan', [sys.executable, '-B', HERE / 'match.py', '--out', dest,
            '--filename-db', baseline / 'inputs/filename.db', '--composed-config', baseline / 'inputs/composed_nginx.txt',
            '--root-prefix', str(root) + '/', '--root', root, '--use-transitive',
            '--writer-mode', 'boot', '--reader-scope', 'drivers/net/vxlan.o'])
        with (dest / 'candidates.tsv').open(newline='') as f:
            rows = list(csv.DictReader(f, delimiter='\t'))
        hits = [r for r in rows if r['sym'] == 'ipv6_stub' and r['writer_func'] == 'inet6_init']
        assert any(r['reader_func'] == 'route_shortcircuit' for r in hits), \
            'known route_shortcircuit positive control absent from candidates'
        manifest['ipv6_stub_candidates'] = hits
        witness = out / 'assignment.config'
        shutil.copyfile(str(root / '.config'), str(witness))
        run('set_assignment', [root / 'scripts/config', '--file', witness,
                              '-m', 'IPV6', '-e', 'VXLAN', '-e', 'NET_UDP_TUNNEL'])
        run('resolve_assignment', ['make', 'olddefconfig', 'KCONFIG_CONFIG=' + str(witness)])
        config = dict(line.split('=', 1) for line in witness.read_text().splitlines() if line.startswith('CONFIG_') and '=' in line)
        manifest['resolved_assignment'] = {k: config.get(k, 'n') for k in ['CONFIG_IPV6', 'CONFIG_VXLAN', 'CONFIG_NET_UDP_TUNNEL']}
        assert config['CONFIG_IPV6'] == 'm' and config['CONFIG_VXLAN'] == 'y', manifest['resolved_assignment']
        manifest['assignment_config_sha256'] = sha(witness)
        manifest['status'] = 'complete'
    finally:
        manifest['base_config_before'] = config_before
        manifest['base_config_after'] = sha(root / '.config')
        (out / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
        assert manifest['base_config_after'] == config_before, 'base .config changed'
    print('VXLAN control detected; candidate readers: ' + ', '.join(r['reader_func'] for r in hits))


if __name__ == '__main__':
    main()
