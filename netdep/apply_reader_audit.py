#!/usr/bin/env python3
"""Apply explicit per-reader audit decisions to an existing review queue.

This joins authored verdicts; it does not infer safety from code or classify new
readers. Every queued reader must have exactly one supplied decision and every
source citation is checked against the frozen source manifest.
"""
import argparse
from collections import Counter
import csv
import hashlib
import io
import json
from pathlib import Path


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--audit-dir', required=True)
    ap.add_argument('--queue', required=True)
    ap.add_argument('--verdicts', required=True)
    ap.add_argument('--out-verdicts', required=True)
    args = ap.parse_args()
    audit = Path(args.audit_dir)
    decisions = json.loads((audit / 'reader_audit.json').read_text())
    manifest = json.loads((audit / 'source_manifest.json').read_text())
    index = {}
    for item in decisions:
        key = (item['symbol'], item['reader_func_match'])
        assert key[1], 'symbol-wide decisions are not allowed in this audit'
        assert key not in index, ('duplicate audit decision', key)
        assert item['verdict'] in ('NOT_A_BUG', 'UNCERTAIN', 'GENUINE_UNGUARDED_READER')
        for reference in item['evidence']:
            name, line = reference.rsplit(':', 1)
            source = (audit / 'source' / name).read_bytes()
            assert hashlib.sha256(source).hexdigest() == manifest['source_sha256'][name], name
            assert 1 <= int(line) <= len(source.splitlines()), reference
        index[key] = item
    with open(args.queue, encoding='utf-8-sig', newline='') as f:
        rows = list(csv.DictReader(f))
    keys = {(r['symbol'], r['reader_function']) for r in rows}
    assert keys == set(index), ('queue/audit mismatch', keys ^ set(index))
    with open(args.verdicts, encoding='utf-8-sig', newline='') as f:
        reader = csv.DictReader(f)
        columns = reader.fieldnames
        existing = list(reader)
    old_keys = {(r['symbol'], r['reader_func_match']) for r in existing}
    assert not old_keys.intersection(index), 'refusing to overwrite existing reader verdicts'
    added = []
    for d in decisions:
        added.append({
            'symbol': d['symbol'], 'reader_func_match': d['reader_func_match'],
            'verdict': d['verdict'], 'mechanism': d['mechanism'],
            'reason': d['reason'] + ' Evidence: ' + '; '.join(d['evidence']),
            'depth': 'SRC (individual reader audit; no new runtime reproduction)',
            'recorded_in': 'December audit: results/' + audit.name + '/reader_audit.json'})
    # Preserve historical verdict bytes rather than reformatting old CSV rows.
    suffix = io.StringIO(newline='')
    writer = csv.DictWriter(suffix, fieldnames=columns, lineterminator='\n')
    writer.writerows(added)
    original = Path(args.verdicts).read_bytes()
    separator = b'' if original.endswith(b'\n') else b'\n'
    Path(args.out_verdicts).write_bytes(original + separator + suffix.getvalue().encode('utf-8'))
    counts = Counter()
    with (audit / 'audited_rows.csv').open('w', encoding='utf-8-sig', newline='') as f:
        cols = ['run', 'symbol', 'writer_function', 'reader_function', 'verdict', 'mechanism', 'evidence']
        writer = csv.DictWriter(f, fieldnames=cols)
        writer.writeheader()
        for r in rows:
            d = index[(r['symbol'], r['reader_function'])]
            counts[d['verdict']] += 1
            writer.writerow(dict({k: r[k] for k in cols[:4]}, verdict=d['verdict'],
                                 mechanism=d['mechanism'], evidence='; '.join(d['evidence'])))
    print(json.dumps({'rows': len(rows), 'readers': len(index), 'verdicts': counts}, indent=2))


if __name__ == '__main__':
    main()
